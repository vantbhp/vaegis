use crate::embed_onnx::{deterministic_hash_embed_int8, EmbedEngineMode, OnnxEmbedder};
use crate::graph_rag::{
    extract_security_entity_ids, parse_cve_year_and_num, KnowledgeGraphStats, KnowledgeNodeKind,
    SecurityKnowledgeGraph, CANONICAL_VN_2026_LAW_IDS,
};
use crate::rerank_onnx::{OnnxReranker, RerankEngineMode};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tantivy::collector::TopDocs;
use tantivy::query::{QueryParser, TermQuery};
use tantivy::schema::{Field, IndexRecordOption, Schema, Value, STORED, STRING, TEXT};
use tantivy::{doc, Index, IndexReader, ReloadPolicy, Searcher, TantivyDocument, Term};

/// Binary magic header for optional INT8 vector sidecar (`vectors_int8.bin`).
pub const VECTORS_INT8_MAGIC: &[u8; 8] = b"VAEGINT8";

/// Hard upper ceiling on `vectors_int8.bin` payload allocation (`256 MiB`) to prevent OOM DoS.
pub const MAX_VECTORS_INT8_BYTES: usize = 256 * 1024 * 1024;

/// Hard upper ceiling on `vectors_meta.json` allocation (`64 MiB`).
const MAX_VECTORS_META_BYTES: u64 = 64 * 1024 * 1024;

/// Hard upper ceiling on `manifest.json` allocation (`8 MiB`).
const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum `documents.jsonl` size (`5 MiB`) for automatic on-the-fly in-RAM graph construction
/// when `graph_edges.bin` is absent; larger snapshots load prebuilt `graph_edges.bin` to keep
/// startup sub-second.
const MAX_AUTO_GRAPH_JSONL_BYTES: u64 = 5 * 1024 * 1024;

/// Single document stored inside an offline VAegis CVE / MITRE / VN Compliance snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RagDocument {
    pub id: String,
    pub title: String,
    pub source: String,
    pub category: String,
    pub tags: Vec<String>,
    pub content: String,
    #[serde(default)]
    pub embedding_int8: Option<Vec<i8>>,
}

/// Ranked offline retrieval result fused via Reciprocal Rank Fusion (BM25 + INT8 cosine).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RagHit {
    pub id: String,
    pub title: String,
    pub source: String,
    pub category: String,
    pub tags: Vec<String>,
    pub snippet: String,
    pub bm25_score: f32,
    pub vector_score: f32,
    pub rrf_score: f32,
}

/// Active retrieval strategy executed by [`OfflineRagIndex::query_hybrid_graph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RagRetrievalMode {
    HybridOnnxAndGraph,
    HybridHashAndGraph,
    Bm25AndGraph,
    HybridOnnxOnly,
    HybridHashOnly,
    Bm25Only,
}

impl RagRetrievalMode {
    /// Compact human-readable badge label for CLI / TUI / Desktop telemetry.
    pub fn label(&self) -> &'static str {
        match self {
            Self::HybridOnnxAndGraph => "HYBRID(ONNX)+GRAPH",
            Self::HybridHashAndGraph => "HYBRID(HASH)+GRAPH",
            Self::Bm25AndGraph => "BM25+GRAPH",
            Self::HybridOnnxOnly => "HYBRID(ONNX)",
            Self::HybridHashOnly => "HYBRID(HASH)",
            Self::Bm25Only => "BM25",
        }
    }
}

/// Enriched 1–2 hop GraphRAG expansion hit grounded against Tantivy or canonical VN 2026 laws.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphRagHit {
    pub doc_id: String,
    pub title: String,
    pub source: String,
    pub category: String,
    pub snippet: String,
    pub kind: KnowledgeNodeKind,
    pub hop: u8,
    pub score: f32,
    pub relation: String,
    pub hop_path: String,
    pub is_kev: bool,
}

/// Unified Hybrid BM25 + INT8 Vector + 1–2 Hop GraphRAG + optional Cross-Encoder Rerank response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HybridGraphRagResult {
    pub mode: RagRetrievalMode,
    #[serde(default)]
    pub reranked: bool,
    pub seed_hits: Vec<RagHit>,
    pub graph_hits: Vec<GraphRagHit>,
    pub extracted_entities: Vec<String>,
    pub total_docs: usize,
    pub graph_nodes: usize,
    pub graph_edges: usize,
    pub elapsed_ms: f64,
}

impl HybridGraphRagResult {
    /// Human-readable mode badge including `+RERANK` when cross-encoder reranking ran.
    pub fn mode_badge(&self) -> String {
        if self.reranked {
            format!("{}+RERANK", self.mode.label())
        } else {
            self.mode.label().to_string()
        }
    }
}

/// Computes cosine similarity between two INT8 quantized embedding vectors.
pub fn int8_cosine_similarity(a: &[i8], b: &[i8]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0_f64;
    let mut norm_a = 0.0_f64;
    let mut norm_b = 0.0_f64;

    for (&x, &y) in a.iter().zip(b.iter()) {
        let xf = x as f64;
        let yf = y as f64;
        dot += xf * yf;
        norm_a += xf * xf;
        norm_b += yf * yf;
    }

    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom <= f64::EPSILON {
        0.0
    } else {
        (dot / denom) as f32
    }
}

/// Standard Reciprocal Rank Fusion score combining 1-indexed BM25 and vector ranks.
pub fn rrf_score(bm25_rank: Option<usize>, vec_rank: Option<usize>, k: f32) -> f32 {
    let mut total = 0.0_f32;
    if let Some(r) = bm25_rank {
        total += 1.0 / (k + (r as f32));
    }
    if let Some(r) = vec_rank {
        total += 1.0 / (k + (r as f32));
    }
    total
}

/// Lightweight deterministic VI -> EN / CWE / VN-Law security query expansion for BM25 recall.
///
/// Leaves English or already-qualified queries untouched when no Vietnamese security idiom matches,
/// and avoids duplicating terms already present in the original query. Dense ONNX vector queries
/// should still run on the original unmodified query text to preserve multilingual semantics.
pub fn expand_bilingual_security_query(query: &str) -> String {
    const BILINGUAL_RULES: &[(&[&str], &str)] = &[
        (
            &[
                "tiêm lệnh sql",
                "tiem lenh sql",
                "chèn mã sql",
                "chen ma sql",
                "lỗi sql",
                "loi sql",
            ],
            "SQL injection CWE-89",
        ),
        (
            &[
                "thực thi mã từ xa",
                "thuc thi ma tu xa",
                "chạy mã từ xa",
                "chay ma tu xa",
            ],
            "remote code execution RCE",
        ),
        (
            &["leo thang đặc quyền", "leo thang dac quyen"],
            "privilege escalation",
        ),
        (
            &[
                "rò rỉ dữ liệu",
                "ro ri du lieu",
                "lộ lọt dữ liệu",
                "lo lot du lieu",
                "dữ liệu cá nhân",
                "du lieu ca nhan",
            ],
            "data exposure PII 91/2025 ND13-D23",
        ),
        (&["tràn bộ đệm", "tran bo dem"], "buffer overflow CWE-120 CWE-787"),
        (
            &["duyệt thư mục", "duyet thu muc", "leo thư mục", "leo thu muc"],
            "path traversal CWE-22",
        ),
        (
            &["tiêm prompt", "tiem prompt", "chèn lệnh prompt", "chen lenh prompt"],
            "prompt injection",
        ),
        (&["an ninh mạng", "an ninh mang"], "cybersecurity 116/2025"),
        (
            &["trí tuệ nhân tạo", "tri tue nhan tao", "mô hình ai", "mo hinh ai"],
            "AI 134/2025",
        ),
        (
            &["công nghệ số", "cong nghe so"],
            "digital technology 71/2025",
        ),
        (&["ngân hàng", "ngan hang"], "TT09-NHNN TT50-NHNN"),
        (
            &["mã độc tống tiền", "ma doc tong tien"],
            "ransomware KEV",
        ),
        (
            &["chuỗi cung ứng", "chuoi cung ung"],
            "supply chain dependency",
        ),
        (&["lỗ hổng", "lo hong"], "vulnerability CVE"),
        (
            &["giải tuần tự", "giai tuan tu"],
            "deserialization CWE-502",
        ),
        (
            &[
                "lộ khóa",
                "lo khoa",
                "khóa bí mật",
                "khoa bi mat",
                "mật khẩu cứng",
                "mat khau cung",
            ],
            "hardcoded credentials CWE-798",
        ),
        (
            &["chèn mã kịch bản", "chen ma kich ban"],
            "cross-site scripting XSS CWE-79",
        ),
        (
            &["vỏ ngược", "vo nguoc", "shell ngược", "shell nguoc"],
            "reverse shell MITRE T1059",
        ),
    ];

    let trimmed = query.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let lower = trimmed.to_lowercase();
    let mut additions: Vec<&str> = Vec::new();
    let mut seen_terms: HashSet<String> = HashSet::new();

    for &(patterns, expansion) in BILINGUAL_RULES {
        if patterns.iter().any(|pat| lower.contains(pat)) {
            for term in expansion.split_whitespace() {
                let term_lower = term.to_ascii_lowercase();
                if !lower.contains(&term_lower) && seen_terms.insert(term_lower) {
                    additions.push(term);
                }
            }
        }
    }

    if additions.is_empty() {
        trimmed.to_string()
    } else {
        format!("{trimmed} {}", additions.join(" "))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CveRecencyIntent {
    kev_preferred: bool,
    explicit_year: Option<u16>,
    is_broad_latest_query: bool,
    scoped_topic_query: Option<String>,
}

/// Detects temporal/recency vulnerability queries in Vietnamese or English
/// (e.g. `"CVE mới nhất"`, `"latest CVEs"`, `"CISA KEV gần đây"`, `"CVE mới nhất của Fortinet"`).
fn detect_cve_recency_intent(query: &str, extracted_entities: &[String]) -> Option<CveRecencyIntent> {
    // Explicit CVE/CWE/OSV/VN entity lookups should follow exact-entity pinning rather than
    // generic recency routing.
    if !extracted_entities.is_empty() {
        return None;
    }

    let trimmed = query.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_lowercase();

    let vuln_markers = [
        "cve",
        "kev",
        "cisa",
        "lỗ hổng",
        "lo hong",
        "vulnerability",
        "vulnerabilities",
        "zero-day",
        "zeroday",
        "0day",
        "0-day",
    ];
    if !vuln_markers.iter().any(|m| lower.contains(m)) {
        return None;
    }

    let recency_markers = [
        "mới nhất",
        "moi nhat",
        "gần đây",
        "gan day",
        "mới cập nhật",
        "moi cap nhat",
        "vừa công bố",
        "vua cong bo",
        "latest",
        "newest",
        "most recent",
        "recent",
        "recently",
        "new cve",
        "new kev",
        "this year",
        "this month",
        "hôm nay",
        "hom nay",
        "tuần này",
        "tuan nay",
        "tháng này",
        "thang nay",
        "năm nay",
        "nam nay",
    ];
    let has_recency_phrase = recency_markers.iter().any(|m| lower.contains(m));

    // Also extract an explicit 4-digit year (`2020..=2035`) if present.
    let mut explicit_year: Option<u16> = None;
    for raw_tok in lower.split(|c: char| !c.is_alphanumeric()) {
        if raw_tok.len() == 4 && raw_tok.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(y) = raw_tok.parse::<u16>() {
                if (2020..=2035).contains(&y) {
                    explicit_year = Some(y);
                }
            }
        }
    }

    if !has_recency_phrase && explicit_year.is_none() {
        return None;
    }

    // Separate generic recency/CVE filler tokens from product/vendor/topic tokens so we know
    // whether to return global newest KEVs ("CVE mới nhất") or recency-reranked topic matches
    // ("CVE mới nhất của Fortinet").
    const FILLER_TOKENS: &[&str] = &[
        "cve",
        "cves",
        "kev",
        "kevs",
        "cisa",
        "lỗ",
        "hổng",
        "lo",
        "hong",
        "bảo",
        "mật",
        "bao",
        "mat",
        "an",
        "ninh",
        "mạng",
        "mang",
        "mới",
        "moi",
        "nhất",
        "nhat",
        "gần",
        "gan",
        "đây",
        "day",
        "vừa",
        "vua",
        "công",
        "bố",
        "cong",
        "bo",
        "cập",
        "nhật",
        "cap",
        "nhat",
        "là",
        "la",
        "gì",
        "gi",
        "nào",
        "nao",
        "các",
        "cac",
        "những",
        "nhung",
        "của",
        "cua",
        "cho",
        "tôi",
        "toi",
        "xem",
        "liệt",
        "kê",
        "liet",
        "ke",
        "có",
        "co",
        "vài",
        "vai",
        "hôm",
        "hom",
        "nay",
        "tuần",
        "tuan",
        "tháng",
        "thang",
        "năm",
        "nam",
        "này",
        "trên",
        "tren",
        "trong",
        "kho",
        "dữ",
        "liệu",
        "du",
        "lieu",
        "nghiêm",
        "trọng",
        "nghiem",
        "trong",
        "latest",
        "newest",
        "recent",
        "recently",
        "most",
        "new",
        "top",
        "list",
        "show",
        "me",
        "what",
        "are",
        "the",
        "of",
        "for",
        "in",
        "on",
        "from",
        "this",
        "year",
        "month",
        "today",
        "vulnerability",
        "vulnerabilities",
        "critical",
        "high",
        "severity",
        "exploited",
        "known",
        "actively",
        "zero",
        "zeroday",
        "0day",
        "day",
    ];

    let mut topic_tokens: Vec<String> = Vec::new();
    for raw_tok in trimmed.split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_' && c != '.') {
        let tok = raw_tok.trim_matches(|c: char| c == '-' || c == '.' || c == '_');
        if tok.is_empty() {
            continue;
        }
        let tok_lower = tok.to_lowercase();
        if tok_lower.len() == 4
            && tok_lower.chars().all(|c| c.is_ascii_digit())
            && explicit_year.is_some_and(|y| y.to_string() == tok_lower)
        {
            continue;
        }
        if FILLER_TOKENS.contains(&tok_lower.as_str()) {
            continue;
        }
        topic_tokens.push(tok.to_string());
    }

    let is_broad_latest_query = topic_tokens.is_empty();
    let scoped_topic_query = if is_broad_latest_query {
        None
    } else {
        let mut q = topic_tokens.join(" ");
        q.push_str(" CVE");
        if let Some(y) = explicit_year {
            q.push_str(&format!(" CVE-{y}"));
        }
        Some(q)
    };

    Some(CveRecencyIntent {
        kev_preferred: true,
        explicit_year,
        is_broad_latest_query,
        scoped_topic_query,
    })
}

/// Built-in offline Vietnam 2026 regulatory compliance, MITRE ATT&CK, CWE & core CVE seed corpus
/// (0 network calls, ready on zero-disk fresh index).
pub fn default_vn_compliance_docs() -> Vec<RagDocument> {
    vec![
        RagDocument {
            id: "VN-LUAT-ANM-116-2025".to_string(),
            title: "Luật An ninh mạng 116/2025/QH15 (hiệu lực 01/07/2026, thay thế 24/2018/QH14)"
                .to_string(),
            source: "Luật An ninh mạng 116/2025/QH15".to_string(),
            category: "vn_compliance".to_string(),
            tags: vec![
                "LUAT-ANM".to_string(),
                "116/2025/QH15".to_string(),
                "ND-332-2026".to_string(),
                "ND-330-2026".to_string(),
                "CYBERSECURITY".to_string(),
            ],
            content: "Luật An ninh mạng 116/2025/QH15 (Luat An ninh mang 116/2025/QH15, hiệu lực 01/07/2026, thay thế Luật 24/2018/QH14) cùng Nghị định 332/2026/NĐ-CP và Nghị định 330/2026/NĐ-CP quy định bảo vệ hệ thống thông tin quan trọng, phòng chống xâm nhập, tấn công mạng, RCE, kiểm soát rủi ro chuỗi cung ứng phần mềm và lưu trữ dữ liệu an toàn.".to_string(),
            embedding_int8: None,
        },
        RagDocument {
            id: "VN-PDPL-91-2025".to_string(),
            title: "Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 (hiệu lực 01/01/2026, kế thừa NĐ 13/2023/NĐ-CP)"
                .to_string(),
            source: "Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15".to_string(),
            category: "vn_compliance".to_string(),
            tags: vec![
                "PDPL-91-2025".to_string(),
                "91/2025/QH15".to_string(),
                "ND13-D23".to_string(),
                "PII".to_string(),
                "VN".to_string(),
            ],
            content: "Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 (Luat Bao ve du lieu ca nhan 91/2025/QH15, hiệu lực 01/01/2026) kế thừa và nâng cấp Nghị định 13/2023/NĐ-CP Điều 23 và Điều 24 về biện pháp kỹ thuật bảo vệ dữ liệu cá nhân, ngăn chặn rò rỉ bí mật, kiểm soát truy cập, chống SQL injection và mã hóa dữ liệu nhạy cảm.".to_string(),
            embedding_int8: None,
        },
        RagDocument {
            id: "VN-DTIL-71-2025".to_string(),
            title: "Luật Công nghiệp công nghệ số 71/2025/QH15 (hiệu lực 01/01/2026)".to_string(),
            source: "Luật Công nghiệp công nghệ số 71/2025/QH15".to_string(),
            category: "vn_compliance".to_string(),
            tags: vec![
                "DTIL-71-2025".to_string(),
                "71/2025/QH15".to_string(),
                "DIGITAL-TECH".to_string(),
                "VN".to_string(),
            ],
            content: "Luật Công nghiệp công nghệ số 71/2025/QH15 (Luat Cong nghiep cong nghe so 71/2025/QH15, hiệu lực 01/01/2026) thiết lập khung pháp lý cho sản phẩm công nghệ số, hạ tầng dữ liệu, tài sản số, kiểm thử an toàn phần mềm và quản trị hệ thống số tại Việt Nam.".to_string(),
            embedding_int8: None,
        },
        RagDocument {
            id: "VN-LUAT-AI-134-2025".to_string(),
            title: "Luật Trí tuệ nhân tạo 134/2025/QH15 (hiệu lực 01/03/2026)".to_string(),
            source: "Luật Trí tuệ nhân tạo 134/2025/QH15".to_string(),
            category: "vn_compliance".to_string(),
            tags: vec![
                "LUAT-AI-2026".to_string(),
                "134/2025/QH15".to_string(),
                "AI-SUPPLY-CHAIN".to_string(),
                "VN".to_string(),
            ],
            content: "Luật Trí tuệ nhân tạo 134/2025/QH15 (Luat Tri tue nhan tao 134/2025/QH15, hiệu lực 01/03/2026) quy định an toàn chuỗi cung ứng mô hình AI, kiểm định trọng số safetensors GGUF ONNX kèm SHA-256, phòng chống prompt injection, nhật ký kiểm toán và cấm nạp tệp pickle không an toàn trong hệ thống AI rủi ro cao.".to_string(),
            embedding_int8: None,
        },
        RagDocument {
            id: "VN-TT09-NHNN".to_string(),
            title: "Thông tư 09/2020/TT-NHNN - An toàn hệ thống thông tin ngân hàng".to_string(),
            source: "Thông tư 09/2020/TT-NHNN".to_string(),
            category: "vn_compliance".to_string(),
            tags: vec![
                "TT09-NHNN".to_string(),
                "BANKING".to_string(),
                "TLS".to_string(),
            ],
            content: "Thông tư 09/2020/TT-NHNN (Thong tu 09/2020/TT-NHNN) yêu cầu quản lý khóa bí mật, xác thực TLS nghiêm ngặt, kiểm thử lỗ hổng bảo mật mã nguồn và giám sát an toàn hệ thống thông tin trong hoạt động ngân hàng (ngan hang).".to_string(),
            embedding_int8: None,
        },
        RagDocument {
            id: "VN-TT50-NHNN".to_string(),
            title: "Thông tư 50/2024/TT-NHNN - An toàn, bảo mật dịch vụ trực tuyến ngân hàng số"
                .to_string(),
            source: "Thông tư 50/2024/TT-NHNN".to_string(),
            category: "vn_compliance".to_string(),
            tags: vec![
                "TT50-NHNN".to_string(),
                "TT50".to_string(),
                "50/2024/TT-NHNN".to_string(),
                "BANKING".to_string(),
            ],
            content: "Thông tư 50/2024/TT-NHNN (Thong tu 50/2024/TT-NHNN, TT50) quy định về an toàn, bảo mật cho việc cung cấp dịch vụ trực tuyến trong ngành ngân hàng số, yêu cầu xác thực mạnh, bảo vệ API/kênh truyền TLS, chống lộ lọt thông tin xác thực và lưu vết nhật ký kiểm toán chống sửa đổi.".to_string(),
            embedding_int8: None,
        },
        RagDocument {
            id: "CVE-2026-15976".to_string(),
            title: "CVE-2026-15976 - Arbitrary Code Execution via Unsafe Pickle Model Loading"
                .to_string(),
            source: "NVD Offline Snapshot".to_string(),
            category: "cve".to_string(),
            tags: vec![
                "CVE-2026-15976".to_string(),
                "CWE-502".to_string(),
                "PICKLE".to_string(),
            ],
            content: "Loading legacy PyTorch pickle checkpoints (.bin, .pt, .pth, .ckpt, .pkl) via torch.load without safe deserialization allows arbitrary code execution. Enforce safetensors, GGUF, or ONNX with SHA-256 verification.".to_string(),
            embedding_int8: None,
        },
        RagDocument {
            id: "MITRE-T1059".to_string(),
            title: "MITRE ATT&CK T1059 - Command and Scripting Interpreter (Reverse Shell & Lineage)"
                .to_string(),
            source: "MITRE ATT&CK Enterprise".to_string(),
            category: "mitre".to_string(),
            tags: vec![
                "MITRE".to_string(),
                "T1059".to_string(),
                "SHELL".to_string(),
                "REVERSE-SHELL".to_string(),
                "LINEAGE".to_string(),
            ],
            content: "MITRE T1059 covers abuse of bash, sh, powershell, and python interpreters for reverse shells (/dev/tcp, nc -e, mkfifo /tmp), encoded payloads, and unexpected parent-child process lineage (e.g. web server spawning /bin/sh or temp-dir executables). Inspect PPID lineage and isolate suspect PIDs.".to_string(),
            embedding_int8: None,
        },
        RagDocument {
            id: "CWE-89".to_string(),
            title: "CWE-89 - Improper Neutralization of Special Elements in SQL Command (SQL Injection)"
                .to_string(),
            source: "MITRE CWE Offline Baseline".to_string(),
            category: "cwe".to_string(),
            tags: vec![
                "CWE-89".to_string(),
                "SQLI".to_string(),
                "PARAMETERIZED".to_string(),
            ],
            content: "CWE-89 SQL Injection occurs when user input is interpolated or concatenated into SQL strings. Remediation: strictly enforce parameterized prepared statements (?1, $1, bind variables) and never construct SQL queries via format!(), f-strings, template literals, or string concatenation.".to_string(),
            embedding_int8: None,
        },
        RagDocument {
            id: "CWE-798".to_string(),
            title: "CWE-798 - Use of Hard-coded Credentials (Secret Redaction & Key Rotation)"
                .to_string(),
            source: "MITRE CWE Offline Baseline".to_string(),
            category: "cwe".to_string(),
            tags: vec![
                "CWE-798".to_string(),
                "SECRETS".to_string(),
                "REDACTION".to_string(),
                "ROTATION".to_string(),
            ],
            content: "CWE-798 Hardcoded Credentials (API keys, PEM private keys, database URIs, JWTs, high-entropy bearer tokens) in source code or logs lead to permanent compromise. Remediation: redact immediately, revoke exposed keys, rotate/regenerate credentials, and load secrets strictly from environment or encrypted vault/KMS.".to_string(),
            embedding_int8: None,
        },
        RagDocument {
            id: "CWE-502".to_string(),
            title: "CWE-502 - Deserialization of Untrusted Data (SafeTensors & GGUF Enforcement)"
                .to_string(),
            source: "MITRE CWE Offline Baseline".to_string(),
            category: "cwe".to_string(),
            tags: vec![
                "CWE-502".to_string(),
                "DESERIALIZATION".to_string(),
                "SAFETENSORS".to_string(),
                "GGUF".to_string(),
            ],
            content: "CWE-502 Deserialization of Untrusted Data enables remote code execution when loading pickle/torch checkpoints (.pt, .pth, .bin, .ckpt, .pkl). Remediation: enforce data-only SafeTensors, GGUF, or ONNX artifacts verified with SHA-256 digests prior to memory load.".to_string(),
            embedding_int8: None,
        },
    ]
}

fn build_vn_2026_overrides() -> HashMap<String, RagDocument> {
    default_vn_compliance_docs()
        .into_iter()
        .filter(|d| CANONICAL_VN_2026_LAW_IDS.contains(&d.id.as_str()))
        .map(|d| (d.id.clone(), d))
        .collect()
}

fn reject_if_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(anyhow!("refusing to read symlink '{}'", path.display()))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn make_snippet(content: &str, max_chars: usize) -> String {
    if content.chars().count() > max_chars {
        let s: String = content.chars().take(max_chars).collect();
        format!("{s}...")
    } else {
        content.to_string()
    }
}

/// Min-heap element (reversed `Ord`) so `BinaryHeap::peek()` exposes the weakest score in top-K.
#[derive(Debug, Clone, Copy)]
struct MinScoredIdx {
    score: f32,
    idx: usize,
}

impl PartialEq for MinScoredIdx {
    fn eq(&self, other: &Self) -> bool {
        self.score.to_bits() == other.score.to_bits() && self.idx == other.idx
    }
}

impl Eq for MinScoredIdx {}

impl PartialOrd for MinScoredIdx {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MinScoredIdx {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .score
            .total_cmp(&self.score)
            .then_with(|| self.idx.cmp(&other.idx))
    }
}

/// Flat contiguous INT8 matrix for cache-friendly, SIMD-friendly top-K cosine similarity search.
struct FlatInt8VectorStore {
    ids: Vec<String>,
    dim: usize,
    data: Vec<i8>, // exact len == ids.len() * dim
}

impl FlatInt8VectorStore {
    fn empty() -> Self {
        Self {
            ids: Vec::new(),
            dim: 0,
            data: Vec::new(),
        }
    }

    fn from_flat(ids: Vec<String>, dim: usize, data: Vec<i8>) -> Result<Self> {
        if ids.is_empty() {
            return Ok(Self::empty());
        }
        if dim == 0 {
            return Err(anyhow!(
                "invalid FlatInt8VectorStore: dimension must be > 0"
            ));
        }
        let expected = ids
            .len()
            .checked_mul(dim)
            .ok_or_else(|| anyhow!("FlatInt8VectorStore size overflow"))?;
        if data.len() != expected {
            return Err(anyhow!(
                "FlatInt8VectorStore length mismatch: expected {expected} elements, got {}",
                data.len()
            ));
        }
        Ok(Self { ids, dim, data })
    }

    fn from_pairs(pairs: Vec<(String, Vec<i8>)>) -> Self {
        let Some(dim) = pairs.iter().find(|(_, v)| !v.is_empty()).map(|(_, v)| v.len()) else {
            return Self::empty();
        };
        let mut ids = Vec::with_capacity(pairs.len());
        let mut data = Vec::with_capacity(pairs.len().saturating_mul(dim));
        for (id, vec) in pairs {
            if vec.len() == dim {
                ids.push(id);
                data.extend_from_slice(&vec);
            }
        }
        if ids.is_empty() {
            Self::empty()
        } else {
            Self { ids, dim, data }
        }
    }

    fn is_empty(&self) -> bool {
        self.ids.is_empty() || self.dim == 0
    }

    fn len(&self) -> usize {
        self.ids.len()
    }

    fn dim(&self) -> usize {
        self.dim
    }

    /// Scans contiguous INT8 rows with `chunks_exact(self.dim)` and a bounded min-heap of size `top_k`.
    fn search_top_k(&self, query_vec: &[i8], top_k: usize) -> Vec<(String, f32)> {
        if self.is_empty() || top_k == 0 || query_vec.len() != self.dim {
            return Vec::new();
        }

        let q_norm_sq: i64 = query_vec.iter().map(|&x| (x as i64) * (x as i64)).sum();
        if q_norm_sq <= 0 {
            return Vec::new();
        }
        let q_norm = (q_norm_sq as f64).sqrt();
        let use_i32 = self.dim <= 65_536;

        let mut heap: BinaryHeap<MinScoredIdx> = BinaryHeap::with_capacity(top_k.min(self.ids.len()) + 1);

        for (idx, row) in self.data.chunks_exact(self.dim).enumerate() {
            let (dot_f64, norm_b_f64) = if use_i32 {
                let mut dot = 0_i32;
                let mut norm_b = 0_i32;
                for (&x, &y) in query_vec.iter().zip(row.iter()) {
                    let xi = x as i32;
                    let yi = y as i32;
                    dot += xi * yi;
                    norm_b += yi * yi;
                }
                if dot <= 0 || norm_b <= 0 {
                    continue;
                }
                (dot as f64, norm_b as f64)
            } else {
                let mut dot = 0_i64;
                let mut norm_b = 0_i64;
                for (&x, &y) in query_vec.iter().zip(row.iter()) {
                    let xi = x as i64;
                    let yi = y as i64;
                    dot += xi * yi;
                    norm_b += yi * yi;
                }
                if dot <= 0 || norm_b <= 0 {
                    continue;
                }
                (dot as f64, norm_b as f64)
            };

            let denom = q_norm * norm_b_f64.sqrt();
            if denom <= f64::EPSILON {
                continue;
            }
            let sim = (dot_f64 / denom) as f32;
            if sim <= 0.0 || !sim.is_finite() {
                continue;
            }

            let cand = MinScoredIdx { score: sim, idx };
            if heap.len() < top_k {
                heap.push(cand);
            } else if let Some(&worst) = heap.peek() {
                if cand < worst {
                    heap.pop();
                    heap.push(cand);
                }
            }
        }

        let mut top = heap.into_vec();
        top.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.idx.cmp(&b.idx)));
        top.into_iter()
            .map(|entry| (self.ids[entry.idx].clone(), entry.score))
            .collect()
    }
}

#[derive(Debug, Default, Deserialize)]
struct SnapshotManifestMeta {
    #[serde(default)]
    embed_model: Option<String>,
    #[serde(default)]
    vector_dim: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
struct VectorsMetaSidecar {
    #[serde(default)]
    embed_model: Option<String>,
    #[serde(default)]
    doc_ids: Vec<String>,
    #[serde(default)]
    ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SlimIdOnlyDoc {
    id: String,
}

struct SchemaFields {
    id: Field,
    title: Field,
    source: Field,
    category: Field,
    tags: Field,
    content: Field,
}

/// Offline hybrid Tantivy BM25 + Flat INT8 Vector + CSR GraphRAG search index (zero network calls).
pub struct OfflineRagIndex {
    index: Index,
    reader: IndexReader,
    fields: SchemaFields,
    docs_by_id: HashMap<String, RagDocument>,
    indexed_doc_count: usize,
    vectors: FlatInt8VectorStore,
    snapshot_dir: Option<PathBuf>,
    embed_model_name: Option<String>,
    vector_dim: usize,
    vn_2026_overrides: HashMap<String, RagDocument>,
    graph: Option<SecurityKnowledgeGraph>,
}

impl OfflineRagIndex {
    fn fields_from_schema(schema: &Schema) -> Result<SchemaFields> {
        Ok(SchemaFields {
            id: schema
                .get_field("id")
                .map_err(|_| anyhow!("tantivy schema missing 'id'"))?,
            title: schema
                .get_field("title")
                .map_err(|_| anyhow!("tantivy schema missing 'title'"))?,
            source: schema
                .get_field("source")
                .map_err(|_| anyhow!("tantivy schema missing 'source'"))?,
            category: schema
                .get_field("category")
                .map_err(|_| anyhow!("tantivy schema missing 'category'"))?,
            tags: schema
                .get_field("tags")
                .map_err(|_| anyhow!("tantivy schema missing 'tags'"))?,
            content: schema
                .get_field("content")
                .map_err(|_| anyhow!("tantivy schema missing 'content'"))?,
        })
    }

    fn parse_stored_tags(raw: &str) -> Vec<String> {
        if raw.contains('\n') {
            raw.split('\n')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(ToString::to_string)
                .collect()
        } else if raw.contains('|') {
            raw.split('|')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(ToString::to_string)
                .collect()
        } else {
            raw.split_whitespace()
                .filter(|t| !t.is_empty())
                .map(ToString::to_string)
                .collect()
        }
    }

    fn doc_from_tantivy(&self, retrieved: &TantivyDocument) -> Option<RagDocument> {
        let id = retrieved.get_first(self.fields.id)?.as_str()?.to_string();
        let title = retrieved
            .get_first(self.fields.title)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let source = retrieved
            .get_first(self.fields.source)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let category = retrieved
            .get_first(self.fields.category)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let tags = retrieved
            .get_first(self.fields.tags)
            .and_then(|v| v.as_str())
            .map(Self::parse_stored_tags)
            .unwrap_or_default();
        let content = retrieved
            .get_first(self.fields.content)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        Some(RagDocument {
            id,
            title,
            source,
            category,
            tags,
            content,
            embedding_int8: None,
        })
    }

    fn build_schema() -> (Schema, SchemaFields) {
        let mut builder = Schema::builder();
        let id = builder.add_text_field("id", STRING | STORED);
        let title = builder.add_text_field("title", TEXT | STORED);
        let source = builder.add_text_field("source", TEXT | STORED);
        let category = builder.add_text_field("category", STRING | STORED);
        let tags = builder.add_text_field("tags", TEXT | STORED);
        let content = builder.add_text_field("content", TEXT | STORED);
        let schema = builder.build();
        (
            schema,
            SchemaFields {
                id,
                title,
                source,
                category,
                tags,
                content,
            },
        )
    }

    fn read_manifest_meta(snapshot_dir: &Path) -> SnapshotManifestMeta {
        let path = snapshot_dir.join("manifest.json");
        if reject_if_symlink(&path).is_err() {
            return SnapshotManifestMeta::default();
        }
        let Ok(meta) = fs::metadata(&path) else {
            return SnapshotManifestMeta::default();
        };
        if !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES {
            return SnapshotManifestMeta::default();
        }
        let Ok(raw) = fs::read(&path) else {
            return SnapshotManifestMeta::default();
        };
        serde_json::from_slice(&raw).unwrap_or_default()
    }

    fn read_vectors_meta(snapshot_dir: &Path) -> Option<VectorsMetaSidecar> {
        let path = snapshot_dir.join("vectors_meta.json");
        if reject_if_symlink(&path).is_err() {
            return None;
        }
        let meta = fs::metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > MAX_VECTORS_META_BYTES {
            return None;
        }
        let raw = fs::read(&path).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    fn read_document_ids_only(jsonl_path: &Path) -> Result<Vec<String>> {
        reject_if_symlink(jsonl_path)?;
        let file = File::open(jsonl_path)
            .with_context(|| format!("failed to open '{}'", jsonl_path.display()))?;
        let reader = BufReader::with_capacity(256 * 1024, file);
        let mut ids = Vec::new();
        for line_res in reader.lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(slim) = serde_json::from_str::<SlimIdOnlyDoc>(trimmed) {
                ids.push(slim.id);
            }
        }
        Ok(ids)
    }

    fn load_flat_vectors_from_snapshot(
        snapshot_dir: &Path,
        fallback_doc_ids: Option<&[String]>,
    ) -> Result<(FlatInt8VectorStore, Option<String>)> {
        let vectors_path = snapshot_dir.join("vectors_int8.bin");
        let meta_sidecar = Self::read_vectors_meta(snapshot_dir);
        let meta_embed_model = meta_sidecar
            .as_ref()
            .and_then(|m| m.embed_model.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if !vectors_path.exists() {
            return Ok((FlatInt8VectorStore::empty(), meta_embed_model));
        }

        let (count, dim, mut flat_data) = Self::read_vectors_int8_flat(&vectors_path)?;
        if count == 0 {
            return Ok((FlatInt8VectorStore::empty(), meta_embed_model));
        }

        let mut ids = if let Some(sidecar) = meta_sidecar {
            if !sidecar.doc_ids.is_empty() {
                sidecar.doc_ids
            } else {
                sidecar.ids
            }
        } else {
            Vec::new()
        };

        if ids.is_empty() {
            if let Some(fallback) = fallback_doc_ids {
                ids = fallback.to_vec();
            } else {
                let jsonl_path = snapshot_dir.join("documents.jsonl");
                if jsonl_path.exists() {
                    ids = Self::read_document_ids_only(&jsonl_path).unwrap_or_default();
                }
            }
        }

        if ids.is_empty() {
            return Ok((FlatInt8VectorStore::empty(), meta_embed_model));
        }

        let usable = ids.len().min(count);
        ids.truncate(usable);
        flat_data.truncate(usable * dim);
        let store = FlatInt8VectorStore::from_flat(ids, dim, flat_data)?;
        Ok((store, meta_embed_model))
    }

    fn load_or_build_snapshot_graph(snapshot_dir: &Path) -> Option<SecurityKnowledgeGraph> {
        let graph_path = snapshot_dir.join("graph_edges.bin");
        match fs::symlink_metadata(&graph_path) {
            Ok(_) => match SecurityKnowledgeGraph::load_binary_csr(&graph_path) {
                Ok(graph) => return Some(graph),
                Err(err) => {
                    tracing::warn!(
                        "ignoring invalid/untrusted graph_edges.bin at '{}': {err}",
                        graph_path.display()
                    );
                    return None;
                }
            },
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return None,
        }

        let jsonl_path = snapshot_dir.join("documents.jsonl");
        let meta = fs::symlink_metadata(&jsonl_path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        if meta.len() <= MAX_AUTO_GRAPH_JSONL_BYTES {
            let vn_extras = default_vn_compliance_docs();
            SecurityKnowledgeGraph::build_from_documents_jsonl(&jsonl_path, &vn_extras).ok()
        } else {
            None
        }
    }

    /// Builds an in-memory offline index (with in-RAM `SecurityKnowledgeGraph` & flat INT8 vectors).
    pub fn build_in_ram(docs: Vec<RagDocument>) -> Result<Self> {
        let graph = Some(SecurityKnowledgeGraph::build_from_rag_documents(&docs));
        let (schema, fields) = Self::build_schema();
        let index = Index::create_in_ram(schema);
        Self::populate_index(index, fields, docs, None, None, None, None, graph)
    }

    /// Opens a pre-built Tantivy BM25 index (read-only) if `tantivy_index/meta.json` exists,
    /// otherwise builds and persists a Tantivy BM25 index + INT8 vectors from `documents.jsonl`
    /// and optional `vectors_int8.bin`, `vectors_meta.json`, `manifest.json`, and `graph_edges.bin`.
    pub fn open_or_build_from_snapshot(snapshot_dir: &Path) -> Result<Self> {
        let manifest = Self::read_manifest_meta(snapshot_dir);
        let manifest_model = manifest
            .embed_model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let tantivy_dir = snapshot_dir.join("tantivy_index");
        if tantivy_dir.join("meta.json").is_file() {
            let index = Index::open_in_dir(&tantivy_dir).with_context(|| {
                format!(
                    "failed to open existing tantivy index at '{}'",
                    tantivy_dir.display()
                )
            })?;
            let fields = Self::fields_from_schema(&index.schema())?;
            let reader = index
                .reader_builder()
                .reload_policy(ReloadPolicy::Manual)
                .try_into()?;
            let indexed_doc_count = reader.searcher().num_docs() as usize;
            let (vectors, meta_model) =
                Self::load_flat_vectors_from_snapshot(snapshot_dir, None)?;
            let embed_model_name = manifest_model.or(meta_model);
            let vector_dim = if vectors.dim() > 0 {
                vectors.dim()
            } else {
                manifest.vector_dim.unwrap_or(0)
            };
            let graph = Self::load_or_build_snapshot_graph(snapshot_dir);

            return Ok(Self {
                index,
                reader,
                fields,
                docs_by_id: HashMap::new(),
                indexed_doc_count,
                vectors,
                snapshot_dir: Some(snapshot_dir.to_path_buf()),
                embed_model_name,
                vector_dim,
                vn_2026_overrides: build_vn_2026_overrides(),
                graph,
            });
        }

        let jsonl_path = snapshot_dir.join("documents.jsonl");
        reject_if_symlink(&jsonl_path)?;
        let docs = Self::read_documents_jsonl(&jsonl_path)?;
        let doc_ids: Vec<String> = docs.iter().map(|d| d.id.clone()).collect();

        let (sidecar_store, meta_model) =
            Self::load_flat_vectors_from_snapshot(snapshot_dir, Some(&doc_ids))?;
        let embed_model_name = manifest_model.or(meta_model);
        let graph = Self::load_or_build_snapshot_graph(snapshot_dir);

        fs::create_dir_all(&tantivy_dir)?;
        let (schema, fields) = Self::build_schema();
        let index = Index::create_in_dir(&tantivy_dir, schema)?;
        Self::populate_index(
            index,
            fields,
            docs,
            Some(sidecar_store),
            Some(snapshot_dir.to_path_buf()),
            embed_model_name,
            manifest.vector_dim,
            graph,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn populate_index(
        index: Index,
        fields: SchemaFields,
        docs: Vec<RagDocument>,
        sidecar_store: Option<FlatInt8VectorStore>,
        snapshot_dir: Option<PathBuf>,
        embed_model_name: Option<String>,
        manifest_vector_dim: Option<usize>,
        graph: Option<SecurityKnowledgeGraph>,
    ) -> Result<Self> {
        let mut writer = index.writer(25_000_000)?;
        let mut docs_by_id = HashMap::with_capacity(docs.len());
        let mut inline_vectors: Vec<(String, Vec<i8>)> = Vec::new();

        for d in docs {
            let joined_tags = if d.tags.is_empty() {
                String::new()
            } else {
                let mut joined = d
                    .tags
                    .iter()
                    .map(|t| t.replace(['\r', '\n'], " "))
                    .collect::<Vec<_>>()
                    .join("\n");
                joined.push('\n');
                joined
            };
            writer.add_document(doc!(
                fields.id => d.id.clone(),
                fields.title => d.title.clone(),
                fields.source => d.source.clone(),
                fields.category => d.category.clone(),
                fields.tags => joined_tags,
                fields.content => d.content.clone(),
            ))?;

            if let Some(vec) = &d.embedding_int8 {
                if !vec.is_empty() {
                    inline_vectors.push((d.id.clone(), vec.clone()));
                }
            }
            docs_by_id.insert(d.id.clone(), d);
        }

        writer.commit()?;
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()?;
        let indexed_doc_count = docs_by_id.len();

        let vectors = match sidecar_store {
            Some(store) if !store.is_empty() => store,
            _ => FlatInt8VectorStore::from_pairs(inline_vectors),
        };
        let vector_dim = if vectors.dim() > 0 {
            vectors.dim()
        } else {
            manifest_vector_dim.unwrap_or(0)
        };

        Ok(Self {
            index,
            reader,
            fields,
            docs_by_id,
            indexed_doc_count,
            vectors,
            snapshot_dir,
            embed_model_name,
            vector_dim,
            vn_2026_overrides: build_vn_2026_overrides(),
            graph,
        })
    }

    fn read_documents_jsonl(path: &Path) -> Result<Vec<RagDocument>> {
        reject_if_symlink(path)?;
        let file = File::open(path)
            .with_context(|| format!("failed to open offline snapshot '{}'", path.display()))?;
        let reader = BufReader::new(file);
        let mut docs = Vec::new();

        for (line_no, line_res) in reader.lines().enumerate() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let doc: RagDocument = serde_json::from_str(trimmed).with_context(|| {
                format!(
                    "invalid JSONL entry at {}:{}",
                    path.display(),
                    line_no + 1
                )
            })?;
            docs.push(doc);
        }

        Ok(docs)
    }

    fn read_vectors_int8_flat(path: &Path) -> Result<(usize, usize, Vec<i8>)> {
        reject_if_symlink(path)?;
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len < 16 {
            return Err(anyhow!(
                "truncated vectors_int8.bin: expected at least 16 header bytes, got {file_len}"
            ));
        }

        let mut magic = [0u8; 8];
        file.read_exact(&mut magic)?;
        if &magic != VECTORS_INT8_MAGIC {
            return Err(anyhow!("invalid vectors_int8.bin magic header"));
        }

        let mut header = [0u8; 8];
        file.read_exact(&mut header)?;
        let count = u32::from_le_bytes(header[0..4].try_into().unwrap()) as usize;
        let dim = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;

        if dim == 0 {
            return Err(anyhow!(
                "invalid vectors_int8.bin: vector dimension must be > 0"
            ));
        }

        let total_bytes = count
            .checked_mul(dim)
            .ok_or_else(|| anyhow!("vectors_int8.bin header overflow: count={count}, dim={dim}"))?;

        if total_bytes > MAX_VECTORS_INT8_BYTES {
            return Err(anyhow!(
                "vectors_int8.bin exceeds maximum allowed allocation ({total_bytes} > {MAX_VECTORS_INT8_BYTES} bytes)"
            ));
        }

        let expected_file_len = 16u64
            .checked_add(total_bytes as u64)
            .ok_or_else(|| anyhow!("vectors_int8.bin file length overflow"))?;
        if file_len != expected_file_len {
            return Err(anyhow!(
                "vectors_int8.bin size mismatch: header expects {expected_file_len} bytes, file has {file_len} bytes"
            ));
        }

        let mut raw = vec![0u8; total_bytes];
        file.read_exact(&mut raw)?;
        let flat: Vec<i8> = raw.into_iter().map(|b| b as i8).collect();
        Ok((count, dim, flat))
    }

    /// Reads binary INT8 vectors (`magic: "VAEGINT8"`, `u32 count`, `u32 dim`, `i8[]`)
    /// with strict dimension, overflow, exact file length, and `<= 256 MiB` allocation guards.
    pub fn read_vectors_int8_bin(path: &Path) -> Result<Vec<Vec<i8>>> {
        let (count, dim, flat) = Self::read_vectors_int8_flat(path)?;
        let mut out = Vec::with_capacity(count);
        for chunk in flat.chunks_exact(dim) {
            out.push(chunk.to_vec());
        }
        Ok(out)
    }

    pub fn doc_count(&self) -> usize {
        if self.docs_by_id.is_empty() {
            self.indexed_doc_count
        } else {
            self.docs_by_id.len()
        }
    }

    /// Directory backing this snapshot if opened from disk (`None` for in-RAM indexes).
    pub fn snapshot_dir(&self) -> Option<&Path> {
        self.snapshot_dir.as_deref()
    }

    /// Embedding model identifier read from snapshot `manifest.json` / `vectors_meta.json`.
    pub fn embed_model_name(&self) -> Option<&str> {
        self.embed_model_name.as_deref()
    }

    /// Dimension of the loaded INT8 vector space (`0` if no vectors loaded).
    pub fn vector_dim(&self) -> usize {
        self.vector_dim
    }

    /// Number of INT8 document vectors loaded in [`FlatInt8VectorStore`].
    pub fn vector_count(&self) -> usize {
        self.vectors.len()
    }

    /// Borrow the loaded CSR [`SecurityKnowledgeGraph`], if available.
    pub fn graph(&self) -> Option<&SecurityKnowledgeGraph> {
        self.graph.as_ref()
    }

    /// Summary statistics of the loaded [`SecurityKnowledgeGraph`], if available.
    pub fn graph_stats(&self) -> Option<KnowledgeGraphStats> {
        self.graph.as_ref().map(SecurityKnowledgeGraph::stats)
    }

    /// Fetches a full [`RagDocument`] by canonical ID with priority:
    /// 1. Built-in Vietnam 2026 compliance overrides
    /// 2. In-memory document map (`docs_by_id`)
    /// 3. Exact Tantivy `TermQuery` lookup on `fields.id` (`<0.05 ms` on disk-backed indexes)
    fn fetch_doc_by_id(&self, searcher: &Searcher, id: &str) -> Option<RagDocument> {
        if let Some(doc) = self.vn_2026_overrides.get(id) {
            return Some(doc.clone());
        }
        if let Some(doc) = self.docs_by_id.get(id) {
            return Some(doc.clone());
        }
        let term = Term::from_field_text(self.fields.id, id);
        let term_query = TermQuery::new(term, IndexRecordOption::Basic);
        let top_docs = searcher
            .search(&term_query, &TopDocs::with_limit(1).order_by_score())
            .ok()?;
        let (_, doc_addr) = top_docs.into_iter().next()?;
        let retrieved: TantivyDocument = searcher.doc(doc_addr).ok()?;
        self.doc_from_tantivy(&retrieved)
    }

    /// Looks up a single document by ID across Vietnam 2026 overrides, in-RAM cache, and Tantivy.
    pub fn lookup_document(&self, id: &str) -> Option<RagDocument> {
        if let Some(doc) = self.vn_2026_overrides.get(id) {
            return Some(doc.clone());
        }
        if let Some(doc) = self.docs_by_id.get(id) {
            return Some(doc.clone());
        }
        let searcher = self.reader.searcher();
        self.fetch_doc_by_id(&searcher, id)
    }

    /// Compact capability badge describing active retrieval layers (e.g. `"HYBRID+GRAPH"`,
    /// `"BM25+GRAPH"`, `"HYBRID"`, `"BM25"`).
    pub fn status_label(&self, has_live_embedder: bool) -> String {
        let has_hash_vectors = self.vector_count() > 0
            && self
                .embed_model_name
                .as_deref()
                .is_none_or(|m| m.to_ascii_lowercase().contains("hash"));
        let has_hybrid = (has_live_embedder && self.vector_count() > 0) || has_hash_vectors;
        let has_graph = self.graph.is_some();
        match (has_hybrid, has_graph) {
            (true, true) => "HYBRID+GRAPH".to_string(),
            (false, true) => "BM25+GRAPH".to_string(),
            (true, false) => "HYBRID".to_string(),
            (false, false) => "BM25".to_string(),
        }
    }

    /// Runs offline hybrid Tantivy BM25 + optional INT8 vector cosine search fused with RRF.
    pub fn query(
        &self,
        query_text: &str,
        query_vec: Option<&[i8]>,
        top_k: usize,
    ) -> Result<Vec<RagHit>> {
        let limit = top_k.max(1);
        let searcher = self.reader.searcher();

        let query_parser = QueryParser::for_index(
            &self.index,
            vec![
                self.fields.id,
                self.fields.title,
                self.fields.tags,
                self.fields.content,
            ],
        );

        let sanitized_query: String = query_text
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '_' || c.is_whitespace() {
                    c
                } else {
                    ' '
                }
            })
            .collect();

        let mut bm25_ranks: HashMap<String, (usize, f32)> = HashMap::new();
        let mut retrieved_docs: HashMap<String, RagDocument> = HashMap::new();
        if !sanitized_query.trim().is_empty() {
            if let Ok(parsed) = query_parser.parse_query(&sanitized_query) {
                let top_docs =
                    searcher.search(&parsed, &TopDocs::with_limit(limit * 4).order_by_score())?;
                for (rank_idx, (score, doc_addr)) in top_docs.into_iter().enumerate() {
                    let retrieved: TantivyDocument = searcher.doc(doc_addr)?;
                    if let Some(id_val) = retrieved
                        .get_first(self.fields.id)
                        .and_then(|v| v.as_str())
                    {
                        bm25_ranks.insert(id_val.to_string(), (rank_idx + 1, score));
                        if !self.docs_by_id.contains_key(id_val)
                            && !self.vn_2026_overrides.contains_key(id_val)
                        {
                            if let Some(doc) = self.doc_from_tantivy(&retrieved) {
                                retrieved_docs.insert(id_val.to_string(), doc);
                            }
                        }
                    }
                }
            }
        }

        let mut vec_ranks: HashMap<String, (usize, f32)> = HashMap::new();
        if let Some(qvec) = query_vec {
            let scored = self.vectors.search_top_k(qvec, limit * 4);
            for (rank_idx, (id, sim)) in scored.into_iter().enumerate() {
                vec_ranks.insert(id, (rank_idx + 1, sim));
            }
        }

        let mut candidate_ids: Vec<String> = bm25_ranks
            .keys()
            .chain(vec_ranks.keys())
            .cloned()
            .collect();
        candidate_ids.sort();
        candidate_ids.dedup();

        let mut hits = Vec::new();
        for id in candidate_ids {
            let resolved_doc = self
                .vn_2026_overrides
                .get(&id)
                .cloned()
                .or_else(|| self.docs_by_id.get(&id).cloned())
                .or_else(|| retrieved_docs.get(&id).cloned())
                .or_else(|| self.fetch_doc_by_id(&searcher, &id));

            if let Some(doc) = resolved_doc {
                let (b_rank, b_score) = bm25_ranks
                    .get(&id)
                    .map(|&(r, s)| (Some(r), s))
                    .unwrap_or((None, 0.0));
                let (v_rank, v_score) = vec_ranks
                    .get(&id)
                    .map(|&(r, s)| (Some(r), s))
                    .unwrap_or((None, 0.0));
                let fused = rrf_score(b_rank, v_rank, 60.0);

                hits.push(RagHit {
                    id: doc.id,
                    title: doc.title,
                    source: doc.source,
                    category: doc.category,
                    tags: doc.tags,
                    snippet: make_snippet(&doc.content, 220),
                    bm25_score: b_score,
                    vector_score: v_score,
                    rrf_score: fused,
                });
            }
        }

        hits.sort_by(|a, b| {
            b.rrf_score
                .total_cmp(&a.rrf_score)
                .then_with(|| a.id.cmp(&b.id))
        });
        hits.truncate(limit);
        Ok(hits)
    }

    /// Runs the unified Hybrid BM25 (with VI->EN expansion) + Vector (ONNX CPU or matching hash)
    /// + Vietnam 2026 override + 1–2 Hop CSR GraphRAG retrieval pipeline.
    pub fn query_hybrid_graph(
        &self,
        query_text: &str,
        embedder: Option<&OnnxEmbedder>,
        top_k: usize,
        max_hops: u8,
    ) -> Result<HybridGraphRagResult> {
        self.query_hybrid_graph_with_reranker(query_text, embedder, None, top_k, max_hops)
    }

    /// Runs the unified Hybrid BM25 + INT8 Vector + Vietnam 2026 override + optional
    /// CPU ONNX Cross-Encoder Reranker (`Qwen3-Reranker-0.6B`) + 1–2 Hop CSR GraphRAG pipeline.
    pub fn query_hybrid_graph_with_reranker(
        &self,
        query_text: &str,
        embedder: Option<&OnnxEmbedder>,
        reranker: Option<&OnnxReranker>,
        top_k: usize,
        max_hops: u8,
    ) -> Result<HybridGraphRagResult> {
        let started = Instant::now();
        let limit = top_k.max(1);
        let extracted_entities = extract_security_entity_ids(query_text);
        let recency_intent = detect_cve_recency_intent(query_text, &extracted_entities);
        let bm25_query = match recency_intent
            .as_ref()
            .and_then(|intent| intent.scoped_topic_query.as_deref())
        {
            Some(scoped) => expand_bilingual_security_query(scoped),
            None => expand_bilingual_security_query(query_text),
        };

        #[derive(Clone, Copy)]
        enum VecBackend {
            Onnx,
            Hash,
            None,
        }

        let (query_vec, vec_backend) = if let Some(emb) = embedder {
            if emb.mode() == EmbedEngineMode::OnnxCpu
                && self.vector_count() > 0
                && emb.matches_snapshot(self.embed_model_name(), self.vector_dim())
            {
                match emb.embed_query_int8(query_text) {
                    Ok(v) if v.len() == self.vector_dim() => (Some(v), VecBackend::Onnx),
                    _ => (None, VecBackend::None),
                }
            } else if self.vector_count() > 0
                && self.vector_dim() > 0
                && self
                    .embed_model_name
                    .as_deref()
                    .is_none_or(|m| m.to_ascii_lowercase().contains("hash"))
            {
                (
                    Some(deterministic_hash_embed_int8(&bm25_query, self.vector_dim())),
                    VecBackend::Hash,
                )
            } else {
                (None, VecBackend::None)
            }
        } else if self.vector_count() > 0
            && self.vector_dim() > 0
            && self
                .embed_model_name
                .as_deref()
                .is_none_or(|m| m.to_ascii_lowercase().contains("hash"))
        {
            (
                Some(deterministic_hash_embed_int8(&bm25_query, self.vector_dim())),
                VecBackend::Hash,
            )
        } else {
            (None, VecBackend::None)
        };

        let rerank_active = reranker
            .is_some_and(|r| r.mode() == RerankEngineMode::OnnxCpu)
            && !recency_intent
                .as_ref()
                .is_some_and(|i| i.is_broad_latest_query);
        let candidate_limit = if let Some(rr) = reranker.filter(|_| rerank_active) {
            (limit * 2).clamp(limit, rr.max_candidates())
        } else {
            limit
        };

        let mut seed_hits = if let Some(ref intent) = recency_intent {
            if intent.is_broad_latest_query {
                let mut recent_hits: Vec<RagHit> = Vec::new();
                if let Some(graph) = self.graph.as_ref() {
                    let recent_ids =
                        graph.top_recent_cves(limit, intent.kev_preferred, intent.explicit_year);
                    let searcher = self.reader.searcher();
                    for (rank, cve_id) in recent_ids.into_iter().enumerate() {
                        if let Some(doc) = self.fetch_doc_by_id(&searcher, &cve_id) {
                            let score = 0.045 - (rank as f32 * 0.001);
                            recent_hits.push(RagHit {
                                id: doc.id,
                                title: doc.title,
                                source: doc.source,
                                category: doc.category,
                                tags: doc.tags,
                                snippet: make_snippet(&doc.content, 220),
                                bm25_score: 14.0 - (rank as f32 * 0.25),
                                vector_score: 0.0,
                                rrf_score: score.max(0.020),
                            });
                        }
                    }
                }
                if recent_hits.is_empty() {
                    let fallback_q = match intent.explicit_year {
                        Some(y) => format!("CVE-{y} KEV"),
                        None => "CVE-2026 CISA KEV".to_string(),
                    };
                    self.query(&fallback_q, None, limit)?
                } else {
                    recent_hits
                }
            } else {
                // Scoped recency query (e.g. "CVE mới nhất của Fortinet" / "latest SAP CVE"):
                // fetch a wider pool on clean topic tokens and boost recent CVE/KEV records.
                let wide_limit = (limit * 6).clamp(12, 48);
                let mut wide_hits =
                    self.query(&bm25_query, query_vec.as_deref(), wide_limit)?;
                let has_cve_match = wide_hits
                    .iter()
                    .any(|h| parse_cve_year_and_num(&h.id).is_some());
                if has_cve_match {
                    wide_hits.retain(|h| {
                        parse_cve_year_and_num(&h.id).is_some()
                            || h.category.eq_ignore_ascii_case("osv_advisory")
                    });
                }
                for h in &mut wide_hits {
                    if let Some((year, _num)) = parse_cve_year_and_num(&h.id) {
                        if let Some(target_year) = intent.explicit_year {
                            if year == target_year {
                                h.rrf_score += 0.020;
                            }
                        } else {
                            let year_boost =
                                ((year as i32 - 2018).clamp(0, 12) as f32) * 0.0018;
                            h.rrf_score += year_boost;
                        }
                        let is_kev = h.category.eq_ignore_ascii_case("cve_kev")
                            || h.title.contains("CISA KEV")
                            || h.tags.iter().any(|t| t.eq_ignore_ascii_case("cisa-kev"));
                        if is_kev {
                            h.rrf_score += 0.006;
                        }
                    }
                }
                wide_hits.sort_by(|a, b| {
                    b.rrf_score.total_cmp(&a.rrf_score).then_with(|| {
                        match (
                            parse_cve_year_and_num(&a.id),
                            parse_cve_year_and_num(&b.id),
                        ) {
                            (Some((ya, na)), Some((yb, nb))) => {
                                yb.cmp(&ya).then_with(|| nb.cmp(&na))
                            }
                            _ => a.id.cmp(&b.id),
                        }
                    })
                });
                wide_hits.truncate(candidate_limit);
                wide_hits
            }
        } else {
            self.query(&bm25_query, query_vec.as_deref(), candidate_limit)?
        };

        // Pin exact explicitly-named security entities (CVE-*, OSV-*, CWE-*, MITRE-T*, VN-*)
        // to the top of seed_hits so exact ID lookups are never displaced by vector collisions.
        let mut injected_exact_or_vn = false;
        for entity_id in &extracted_entities {
            if let Some(existing) = seed_hits.iter_mut().find(|h| h.id == *entity_id) {
                existing.rrf_score = existing.rrf_score.max(0.050);
                injected_exact_or_vn = true;
            } else if let Some(exact_doc) = self.lookup_document(entity_id) {
                seed_hits.push(RagHit {
                    id: exact_doc.id,
                    title: exact_doc.title,
                    source: exact_doc.source,
                    category: exact_doc.category,
                    tags: exact_doc.tags,
                    snippet: make_snippet(&exact_doc.content, 220),
                    bm25_score: 15.0,
                    vector_score: 0.0,
                    rrf_score: 0.050,
                });
                injected_exact_or_vn = true;
            }
        }

        // Ensure Vietnam 2026 canonical compliance laws surface even when the on-disk snapshot
        // only indexed legacy 24/2018 or ND13 statutes.
        let direct_entity_set: HashSet<&str> =
            extracted_entities.iter().map(String::as_str).collect();
        let expanded_entities = extract_security_entity_ids(&bm25_query);
        for entity_id in &expanded_entities {
            if let Some(vn_doc) = self.vn_2026_overrides.get(entity_id) {
                if !seed_hits.iter().any(|h| h.id == vn_doc.id) {
                    let is_direct = direct_entity_set.contains(entity_id.as_str());
                    let boost_rrf = if is_direct {
                        rrf_score(Some(1), Some(1), 60.0) + 0.005
                    } else {
                        rrf_score(Some(2), None, 60.0) + 0.002
                    };
                    let boost_bm25 = if is_direct { 12.0 } else { 8.0 };
                    seed_hits.push(RagHit {
                        id: vn_doc.id.clone(),
                        title: vn_doc.title.clone(),
                        source: vn_doc.source.clone(),
                        category: vn_doc.category.clone(),
                        tags: vn_doc.tags.clone(),
                        snippet: make_snippet(&vn_doc.content, 220),
                        bm25_score: boost_bm25,
                        vector_score: 0.0,
                        rrf_score: boost_rrf,
                    });
                    injected_exact_or_vn = true;
                }
            }
        }
        if injected_exact_or_vn {
            seed_hits.sort_by(|a, b| {
                b.rrf_score
                    .total_cmp(&a.rrf_score)
                    .then_with(|| a.id.cmp(&b.id))
            });
            seed_hits.truncate(candidate_limit);
        }

        let mut reranked = false;
        if rerank_active {
            if let Some(rr) = reranker {
                if rr.rerank_hits(query_text, &mut seed_hits, limit).is_ok() {
                    reranked = true;
                }
            }
        }
        seed_hits.truncate(limit);

        let graph_enabled = self.graph.is_some() && max_hops > 0;
        let mode = match (vec_backend, graph_enabled) {
            (VecBackend::Onnx, true) => RagRetrievalMode::HybridOnnxAndGraph,
            (VecBackend::Hash, true) => RagRetrievalMode::HybridHashAndGraph,
            (VecBackend::None, true) => RagRetrievalMode::Bm25AndGraph,
            (VecBackend::Onnx, false) => RagRetrievalMode::HybridOnnxOnly,
            (VecBackend::Hash, false) => RagRetrievalMode::HybridHashOnly,
            (VecBackend::None, false) => RagRetrievalMode::Bm25Only,
        };

        let mut graph_hits = Vec::new();
        if let (Some(graph), true) = (self.graph.as_ref(), max_hops > 0) {
            let mut seed_ids: Vec<String> = Vec::new();
            let mut seen_seeds: HashSet<String> = HashSet::new();
            for ent in &extracted_entities {
                if seen_seeds.insert(ent.clone()) {
                    seed_ids.push(ent.clone());
                }
            }
            for hit in &seed_hits {
                if seen_seeds.insert(hit.id.clone()) {
                    seed_ids.push(hit.id.clone());
                }
            }
            if seed_ids.is_empty() {
                for ent in &expanded_entities {
                    if seen_seeds.insert(ent.clone()) {
                        seed_ids.push(ent.clone());
                    }
                }
            }

            let seed_hit_ids: HashSet<&str> = seed_hits.iter().map(|h| h.id.as_str()).collect();
            let max_expanded = (limit * 2).clamp(4, 8);
            let expanded = graph.expand_seeds(&seed_ids, max_hops, max_expanded);
            let searcher = self.reader.searcher();

            for node in expanded {
                if seed_hit_ids.contains(node.doc_id.as_str()) {
                    continue;
                }
                let resolved_doc =
                    if node.is_doc_backed || self.vn_2026_overrides.contains_key(&node.doc_id) {
                        self.fetch_doc_by_id(&searcher, &node.doc_id)
                    } else {
                        None
                    };

                let (title, source, category, snippet) = if let Some(doc) = resolved_doc {
                    (
                        doc.title,
                        doc.source,
                        doc.category,
                        make_snippet(&doc.content, 220),
                    )
                } else {
                    (
                        format!("{} ({})", node.doc_id, node.kind.as_str().to_uppercase()),
                        "Security Knowledge Graph".to_string(),
                        node.kind.as_str().to_string(),
                        format!(
                            "Graph relation {} ({}-hop): {}",
                            node.relation, node.hop, node.hop_path
                        ),
                    )
                };

                graph_hits.push(GraphRagHit {
                    doc_id: node.doc_id,
                    title,
                    source,
                    category,
                    snippet,
                    kind: node.kind,
                    hop: node.hop,
                    score: node.score,
                    relation: node.relation,
                    hop_path: node.hop_path,
                    is_kev: node.is_kev,
                });
            }
        }

        let (graph_nodes, graph_edges) = self
            .graph
            .as_ref()
            .map(|g| (g.node_count(), g.edge_count()))
            .unwrap_or((0, 0));
        let elapsed_ms = (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

        Ok(HybridGraphRagResult {
            mode,
            reranked,
            seed_hits,
            graph_hits,
            extracted_entities,
            total_docs: self.doc_count(),
            graph_nodes,
            graph_edges,
            elapsed_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn int8_cosine_and_rrf_math_are_accurate() {
        let a = [100_i8, 0, 0, 0];
        let b = [100_i8, 0, 0, 0];
        let c = [0_i8, 100, 0, 0];
        assert!((int8_cosine_similarity(&a, &b) - 1.0).abs() < 1e-5);
        assert!(int8_cosine_similarity(&a, &c).abs() < 1e-5);

        let fused_both = rrf_score(Some(1), Some(1), 60.0);
        let fused_one = rrf_score(Some(1), None, 60.0);
        assert!(fused_both > fused_one);
    }

    #[test]
    fn offline_snapshot_bm25_and_int8_vector_rrf_query() {
        let dir = tempdir().unwrap();
        let docs = default_vn_compliance_docs();

        let jsonl_path = dir.path().join("documents.jsonl");
        let mut f = File::create(&jsonl_path).unwrap();
        for doc in &docs {
            writeln!(f, "{}", serde_json::to_string(doc).unwrap()).unwrap();
        }

        // Write vectors_int8.bin (matching docs.len(), dim=4)
        let vec_path = dir.path().join("vectors_int8.bin");
        let mut vf = File::create(&vec_path).unwrap();
        vf.write_all(VECTORS_INT8_MAGIC).unwrap();
        vf.write_all(&(docs.len() as u32).to_le_bytes()).unwrap();
        vf.write_all(&4u32.to_le_bytes()).unwrap();
        for doc in &docs {
            let v: [i8; 4] = if doc.id == "VN-TT09-NHNN" {
                [10, 120, 0, 0]
            } else if doc.id == "CVE-2026-15976" {
                [20, 20, 20, 90]
            } else {
                [120, 0, 10, 0]
            };
            let raw: Vec<u8> = v.iter().map(|&x| x as u8).collect();
            vf.write_all(&raw).unwrap();
        }

        let idx = OfflineRagIndex::open_or_build_from_snapshot(dir.path()).unwrap();
        assert_eq!(idx.doc_count(), docs.len());

        let hits = idx
            .query("TT09 NHNN TLS ngan hang", Some(&[10, 120, 0, 0]), 3)
            .unwrap();
        assert!(!hits.is_empty());
        assert_eq!(hits[0].id, "VN-TT09-NHNN");
        assert!(hits[0].bm25_score > 0.0);
        assert!(hits[0].vector_score > 0.95);
        assert!(hits[0].rrf_score > 0.0);

        let cve_hits = idx.query("CVE-2026-15976 pickle safetensors", None, 2).unwrap();
        assert_eq!(cve_hits[0].id, "CVE-2026-15976");

        // Re-opening the already-built tantivy_index directory must succeed read-only
        let reopened = OfflineRagIndex::open_or_build_from_snapshot(dir.path()).unwrap();
        assert_eq!(reopened.doc_count(), docs.len());
        let reopened_hits = reopened.query("TT09 NHNN TLS ngan hang", None, 3).unwrap();
        assert!(!reopened_hits.is_empty());
        assert_eq!(reopened_hits[0].id, "VN-TT09-NHNN");
    }

    #[test]
    fn builtin_2026_seed_corpus_answers_all_required_vn_mitre_cwe_cve_queries_zero_disk() {
        let idx = OfflineRagIndex::build_in_ram(default_vn_compliance_docs())
            .expect("build zero-disk 2026 RAG index");
        assert!(idx.doc_count() >= 11);

        let required_queries = [
            ("116/2025", "VN-LUAT-ANM-116-2025"),
            ("91/2025", "VN-PDPL-91-2025"),
            ("MITRE T1059", "MITRE-T1059"),
            ("CWE-89", "CWE-89"),
            ("TT50", "VN-TT50-NHNN"),
            ("CVE-2026-15976", "CVE-2026-15976"),
        ];
        for (query, expected_id) in required_queries {
            let hits = idx.query(query, None, 5).expect("query builtin 2026 index");
            assert!(
                !hits.is_empty(),
                "expected >= 1 verified hit for query '{query}'"
            );
            assert!(
                hits.iter().any(|h| h.id == expected_id),
                "expected '{expected_id}' among hits for '{query}', got: {:?}",
                hits.iter().map(|h| &h.id).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn read_vectors_int8_bin_rejects_zero_dim_overflow_oversized_and_size_mismatch() {
        let dir = tempdir().unwrap();

        // 1. dim == 0 must return Err cleanly (never panic in chunks_exact(0))
        let zero_dim = dir.path().join("zero_dim.bin");
        let mut f = File::create(&zero_dim).unwrap();
        f.write_all(VECTORS_INT8_MAGIC).unwrap();
        f.write_all(&10u32.to_le_bytes()).unwrap();
        f.write_all(&0u32.to_le_bytes()).unwrap();
        let err = OfflineRagIndex::read_vectors_int8_bin(&zero_dim).unwrap_err();
        assert!(err.to_string().contains("dimension must be > 0"));

        // 2. Oversized header (> 256 MiB) must be rejected before allocating
        let huge = dir.path().join("huge.bin");
        let mut f = File::create(&huge).unwrap();
        f.write_all(VECTORS_INT8_MAGIC).unwrap();
        f.write_all(&1_000_000u32.to_le_bytes()).unwrap();
        f.write_all(&1024u32.to_le_bytes()).unwrap();
        let err = OfflineRagIndex::read_vectors_int8_bin(&huge).unwrap_err();
        assert!(err.to_string().contains("exceeds maximum allowed allocation"));

        // 3. Truncated / mismatched byte length must be rejected before allocating
        let mismatched = dir.path().join("mismatch.bin");
        let mut f = File::create(&mismatched).unwrap();
        f.write_all(VECTORS_INT8_MAGIC).unwrap();
        f.write_all(&10u32.to_le_bytes()).unwrap();
        f.write_all(&4u32.to_le_bytes()).unwrap();
        f.write_all(&[1u8; 8]).unwrap();
        let err = OfflineRagIndex::read_vectors_int8_bin(&mismatched).unwrap_err();
        assert!(err.to_string().contains("size mismatch"));
    }

    #[test]
    fn preserves_multi_word_tags_across_reopen_and_legacy_space_separated_tags() {
        let dir = tempdir().unwrap();
        let docs = vec![RagDocument {
            id: "VN-MULTI-TAG".to_string(),
            title: "Multi-word tag compliance doc".to_string(),
            source: "Test".to_string(),
            category: "vn_compliance".to_string(),
            tags: vec![
                "Personal Data Protection".to_string(),
                "SQL Injection".to_string(),
                "ND13-D23".to_string(),
            ],
            content: "Protect personal data and prevent SQL injection.".to_string(),
            embedding_int8: None,
        }];

        let jsonl_path = dir.path().join("documents.jsonl");
        let mut f = File::create(&jsonl_path).unwrap();
        for doc in &docs {
            writeln!(f, "{}", serde_json::to_string(doc).unwrap()).unwrap();
        }

        let _built = OfflineRagIndex::open_or_build_from_snapshot(dir.path()).unwrap();
        let reopened = OfflineRagIndex::open_or_build_from_snapshot(dir.path()).unwrap();
        let hits = reopened.query("Personal Data Protection", None, 3).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].tags,
            vec!["Personal Data Protection", "SQL Injection", "ND13-D23"]
        );

        // Legacy space-delimited stored tags still parse cleanly
        assert_eq!(
            OfflineRagIndex::parse_stored_tags("ND13-D23 PII VN"),
            vec!["ND13-D23", "PII", "VN"]
        );
        // Pipe-delimited tags also parse cleanly
        assert_eq!(
            OfflineRagIndex::parse_stored_tags("Personal Data|ND13-D23"),
            vec!["Personal Data", "ND13-D23"]
        );
    }

    #[test]
    fn reopened_disk_index_resolves_vector_only_hit_via_tantivy_term_query() {
        let dir = tempdir().unwrap();
        let docs = vec![
            RagDocument {
                id: "CVE-2026-99001".to_string(),
                title: "Remote kernel memory corruption in custom hypervisor".to_string(),
                source: "NIST NVD 2026".to_string(),
                category: "cve".to_string(),
                tags: vec!["CWE-787".to_string(), "HYPERVISOR".to_string()],
                content: "Out-of-bounds heap write in hypervisor ring-0 virtio queue handler."
                    .to_string(),
                embedding_int8: None,
            },
            RagDocument {
                id: "CVE-2026-99002".to_string(),
                title: "Unrelated static CSS parser warning".to_string(),
                source: "NIST NVD 2026".to_string(),
                category: "cve".to_string(),
                tags: vec!["CSS".to_string()],
                content: "Minor stylesheet parsing discrepancy.".to_string(),
                embedding_int8: None,
            },
        ];

        let jsonl_path = dir.path().join("documents.jsonl");
        let mut f = File::create(&jsonl_path).unwrap();
        for doc in &docs {
            writeln!(f, "{}", serde_json::to_string(doc).unwrap()).unwrap();
        }

        // Write vectors_int8.bin + vectors_meta.json (matching real snapshot doc_ids schema)
        let vec_path = dir.path().join("vectors_int8.bin");
        let mut vf = File::create(&vec_path).unwrap();
        vf.write_all(VECTORS_INT8_MAGIC).unwrap();
        vf.write_all(&2u32.to_le_bytes()).unwrap();
        vf.write_all(&4u32.to_le_bytes()).unwrap();
        vf.write_all(&[120i8 as u8, 10i8 as u8, 0u8, 0u8]).unwrap();
        vf.write_all(&[0u8, 0u8, 120i8 as u8, 10i8 as u8]).unwrap();

        let meta_path = dir.path().join("vectors_meta.json");
        fs::write(
            &meta_path,
            serde_json::json!({
                "embed_model": "snowflake-arctic-embed-m-v2.0",
                "dim": 4,
                "doc_ids": ["CVE-2026-99001", "CVE-2026-99002"]
            })
            .to_string(),
        )
        .unwrap();

        // Build index once, then re-open strictly from Tantivy on disk (`docs_by_id` is empty!)
        let _built = OfflineRagIndex::open_or_build_from_snapshot(dir.path()).unwrap();
        let reopened = OfflineRagIndex::open_or_build_from_snapshot(dir.path()).unwrap();
        assert!(reopened.docs_by_id.is_empty());
        assert_eq!(reopened.vector_count(), 2);
        assert_eq!(reopened.vector_dim(), 4);
        assert_eq!(
            reopened.embed_model_name(),
            Some("snowflake-arctic-embed-m-v2.0")
        );

        // Query text shares ZERO BM25 terms with CVE-2026-99001; only the vector matches!
        let hits = reopened
            .query("zzzz_zero_bm25_overlap_token", Some(&[120, 10, 0, 0]), 2)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "CVE-2026-99001");
        assert_eq!(hits[0].bm25_score, 0.0);
        assert!(hits[0].vector_score > 0.99);
        assert_eq!(
            hits[0].title,
            "Remote kernel memory corruption in custom hypervisor"
        );
        assert_eq!(hits[0].source, "NIST NVD 2026");
        assert!(hits[0].snippet.contains("virtio queue handler"));
        assert_eq!(hits[0].tags, vec!["CWE-787", "HYPERVISOR"]);

        // lookup_document also fetches directly from disk-backed Tantivy
        let looked_up = reopened
            .lookup_document("CVE-2026-99001")
            .expect("lookup_document should resolve disk doc");
        assert_eq!(looked_up.source, "NIST NVD 2026");
    }

    #[test]
    fn bilingual_vi_en_query_expansion_covers_core_security_and_vn_law_terms() {
        let sqli = expand_bilingual_security_query("lỗ hổng tiêm lệnh sql trong rò rỉ dữ liệu");
        assert!(sqli.contains("CWE-89"));
        assert!(sqli.to_ascii_lowercase().contains("sql"));
        assert!(sqli.contains("injection"));
        assert!(sqli.contains("91/2025"));
        assert!(sqli.contains("CVE"));

        let ai_bank = expand_bilingual_security_query(
            "quy định trí tuệ nhân tạo và an ninh mạng cho ngân hàng",
        );
        assert!(ai_bank.contains("134/2025"));
        assert!(ai_bank.contains("116/2025"));
        assert!(ai_bank.contains("TT09-NHNN"));
        assert!(ai_bank.contains("TT50-NHNN"));

        let en_plain = expand_bilingual_security_query("CVE-2024-3094 xz backdoor");
        assert_eq!(en_plain, "CVE-2024-3094 xz backdoor");
    }

    #[test]
    fn query_hybrid_graph_combines_bm25_vector_graph_hops_bilingual_and_vn_2026_override() {
        let dir = tempdir().unwrap();

        // Simulate a legacy on-disk snapshot that has CVE + CWE + MITRE + legacy 24/2018 & ND13
        // (WITHOUT the newer 2026 VN laws in documents.jsonl).
        let docs = vec![
            RagDocument {
                id: "CVE-2026-42420".to_string(),
                title: "CVE-2026-42420 - Critical SQL Injection in Payment Gateway".to_string(),
                source: "CISA KEV + NIST NVD 2026".to_string(),
                category: "cve_kev".to_string(),
                tags: vec![
                    "CVE-2026-42420".to_string(),
                    "CWE-89".to_string(),
                    "CISA-KEV".to_string(),
                ],
                content: "Unauthenticated SQL injection CWE-89 in payment gateway allows database exfiltration. Fixed in v4.2.1.".to_string(),
                embedding_int8: None,
            },
            RagDocument {
                id: "CWE-89".to_string(),
                title: "CWE-89 - Improper Neutralization of Special Elements in SQL Command"
                    .to_string(),
                source: "MITRE CWE v5.0".to_string(),
                category: "cwe".to_string(),
                tags: vec!["CWE-89".to_string(), "SQLI".to_string()],
                content: "Use parameterized queries to neutralize SQL injection CWE-89.".to_string(),
                embedding_int8: None,
            },
            RagDocument {
                id: "MITRE-T1190".to_string(),
                title: "MITRE ATT&CK T1190 - Exploit Public-Facing Application".to_string(),
                source: "MITRE ATT&CK Enterprise v20.1".to_string(),
                category: "mitre_attack".to_string(),
                tags: vec!["MITRE-T1190".to_string(), "T1190".to_string()],
                content: "Adversaries exploit weaknesses in internet-facing web applications."
                    .to_string(),
                embedding_int8: None,
            },
            RagDocument {
                id: "VN-LUAT-ANM-D08".to_string(),
                title: "Luật An ninh mạng 24/2018/QH14 Điều 8 (cũ)".to_string(),
                source: "Luật An ninh mạng 24/2018/QH14".to_string(),
                category: "vn_compliance".to_string(),
                tags: vec!["LUAT-ANM".to_string(), "24/2018".to_string()],
                content: "Quy định cũ tại Luật 24/2018/QH14.".to_string(),
                embedding_int8: None,
            },
        ];

        let jsonl_path = dir.path().join("documents.jsonl");
        let mut f = File::create(&jsonl_path).unwrap();
        for doc in &docs {
            writeln!(f, "{}", serde_json::to_string(doc).unwrap()).unwrap();
        }

        // Write deterministic-hash-128 vectors matching the documents
        let dim = 128usize;
        let vec_path = dir.path().join("vectors_int8.bin");
        let mut vf = File::create(&vec_path).unwrap();
        vf.write_all(VECTORS_INT8_MAGIC).unwrap();
        vf.write_all(&(docs.len() as u32).to_le_bytes()).unwrap();
        vf.write_all(&(dim as u32).to_le_bytes()).unwrap();
        for doc in &docs {
            let text = format!("{} {} {}", doc.id, doc.title, doc.content);
            let qv = deterministic_hash_embed_int8(&text, dim);
            let raw: Vec<u8> = qv.into_iter().map(|x| x as u8).collect();
            vf.write_all(&raw).unwrap();
        }

        fs::write(
            dir.path().join("manifest.json"),
            serde_json::json!({
                "embed_model": "deterministic-hash-128",
                "vector_dim": dim
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            dir.path().join("vectors_meta.json"),
            serde_json::json!({
                "embed_model": "deterministic-hash-128",
                "dim": dim,
                "doc_ids": docs.iter().map(|d| d.id.clone()).collect::<Vec<_>>()
            })
            .to_string(),
        )
        .unwrap();

        // Pre-build & save CSR graph_edges.bin
        let built_graph = SecurityKnowledgeGraph::build_from_documents_jsonl(
            &jsonl_path,
            &default_vn_compliance_docs(),
        )
        .unwrap();
        built_graph
            .save_binary_csr(&dir.path().join("graph_edges.bin"))
            .unwrap();

        // Build Tantivy then reopen read-only from disk
        let _first = OfflineRagIndex::open_or_build_from_snapshot(dir.path()).unwrap();
        let reopened = OfflineRagIndex::open_or_build_from_snapshot(dir.path()).unwrap();
        assert_eq!(reopened.status_label(false), "HYBRID+GRAPH");
        assert!(reopened.graph_stats().unwrap().edge_count > 0);
        assert_eq!(reopened.snapshot_dir(), Some(dir.path()));

        // 1. Bilingual Vietnamese query (no explicit "CWE-89") -> expands to CWE-89 + 1–2 hop GraphRAG!
        let vi_res = reopened
            .query_hybrid_graph("Cách phòng chống tiêm lệnh sql trên hệ thống thanh toán", None, 3, 2)
            .unwrap();
        assert_eq!(vi_res.mode, RagRetrievalMode::HybridHashAndGraph);
        assert!(
            vi_res
                .seed_hits
                .iter()
                .any(|h| h.id == "CWE-89" || h.id == "CVE-2026-42420"),
            "expected SQLi seed hit, got: {:?}",
            vi_res.seed_hits.iter().map(|h| &h.id).collect::<Vec<_>>()
        );
        assert!(
            !vi_res.graph_hits.is_empty(),
            "expected 1-2 hop GraphRAG hits from SQLi seed"
        );
        // GraphRAG must pivot from CWE-89 / CVE-2026-42420 into MITRE-T1190 and/or VN 2026 laws with full titles!
        assert!(
            vi_res.graph_hits.iter().any(|g| {
                (g.doc_id == "MITRE-T1190" || g.doc_id.starts_with("VN-"))
                    && !g.title.is_empty()
                    && !g.snippet.is_empty()
            }),
            "expected enriched MITRE/VN graph hit, got: {:?}",
            vi_res.graph_hits
        );

        // 2. Query referencing Vietnam 2026 Cybersecurity Law 116/2025 on legacy snapshot -> override wins!
        let vn_res = reopened
            .query_hybrid_graph("Luật An ninh mạng 116/2025 thay thế 24/2018 thế nào?", None, 3, 2)
            .unwrap();
        assert!(
            vn_res
                .extracted_entities
                .iter()
                .any(|e| e == "VN-LUAT-ANM-116-2025")
        );
        assert!(
            vn_res
                .seed_hits
                .iter()
                .any(|h| h.id == "VN-LUAT-ANM-116-2025" && h.title.contains("116/2025/QH15")),
            "expected VN 2026 override in seed_hits, got: {:?}",
            vn_res.seed_hits.iter().map(|h| &h.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn flat_int8_vector_store_top_k_matches_exact_cosine_ranking() {
        let store = FlatInt8VectorStore::from_pairs(vec![
            ("d0".to_string(), vec![10, 0, 0, 0]),
            ("d1".to_string(), vec![100, 100, 0, 0]),
            ("d2".to_string(), vec![0, 127, 0, 0]),
            ("d3".to_string(), vec![-127, 0, 0, 0]),
        ]);
        let query = [0_i8, 120, 0, 0];
        let top2 = store.search_top_k(&query, 2);
        assert_eq!(top2.len(), 2);
        assert_eq!(top2[0].0, "d2");
        assert!((top2[0].1 - 1.0).abs() < 1e-4);
        assert_eq!(top2[1].0, "d1");
        assert!((top2[1].1 - int8_cosine_similarity(&query, &[100, 100, 0, 0])).abs() < 1e-4);
    }

    #[test]
    fn cve_recency_intent_routes_latest_cve_queries_to_2026_kevs() {
        let mut docs = default_vn_compliance_docs();
        docs.push(RagDocument {
            id: "CVE-2008-2992".to_string(),
            title: "CVE-2008-2992 [CISA KEV]: Adobe Reader old vuln".to_string(),
            source: "CISA KEV".to_string(),
            category: "cve_kev".to_string(),
            tags: vec!["CISA-KEV".to_string(), "CWE-94".to_string()],
            content: "Legacy 2008 Adobe Reader buffer overflow.".to_string(),
            embedding_int8: None,
        });
        docs.push(RagDocument {
            id: "CVE-2026-120017".to_string(),
            title: "CVE-2026-120017 [CISA KEV]: SAP NetWeaver Critical RCE".to_string(),
            source: "CISA KEV".to_string(),
            category: "cve_kev".to_string(),
            tags: vec!["CISA-KEV".to_string(), "CWE-347".to_string()],
            content: "Critical 2026 SAP NetWeaver vulnerability added to CISA KEV.".to_string(),
            embedding_int8: None,
        });
        docs.push(RagDocument {
            id: "CVE-2026-142383".to_string(),
            title: "CVE-2026-142383 [CISA KEV]: Fortinet FortiWeb Critical RCE".to_string(),
            source: "CISA KEV".to_string(),
            category: "cve_kev".to_string(),
            tags: vec!["CISA-KEV".to_string(), "CWE-94".to_string()],
            content: "Critical 2026 Fortinet FortiWeb remote code execution.".to_string(),
            embedding_int8: None,
        });

        let idx = OfflineRagIndex::build_in_ram(docs).unwrap();

        let vi_latest = idx.query_hybrid_graph("CVE mới nhất", None, 3, 2).unwrap();
        assert!(
            vi_latest
                .seed_hits
                .first()
                .is_some_and(|h| h.id.starts_with("CVE-2026-")),
            "expected CVE-2026-* first for 'CVE mới nhất', got: {:?}",
            vi_latest.seed_hits.iter().map(|h| &h.id).collect::<Vec<_>>()
        );

        let en_latest = idx.query_hybrid_graph("latest CVEs", None, 3, 2).unwrap();
        assert!(
            en_latest
                .seed_hits
                .first()
                .is_some_and(|h| h.id.starts_with("CVE-2026-")),
            "expected CVE-2026-* first for 'latest CVEs', got: {:?}",
            en_latest.seed_hits.iter().map(|h| &h.id).collect::<Vec<_>>()
        );

        let scoped = idx
            .query_hybrid_graph("CVE mới nhất của Fortinet", None, 3, 2)
            .unwrap();
        assert_eq!(
            scoped.seed_hits.first().map(|h| h.id.as_str()),
            Some("CVE-2026-142383"),
            "expected Fortinet 2026 CVE first, got: {:?}",
            scoped.seed_hits.iter().map(|h| &h.id).collect::<Vec<_>>()
        );
    }
}
