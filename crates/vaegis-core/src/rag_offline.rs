use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use tantivy::collector::TopDocs;
use tantivy::query::QueryParser;
use tantivy::schema::{Field, Schema, Value, STORED, STRING, TEXT};
use tantivy::{doc, Index, ReloadPolicy, TantivyDocument};

/// Binary magic header for optional INT8 vector sidecar (`vectors_int8.bin`).
pub const VECTORS_INT8_MAGIC: &[u8; 8] = b"VAEGINT8";

/// Hard upper ceiling on `vectors_int8.bin` payload allocation (`256 MiB`) to prevent OOM DoS.
pub const MAX_VECTORS_INT8_BYTES: usize = 256 * 1024 * 1024;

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

struct SchemaFields {
    id: Field,
    title: Field,
    source: Field,
    category: Field,
    tags: Field,
    content: Field,
}

/// Offline hybrid Tantivy BM25 + INT8 Vector RRF search index (zero network calls).
pub struct OfflineRagIndex {
    index: Index,
    fields: SchemaFields,
    docs_by_id: HashMap<String, RagDocument>,
    indexed_doc_count: usize,
    vectors: HashMap<String, Vec<i8>>,
}

impl OfflineRagIndex {
    fn fields_from_schema(schema: &Schema) -> Result<SchemaFields> {
        Ok(SchemaFields {
            id: schema.get_field("id").map_err(|_| anyhow!("tantivy schema missing 'id'"))?,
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

    /// Builds an in-memory offline index from a list of documents.
    pub fn build_in_ram(docs: Vec<RagDocument>) -> Result<Self> {
        let (schema, fields) = Self::build_schema();
        let index = Index::create_in_ram(schema);
        Self::populate_index(index, fields, docs, HashMap::new())
    }

    /// Opens a pre-built Tantivy BM25 index (read-only) if `tantivy_index/meta.json` exists,
    /// otherwise builds and persists a Tantivy BM25 index + INT8 vectors from `documents.jsonl`
    /// and optional `vectors_int8.bin`.
    pub fn open_or_build_from_snapshot(snapshot_dir: &Path) -> Result<Self> {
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
            return Ok(Self {
                index,
                fields,
                docs_by_id: HashMap::new(),
                indexed_doc_count,
                vectors: HashMap::new(),
            });
        }

        let jsonl_path = snapshot_dir.join("documents.jsonl");
        let docs = Self::read_documents_jsonl(&jsonl_path)?;

        let vectors_path = snapshot_dir.join("vectors_int8.bin");
        let mut sidecar_vectors = HashMap::new();
        if vectors_path.exists() {
            let loaded = Self::read_vectors_int8_bin(&vectors_path)?;
            for (doc, vec) in docs.iter().zip(loaded) {
                sidecar_vectors.insert(doc.id.clone(), vec);
            }
        }

        fs::create_dir_all(&tantivy_dir)?;
        let (schema, fields) = Self::build_schema();
        let index = Index::create_in_dir(&tantivy_dir, schema)?;
        Self::populate_index(index, fields, docs, sidecar_vectors)
    }

    fn populate_index(
        index: Index,
        fields: SchemaFields,
        docs: Vec<RagDocument>,
        mut sidecar_vectors: HashMap<String, Vec<i8>>,
    ) -> Result<Self> {
        let mut writer = index.writer(25_000_000)?;
        let mut docs_by_id = HashMap::with_capacity(docs.len());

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
                sidecar_vectors
                    .entry(d.id.clone())
                    .or_insert_with(|| vec.clone());
            }
            docs_by_id.insert(d.id.clone(), d);
        }

        writer.commit()?;
        let indexed_doc_count = docs_by_id.len();

        Ok(Self {
            index,
            fields,
            docs_by_id,
            indexed_doc_count,
            vectors: sidecar_vectors,
        })
    }

    fn read_documents_jsonl(path: &Path) -> Result<Vec<RagDocument>> {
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

    /// Reads binary INT8 vectors (`magic: "VAEGINT8"`, `u32 count`, `u32 dim`, `i8[]`)
    /// with strict dimension, overflow, exact file length, and `<= 256 MiB` allocation guards.
    pub fn read_vectors_int8_bin(path: &Path) -> Result<Vec<Vec<i8>>> {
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
            return Err(anyhow!("invalid vectors_int8.bin: vector dimension must be > 0"));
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

        let mut out = Vec::with_capacity(count);
        for chunk in raw.chunks_exact(dim) {
            out.push(chunk.iter().map(|&b| b as i8).collect());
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

    /// Runs offline hybrid Tantivy BM25 + optional INT8 vector cosine search fused with RRF.
    pub fn query(
        &self,
        query_text: &str,
        query_vec: Option<&[i8]>,
        top_k: usize,
    ) -> Result<Vec<RagHit>> {
        let limit = top_k.max(1);
        let reader = self
            .index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()?;
        let searcher = reader.searcher();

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
                        if !self.docs_by_id.contains_key(id_val) {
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
            let mut scored: Vec<(String, f32)> = self
                .vectors
                .iter()
                .map(|(id, v)| (id.clone(), int8_cosine_similarity(qvec, v)))
                .filter(|(_, sim)| *sim > 0.0)
                .collect();
            scored.sort_by(|a, b| b.1.total_cmp(&a.1));
            for (rank_idx, (id, sim)) in scored.into_iter().take(limit * 4).enumerate() {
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
            if let Some(doc) = self.docs_by_id.get(&id).or_else(|| retrieved_docs.get(&id)) {
                let (b_rank, b_score) = bm25_ranks
                    .get(&id)
                    .map(|&(r, s)| (Some(r), s))
                    .unwrap_or((None, 0.0));
                let (v_rank, v_score) = vec_ranks
                    .get(&id)
                    .map(|&(r, s)| (Some(r), s))
                    .unwrap_or((None, 0.0));
                let fused = rrf_score(b_rank, v_rank, 60.0);

                let snippet = if doc.content.chars().count() > 220 {
                    let s: String = doc.content.chars().take(220).collect();
                    format!("{}...", s)
                } else {
                    doc.content.clone()
                };

                hits.push(RagHit {
                    id: doc.id.clone(),
                    title: doc.title.clone(),
                    source: doc.source.clone(),
                    category: doc.category.clone(),
                    tags: doc.tags.clone(),
                    snippet,
                    bm25_score: b_score,
                    vector_score: v_score,
                    rrf_score: fused,
                });
            }
        }

        hits.sort_by(|a, b| b.rrf_score.total_cmp(&a.rrf_score));
        hits.truncate(limit);
        Ok(hits)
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
}
