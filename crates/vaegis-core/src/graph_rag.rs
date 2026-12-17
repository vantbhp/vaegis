//! Schema-Driven Deterministic Security Knowledge Graph (`VAEGGRF1` CSR, 1-2 Hop GraphRAG).
//!
//! Builds an ultra-compact Compressed Sparse Row (CSR) security knowledge graph over
//! offline CVE / CISA KEV / CWE / MITRE ATT&CK / OSV / Vietnam 2026 Regulatory Compliance
//! snapshots (`documents.jsonl`) and persists it as a checksummed binary sidecar
//! (`graph_edges.bin`) with strict anti-symlink and OOM bounds.
//!
//! Hard Invariants:
//! 1. 100% Offline & Deterministic: zero network calls, canonical node IDs, deterministic
//!    pre-sorted CSR adjacency lists.
//! 2. Streaming Build: skips large `content` bodies when streaming `documents.jsonl` so
//!    `165,298+` records build in low memory and save to a few MB.
//! 3. Sub-millisecond 1-2 Hop Traversal: per-node neighbor lists are pre-sorted by structural
//!    tier and defensive priority so super-hubs (e.g. `CWE-79`, `CWE-89`) expand in O(K).
//! 4. Binary Integrity & Safety: verifies magic header `VAEGGRF1`, version, `<= 128 MiB` ceiling,
//!    exact lengths, CSR invariants, and trailing SHA-256 digest before use; rejects symlinks.

use crate::exposure_graph::ExposureGraphReport;
use crate::rag_offline::RagDocument;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

/// Binary magic header for the deterministic CSR security knowledge graph (`graph_edges.bin`).
pub const GRAPH_CSR_MAGIC: &[u8; 8] = b"VAEGGRF1";

/// Current binary format version for `VAEGGRF1`.
pub const GRAPH_CSR_VERSION: u32 = 1;

/// Hard upper ceiling (`128 MiB`) on `graph_edges.bin` file size to prevent OOM DoS.
pub const MAX_GRAPH_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum pre-sorted neighbors visited per node per hop (keeps super-hubs sub-millisecond).
pub const MAX_NEIGHBORS_PER_HOP: usize = 24;

/// Node flag bit 0: node has a backing document in `documents.jsonl` / Tantivy.
pub const NODE_FLAG_DOC_BACKED: u8 = 1 << 0;

/// Node flag bit 1: node is listed in the CISA Known Exploited Vulnerabilities (KEV) catalog.
pub const NODE_FLAG_KEV: u8 = 1 << 1;

/// Node flag bit 2: node has known ransomware campaign association in CISA KEV.
pub const NODE_FLAG_RANSOMWARE: u8 = 1 << 2;

/// Node flag bit 3: node is one of the 6 canonical Vietnam 2026 compliance frameworks.
pub const NODE_FLAG_VN_2026_CANONICAL: u8 = 1 << 3;

/// Minimum valid binary CSR size:
/// `8 (magic) + 4 (ver) + 4 (nodes) + 4 (edges) + 4 (row_offsets[0]) + 4 (str_tbl_len) + 32 (sha256)`.
const MIN_GRAPH_FILE_BYTES: usize = 60;

/// Process-local monotonic counter for unique atomic temporary filenames.
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Canonical Vietnam 2026 compliance document IDs.
pub const CANONICAL_VN_2026_LAW_IDS: &[&str] = &[
    "VN-LUAT-ANM-116-2025",
    "VN-PDPL-91-2025",
    "VN-DTIL-71-2025",
    "VN-LUAT-AI-134-2025",
    "VN-TT09-NHNN",
    "VN-TT50-NHNN",
];

/// Typed error surface for building, persisting, and loading `SecurityKnowledgeGraph`.
#[derive(Debug, Error)]
pub enum GraphRagError {
    #[error("I/O error at '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("refused symlink path '{path}'")]
    SymlinkRejected { path: String },
    #[error("invalid graph CSR magic header at '{path}'")]
    InvalidMagic { path: String },
    #[error("unsupported graph CSR version {version} at '{path}'")]
    UnsupportedVersion { path: String, version: u32 },
    #[error("graph CSR file '{path}' exceeds maximum allowed size ({bytes} > {max_bytes} bytes)")]
    FileTooLarge {
        path: String,
        bytes: u64,
        max_bytes: u64,
    },
    #[error("corrupted graph CSR format at '{path}': {reason}")]
    CorruptedFormat { path: String, reason: String },
    #[error(
        "graph CSR SHA-256 checksum mismatch at '{path}': expected {expected}, computed {actual}"
    )]
    ChecksumMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("invalid JSONL record at '{path}:{line}': {source}")]
    JsonParse {
        path: String,
        line: usize,
        #[source]
        source: serde_json::Error,
    },
    #[error("graph capacity exceeded: {reason}")]
    CapacityExceeded { reason: String },
}

/// Entity classification for nodes inside the deterministic security knowledge graph.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeNodeKind {
    Cve = 1,
    CveKev = 2,
    Cwe = 3,
    MitreAttack = 4,
    OsvAdvisory = 5,
    VnCompliance = 6,
    Package = 7,
    Concept = 8,
}

impl KnowledgeNodeKind {
    /// Decodes a `u8` discriminant stored in the binary CSR format.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Cve),
            2 => Some(Self::CveKev),
            3 => Some(Self::Cwe),
            4 => Some(Self::MitreAttack),
            5 => Some(Self::OsvAdvisory),
            6 => Some(Self::VnCompliance),
            7 => Some(Self::Package),
            8 => Some(Self::Concept),
            _ => None,
        }
    }

    /// Stable lowercase identifier for serialization and display.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cve => "cve",
            Self::CveKev => "cve_kev",
            Self::Cwe => "cwe",
            Self::MitreAttack => "mitre_attack",
            Self::OsvAdvisory => "osv_advisory",
            Self::VnCompliance => "vn_compliance",
            Self::Package => "package",
            Self::Concept => "concept",
        }
    }
}

impl fmt::Display for KnowledgeNodeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed directed relationship connecting two knowledge graph nodes.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KnowledgeEdgeKind {
    CveHasCwe = 1,
    CweToCve = 2,
    OsvMapsToCve = 3,
    OsvAffectsPackage = 4,
    CweMapsToMitre = 5,
    VnLawCoversCwe = 6,
    VnLawCoversMitre = 7,
    VnLawCoversCve = 8,
    SupersedesLaw = 9,
    TagCoOccurs = 10,
}

impl KnowledgeEdgeKind {
    /// Decodes a `u8` discriminant stored in the binary CSR format.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::CveHasCwe),
            2 => Some(Self::CweToCve),
            3 => Some(Self::OsvMapsToCve),
            4 => Some(Self::OsvAffectsPackage),
            5 => Some(Self::CweMapsToMitre),
            6 => Some(Self::VnLawCoversCwe),
            7 => Some(Self::VnLawCoversMitre),
            8 => Some(Self::VnLawCoversCve),
            9 => Some(Self::SupersedesLaw),
            10 => Some(Self::TagCoOccurs),
            _ => None,
        }
    }

    /// Human-readable relation label surfaced in `GraphExpandedNode::relation`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CveHasCwe => "CVE_HAS_CWE",
            Self::CweToCve => "CWE_TO_CVE",
            Self::OsvMapsToCve => "OSV_MAPS_TO_CVE",
            Self::OsvAffectsPackage => "OSV_AFFECTS_PACKAGE",
            Self::CweMapsToMitre => "CWE_MAPS_TO_MITRE",
            Self::VnLawCoversCwe => "VN_LAW_COVERS_CWE",
            Self::VnLawCoversMitre => "VN_LAW_COVERS_MITRE",
            Self::VnLawCoversCve => "VN_LAW_COVERS_CVE",
            Self::SupersedesLaw => "SUPERSEDES_LAW",
            Self::TagCoOccurs => "TAG_CO_OCCURS",
        }
    }

    /// Structural ordering tier used when pre-sorting CSR adjacency lists.
    /// Low-fan-out semantic edges (`SupersedesLaw`, `VnLaw*`, `CweMapsToMitre`, `CveHasCwe`,
    /// `OsvMapsToCve`) are placed before high-fan-out edges (`CweToCve`, `TagCoOccurs`) so
    /// super-hub pruning (`MAX_NEIGHBORS_PER_HOP`) never starves compliance or ATT&CK pivots.
    fn structural_tier(self) -> u8 {
        match self {
            Self::SupersedesLaw => 0,
            Self::VnLawCoversCwe | Self::VnLawCoversMitre | Self::VnLawCoversCve => 1,
            Self::CweMapsToMitre => 2,
            Self::OsvMapsToCve | Self::CveHasCwe => 3,
            Self::OsvAffectsPackage => 4,
            Self::CweToCve => 5,
            Self::TagCoOccurs => 6,
        }
    }
}

impl fmt::Display for KnowledgeEdgeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ranked node discovered via 1-2 hop GraphRAG expansion from seed security entities.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphExpandedNode {
    /// Canonical node/document ID (used by `OfflineRagIndex` to fetch full Tantivy records).
    pub doc_id: String,
    pub kind: KnowledgeNodeKind,
    /// Shortest hop distance (`1` or `2`) from a seed entity.
    pub hop: u8,
    /// Practical defensive ranking score combining KEV/Ransomware, CVSS/EPSS, MITRE, VN 2026 Law, and hop decay.
    pub score: f32,
    /// Human-readable relation label (e.g. `"CVE_HAS_CWE"`, `"VN_LAW_COVERS_CWE"`, `"SUPERSEDES_LAW"`).
    pub relation: String,
    /// Causal explanation path for 4B LLM grounding and human triage.
    pub hop_path: String,
    pub is_kev: bool,
    /// `true` if backed by a real document in `documents.jsonl` / Tantivy; `false` for pure concept/package nodes.
    pub is_doc_backed: bool,
}

/// Summary telemetry describing a loaded or built `SecurityKnowledgeGraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeGraphStats {
    pub node_count: usize,
    pub edge_count: usize,
    pub doc_backed_nodes: usize,
    pub kev_nodes: usize,
    pub vn_2026_nodes: usize,
    pub file_sha256: Option<String>,
}

/// Compact Compressed Sparse Row (CSR) deterministic security knowledge graph.
#[derive(Debug, Clone)]
pub struct SecurityKnowledgeGraph {
    node_ids: Vec<String>,
    node_kinds: Vec<u8>,
    node_flags: Vec<u8>,
    node_priority: Vec<u8>,
    row_offsets: Vec<u32>,
    col_targets: Vec<u32>,
    edge_kinds: Vec<u8>,
    id_to_idx: HashMap<String, u32>,
    file_sha256: Option<String>,
}

/// Lightweight streaming deserialization projection for `documents.jsonl`.
/// Deliberately omits `content` so 200+ MB document bodies are skipped without allocation.
#[derive(Debug, Deserialize)]
struct SlimJsonlDoc {
    #[serde(default)]
    id: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    cwe_ids: Vec<String>,
    #[serde(default)]
    cve_ids: Vec<String>,
    #[serde(default)]
    mitre_ids: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    ecosystem: Option<String>,
    #[serde(default)]
    kev: Option<bool>,
    #[serde(default)]
    kev_ransomware_use: Option<RansomwareUseField>,
    #[serde(default)]
    kev_date_added: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    cvss_score: Option<f64>,
    #[serde(default)]
    epss_score: Option<f64>,
    #[serde(default)]
    vn_legal_refs: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RansomwareUseField {
    Bool(bool),
    Text(String),
}

impl RansomwareUseField {
    fn is_known(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Text(s) => s.trim().eq_ignore_ascii_case("known"),
        }
    }
}

/// Curated Vietnam 2026 canonical compliance mapping table.
struct Vn2026BackboneSpec {
    law_id: &'static str,
    cwes: &'static [&'static str],
    mitres: &'static [&'static str],
}

const VN_2026_BACKBONE: &[Vn2026BackboneSpec] = &[
    Vn2026BackboneSpec {
        law_id: "VN-LUAT-ANM-116-2025",
        cwes: &[
            "CWE-89", "CWE-78", "CWE-94", "CWE-502", "CWE-22", "CWE-798", "CWE-284", "CWE-287",
            "CWE-918", "CWE-79", "CWE-125", "CWE-787", "CWE-119",
        ],
        mitres: &[
            "MITRE-T1190",
            "MITRE-T1059",
            "MITRE-T1078",
            "MITRE-T1552",
            "MITRE-T1595",
            "MITRE-T1021",
            "MITRE-T1486",
        ],
    },
    Vn2026BackboneSpec {
        law_id: "VN-PDPL-91-2025",
        cwes: &[
            "CWE-89", "CWE-22", "CWE-798", "CWE-284", "CWE-287", "CWE-200", "CWE-359", "CWE-311",
            "CWE-312", "CWE-532",
        ],
        mitres: &[
            "MITRE-T1005",
            "MITRE-T1041",
            "MITRE-T1530",
            "MITRE-T1552",
            "MITRE-T1567",
        ],
    },
    Vn2026BackboneSpec {
        law_id: "VN-DTIL-71-2025",
        cwes: &[
            "CWE-502", "CWE-94", "CWE-284", "CWE-295", "CWE-494", "CWE-918",
        ],
        mitres: &["MITRE-T1190", "MITRE-T1195.002", "MITRE-T1595"],
    },
    Vn2026BackboneSpec {
        law_id: "VN-LUAT-AI-134-2025",
        cwes: &["CWE-502", "CWE-94", "CWE-78", "CWE-494", "CWE-74", "CWE-798"],
        mitres: &["MITRE-T1059", "MITRE-T1190", "MITRE-T1195.002", "MITRE-T1203"],
    },
    Vn2026BackboneSpec {
        law_id: "VN-TT09-NHNN",
        cwes: &[
            "CWE-89", "CWE-78", "CWE-79", "CWE-284", "CWE-287", "CWE-295", "CWE-798", "CWE-918",
            "CWE-311", "CWE-319", "CWE-778",
        ],
        mitres: &[
            "MITRE-T1190",
            "MITRE-T1078",
            "MITRE-T1110",
            "MITRE-T1021",
            "MITRE-T1070",
            "MITRE-T1486",
        ],
    },
    Vn2026BackboneSpec {
        law_id: "VN-TT50-NHNN",
        cwes: &[
            "CWE-287", "CWE-295", "CWE-352", "CWE-319", "CWE-306", "CWE-345", "CWE-384", "CWE-798",
        ],
        mitres: &[
            "MITRE-T1078",
            "MITRE-T1110",
            "MITRE-T1111",
            "MITRE-T1539",
            "MITRE-T1552",
            "MITRE-T1566",
        ],
    },
];

/// Curated CWE -> MITRE ATT&CK semantic pivot table.
const CWE_MITRE_BACKBONE: &[(&str, &[&str])] = &[
    ("CWE-89", &["MITRE-T1190", "MITRE-T1059"]),
    ("CWE-78", &["MITRE-T1059", "MITRE-T1190"]),
    ("CWE-94", &["MITRE-T1059", "MITRE-T1190"]),
    ("CWE-502", &["MITRE-T1190", "MITRE-T1059", "MITRE-T1203"]),
    ("CWE-22", &["MITRE-T1190", "MITRE-T1005"]),
    ("CWE-798", &["MITRE-T1078", "MITRE-T1552"]),
    ("CWE-284", &["MITRE-T1078", "MITRE-T1021"]),
    ("CWE-287", &["MITRE-T1078", "MITRE-T1110"]),
    ("CWE-295", &["MITRE-T1557", "MITRE-T1021"]),
    ("CWE-352", &["MITRE-T1190", "MITRE-T1539"]),
    ("CWE-918", &["MITRE-T1190", "MITRE-T1595", "MITRE-T1021"]),
    ("CWE-79", &["MITRE-T1190", "MITRE-T1566"]),
    ("CWE-125", &["MITRE-T1190", "MITRE-T1203"]),
    ("CWE-787", &["MITRE-T1190", "MITRE-T1059"]),
    ("CWE-119", &["MITRE-T1190", "MITRE-T1203"]),
    ("CWE-369", &["MITRE-T1499"]),
];

/// Internal mutable builder accumulating nodes and directed edges prior to CSR compression.
struct GraphBuilder {
    node_ids: Vec<String>,
    node_kinds: Vec<u8>,
    node_flags: Vec<u8>,
    node_priority: Vec<u8>,
    id_to_idx: HashMap<String, u32>,
    edges: Vec<(u32, u32, u8)>,
    kev_cwe_links: Vec<(u32, String)>,
}

impl GraphBuilder {
    fn with_capacity(nodes: usize, edges: usize) -> Self {
        Self {
            node_ids: Vec::with_capacity(nodes),
            node_kinds: Vec::with_capacity(nodes),
            node_flags: Vec::with_capacity(nodes),
            node_priority: Vec::with_capacity(nodes),
            id_to_idx: HashMap::with_capacity(nodes),
            edges: Vec::with_capacity(edges),
            kev_cwe_links: Vec::new(),
        }
    }

    fn upsert_node(
        &mut self,
        canonical_id: String,
        kind: KnowledgeNodeKind,
        flags: u8,
        priority: u8,
    ) -> Result<u32, GraphRagError> {
        let mut effective_flags = flags;
        if is_canonical_vn_2026_law(&canonical_id) {
            effective_flags |= NODE_FLAG_VN_2026_CANONICAL;
        }

        if let Some(&idx) = self.id_to_idx.get(&canonical_id) {
            let i = idx as usize;
            let existing_kind =
                KnowledgeNodeKind::from_u8(self.node_kinds[i]).unwrap_or(KnowledgeNodeKind::Concept);
            // Upgrade Concept/Cve when richer classification arrives (e.g. Cve -> CveKev).
            if should_upgrade_kind(existing_kind, kind) {
                self.node_kinds[i] = kind as u8;
            }
            self.node_flags[i] |= effective_flags;
            if priority > self.node_priority[i] {
                self.node_priority[i] = priority;
            }
            return Ok(idx);
        }

        if self.node_ids.len() >= u32::MAX as usize {
            return Err(GraphRagError::CapacityExceeded {
                reason: "node count exceeds u32::MAX".to_string(),
            });
        }
        let idx = self.node_ids.len() as u32;
        self.id_to_idx.insert(canonical_id.clone(), idx);
        self.node_ids.push(canonical_id);
        self.node_kinds.push(kind as u8);
        self.node_flags.push(effective_flags);
        self.node_priority.push(priority);
        Ok(idx)
    }

    fn add_edge(&mut self, from: u32, to: u32, kind: KnowledgeEdgeKind) {
        if from != to {
            self.edges.push((from, to, kind as u8));
        }
    }

    fn ingest_slim_doc(&mut self, doc: SlimJsonlDoc) -> Result<(), GraphRagError> {
        let raw_id = doc.id.trim();
        if raw_id.is_empty() {
            return Ok(());
        }
        let canonical_id = normalize_node_id(raw_id);
        let is_kev = doc.kev.unwrap_or(false)
            || doc.category.eq_ignore_ascii_case("cve_kev")
            || doc.tags.iter().any(|t| {
                t.eq_ignore_ascii_case("cisa-kev") || t.eq_ignore_ascii_case("known-exploited")
            });
        let is_ransomware = doc
            .kev_ransomware_use
            .as_ref()
            .is_some_and(RansomwareUseField::is_known);

        let kind = classify_doc_kind(&canonical_id, &doc.category, is_kev);
        let mut flags = NODE_FLAG_DOC_BACKED;
        if is_kev {
            flags |= NODE_FLAG_KEV;
        }
        if is_ransomware {
            flags |= NODE_FLAG_RANSOMWARE;
        }
        if is_canonical_vn_2026_law(&canonical_id) {
            flags |= NODE_FLAG_VN_2026_CANONICAL;
        }

        let priority = compute_node_priority(
            &canonical_id,
            kind,
            is_kev,
            is_ransomware,
            doc.kev_date_added.as_deref(),
            doc.cvss_score,
            doc.epss_score,
            doc.severity.as_deref(),
        );
        let src_idx = self.upsert_node(canonical_id.clone(), kind, flags, priority)?;

        // Collect normalized CWE, CVE, MITRE IDs from explicit fields + tags.
        let mut cwes: Vec<String> = Vec::new();
        for c in &doc.cwe_ids {
            if let Some(norm) = normalize_cwe_id(c) {
                if norm != canonical_id {
                    cwes.push(norm);
                }
            }
        }
        let mut cves: Vec<String> = Vec::new();
        for c in doc.cve_ids.iter().chain(doc.aliases.iter()) {
            if let Some(norm) = normalize_cve_id(c) {
                if norm != canonical_id {
                    cves.push(norm);
                }
            }
        }
        let mut mitres: Vec<String> = Vec::new();
        for m in &doc.mitre_ids {
            if let Some(norm) = normalize_mitre_id(m) {
                if norm != canonical_id {
                    mitres.push(norm);
                }
            }
        }

        for tag in &doc.tags {
            if let Some(norm) = normalize_cwe_id(tag) {
                if norm != canonical_id && !cwes.contains(&norm) {
                    cwes.push(norm);
                }
            } else if let Some(norm) = normalize_cve_id(tag) {
                if norm != canonical_id && !cves.contains(&norm) {
                    cves.push(norm);
                }
            } else if let Some(norm) = normalize_mitre_id(tag) {
                if norm != canonical_id && !mitres.contains(&norm) {
                    mitres.push(norm);
                }
            }
        }

        match kind {
            KnowledgeNodeKind::Cve | KnowledgeNodeKind::CveKev => {
                for cwe in cwes {
                    let cwe_idx = self.upsert_node(
                        cwe.clone(),
                        KnowledgeNodeKind::Cwe,
                        0,
                        base_priority_for_kind(&cwe, KnowledgeNodeKind::Cwe),
                    )?;
                    self.add_edge(src_idx, cwe_idx, KnowledgeEdgeKind::CveHasCwe);
                    self.add_edge(cwe_idx, src_idx, KnowledgeEdgeKind::CweToCve);
                    if is_kev {
                        self.kev_cwe_links.push((src_idx, cwe));
                    }
                }
                for mitre in mitres {
                    let m_idx = self.upsert_node(
                        mitre.clone(),
                        KnowledgeNodeKind::MitreAttack,
                        0,
                        base_priority_for_kind(&mitre, KnowledgeNodeKind::MitreAttack),
                    )?;
                    self.add_edge(src_idx, m_idx, KnowledgeEdgeKind::TagCoOccurs);
                    self.add_edge(m_idx, src_idx, KnowledgeEdgeKind::TagCoOccurs);
                }
            }
            KnowledgeNodeKind::OsvAdvisory => {
                for cve in cves {
                    let cve_idx = self.upsert_node(
                        cve.clone(),
                        KnowledgeNodeKind::Cve,
                        0,
                        base_priority_for_kind(&cve, KnowledgeNodeKind::Cve),
                    )?;
                    self.add_edge(src_idx, cve_idx, KnowledgeEdgeKind::OsvMapsToCve);
                    self.add_edge(cve_idx, src_idx, KnowledgeEdgeKind::OsvMapsToCve);
                }
                for cwe in cwes {
                    let cwe_idx = self.upsert_node(
                        cwe.clone(),
                        KnowledgeNodeKind::Cwe,
                        0,
                        base_priority_for_kind(&cwe, KnowledgeNodeKind::Cwe),
                    )?;
                    self.add_edge(src_idx, cwe_idx, KnowledgeEdgeKind::CveHasCwe);
                    self.add_edge(cwe_idx, src_idx, KnowledgeEdgeKind::CweToCve);
                }
                let eco = doc
                    .ecosystem
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("generic")
                    .to_ascii_lowercase();
                for pkg in &doc.packages {
                    let trimmed = pkg.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let pkg_id = format!("pkg:{}/{}", eco, trimmed.to_ascii_lowercase());
                    let pkg_idx = self.upsert_node(
                        pkg_id,
                        KnowledgeNodeKind::Package,
                        0,
                        105,
                    )?;
                    self.add_edge(src_idx, pkg_idx, KnowledgeEdgeKind::OsvAffectsPackage);
                    self.add_edge(pkg_idx, src_idx, KnowledgeEdgeKind::OsvAffectsPackage);
                }
            }
            KnowledgeNodeKind::VnCompliance => {
                for cwe in cwes {
                    let cwe_idx = self.upsert_node(
                        cwe.clone(),
                        KnowledgeNodeKind::Cwe,
                        0,
                        base_priority_for_kind(&cwe, KnowledgeNodeKind::Cwe),
                    )?;
                    self.add_edge(src_idx, cwe_idx, KnowledgeEdgeKind::VnLawCoversCwe);
                    self.add_edge(cwe_idx, src_idx, KnowledgeEdgeKind::VnLawCoversCwe);
                }
                for mitre in mitres {
                    let m_idx = self.upsert_node(
                        mitre.clone(),
                        KnowledgeNodeKind::MitreAttack,
                        0,
                        base_priority_for_kind(&mitre, KnowledgeNodeKind::MitreAttack),
                    )?;
                    self.add_edge(src_idx, m_idx, KnowledgeEdgeKind::VnLawCoversMitre);
                    self.add_edge(m_idx, src_idx, KnowledgeEdgeKind::VnLawCoversMitre);
                }
                for cve in cves {
                    let cve_idx = self.upsert_node(
                        cve.clone(),
                        KnowledgeNodeKind::Cve,
                        0,
                        base_priority_for_kind(&cve, KnowledgeNodeKind::Cve),
                    )?;
                    self.add_edge(src_idx, cve_idx, KnowledgeEdgeKind::VnLawCoversCve);
                    self.add_edge(cve_idx, src_idx, KnowledgeEdgeKind::VnLawCoversCve);
                }
                for legal_ref in &doc.vn_legal_refs {
                    if let Some(canon_law) = map_vn_legal_ref_to_canonical(legal_ref) {
                        if canon_law != canonical_id {
                            let law_idx = self.upsert_node(
                                canon_law.to_string(),
                                KnowledgeNodeKind::VnCompliance,
                                NODE_FLAG_VN_2026_CANONICAL,
                                245,
                            )?;
                            self.add_edge(law_idx, src_idx, KnowledgeEdgeKind::SupersedesLaw);
                            self.add_edge(src_idx, law_idx, KnowledgeEdgeKind::SupersedesLaw);
                        }
                    }
                }
            }
            KnowledgeNodeKind::MitreAttack => {
                // Connect subtechnique MITRE-Txxxx.yyy <-> parent MITRE-Txxxx.
                if let Some((parent, _sub)) = canonical_id.split_once('.') {
                    let p_idx = self.upsert_node(
                        parent.to_string(),
                        KnowledgeNodeKind::MitreAttack,
                        0,
                        220,
                    )?;
                    self.add_edge(src_idx, p_idx, KnowledgeEdgeKind::TagCoOccurs);
                    self.add_edge(p_idx, src_idx, KnowledgeEdgeKind::TagCoOccurs);
                }
                for cwe in cwes {
                    let cwe_idx = self.upsert_node(
                        cwe.clone(),
                        KnowledgeNodeKind::Cwe,
                        0,
                        base_priority_for_kind(&cwe, KnowledgeNodeKind::Cwe),
                    )?;
                    self.add_edge(cwe_idx, src_idx, KnowledgeEdgeKind::CweMapsToMitre);
                    self.add_edge(src_idx, cwe_idx, KnowledgeEdgeKind::CweMapsToMitre);
                }
            }
            KnowledgeNodeKind::Cwe => {
                for mitre in mitres {
                    let m_idx = self.upsert_node(
                        mitre.clone(),
                        KnowledgeNodeKind::MitreAttack,
                        0,
                        base_priority_for_kind(&mitre, KnowledgeNodeKind::MitreAttack),
                    )?;
                    self.add_edge(src_idx, m_idx, KnowledgeEdgeKind::CweMapsToMitre);
                    self.add_edge(m_idx, src_idx, KnowledgeEdgeKind::CweMapsToMitre);
                }
            }
            KnowledgeNodeKind::Package | KnowledgeNodeKind::Concept => {}
        }

        Ok(())
    }

    fn ingest_rag_doc(&mut self, doc: &RagDocument) -> Result<(), GraphRagError> {
        let mut extracted_cves = Vec::new();
        let mut extracted_cwes = Vec::new();
        let mut extracted_mitres = Vec::new();
        let mut vn_legal_refs = Vec::new();

        for ent in extract_security_entity_ids(&doc.title)
            .into_iter()
            .chain(extract_security_entity_ids(&doc.content))
        {
            if ent.starts_with("CVE-") {
                if !extracted_cves.contains(&ent) {
                    extracted_cves.push(ent);
                }
            } else if ent.starts_with("CWE-") {
                if !extracted_cwes.contains(&ent) {
                    extracted_cwes.push(ent);
                }
            } else if ent.starts_with("MITRE-T") {
                if !extracted_mitres.contains(&ent) {
                    extracted_mitres.push(ent);
                }
            } else if ent.starts_with("VN-") && !vn_legal_refs.contains(&ent) {
                vn_legal_refs.push(ent);
            }
        }

        let slim = SlimJsonlDoc {
            id: doc.id.clone(),
            category: doc.category.clone(),
            tags: doc.tags.clone(),
            cwe_ids: extracted_cwes,
            cve_ids: extracted_cves,
            mitre_ids: extracted_mitres,
            aliases: Vec::new(),
            packages: Vec::new(),
            ecosystem: None,
            kev: None,
            kev_ransomware_use: None,
            kev_date_added: None,
            severity: None,
            cvss_score: None,
            epss_score: None,
            vn_legal_refs,
        };
        self.ingest_slim_doc(slim)
    }

    /// Injects deterministic CWE <-> MITRE ATT&CK and Vietnam 2026 Law mappings
    /// plus `SupersedesLaw` edges from 2026 laws to legacy 24/2018 and ND13 records.
    fn apply_canonical_backbone(&mut self) -> Result<(), GraphRagError> {
        // 1. CWE <-> MITRE ATT&CK semantic pivots.
        for &(cwe_id, mitre_ids) in CWE_MITRE_BACKBONE {
            let cwe_idx = self.upsert_node(
                cwe_id.to_string(),
                KnowledgeNodeKind::Cwe,
                0,
                base_priority_for_kind(cwe_id, KnowledgeNodeKind::Cwe),
            )?;
            for &mitre_id in mitre_ids {
                let m_idx = self.upsert_node(
                    mitre_id.to_string(),
                    KnowledgeNodeKind::MitreAttack,
                    0,
                    base_priority_for_kind(mitre_id, KnowledgeNodeKind::MitreAttack),
                )?;
                self.add_edge(cwe_idx, m_idx, KnowledgeEdgeKind::CweMapsToMitre);
                self.add_edge(m_idx, cwe_idx, KnowledgeEdgeKind::CweMapsToMitre);
            }
        }

        // 2. Six canonical Vietnam 2026 laws <-> CWE & MITRE ATT&CK.
        let mut cwe_to_vn2026: HashMap<&'static str, Vec<u32>> = HashMap::new();
        for spec in VN_2026_BACKBONE {
            let law_idx = self.upsert_node(
                spec.law_id.to_string(),
                KnowledgeNodeKind::VnCompliance,
                NODE_FLAG_VN_2026_CANONICAL,
                245,
            )?;
            for &cwe_id in spec.cwes {
                let cwe_idx = self.upsert_node(
                    cwe_id.to_string(),
                    KnowledgeNodeKind::Cwe,
                    0,
                    base_priority_for_kind(cwe_id, KnowledgeNodeKind::Cwe),
                )?;
                self.add_edge(law_idx, cwe_idx, KnowledgeEdgeKind::VnLawCoversCwe);
                self.add_edge(cwe_idx, law_idx, KnowledgeEdgeKind::VnLawCoversCwe);
                cwe_to_vn2026.entry(cwe_id).or_default().push(law_idx);
            }
            for &mitre_id in spec.mitres {
                let m_idx = self.upsert_node(
                    mitre_id.to_string(),
                    KnowledgeNodeKind::MitreAttack,
                    0,
                    base_priority_for_kind(mitre_id, KnowledgeNodeKind::MitreAttack),
                )?;
                self.add_edge(law_idx, m_idx, KnowledgeEdgeKind::VnLawCoversMitre);
                self.add_edge(m_idx, law_idx, KnowledgeEdgeKind::VnLawCoversMitre);
            }
        }

        // 3. Direct VnLawCoversCve edges for high-severity CISA KEV vulnerabilities whose CWE
        //    is governed by Vietnam 2026 laws (adds only a few thousand edges total).
        let kev_links = std::mem::take(&mut self.kev_cwe_links);
        for (kev_idx, cwe_id) in kev_links {
            if let Some(law_indices) = cwe_to_vn2026.get(cwe_id.as_str()) {
                for &law_idx in law_indices {
                    self.add_edge(law_idx, kev_idx, KnowledgeEdgeKind::VnLawCoversCve);
                    self.add_edge(kev_idx, law_idx, KnowledgeEdgeKind::VnLawCoversCve);
                }
            }
        }

        // 4. SupersedesLaw edges from Vietnam 2026 canonical frameworks to legacy articles.
        let anm_2026_idx = self.upsert_node(
            "VN-LUAT-ANM-116-2025".to_string(),
            KnowledgeNodeKind::VnCompliance,
            NODE_FLAG_VN_2026_CANONICAL,
            245,
        )?;
        let pdpl_2026_idx = self.upsert_node(
            "VN-PDPL-91-2025".to_string(),
            KnowledgeNodeKind::VnCompliance,
            NODE_FLAG_VN_2026_CANONICAL,
            245,
        )?;
        let ai_2026_idx = self.upsert_node(
            "VN-LUAT-AI-134-2025".to_string(),
            KnowledgeNodeKind::VnCompliance,
            NODE_FLAG_VN_2026_CANONICAL,
            245,
        )?;
        let tt09_idx = self.upsert_node(
            "VN-TT09-NHNN".to_string(),
            KnowledgeNodeKind::VnCompliance,
            NODE_FLAG_VN_2026_CANONICAL,
            245,
        )?;
        let tt50_idx = self.upsert_node(
            "VN-TT50-NHNN".to_string(),
            KnowledgeNodeKind::VnCompliance,
            NODE_FLAG_VN_2026_CANONICAL,
            245,
        )?;

        let existing_len = self.node_ids.len();
        for idx in 0..existing_len {
            let idx_u32 = idx as u32;
            let id = &self.node_ids[idx];
            if id.starts_with("VN-LUAT-ANM-") && id != "VN-LUAT-ANM-116-2025" {
                self.add_edge(anm_2026_idx, idx_u32, KnowledgeEdgeKind::SupersedesLaw);
                self.add_edge(idx_u32, anm_2026_idx, KnowledgeEdgeKind::SupersedesLaw);
            } else if id.starts_with("VN-ND13-") || id.starts_with("ND13-") {
                self.add_edge(pdpl_2026_idx, idx_u32, KnowledgeEdgeKind::SupersedesLaw);
                self.add_edge(idx_u32, pdpl_2026_idx, KnowledgeEdgeKind::SupersedesLaw);
            } else if id.starts_with("VN-LUAT-CNCS-AI-") {
                self.add_edge(ai_2026_idx, idx_u32, KnowledgeEdgeKind::SupersedesLaw);
                self.add_edge(idx_u32, ai_2026_idx, KnowledgeEdgeKind::SupersedesLaw);
            } else if id.starts_with("VN-TT09-") && id != "VN-TT09-NHNN" {
                self.add_edge(tt09_idx, idx_u32, KnowledgeEdgeKind::TagCoOccurs);
                self.add_edge(idx_u32, tt09_idx, KnowledgeEdgeKind::TagCoOccurs);
            } else if id.starts_with("VN-TT50-") && id != "VN-TT50-NHNN" {
                self.add_edge(tt50_idx, idx_u32, KnowledgeEdgeKind::TagCoOccurs);
                self.add_edge(idx_u32, tt50_idx, KnowledgeEdgeKind::TagCoOccurs);
            }
        }

        Ok(())
    }

    fn finalize(mut self) -> Result<SecurityKnowledgeGraph, GraphRagError> {
        let node_count = self.node_ids.len();
        let node_priority = &self.node_priority;
        let node_ids = &self.node_ids;

        // Deduplicate parallel edges on the same (src, dst) pair keeping the highest-value
        // structural edge kind, then sort every node's outgoing adjacency slice by:
        // (src ASC, edge structural tier ASC, target priority DESC, edge_kind ASC, target_id ASC).
        self.edges.sort_unstable_by(|a, b| {
            a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| {
                let ta = KnowledgeEdgeKind::from_u8(a.2)
                    .map_or(255, KnowledgeEdgeKind::structural_tier);
                let tb = KnowledgeEdgeKind::from_u8(b.2)
                    .map_or(255, KnowledgeEdgeKind::structural_tier);
                ta.cmp(&tb).then_with(|| a.2.cmp(&b.2))
            })
        });
        self.edges.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);

        // Now re-sort each source's neighbor list into final CSR traversal priority order.
        // For CVE ties at identical priority, sort recency-first (year DESC, number DESC) so
        // newest vulnerabilities always surface ahead of decade-old legacy CVEs.
        self.edges.sort_unstable_by(|a, b| {
            a.0.cmp(&b.0).then_with(|| {
                let ta = KnowledgeEdgeKind::from_u8(a.2)
                    .map_or(255, KnowledgeEdgeKind::structural_tier);
                let tb = KnowledgeEdgeKind::from_u8(b.2)
                    .map_or(255, KnowledgeEdgeKind::structural_tier);
                ta.cmp(&tb)
                    .then_with(|| {
                        node_priority[b.1 as usize].cmp(&node_priority[a.1 as usize])
                    })
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| {
                        compare_node_ids_recency_first(
                            &node_ids[a.1 as usize],
                            &node_ids[b.1 as usize],
                        )
                    })
            })
        });

        if self.edges.len() >= u32::MAX as usize {
            return Err(GraphRagError::CapacityExceeded {
                reason: "edge count exceeds u32::MAX".to_string(),
            });
        }

        let edge_count = self.edges.len();
        let mut row_offsets = vec![0u32; node_count + 1];
        for &(src, _, _) in &self.edges {
            row_offsets[(src as usize) + 1] += 1;
        }
        for i in 0..node_count {
            row_offsets[i + 1] += row_offsets[i];
        }

        let mut col_targets = Vec::with_capacity(edge_count);
        let mut edge_kinds = Vec::with_capacity(edge_count);
        for &(_, dst, kind) in &self.edges {
            col_targets.push(dst);
            edge_kinds.push(kind);
        }

        Ok(SecurityKnowledgeGraph {
            node_ids: self.node_ids,
            node_kinds: self.node_kinds,
            node_flags: self.node_flags,
            node_priority: self.node_priority,
            row_offsets,
            col_targets,
            edge_kinds,
            id_to_idx: self.id_to_idx,
            file_sha256: None,
        })
    }
}

impl SecurityKnowledgeGraph {
    /// Streams `documents.jsonl` line-by-line (skipping large `content` fields) and merges
    /// optional `extra_docs` (e.g. `default_vn_compliance_docs()`) to construct a pre-sorted CSR graph.
    pub fn build_from_documents_jsonl(
        jsonl_path: &Path,
        extra_docs: &[RagDocument],
    ) -> Result<Self, GraphRagError> {
        reject_symlink(jsonl_path)?;
        let file = File::open(jsonl_path).map_err(|source| GraphRagError::Io {
            path: jsonl_path.display().to_string(),
            source,
        })?;
        let reader = BufReader::with_capacity(256 * 1024, file);
        let mut builder = GraphBuilder::with_capacity(4096, 16384);

        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|source| GraphRagError::Io {
                path: jsonl_path.display().to_string(),
                source,
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let slim: SlimJsonlDoc =
                serde_json::from_str(trimmed).map_err(|source| GraphRagError::JsonParse {
                    path: jsonl_path.display().to_string(),
                    line: idx + 1,
                    source,
                })?;
            builder.ingest_slim_doc(slim)?;
        }

        for doc in extra_docs {
            builder.ingest_rag_doc(doc)?;
        }

        builder.apply_canonical_backbone()?;
        builder.finalize()
    }

    /// Builds an in-RAM `SecurityKnowledgeGraph` directly from `RagDocument` records (zero disk I/O).
    pub fn build_from_rag_documents(docs: &[RagDocument]) -> Self {
        let mut builder = GraphBuilder::with_capacity(docs.len().saturating_add(64), docs.len() * 4);
        for doc in docs {
            let _ = builder.ingest_rag_doc(doc);
        }
        let _ = builder.apply_canonical_backbone();
        builder.finalize().unwrap_or_else(|_| Self {
            node_ids: Vec::new(),
            node_kinds: Vec::new(),
            node_flags: Vec::new(),
            node_priority: Vec::new(),
            row_offsets: vec![0],
            col_targets: Vec::new(),
            edge_kinds: Vec::new(),
            id_to_idx: HashMap::new(),
            file_sha256: None,
        })
    }

    /// Returns summary statistics for this graph.
    pub fn stats(&self) -> KnowledgeGraphStats {
        let mut doc_backed_nodes = 0usize;
        let mut kev_nodes = 0usize;
        let mut vn_2026_nodes = 0usize;
        for &flags in &self.node_flags {
            if (flags & NODE_FLAG_DOC_BACKED) != 0 {
                doc_backed_nodes += 1;
            }
            if (flags & NODE_FLAG_KEV) != 0 {
                kev_nodes += 1;
            }
            if (flags & NODE_FLAG_VN_2026_CANONICAL) != 0 {
                vn_2026_nodes += 1;
            }
        }
        KnowledgeGraphStats {
            node_count: self.node_ids.len(),
            edge_count: self.col_targets.len(),
            doc_backed_nodes,
            kev_nodes,
            vn_2026_nodes,
            file_sha256: self.file_sha256.clone(),
        }
    }

    /// Total number of nodes in the graph.
    pub fn node_count(&self) -> usize {
        self.node_ids.len()
    }

    /// Total number of directed CSR edges in the graph.
    pub fn edge_count(&self) -> usize {
        self.col_targets.len()
    }

    /// Returns the verified SHA-256 hex digest if this graph was loaded from `graph_edges.bin`.
    pub fn file_sha256(&self) -> Option<&str> {
        self.file_sha256.as_deref()
    }

    /// Looks up a node index using exact match first, falling back to canonical normalization.
    fn lookup_node_idx(&self, raw_id: &str) -> Option<u32> {
        let trimmed = raw_id.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(&idx) = self.id_to_idx.get(trimmed) {
            return Some(idx);
        }
        let norm = normalize_node_id(trimmed);
        self.id_to_idx.get(&norm).copied()
    }

    /// Checks whether a node exists (accepting raw or canonical IDs).
    pub fn contains_node(&self, id: &str) -> bool {
        self.lookup_node_idx(id).is_some()
    }

    /// Returns the `KnowledgeNodeKind` for a node ID, if present.
    pub fn node_kind(&self, id: &str) -> Option<KnowledgeNodeKind> {
        let idx = self.lookup_node_idx(id)? as usize;
        KnowledgeNodeKind::from_u8(self.node_kinds[idx])
    }

    /// Returns `true` if the node exists and is backed by a document in `documents.jsonl` / Tantivy.
    pub fn is_doc_backed(&self, id: &str) -> bool {
        self.lookup_node_idx(id)
            .is_some_and(|idx| (self.node_flags[idx as usize] & NODE_FLAG_DOC_BACKED) != 0)
    }

    /// Returns `true` if the node exists and carries the CISA KEV flag.
    pub fn is_kev(&self, id: &str) -> bool {
        self.lookup_node_idx(id)
            .is_some_and(|idx| (self.node_flags[idx as usize] & NODE_FLAG_KEV) != 0)
    }

    /// Atomically persists the CSR graph to `path` in `VAEGGRF1` binary format with a trailing
    /// 32-byte SHA-256 digest, `0o600` Unix permissions, and strict symlink rejection.
    /// Returns the lowercase hex SHA-256 digest of the payload.
    pub fn save_binary_csr(&self, path: &Path) -> Result<String, GraphRagError> {
        reject_symlink(path)?;

        let node_count = self.node_ids.len();
        let edge_count = self.col_targets.len();
        if node_count > u32::MAX as usize || edge_count > u32::MAX as usize {
            return Err(GraphRagError::CapacityExceeded {
                reason: "node_count or edge_count exceeds u32::MAX".to_string(),
            });
        }

        // Encode string table first so we know exact length and validate bounds.
        let mut string_table = Vec::with_capacity(node_count.saturating_mul(20));
        for id in &self.node_ids {
            let bytes = id.as_bytes();
            if bytes.len() > u16::MAX as usize {
                return Err(GraphRagError::CapacityExceeded {
                    reason: format!("node ID exceeds u16::MAX bytes: '{}'", id),
                });
            }
            string_table.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
            string_table.extend_from_slice(bytes);
        }
        if string_table.len() > u32::MAX as usize {
            return Err(GraphRagError::CapacityExceeded {
                reason: "string table exceeds u32::MAX bytes".to_string(),
            });
        }

        let payload_len = 8usize
            .checked_add(4)
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(node_count.checked_mul(3)?))
            .and_then(|v| v.checked_add((node_count + 1).checked_mul(4)?))
            .and_then(|v| v.checked_add(edge_count.checked_mul(5)?))
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(string_table.len()))
            .ok_or_else(|| GraphRagError::CapacityExceeded {
                reason: "CSR payload byte length overflow".to_string(),
            })?;

        let total_file_bytes = (payload_len as u64).saturating_add(32);
        if total_file_bytes > MAX_GRAPH_FILE_BYTES {
            return Err(GraphRagError::FileTooLarge {
                path: path.display().to_string(),
                bytes: total_file_bytes,
                max_bytes: MAX_GRAPH_FILE_BYTES,
            });
        }

        let mut payload = Vec::with_capacity(payload_len);
        payload.extend_from_slice(GRAPH_CSR_MAGIC);
        payload.extend_from_slice(&GRAPH_CSR_VERSION.to_le_bytes());
        payload.extend_from_slice(&(node_count as u32).to_le_bytes());
        payload.extend_from_slice(&(edge_count as u32).to_le_bytes());
        payload.extend_from_slice(&self.node_kinds);
        payload.extend_from_slice(&self.node_flags);
        payload.extend_from_slice(&self.node_priority);
        for &offset in &self.row_offsets {
            payload.extend_from_slice(&offset.to_le_bytes());
        }
        for &target in &self.col_targets {
            payload.extend_from_slice(&target.to_le_bytes());
        }
        payload.extend_from_slice(&self.edge_kinds);
        payload.extend_from_slice(&(string_table.len() as u32).to_le_bytes());
        payload.extend_from_slice(&string_table);

        let digest = Sha256::digest(&payload);
        let digest_hex = hex::encode(digest);

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| GraphRagError::Io {
                    path: parent.display().to_string(),
                    source,
                })?;
            }
        }

        let unique_seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("graph_edges.bin");
        let tmp_name = format!(".{file_name}.tmp.{}.{unique_seq}", std::process::id());
        let tmp_path = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
            _ => Path::new(&tmp_name).to_path_buf(),
        };

        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
        }

        let mut tmp_file = open_opts.open(&tmp_path).map_err(|source| GraphRagError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;

        let write_result = (|| -> std::io::Result<()> {
            tmp_file.write_all(&payload)?;
            tmp_file.write_all(&digest)?;
            tmp_file.flush()?;
            tmp_file.sync_all()?;
            Ok(())
        })();

        drop(tmp_file);

        if let Err(source) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(GraphRagError::Io {
                path: tmp_path.display().to_string(),
                source,
            });
        }

        if let Err(err) = reject_symlink(path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(source) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(GraphRagError::Io {
                path: path.display().to_string(),
                source,
            });
        }

        Ok(digest_hex)
    }

    /// Loads and verifies a `VAEGGRF1` binary CSR file with strict anti-symlink, `<= 128 MiB`
    /// allocation cap, trailing SHA-256 verification, and full CSR structural validation.
    pub fn load_binary_csr(path: &Path) -> Result<Self, GraphRagError> {
        let display = path.display().to_string();
        let meta = fs::symlink_metadata(path).map_err(|source| GraphRagError::Io {
            path: display.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(GraphRagError::SymlinkRejected { path: display });
        }
        if !meta.is_file() {
            return Err(GraphRagError::CorruptedFormat {
                path: display,
                reason: "target path is not a regular file".to_string(),
            });
        }

        let file_len = meta.len();
        if file_len > MAX_GRAPH_FILE_BYTES {
            return Err(GraphRagError::FileTooLarge {
                path: display,
                bytes: file_len,
                max_bytes: MAX_GRAPH_FILE_BYTES,
            });
        }
        if (file_len as usize) < MIN_GRAPH_FILE_BYTES {
            return Err(GraphRagError::CorruptedFormat {
                path: display,
                reason: format!(
                    "truncated file: expected at least {MIN_GRAPH_FILE_BYTES} bytes, got {file_len}"
                ),
            });
        }

        let file = File::open(path).map_err(|source| GraphRagError::Io {
            path: display.clone(),
            source,
        })?;
        let mut raw = Vec::with_capacity(file_len as usize);
        file.take(MAX_GRAPH_FILE_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|source| GraphRagError::Io {
                path: display.clone(),
                source,
            })?;

        if raw.len() as u64 > MAX_GRAPH_FILE_BYTES {
            return Err(GraphRagError::FileTooLarge {
                path: display,
                bytes: raw.len() as u64,
                max_bytes: MAX_GRAPH_FILE_BYTES,
            });
        }
        if raw.len() < MIN_GRAPH_FILE_BYTES {
            return Err(GraphRagError::CorruptedFormat {
                path: display,
                reason: format!("truncated file: read {} bytes", raw.len()),
            });
        }

        if &raw[0..8] != GRAPH_CSR_MAGIC {
            return Err(GraphRagError::InvalidMagic { path: display });
        }

        let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if version != GRAPH_CSR_VERSION {
            return Err(GraphRagError::UnsupportedVersion {
                path: display,
                version,
            });
        }

        // Verify trailing 32-byte SHA-256 BEFORE allocating CSR arrays.
        let payload_end = raw.len() - 32;
        let payload = &raw[..payload_end];
        let trailing_hash = &raw[payload_end..];
        let computed = Sha256::digest(payload);
        if computed.as_slice() != trailing_hash {
            return Err(GraphRagError::ChecksumMismatch {
                path: display,
                expected: hex::encode(trailing_hash),
                actual: hex::encode(computed),
            });
        }
        let file_sha256 = hex::encode(computed);

        let node_count = u32::from_le_bytes(payload[12..16].try_into().unwrap()) as usize;
        let edge_count = u32::from_le_bytes(payload[16..20].try_into().unwrap()) as usize;

        let mut cursor = 20usize;
        let take_slice = |len: usize, cur: &mut usize| -> Result<&[u8], GraphRagError> {
            let end = cur.checked_add(len).ok_or_else(|| GraphRagError::CorruptedFormat {
                path: display.clone(),
                reason: "cursor overflow while decoding CSR sections".to_string(),
            })?;
            if end > payload.len() {
                return Err(GraphRagError::CorruptedFormat {
                    path: display.clone(),
                    reason: format!("section exceeds payload bounds ({end} > {})", payload.len()),
                });
            }
            let slice = &payload[*cur..end];
            *cur = end;
            Ok(slice)
        };

        let node_kinds = take_slice(node_count, &mut cursor)?.to_vec();
        for (i, &k) in node_kinds.iter().enumerate() {
            if KnowledgeNodeKind::from_u8(k).is_none() {
                return Err(GraphRagError::CorruptedFormat {
                    path: display,
                    reason: format!("invalid node kind {k} at index {i}"),
                });
            }
        }

        let node_flags = take_slice(node_count, &mut cursor)?.to_vec();
        let node_priority = take_slice(node_count, &mut cursor)?.to_vec();

        let offsets_bytes = (node_count + 1)
            .checked_mul(4)
            .ok_or_else(|| GraphRagError::CorruptedFormat {
                path: display.clone(),
                reason: "row_offsets byte length overflow".to_string(),
            })?;
        let offsets_raw = take_slice(offsets_bytes, &mut cursor)?;
        let mut row_offsets = Vec::with_capacity(node_count + 1);
        for chunk in offsets_raw.as_chunks::<4>().0 {
            row_offsets.push(u32::from_le_bytes(*chunk));
        }
        if row_offsets[0] != 0 || row_offsets[node_count] as usize != edge_count {
            return Err(GraphRagError::CorruptedFormat {
                path: display,
                reason: "invalid CSR row_offsets boundary".to_string(),
            });
        }
        for pair in row_offsets.windows(2) {
            if pair[0] > pair[1] {
                return Err(GraphRagError::CorruptedFormat {
                    path: display,
                    reason: "non-monotonic CSR row_offsets".to_string(),
                });
            }
        }

        let targets_bytes = edge_count
            .checked_mul(4)
            .ok_or_else(|| GraphRagError::CorruptedFormat {
                path: display.clone(),
                reason: "col_targets byte length overflow".to_string(),
            })?;
        let targets_raw = take_slice(targets_bytes, &mut cursor)?;
        let mut col_targets = Vec::with_capacity(edge_count);
        for chunk in targets_raw.as_chunks::<4>().0 {
            let target = u32::from_le_bytes(*chunk);
            if target as usize >= node_count {
                return Err(GraphRagError::CorruptedFormat {
                    path: display,
                    reason: format!("CSR target index {target} out of bounds (node_count={node_count})"),
                });
            }
            col_targets.push(target);
        }

        let edge_kinds = take_slice(edge_count, &mut cursor)?.to_vec();
        for (i, &ek) in edge_kinds.iter().enumerate() {
            if KnowledgeEdgeKind::from_u8(ek).is_none() {
                return Err(GraphRagError::CorruptedFormat {
                    path: display,
                    reason: format!("invalid edge kind {ek} at index {i}"),
                });
            }
        }

        let str_len_bytes = take_slice(4, &mut cursor)?;
        let string_table_len = u32::from_le_bytes(str_len_bytes.try_into().unwrap()) as usize;
        let string_table = take_slice(string_table_len, &mut cursor)?;
        if cursor != payload.len() {
            return Err(GraphRagError::CorruptedFormat {
                path: display,
                reason: format!(
                    "unexpected trailing bytes in payload ({} remaining)",
                    payload.len() - cursor
                ),
            });
        }

        let mut node_ids = Vec::with_capacity(node_count);
        let mut id_to_idx = HashMap::with_capacity(node_count);
        let mut str_cur = 0usize;
        for idx in 0..node_count {
            if str_cur + 2 > string_table.len() {
                return Err(GraphRagError::CorruptedFormat {
                    path: display,
                    reason: format!("truncated string length prefix at node {idx}"),
                });
            }
            let slen = u16::from_le_bytes(string_table[str_cur..str_cur + 2].try_into().unwrap())
                as usize;
            str_cur += 2;
            if str_cur + slen > string_table.len() {
                return Err(GraphRagError::CorruptedFormat {
                    path: display,
                    reason: format!("truncated UTF-8 string body at node {idx}"),
                });
            }
            let s = std::str::from_utf8(&string_table[str_cur..str_cur + slen]).map_err(|_| {
                GraphRagError::CorruptedFormat {
                    path: display.clone(),
                    reason: format!("invalid UTF-8 node ID at node {idx}"),
                }
            })?;
            str_cur += slen;
            let owned = s.to_string();
            if id_to_idx.insert(owned.clone(), idx as u32).is_some() {
                return Err(GraphRagError::CorruptedFormat {
                    path: display,
                    reason: format!("duplicate node ID '{owned}'"),
                });
            }
            node_ids.push(owned);
        }
        if str_cur != string_table.len() {
            return Err(GraphRagError::CorruptedFormat {
                path: display,
                reason: "string table has unconsumed trailing bytes".to_string(),
            });
        }

        Ok(Self {
            node_ids,
            node_kinds,
            node_flags,
            node_priority,
            row_offsets,
            col_targets,
            edge_kinds,
            id_to_idx,
            file_sha256: Some(file_sha256),
        })
    }

    /// Expands `seed_ids` across `max_hops` (`1..=2`) using pre-sorted CSR adjacency slices
    /// capped at `MAX_NEIGHBORS_PER_HOP = 24` neighbors per node, returning a diverse,
    /// defense-prioritized list of `GraphExpandedNode` items.
    pub fn expand_seeds(
        &self,
        seed_ids: &[String],
        max_hops: u8,
        max_expanded: usize,
    ) -> Vec<GraphExpandedNode> {
        if max_expanded == 0 || seed_ids.is_empty() || self.node_ids.is_empty() {
            return Vec::new();
        }
        let max_hops = max_hops.clamp(1, 2);

        let mut seed_set: HashSet<u32> = HashSet::new();
        let mut queue: VecDeque<(u32, u8, String)> = VecDeque::new();

        for raw in seed_ids {
            if let Some(idx) = self.lookup_node_idx(raw) {
                if seed_set.insert(idx) {
                    queue.push_back((idx, 0, self.node_ids[idx as usize].clone()));
                }
            }
        }
        if queue.is_empty() {
            return Vec::new();
        }

        // Track best candidate per discovered non-seed node index.
        let mut best_by_node: HashMap<u32, GraphExpandedNode> = HashMap::new();
        // Track best hop reached for BFS queue expansion so we don't re-expand worse hops.
        let mut visited_hop: HashMap<u32, u8> = HashMap::new();
        for &s in &seed_set {
            visited_hop.insert(s, 0);
        }

        while let Some((curr_idx, curr_hop, curr_path)) = queue.pop_front() {
            if curr_hop >= max_hops {
                continue;
            }
            let next_hop = curr_hop + 1;
            let start = self.row_offsets[curr_idx as usize] as usize;
            let end = self.row_offsets[(curr_idx as usize) + 1] as usize;
            let slice_end = end.min(start.saturating_add(MAX_NEIGHBORS_PER_HOP));

            for edge_pos in start..slice_end {
                let target_idx = self.col_targets[edge_pos];
                if seed_set.contains(&target_idx) {
                    continue;
                }

                let edge_kind = KnowledgeEdgeKind::from_u8(self.edge_kinds[edge_pos])
                    .unwrap_or(KnowledgeEdgeKind::TagCoOccurs);
                let target_kind = KnowledgeNodeKind::from_u8(self.node_kinds[target_idx as usize])
                    .unwrap_or(KnowledgeNodeKind::Concept);
                let target_flags = self.node_flags[target_idx as usize];
                let target_priority = self.node_priority[target_idx as usize];
                let target_id = &self.node_ids[target_idx as usize];

                let score = compute_expansion_score(
                    target_id,
                    target_priority,
                    target_flags,
                    target_kind,
                    edge_kind,
                    next_hop,
                );
                let next_path = format!("{curr_path} -> {target_id}");

                let candidate = GraphExpandedNode {
                    doc_id: target_id.clone(),
                    kind: target_kind,
                    hop: next_hop,
                    score,
                    relation: edge_kind.as_str().to_string(),
                    hop_path: next_path.clone(),
                    is_kev: (target_flags & NODE_FLAG_KEV) != 0,
                    is_doc_backed: (target_flags & NODE_FLAG_DOC_BACKED) != 0,
                };

                let should_replace = match best_by_node.get(&target_idx) {
                    None => true,
                    Some(prev) => {
                        candidate.score > prev.score
                            || ((candidate.score - prev.score).abs() < f32::EPSILON
                                && (candidate.hop < prev.hop
                                    || (candidate.hop == prev.hop
                                        && candidate.hop_path < prev.hop_path)))
                    }
                };
                if should_replace {
                    best_by_node.insert(target_idx, candidate);
                }

                if next_hop < max_hops {
                    let prev_hop = visited_hop.get(&target_idx).copied().unwrap_or(u8::MAX);
                    if next_hop < prev_hop {
                        visited_hop.insert(target_idx, next_hop);
                        queue.push_back((target_idx, next_hop, next_path));
                    }
                }
            }
        }

        let mut candidates: Vec<GraphExpandedNode> = best_by_node.into_values().collect();
        candidates.sort_by(compare_expanded_nodes);

        select_diverse_top_k(candidates, max_expanded)
    }

    /// Returns the newest doc-backed `CVE-YYYY-NNNN` IDs in this CSR graph in O(N) RAM scan
    /// (`<2 ms` on 178K+ nodes), prioritizing CISA KEVs (when `kev_preferred`), highest CVE year,
    /// node priority (which incorporates `kev_date_added` + CVSS + EPSS), and CVE sequence number.
    pub fn top_recent_cves(
        &self,
        limit: usize,
        kev_preferred: bool,
        filter_year: Option<u16>,
    ) -> Vec<String> {
        if limit == 0 || self.node_ids.is_empty() {
            return Vec::new();
        }

        let mut ranked: Vec<(bool, u16, u8, u32, usize)> = Vec::new();
        for (idx, id) in self.node_ids.iter().enumerate() {
            let flags = self.node_flags[idx];
            if (flags & NODE_FLAG_DOC_BACKED) == 0 {
                continue;
            }
            let kind = KnowledgeNodeKind::from_u8(self.node_kinds[idx]);
            if !matches!(
                kind,
                Some(KnowledgeNodeKind::Cve | KnowledgeNodeKind::CveKev)
            ) {
                continue;
            }
            let Some((year, num)) = parse_cve_year_and_num(id) else {
                continue;
            };
            if let Some(target_year) = filter_year {
                if year != target_year {
                    continue;
                }
            }
            let is_kev = (flags & NODE_FLAG_KEV) != 0;
            let prio = self.node_priority[idx];
            ranked.push((is_kev, year, prio, num, idx));
        }

        ranked.sort_unstable_by(|a, b| {
            let ord = if kev_preferred {
                b.0.cmp(&a.0)
                    .then_with(|| b.1.cmp(&a.1))
                    .then_with(|| b.2.cmp(&a.2))
                    .then_with(|| b.3.cmp(&a.3))
            } else {
                b.1.cmp(&a.1)
                    .then_with(|| b.0.cmp(&a.0))
                    .then_with(|| b.2.cmp(&a.2))
                    .then_with(|| b.3.cmp(&a.3))
            };
            ord.then_with(|| self.node_ids[a.4].cmp(&self.node_ids[b.4]))
        });

        ranked
            .into_iter()
            .take(limit)
            .map(|(_, _, _, _, idx)| self.node_ids[idx].clone())
            .collect()
    }

    /// Correlates a defense-side `ExposureGraphReport` with this `SecurityKnowledgeGraph` by
    /// extracting all `CVE-*`, `CWE-*`, `MITRE-T*`, `GHSA-*`, and VN compliance references
    /// from `nodes`, `edges`, and `attack_paths`, then running 2-hop expansion.
    pub fn correlate_exposure_graph(
        &self,
        report: &ExposureGraphReport,
        max_expanded: usize,
    ) -> Vec<GraphExpandedNode> {
        let mut seeds: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();

        for node in &report.nodes {
            push_extracted_seeds(&node.id, &mut seen, &mut seeds);
            push_extracted_seeds(&node.label, &mut seen, &mut seeds);
            if let Some(pkg_seed) = extract_package_seed_from_node_id(&node.id) {
                if seen.insert(pkg_seed.clone()) {
                    seeds.push(pkg_seed);
                }
            }
            for anchor in &node.source_anchors {
                push_extracted_seeds(anchor, &mut seen, &mut seeds);
            }
            for (k, v) in &node.metadata {
                push_extracted_seeds(k, &mut seen, &mut seeds);
                push_extracted_seeds(v, &mut seen, &mut seeds);
            }
        }

        for edge in &report.edges {
            push_extracted_seeds(&edge.evidence_rule_id, &mut seen, &mut seeds);
            push_extracted_seeds(&edge.rationale, &mut seen, &mut seeds);
            if let Some(mitre) = &edge.mitre_attack {
                push_extracted_seeds(mitre, &mut seen, &mut seeds);
            }
            push_extracted_seeds(&edge.remediation_hint, &mut seen, &mut seeds);
        }

        for path in &report.attack_paths {
            for node_id in &path.node_ids {
                push_extracted_seeds(node_id, &mut seen, &mut seeds);
            }
            for rule_id in &path.edge_rules {
                push_extracted_seeds(rule_id, &mut seen, &mut seeds);
            }
            for mitre in &path.mitre_chain {
                push_extracted_seeds(mitre, &mut seen, &mut seeds);
            }
            push_extracted_seeds(&path.summary, &mut seen, &mut seeds);
        }

        self.expand_seeds(&seeds, 2, max_expanded)
    }
}

fn push_extracted_seeds(text: &str, seen: &mut HashSet<String>, seeds: &mut Vec<String>) {
    for ent in extract_security_entity_ids(text) {
        if seen.insert(ent.clone()) {
            seeds.push(ent);
        }
    }
}

/// Extracts canonical security entity identifiers directly from free-form text (including
/// Vietnamese and English queries) to seed GraphRAG prior to BM25/vector retrieval.
///
/// Recognizes:
/// - `CVE-YYYY-NNNN...`
/// - `CWE-NNN`
/// - `Txxxx` / `Txxxx.xxx` / `MITRE-Txxxx[.xxx]` -> normalized `MITRE-Txxxx[.xxx]`
/// - `GHSA-xxxx-xxxx-xxxx` / `OSV-GHSA-xxxx-xxxx-xxxx` -> normalized `OSV-GHSA-<lowercase>`
/// - `OSV-(PYSEC|GO|RUSTSEC|MAL|OSV)-...`
/// - Explicit `VN-...` document IDs
/// - Vietnam legal citations: `116/2025`, `91/2025`, `71/2025`, `134/2025`, `TT09`, `TT50`, `24/2018`, `13/2023`
pub fn extract_security_entity_ids(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |id: String| {
        if seen.insert(id.clone()) {
            out.push(id);
        }
    };

    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        // Only start identifier scans at non-alphanumeric boundaries.
        let at_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if !at_boundary {
            i += 1;
            continue;
        }

        // 1. CVE-YYYY-NNNN... (4-7 trailing digits)
        if starts_with_ignore_ascii_case(&bytes[i..], b"CVE-") {
            if let Some((token, end)) = scan_cve(&bytes[i..]) {
                push(token);
                i += end;
                continue;
            }
        }

        // 2. CWE-N{1,5}
        if starts_with_ignore_ascii_case(&bytes[i..], b"CWE-") {
            if let Some((token, end)) = scan_cwe(&bytes[i..]) {
                push(token);
                i += end;
                continue;
            }
        }

        // 3. MITRE-Txxxx[.xxx]
        if starts_with_ignore_ascii_case(&bytes[i..], b"MITRE-T") {
            if let Some((token, end)) = scan_mitre(&bytes[i + 6..]) {
                push(token);
                i += 6 + end;
                continue;
            }
        }

        // 4. Standalone Txxxx[.xxx]
        if (bytes[i] == b'T' || bytes[i] == b't') && i + 5 <= len {
            if let Some((token, end)) = scan_mitre(&bytes[i..]) {
                push(token);
                i += end;
                continue;
            }
        }

        // 5. OSV-GHSA-xxxx-xxxx-xxxx or OSV-(PYSEC|GO|RUSTSEC|MAL|OSV)-...
        if starts_with_ignore_ascii_case(&bytes[i..], b"OSV-") {
            if let Some((token, end)) = scan_osv(&bytes[i..]) {
                push(token);
                i += end;
                continue;
            }
        }

        // 6. Bare GHSA-xxxx-xxxx-xxxx -> OSV-GHSA-xxxx-xxxx-xxxx
        if starts_with_ignore_ascii_case(&bytes[i..], b"GHSA-") {
            if let Some((token, end)) = scan_ghsa(&bytes[i..]) {
                push(format!("OSV-{token}"));
                i += end;
                continue;
            }
        }

        // 7. Explicit VN-... document IDs
        if starts_with_ignore_ascii_case(&bytes[i..], b"VN-") {
            if let Some((token, end)) = scan_vn_doc_id(&bytes[i..]) {
                push(token);
                i += end;
                continue;
            }
        }

        i += 1;
    }

    // 8. Vietnamese legal shorthand references (case-insensitive substring / token detection).
    let lower = text.to_ascii_lowercase();
    if lower.contains("116/2025") || lower.contains("luat-anm-116") {
        push("VN-LUAT-ANM-116-2025".to_string());
    }
    if lower.contains("24/2018") {
        push("VN-LUAT-ANM-D08".to_string());
        push("VN-LUAT-ANM-116-2025".to_string());
    }
    if lower.contains("91/2025") || lower.contains("pdpl-91-2025") {
        push("VN-PDPL-91-2025".to_string());
    }
    if lower.contains("13/2023")
        || has_token_ascii(&lower, "nd13")
        || lower.contains("nđ 13")
        || lower.contains("nđ13")
        || lower.contains("nghị định 13")
    {
        push("VN-PDPL-91-2025".to_string());
        push("VN-ND13-D23".to_string());
    }
    if lower.contains("71/2025") || lower.contains("dtil-71-2025") {
        push("VN-DTIL-71-2025".to_string());
    }
    if lower.contains("134/2025") || lower.contains("luat-ai-134") {
        push("VN-LUAT-AI-134-2025".to_string());
    }
    if has_token_ascii(&lower, "tt09")
        || lower.contains("tt 09")
        || lower.contains("09/2020")
        || lower.contains("tt09-nhnn")
    {
        push("VN-TT09-NHNN".to_string());
    }
    if has_token_ascii(&lower, "tt50")
        || lower.contains("tt 50")
        || lower.contains("50/2024")
        || lower.contains("tt50-nhnn")
    {
        push("VN-TT50-NHNN".to_string());
    }

    out
}

fn reject_symlink(path: &Path) -> Result<(), GraphRagError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(GraphRagError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
    }
    Ok(())
}

fn is_canonical_vn_2026_law(id: &str) -> bool {
    CANONICAL_VN_2026_LAW_IDS.contains(&id)
}

fn should_upgrade_kind(existing: KnowledgeNodeKind, incoming: KnowledgeNodeKind) -> bool {
    matches!(
        (existing, incoming),
        (KnowledgeNodeKind::Concept, _) | (KnowledgeNodeKind::Cve, KnowledgeNodeKind::CveKev)
    )
}

fn classify_doc_kind(canonical_id: &str, category: &str, is_kev: bool) -> KnowledgeNodeKind {
    let cat = category.trim().to_ascii_lowercase();
    if is_kev || cat == "cve_kev" {
        return KnowledgeNodeKind::CveKev;
    }
    match cat.as_str() {
        "cve" => KnowledgeNodeKind::Cve,
        "cwe" => KnowledgeNodeKind::Cwe,
        "mitre" | "mitre_attack" => KnowledgeNodeKind::MitreAttack,
        "osv" | "osv_advisory" => KnowledgeNodeKind::OsvAdvisory,
        "vn_compliance" => KnowledgeNodeKind::VnCompliance,
        "package" => KnowledgeNodeKind::Package,
        _ => {
            if canonical_id.starts_with("CVE-") {
                KnowledgeNodeKind::Cve
            } else if canonical_id.starts_with("CWE-") {
                KnowledgeNodeKind::Cwe
            } else if canonical_id.starts_with("MITRE-T") {
                KnowledgeNodeKind::MitreAttack
            } else if canonical_id.starts_with("OSV-") {
                KnowledgeNodeKind::OsvAdvisory
            } else if canonical_id.starts_with("VN-") {
                KnowledgeNodeKind::VnCompliance
            } else if canonical_id.starts_with("pkg:") {
                KnowledgeNodeKind::Package
            } else {
                KnowledgeNodeKind::Concept
            }
        }
    }
}

fn base_priority_for_kind(canonical_id: &str, kind: KnowledgeNodeKind) -> u8 {
    match kind {
        KnowledgeNodeKind::CveKev => 240,
        KnowledgeNodeKind::VnCompliance => {
            if is_canonical_vn_2026_law(canonical_id) {
                245
            } else {
                205
            }
        }
        KnowledgeNodeKind::MitreAttack => {
            if canonical_id.contains('.') {
                210
            } else {
                220
            }
        }
        KnowledgeNodeKind::Cwe => 200,
        KnowledgeNodeKind::OsvAdvisory => 130,
        KnowledgeNodeKind::Package => 105,
        KnowledgeNodeKind::Concept => 90,
        KnowledgeNodeKind::Cve => 80,
    }
}

/// Parses `(year, number)` from a canonical `CVE-YYYY-NNNN...` identifier.
pub fn parse_cve_year_and_num(id: &str) -> Option<(u16, u32)> {
    let trimmed = id.trim();
    if trimmed.len() < 13 || !starts_with_ignore_ascii_case(trimmed.as_bytes(), b"CVE-") {
        return None;
    }
    let rest = &trimmed[4..];
    let (year_str, num_str) = rest.split_once('-')?;
    if year_str.len() != 4 || num_str.len() < 4 || num_str.len() > 7 {
        return None;
    }
    let year: u16 = year_str.parse().ok()?;
    let num: u32 = num_str.parse().ok()?;
    Some((year, num))
}

fn parse_iso_year_month(raw: Option<&str>) -> Option<(u16, u8)> {
    let s = raw?.trim();
    if s.len() < 7 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.get(4) != Some(&b'-') {
        return None;
    }
    let year: u16 = s[0..4].parse().ok()?;
    let month: u8 = s[5..7].parse().ok()?;
    if (1..=12).contains(&month) {
        Some((year, month))
    } else {
        Some((year, 1))
    }
}

fn compare_node_ids_recency_first(a: &str, b: &str) -> std::cmp::Ordering {
    if let (Some((ya, na)), Some((yb, nb))) =
        (parse_cve_year_and_num(a), parse_cve_year_and_num(b))
    {
        return yb.cmp(&ya).then_with(|| nb.cmp(&na)).then_with(|| a.cmp(b));
    }
    a.cmp(b)
}

#[allow(clippy::too_many_arguments)]
fn compute_node_priority(
    canonical_id: &str,
    kind: KnowledgeNodeKind,
    is_kev: bool,
    is_ransomware: bool,
    kev_date_added: Option<&str>,
    cvss_score: Option<f64>,
    epss_score: Option<f64>,
    severity: Option<&str>,
) -> u8 {
    let cve_year = parse_cve_year_and_num(canonical_id).map(|(y, _)| y);

    if is_kev {
        // Encode recency (kev_date_added or CVE year) + CVSS + EPSS + ransomware so fresh
        // 2026 CISA KEVs consistently outrank decade-old 2008–2017 KEVs during GraphRAG traversal.
        let (eff_year, eff_month) = parse_iso_year_month(kev_date_added)
            .unwrap_or_else(|| (cve_year.unwrap_or(2015), 1));
        let year_delta = (eff_year as i32 - 2015).clamp(0, 15) as f64;
        let month_frac = ((eff_month.clamp(1, 12) - 1) as f64) / 11.0;

        let mut p = 216.0_f64 + (year_delta * 1.45) + (month_frac * 3.5);
        if let Some(cvss) = cvss_score {
            p += (cvss.clamp(0.0, 10.0) / 10.0) * 8.0;
        }
        if let Some(epss) = epss_score {
            p += epss.clamp(0.0, 1.0) * 3.5;
        }
        if is_ransomware {
            p += 3.5;
        }
        return p.round().clamp(216.0, 255.0) as u8;
    }

    match kind {
        KnowledgeNodeKind::VnCompliance => {
            if is_canonical_vn_2026_law(canonical_id) {
                245
            } else {
                205
            }
        }
        KnowledgeNodeKind::MitreAttack => base_priority_for_kind(canonical_id, kind),
        KnowledgeNodeKind::Cwe => 200,
        KnowledgeNodeKind::OsvAdvisory => {
            let sev_bonus = match severity
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase()
                .as_str()
            {
                "CRITICAL" => 45,
                "HIGH" => 30,
                "MODERATE" | "MEDIUM" => 15,
                _ => 0,
            };
            120u8.saturating_add(sev_bonus)
        }
        KnowledgeNodeKind::Cve => {
            let mut p = 40.0_f64;
            if let Some(cvss) = cvss_score {
                p += (cvss.clamp(0.0, 10.0) / 10.0) * 90.0;
            } else {
                p += match severity
                    .unwrap_or("")
                    .trim()
                    .to_ascii_uppercase()
                    .as_str()
                {
                    "CRITICAL" => 80.0,
                    "HIGH" => 60.0,
                    "MODERATE" | "MEDIUM" => 38.0,
                    "LOW" => 15.0,
                    _ => 22.0,
                };
            }
            if let Some(epss) = epss_score {
                p += epss.clamp(0.0, 1.0) * 45.0;
            }
            if let Some(y) = cve_year {
                let year_bonus = ((y as i32 - 2018).clamp(0, 12) as f64) * 1.5;
                p += year_bonus;
            }
            p.round().clamp(40.0, 195.0) as u8
        }
        _ => base_priority_for_kind(canonical_id, kind),
    }
}

fn compute_expansion_score(
    target_id: &str,
    priority: u8,
    flags: u8,
    kind: KnowledgeNodeKind,
    edge_kind: KnowledgeEdgeKind,
    hop: u8,
) -> f32 {
    let mut score = (priority as f32) / 255.0;
    if (flags & NODE_FLAG_KEV) != 0 {
        score += 0.35;
    }
    if (flags & NODE_FLAG_RANSOMWARE) != 0 {
        // Keep ransomware meaningful within the same era without letting 2008–2012 legacy KEVs
        // eclipse brand-new 2026 CISA KEVs.
        score += 0.03;
    }
    if let Some((year, _)) = parse_cve_year_and_num(target_id) {
        let recency_bonus = ((year as i32 - 2015).clamp(0, 15) as f32) * 0.012;
        score += recency_bonus;
    }
    if (flags & NODE_FLAG_VN_2026_CANONICAL) != 0 {
        score += 0.30;
    }
    if (flags & NODE_FLAG_DOC_BACKED) != 0 {
        score += 0.10;
    }
    match kind {
        KnowledgeNodeKind::MitreAttack => score += 0.18,
        KnowledgeNodeKind::Cwe => score += 0.12,
        KnowledgeNodeKind::VnCompliance => score += 0.08,
        _ => {}
    }
    if edge_kind == KnowledgeEdgeKind::SupersedesLaw {
        score += 0.25;
    }
    let hop_factor = if hop <= 1 { 1.0_f32 } else { 0.68_f32 };
    score * hop_factor
}

fn compare_expanded_nodes(a: &GraphExpandedNode, b: &GraphExpandedNode) -> std::cmp::Ordering {
    b.score
        .total_cmp(&a.score)
        .then_with(|| a.hop.cmp(&b.hop))
        .then_with(|| compare_node_ids_recency_first(&a.doc_id, &b.doc_id))
}

/// Ensures no single node kind (e.g. `Cve`) monopolizes the entire expansion budget when
/// complementary `Cwe`, `MitreAttack`, `OsvAdvisory`, or `VnCompliance` hits exist.
fn select_diverse_top_k(
    sorted_candidates: Vec<GraphExpandedNode>,
    max_expanded: usize,
) -> Vec<GraphExpandedNode> {
    if sorted_candidates.len() <= max_expanded || max_expanded <= 3 {
        return sorted_candidates.into_iter().take(max_expanded).collect();
    }

    let per_kind_cap = ((max_expanded * 45) / 100).max(2);
    let mut counts: HashMap<KnowledgeNodeKind, usize> = HashMap::new();
    let mut selected: Vec<GraphExpandedNode> = Vec::with_capacity(max_expanded);
    let mut overflow: Vec<GraphExpandedNode> = Vec::new();

    for cand in sorted_candidates {
        if selected.len() >= max_expanded {
            break;
        }
        let count = counts.entry(cand.kind).or_insert(0);
        if *count < per_kind_cap {
            *count += 1;
            selected.push(cand);
        } else {
            overflow.push(cand);
        }
    }

    for cand in overflow {
        if selected.len() >= max_expanded {
            break;
        }
        selected.push(cand);
    }

    selected.sort_by(compare_expanded_nodes);
    selected
}

fn normalize_node_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(cve) = normalize_cve_id(trimmed) {
        return cve;
    }
    if let Some(cwe) = normalize_cwe_id(trimmed) {
        return cwe;
    }
    if let Some(mitre) = normalize_mitre_id(trimmed) {
        return mitre;
    }
    if trimmed.len() >= 19 && starts_with_ignore_ascii_case(trimmed.as_bytes(), b"GHSA-") {
        if let Some((ghsa, end)) = scan_ghsa(trimmed.as_bytes()) {
            if end == trimmed.len() {
                return format!("OSV-{ghsa}");
            }
        }
    }
    if trimmed.len() >= 23 && starts_with_ignore_ascii_case(trimmed.as_bytes(), b"OSV-GHSA-") {
        if let Some((ghsa, end)) = scan_ghsa(&trimmed.as_bytes()[4..]) {
            if end + 4 == trimmed.len() {
                return format!("OSV-{ghsa}");
            }
        }
    }
    if let Some(canon_law) = map_vn_legal_ref_to_canonical(trimmed) {
        return canon_law.to_string();
    }
    if starts_with_ignore_ascii_case(trimmed.as_bytes(), b"pkg:") {
        return format!("pkg:{}", trimmed[4..].to_ascii_lowercase());
    }
    trimmed.to_string()
}

fn normalize_cve_id(raw: &str) -> Option<String> {
    let t = raw.trim();
    if !starts_with_ignore_ascii_case(t.as_bytes(), b"CVE-") {
        return None;
    }
    let (token, end) = scan_cve(t.as_bytes())?;
    (end == t.len()).then_some(token)
}

fn normalize_cwe_id(raw: &str) -> Option<String> {
    let t = raw.trim();
    if !starts_with_ignore_ascii_case(t.as_bytes(), b"CWE-") {
        return None;
    }
    let (token, end) = scan_cwe(t.as_bytes())?;
    (end == t.len()).then_some(token)
}

fn normalize_mitre_id(raw: &str) -> Option<String> {
    let t = raw.trim();
    let slice = if starts_with_ignore_ascii_case(t.as_bytes(), b"MITRE-") {
        &t.as_bytes()[6..]
    } else {
        t.as_bytes()
    };
    let (token, end) = scan_mitre(slice)?;
    (end == slice.len()).then_some(token)
}

fn map_vn_legal_ref_to_canonical(raw: &str) -> Option<&'static str> {
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "116/2025" | "116/2025/QH15" | "LUAT-ANM-116-2025" | "VN-LUAT-ANM-116-2025" => {
            Some("VN-LUAT-ANM-116-2025")
        }
        "91/2025" | "91/2025/QH15" | "PDPL-91-2025" | "VN-PDPL-91-2025" => {
            Some("VN-PDPL-91-2025")
        }
        "71/2025" | "71/2025/QH15" | "DTIL-71-2025" | "VN-DTIL-71-2025" => {
            Some("VN-DTIL-71-2025")
        }
        "134/2025" | "134/2025/QH15" | "LUAT-AI-134-2025" | "LUAT-AI-2026"
        | "VN-LUAT-AI-134-2025" => Some("VN-LUAT-AI-134-2025"),
        "TT09" | "TT09-NHNN" | "09/2020/TT-NHNN" | "VN-TT09-NHNN" => Some("VN-TT09-NHNN"),
        "TT50" | "TT50-NHNN" | "TT50-2024-NHNN" | "50/2024/TT-NHNN" | "VN-TT50-NHNN" => {
            Some("VN-TT50-NHNN")
        }
        _ if upper.starts_with("LUAT-ANM-D") => Some("VN-LUAT-ANM-116-2025"),
        _ if upper.starts_with("ND13-") => Some("VN-PDPL-91-2025"),
        _ => None,
    }
}

fn extract_package_seed_from_node_id(node_id: &str) -> Option<String> {
    let trimmed = node_id.trim();
    if !starts_with_ignore_ascii_case(trimmed.as_bytes(), b"pkg:") {
        return None;
    }
    let body = &trimmed[4..];
    // Strip trailing `@version` if present (e.g. `pkg:npm/lodash@4.17.20` -> `pkg:npm/lodash`).
    let without_ver = match body.rfind('@') {
        Some(pos) if pos > 0 => &body[..pos],
        _ => body,
    };
    if without_ver.contains('/') {
        Some(format!("pkg:{}", without_ver.to_ascii_lowercase()))
    } else {
        None
    }
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn is_end_boundary(bytes: &[u8], pos: usize) -> bool {
    pos >= bytes.len() || !bytes[pos].is_ascii_alphanumeric()
}

fn scan_cve(bytes: &[u8]) -> Option<(String, usize)> {
    // Pattern: CVE-\d{4}-\d{4,7}
    if bytes.len() < 13 || !starts_with_ignore_ascii_case(bytes, b"CVE-") {
        return None;
    }
    if !bytes[4..8].iter().all(u8::is_ascii_digit) || bytes[8] != b'-' {
        return None;
    }
    let mut pos = 9usize;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() && pos - 9 < 7 {
        pos += 1;
    }
    let seq_len = pos - 9;
    if !(4..=7).contains(&seq_len) || !is_end_boundary(bytes, pos) {
        return None;
    }
    let s = std::str::from_utf8(&bytes[..pos]).ok()?;
    Some((s.to_ascii_uppercase(), pos))
}

fn scan_cwe(bytes: &[u8]) -> Option<(String, usize)> {
    // Pattern: CWE-\d{1,5}
    if bytes.len() < 5 || !starts_with_ignore_ascii_case(bytes, b"CWE-") {
        return None;
    }
    let mut pos = 4usize;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() && pos - 4 < 5 {
        pos += 1;
    }
    let digits = pos - 4;
    if !(1..=5).contains(&digits) || !is_end_boundary(bytes, pos) {
        return None;
    }
    let s = std::str::from_utf8(&bytes[..pos]).ok()?;
    Some((s.to_ascii_uppercase(), pos))
}

fn scan_mitre(bytes: &[u8]) -> Option<(String, usize)> {
    // Pattern: T\d{4}(?:\.\d{3})?
    if bytes.len() < 5 || !(bytes[0] == b'T' || bytes[0] == b't') {
        return None;
    }
    if !bytes[1..5].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut pos = 5usize;
    if pos + 4 <= bytes.len()
        && bytes[pos] == b'.'
        && bytes[pos + 1..pos + 4].iter().all(u8::is_ascii_digit)
    {
        pos += 4;
    }
    if !is_end_boundary(bytes, pos) {
        return None;
    }
    let s = std::str::from_utf8(&bytes[..pos]).ok()?;
    Some((format!("MITRE-{}", s.to_ascii_uppercase()), pos))
}

fn scan_ghsa(bytes: &[u8]) -> Option<(String, usize)> {
    // Pattern: GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4} (19 bytes)
    if bytes.len() < 19 || !starts_with_ignore_ascii_case(bytes, b"GHSA-") {
        return None;
    }
    if bytes[9] != b'-' || bytes[14] != b'-' {
        return None;
    }
    let valid_seg = |seg: &[u8]| seg.iter().all(u8::is_ascii_alphanumeric);
    if !valid_seg(&bytes[5..9]) || !valid_seg(&bytes[10..14]) || !valid_seg(&bytes[15..19]) {
        return None;
    }
    if !is_end_boundary(bytes, 19) {
        return None;
    }
    let tail = std::str::from_utf8(&bytes[5..19]).ok()?.to_ascii_lowercase();
    Some((format!("GHSA-{tail}"), 19))
}

fn scan_osv(bytes: &[u8]) -> Option<(String, usize)> {
    if !starts_with_ignore_ascii_case(bytes, b"OSV-") {
        return None;
    }
    if starts_with_ignore_ascii_case(&bytes[4..], b"GHSA-") {
        let (ghsa, end) = scan_ghsa(&bytes[4..])?;
        return Some((format!("OSV-{ghsa}"), 4 + end));
    }
    let valid_prefix = starts_with_ignore_ascii_case(&bytes[4..], b"PYSEC-")
        || starts_with_ignore_ascii_case(&bytes[4..], b"GO-")
        || starts_with_ignore_ascii_case(&bytes[4..], b"RUSTSEC-")
        || starts_with_ignore_ascii_case(&bytes[4..], b"MAL-")
        || starts_with_ignore_ascii_case(&bytes[4..], b"OSV-");
    if !valid_prefix {
        return None;
    }
    let mut pos = 4usize;
    while pos < bytes.len()
        && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'-' || bytes[pos] == b'_')
    {
        pos += 1;
    }
    if pos <= 8 {
        return None;
    }
    let s = std::str::from_utf8(&bytes[..pos]).ok()?;
    Some((s.to_ascii_uppercase(), pos))
}

fn scan_vn_doc_id(bytes: &[u8]) -> Option<(String, usize)> {
    if bytes.len() < 6 || !starts_with_ignore_ascii_case(bytes, b"VN-") {
        return None;
    }
    let mut pos = 3usize;
    while pos < bytes.len()
        && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'-' || bytes[pos] == b'_')
    {
        pos += 1;
    }
    while pos > 3 && bytes[pos - 1] == b'-' {
        pos -= 1;
    }
    if pos < 6 {
        return None;
    }
    let s = std::str::from_utf8(&bytes[..pos]).ok()?;
    Some((s.to_ascii_uppercase(), pos))
}

fn has_token_ascii(lower_text: &str, token: &str) -> bool {
    let bytes = lower_text.as_bytes();
    let tbytes = token.as_bytes();
    if bytes.len() < tbytes.len() {
        return false;
    }
    for start in 0..=bytes.len() - tbytes.len() {
        if &bytes[start..start + tbytes.len()] == tbytes {
            let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let right_pos = start + tbytes.len();
            let right_ok = right_pos == bytes.len() || !bytes[right_pos].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exposure_graph::{
        AttackPath, CausalEdge, CausalEdgeKind, EntityNode, EntityNodeKind, ExposureGraphReport,
    };
    use crate::models::Severity;
    use crate::rag_offline::default_vn_compliance_docs;
    use std::collections::BTreeMap;
    use std::time::Instant;
    use tempfile::tempdir;

    fn write_synthetic_jsonl(path: &Path) {
        let lines = [
            r#"{"id":"OSV-GHSA-22fx-6r9m-r8h9","title":"GHSA-22fx-6r9m-r8h9","source":"OSV.dev","category":"osv_advisory","tags":["OSV","go","GHSA-22fx-6r9m-r8h9","CVE-2023-29659","CWE-125"],"content":"ignored large body","ecosystem":"Go","packages":["github.com/strukturag/libheif"],"aliases":["CVE-2023-29659"],"cve_ids":["CVE-2023-29659"],"cwe_ids":["CWE-125"],"severity":"HIGH"}"#,
            r#"{"id":"CVE-2023-29659","title":"CVE-2023-29659 [CISA KEV]","source":"CISA KEV","category":"cve_kev","tags":["CVE-2023-29659","CISA-KEV","CWE-125"],"content":"ignored large body","severity":"CRITICAL","cvss_score":9.8,"epss_score":0.91,"kev":true,"kev_ransomware_use":"Known","cwe_ids":["CWE-125"],"cve_ids":["CVE-2023-29659"]}"#,
            r#"{"id":"CWE-125","title":"CWE-125: Out-of-bounds Read","source":"MITRE CWE","category":"cwe","tags":["CWE","CWE-125"],"content":"ignored","cwe_ids":["CWE-125"]}"#,
            r#"{"id":"MITRE-T1190","title":"MITRE ATT&CK T1190","source":"MITRE ATT&CK","category":"mitre_attack","tags":["MITRE-ATTACK","T1190"],"content":"ignored","mitre_ids":["T1190"]}"#,
            r#"{"id":"VN-LUAT-ANM-D08","title":"Luật ANM 24/2018 Điều 8","source":"Luật ANM 24/2018","category":"vn_compliance","tags":["LUAT-ANM","24/2018/QH14"],"content":"ignored","cwe_ids":["CWE-89","CWE-125"],"mitre_ids":["T1190"],"vn_legal_refs":["LUAT-ANM-D08"]}"#,
            r#"{"id":"VN-ND13-D23","title":"Nghị định 13/2023 Điều 23","source":"NĐ 13/2023","category":"vn_compliance","tags":["ND13-D23"],"content":"ignored","cwe_ids":["CWE-89","CWE-22"],"mitre_ids":["T1041"],"vn_legal_refs":["ND13-D23"]}"#,
        ];
        fs::write(path, format!("{}\n", lines.join("\n"))).expect("write synthetic jsonl");
    }

    #[test]
    fn test_build_jsonl_and_two_hop_osv_to_kev_cwe_mitre_vn2026() {
        let dir = tempdir().expect("tempdir");
        let jsonl = dir.path().join("documents.jsonl");
        write_synthetic_jsonl(&jsonl);

        let extra = default_vn_compliance_docs();
        let graph = SecurityKnowledgeGraph::build_from_documents_jsonl(&jsonl, &extra)
            .expect("build graph from synthetic jsonl");

        let stats = graph.stats();
        assert!(stats.node_count >= 12);
        assert!(stats.edge_count >= 20);
        assert!(stats.kev_nodes >= 1);
        assert!(stats.vn_2026_nodes >= 6);
        assert!(graph.is_doc_backed("CVE-2023-29659"));
        assert!(graph.is_kev("CVE-2023-29659"));
        assert!(!graph.is_doc_backed("pkg:go/github.com/strukturag/libheif"));

        // 2-hop expansion starting from OSV advisory reaches CVE-KEV, CWE, MITRE, and VN 2026 law.
        let expanded = graph.expand_seeds(&["GHSA-22fx-6r9m-r8h9".to_string()], 2, 24);
        let ids: Vec<&str> = expanded.iter().map(|n| n.doc_id.as_str()).collect();
        assert!(ids.contains(&"CVE-2023-29659"), "missing CVE KEV in {ids:?}");
        assert!(ids.contains(&"CWE-125"), "missing CWE-125 in {ids:?}");
        assert!(ids.contains(&"MITRE-T1190"), "missing MITRE-T1190 in {ids:?}");
        assert!(
            ids.contains(&"VN-LUAT-ANM-116-2025"),
            "missing VN-LUAT-ANM-116-2025 in {ids:?}"
        );

        let cve_hit = expanded
            .iter()
            .find(|n| n.doc_id == "CVE-2023-29659")
            .unwrap();
        assert_eq!(cve_hit.hop, 1);
        assert_eq!(cve_hit.relation, "OSV_MAPS_TO_CVE");
        assert!(cve_hit.is_kev);
        assert!(cve_hit.is_doc_backed);
        assert!(cve_hit.hop_path.contains("OSV-GHSA-22fx-6r9m-r8h9 -> CVE-2023-29659"));
    }

    #[test]
    fn test_supersedes_law_elevates_vn_2026_from_legacy_2018_and_nd13() {
        let dir = tempdir().expect("tempdir");
        let jsonl = dir.path().join("documents.jsonl");
        write_synthetic_jsonl(&jsonl);
        let graph = SecurityKnowledgeGraph::build_from_documents_jsonl(
            &jsonl,
            &default_vn_compliance_docs(),
        )
        .expect("build graph");

        let from_2018 = graph.expand_seeds(&["VN-LUAT-ANM-D08".to_string()], 1, 8);
        assert!(!from_2018.is_empty());
        assert_eq!(from_2018[0].doc_id, "VN-LUAT-ANM-116-2025");
        assert_eq!(from_2018[0].relation, "SUPERSEDES_LAW");

        let from_nd13 = graph.expand_seeds(&["VN-ND13-D23".to_string()], 1, 8);
        assert!(!from_nd13.is_empty());
        assert_eq!(from_nd13[0].doc_id, "VN-PDPL-91-2025");
        assert_eq!(from_nd13[0].relation, "SUPERSEDES_LAW");
    }

    #[test]
    fn test_presorted_hub_pruning_prioritizes_kev_and_vn2026_fast() {
        let dir = tempdir().expect("tempdir");
        let jsonl = dir.path().join("documents.jsonl");

        let mut lines = Vec::with_capacity(110);
        // 100 low-severity CVEs linked to CWE-89.
        for i in 0..100u32 {
            lines.push(format!(
                r#"{{"id":"CVE-2022-{:04}","category":"cve","cvss_score":3.1,"epss_score":0.001,"kev":false,"cwe_ids":["CWE-89"]}}"#,
                1000 + i
            ));
        }
        // 2 CISA KEV CVEs linked to CWE-89.
        lines.push(
            r#"{"id":"CVE-2025-9991","category":"cve_kev","cvss_score":9.8,"epss_score":0.95,"kev":true,"kev_ransomware_use":"Known","cwe_ids":["CWE-89"]}"#
                .to_string(),
        );
        lines.push(
            r#"{"id":"CVE-2025-9992","category":"cve_kev","cvss_score":9.1,"epss_score":0.82,"kev":true,"kev_ransomware_use":"Unknown","cwe_ids":["CWE-89"]}"#
                .to_string(),
        );
        fs::write(&jsonl, format!("{}\n", lines.join("\n"))).expect("write hub jsonl");

        let graph = SecurityKnowledgeGraph::build_from_documents_jsonl(
            &jsonl,
            &default_vn_compliance_docs(),
        )
        .expect("build hub graph");

        let start = Instant::now();
        let expanded = graph.expand_seeds(&["CWE-89".to_string()], 1, 10);
        let elapsed = start.elapsed();

        assert!(
            elapsed.as_millis() < 50,
            "hub expansion took unexpectedly long: {elapsed:?}"
        );
        let ids: Vec<&str> = expanded.iter().map(|n| n.doc_id.as_str()).collect();
        assert!(ids.contains(&"CVE-2025-9991"), "KEV ransomware missing: {ids:?}");
        assert!(ids.contains(&"CVE-2025-9992"), "KEV missing: {ids:?}");
        assert!(
            ids.contains(&"VN-LUAT-ANM-116-2025"),
            "VN 2026 law missing: {ids:?}"
        );
        assert!(ids.contains(&"MITRE-T1190"), "MITRE T1190 missing: {ids:?}");

        // Verify KEV nodes strictly outrank any low-score CVE if present.
        let kev_pos = ids.iter().position(|&id| id == "CVE-2025-9991").unwrap();
        if let Some(low_pos) = ids.iter().position(|id| id.starts_with("CVE-2022-")) {
            assert!(kev_pos < low_pos);
        }
    }

    #[test]
    fn test_binary_csr_roundtrip_and_sha256_integrity() {
        let dir = tempdir().expect("tempdir");
        let jsonl = dir.path().join("documents.jsonl");
        let bin_path = dir.path().join("graph_edges.bin");
        write_synthetic_jsonl(&jsonl);

        let graph = SecurityKnowledgeGraph::build_from_documents_jsonl(
            &jsonl,
            &default_vn_compliance_docs(),
        )
        .expect("build graph");

        let saved_sha = graph.save_binary_csr(&bin_path).expect("save binary csr");
        assert_eq!(saved_sha.len(), 64);

        let loaded = SecurityKnowledgeGraph::load_binary_csr(&bin_path).expect("load binary csr");
        assert_eq!(loaded.file_sha256(), Some(saved_sha.as_str()));
        assert_eq!(loaded.node_count(), graph.node_count());
        assert_eq!(loaded.edge_count(), graph.edge_count());
        assert_eq!(loaded.stats().kev_nodes, graph.stats().kev_nodes);
        assert_eq!(
            loaded.stats().doc_backed_nodes,
            graph.stats().doc_backed_nodes
        );

        let orig_exp = graph.expand_seeds(&["CVE-2023-29659".to_string()], 2, 12);
        let load_exp = loaded.expand_seeds(&["CVE-2023-29659".to_string()], 2, 12);
        assert_eq!(orig_exp, load_exp);
    }

    #[test]
    fn test_binary_csr_detects_single_byte_tamper_and_bad_magic() {
        let dir = tempdir().expect("tempdir");
        let bin_path = dir.path().join("graph_edges.bin");

        let graph = SecurityKnowledgeGraph::build_from_rag_documents(&default_vn_compliance_docs());
        graph.save_binary_csr(&bin_path).expect("save csr");

        // Tamper 1 byte inside payload -> must fail with ChecksumMismatch.
        let mut bytes = fs::read(&bin_path).expect("read bin");
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        let tampered_path = dir.path().join("tampered.bin");
        fs::write(&tampered_path, &bytes).expect("write tampered");
        let err = SecurityKnowledgeGraph::load_binary_csr(&tampered_path).unwrap_err();
        assert!(
            matches!(err, GraphRagError::ChecksumMismatch { .. }),
            "expected ChecksumMismatch, got {err:?}"
        );

        // Corrupt magic header -> must fail with InvalidMagic.
        let mut bad_magic = fs::read(&bin_path).expect("read bin");
        bad_magic[0] = b'X';
        let magic_path = dir.path().join("bad_magic.bin");
        fs::write(&magic_path, &bad_magic).expect("write bad magic");
        let err2 = SecurityKnowledgeGraph::load_binary_csr(&magic_path).unwrap_err();
        assert!(
            matches!(err2, GraphRagError::InvalidMagic { .. }),
            "expected InvalidMagic, got {err2:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_binary_csr_rejects_symlinks_on_save_and_load() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().expect("tempdir");
        let real_bin = dir.path().join("real.bin");
        let link_bin = dir.path().join("link.bin");

        let graph = SecurityKnowledgeGraph::build_from_rag_documents(&default_vn_compliance_docs());
        graph.save_binary_csr(&real_bin).expect("save real");
        symlink(&real_bin, &link_bin).expect("create symlink");

        let load_err = SecurityKnowledgeGraph::load_binary_csr(&link_bin).unwrap_err();
        assert!(matches!(load_err, GraphRagError::SymlinkRejected { .. }));

        let save_err = graph.save_binary_csr(&link_bin).unwrap_err();
        assert!(matches!(save_err, GraphRagError::SymlinkRejected { .. }));
    }

    #[test]
    fn test_extract_security_entity_ids_vietnamese_and_mixed_queries() {
        let query = "Hệ thống dính CVE-2025-7775 (CWE-89) và GHSA-22fx-6r9m-r8h9 cùng kỹ thuật T1059.001, đối chiếu Luật 116/2025, 91/2025, 71/2025, 134/2025, TT09 và TT50!";
        let ids = extract_security_entity_ids(query);

        for expected in [
            "CVE-2025-7775",
            "CWE-89",
            "OSV-GHSA-22fx-6r9m-r8h9",
            "MITRE-T1059.001",
            "VN-LUAT-ANM-116-2025",
            "VN-PDPL-91-2025",
            "VN-DTIL-71-2025",
            "VN-LUAT-AI-134-2025",
            "VN-TT09-NHNN",
            "VN-TT50-NHNN",
        ] {
            assert!(
                ids.iter().any(|id| id == expected),
                "expected '{expected}' in {ids:?}"
            );
        }

        // Ensure random words containing T + 4 digits (e.g. PORT1059) do NOT false-trigger MITRE.
        let noise = extract_security_entity_ids("Check PORT1059 and HTTP1190 on server");
        assert!(
            !noise.iter().any(|id| id.starts_with("MITRE-")),
            "unexpected false-positive MITRE match: {noise:?}"
        );
    }

    #[test]
    fn test_correlate_exposure_graph_links_attack_paths_to_knowledge_graph() {
        let graph = SecurityKnowledgeGraph::build_from_rag_documents(&default_vn_compliance_docs());

        let mut meta = BTreeMap::new();
        meta.insert("cwe".to_string(), "CWE-502".to_string());
        meta.insert("cve".to_string(), "CVE-2026-15976".to_string());

        let report = ExposureGraphReport {
            generated_at: "2026-12-16T00:00:00Z".to_string(),
            workspace_or_scope: "/demo/ai-service".to_string(),
            nodes: vec![EntityNode {
                id: "code:src/loader.py".to_string(),
                kind: EntityNodeKind::CodeOrPackage,
                label: "Unsafe torch.load pickle deserialization (CWE-502)".to_string(),
                severity: Severity::Critical,
                crown_jewel: false,
                is_cisa_kev: false,
                source_anchors: vec!["src/loader.py:42".to_string()],
                metadata: meta,
            }],
            edges: vec![CausalEdge {
                from: "entry:api".to_string(),
                to: "code:src/loader.py".to_string(),
                kind: CausalEdgeKind::Exposes,
                weight: 1,
                evidence_rule_id: "VAEGIS-AI-PICKLE-001".to_string(),
                rationale: "Untrusted pickle load maps to CWE-502 and T1059".to_string(),
                mitre_attack: Some("T1059".to_string()),
                remediation_hint: "Switch to safetensors with SHA-256 verification".to_string(),
            }],
            attack_paths: vec![AttackPath {
                id: "AP-001".to_string(),
                entry_node_id: "entry:api".to_string(),
                target_node_id: "crown:model-store".to_string(),
                node_ids: vec!["entry:api".to_string(), "code:src/loader.py".to_string()],
                edge_rules: vec!["VAEGIS-AI-PICKLE-001".to_string()],
                risk_score: 95,
                severity: Severity::Critical,
                summary: "Remote code execution via CVE-2026-15976".to_string(),
                mitre_chain: vec!["T1059".to_string()],
            }],
            choke_points: Vec::new(),
            incident_cases: Vec::new(),
            external_entrypoints: 1,
            crown_jewels: 1,
            active_attacker_signals: 0,
            net_tx_bytes: 0,
        };

        let expanded = graph.correlate_exposure_graph(&report, 12);
        let ids: Vec<&str> = expanded.iter().map(|n| n.doc_id.as_str()).collect();
        assert!(
            ids.contains(&"VN-LUAT-AI-134-2025"),
            "expected VN-LUAT-AI-134-2025 via CWE-502/T1059 in {ids:?}"
        );
        assert!(
            ids.contains(&"VN-LUAT-ANM-116-2025"),
            "expected VN-LUAT-ANM-116-2025 via CWE-502/T1059 in {ids:?}"
        );
        assert!(
            ids.contains(&"MITRE-T1190"),
            "expected MITRE-T1190 via CWE-502 in {ids:?}"
        );
    }

    #[test]
    fn test_build_from_rag_documents_in_ram_and_diversity_cap() {
        let mut docs = default_vn_compliance_docs();
        for i in 0..20u32 {
            docs.push(RagDocument {
                id: format!("CVE-2026-{:05}", 10000 + i),
                title: format!("SQL Injection vuln #{i}"),
                source: "NVD".to_string(),
                category: "cve".to_string(),
                tags: vec!["CWE-89".to_string()],
                content: "SQL injection CWE-89".to_string(),
                embedding_int8: None,
            });
        }
        let graph = SecurityKnowledgeGraph::build_from_rag_documents(&docs);
        let expanded = graph.expand_seeds(&["CWE-89".to_string()], 1, 10);
        assert_eq!(expanded.len(), 10);
        let distinct_kinds: HashSet<KnowledgeNodeKind> = expanded.iter().map(|n| n.kind).collect();
        assert!(
            distinct_kinds.len() >= 3,
            "expected diverse kinds (>=3), got {distinct_kinds:?}"
        );
    }

    #[test]
    fn test_recency_first_ranking_and_top_recent_cves_prioritize_2026_over_2008() {
        let dir = tempdir().unwrap();
        let jsonl = dir.path().join("documents.jsonl");
        let lines = [
            serde_json::json!({
                "id": "CVE-2008-2992",
                "category": "cve_kev",
                "tags": ["CISA-KEV", "CWE-94"],
                "cwe_ids": ["CWE-94"],
                "kev": true,
                "kev_ransomware_use": "Known",
                "kev_date_added": "2022-03-03",
                "cvss_score": 9.3
            }),
            serde_json::json!({
                "id": "CVE-2010-0188",
                "category": "cve_kev",
                "tags": ["CISA-KEV", "CWE-94"],
                "cwe_ids": ["CWE-94"],
                "kev": true,
                "kev_ransomware_use": "Known",
                "kev_date_added": "2022-03-03",
                "cvss_score": 9.3
            }),
            serde_json::json!({
                "id": "CVE-2026-120017",
                "category": "cve_kev",
                "tags": ["CISA-KEV", "CWE-94"],
                "cwe_ids": ["CWE-94"],
                "kev": true,
                "kev_ransomware_use": "Unknown",
                "kev_date_added": "2026-12-16",
                "cvss_score": 10.0
            }),
            serde_json::json!({
                "id": "CVE-2026-142383",
                "category": "cve_kev",
                "tags": ["CISA-KEV", "CWE-94"],
                "cwe_ids": ["CWE-94"],
                "kev": true,
                "kev_ransomware_use": "Unknown",
                "kev_date_added": "2026-12-16",
                "cvss_score": 9.8
            }),
        ];
        let body = lines
            .iter()
            .map(|v| serde_json::to_string(v).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&jsonl, body).unwrap();

        let graph =
            SecurityKnowledgeGraph::build_from_documents_jsonl(&jsonl, &default_vn_compliance_docs())
                .unwrap();

        let recent = graph.top_recent_cves(2, true, None);
        assert_eq!(recent, vec!["CVE-2026-142383", "CVE-2026-120017"]);

        // 1-hop expansion from VN-LUAT-AI-134-2025 must rank 2026 KEVs ahead of 2008/2010 KEVs!
        let expanded = graph.expand_seeds(&["VN-LUAT-AI-134-2025".to_string()], 1, 8);
        let cve_order: Vec<&str> = expanded
            .iter()
            .filter(|n| n.doc_id.starts_with("CVE-"))
            .map(|n| n.doc_id.as_str())
            .collect();
        assert!(
            cve_order.first().is_some_and(|id| id.starts_with("CVE-2026-")),
            "expected CVE-2026-* first in graph expansion, got {cve_order:?}"
        );
        assert!(
            !cve_order.iter().take(2).any(|id| id.starts_with("CVE-2008-") || id.starts_with("CVE-2010-")),
            "legacy 2008/2010 CVEs must never outrank 2026 KEVs: {cve_order:?}"
        );
    }
}
