//! Native CPU-Only Cross-Encoder Reranker (`ort` ONNX Runtime, `0 GB VRAM`, `NET TX: 0 B`).
//!
//! Implements official `Qwen/Qwen3-Reranker-0.6B` (`Apache-2.0`) yes/no next-token logit scoring
//! (`sigmoid(logit("yes") - logit("no"))`) over ONNX Runtime CPUExecutionProvider, sharing the
//! single process-wide ORT environment with `AiGuardEngine` and `OnnxEmbedder`.
//!
//! Enforces VAegis Layer-4 weight invariants: symlink rejection, pickle extension ban
//! (CVE-2026-15976), optional streaming SHA-256 pinning, and a bounded 256-entry process-local
//! in-memory LRU score cache.

#[cfg(feature = "onnx-runtime")]
use crate::hw_probe::detect_performance_cores;
use crate::rag_offline::RagHit;
use crate::runtime::{validate_weight_extension, WeightFormat, WeightSecurityError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;
use thiserror::Error;

/// Canonical model identifier for `Qwen/Qwen3-Reranker-0.6B` (VAegis Community primary reranker).
pub const QWEN3_RERANKER_0_6B_MODEL_ID: &str = "Qwen3-Reranker-0.6B";

/// Default task instruction for `Qwen3-Reranker-0.6B` cybersecurity & compliance reranking.
pub const QWEN3_RERANKER_DEFAULT_INSTRUCTION: &str = "Given a cybersecurity or compliance query, retrieve relevant CVE, CWE, MITRE ATT&CK, OSV, or regulatory documents";

/// Default maximum input sequence length for CPU reranking (`query + title + snippet`).
pub const DEFAULT_RERANK_MAX_SEQ_LEN: usize = 384;

/// Default maximum candidate documents scored per query to keep CPU latency predictable.
pub const DEFAULT_RERANK_MAX_CANDIDATES: usize = 8;

/// Maximum number of `(query, doc)` scores retained in the process-local in-memory LRU cache.
pub const RERANK_CACHE_CAPACITY: usize = 256;

/// Execution backend active inside [`OnnxReranker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RerankEngineMode {
    /// Native CPU-only ONNX Runtime session (`0 GB VRAM`, `GraphOptimizationLevel::Level3`).
    OnnxCpu,
    /// Disabled / no reranker loaded.
    Disabled,
}

impl RerankEngineMode {
    pub fn short_label(&self) -> &'static str {
        match self {
            Self::OnnxCpu => "ONNX CPU",
            Self::Disabled => "DISABLED",
        }
    }
}

/// Configuration for initializing [`OnnxReranker`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnnxRerankerConfig {
    pub onnx_path: PathBuf,
    #[serde(default)]
    pub tokenizer_path: Option<PathBuf>,
    #[serde(default = "default_model_id")]
    pub model_id: String,
    #[serde(default = "default_instruction")]
    pub instruction: String,
    #[serde(default = "default_max_seq_len")]
    pub max_seq_len: usize,
    #[serde(default = "default_max_candidates")]
    pub max_candidates: usize,
    #[serde(default)]
    pub expected_onnx_sha256: Option<String>,
    #[serde(default)]
    pub expected_tokenizer_sha256: Option<String>,
}

fn default_model_id() -> String {
    QWEN3_RERANKER_0_6B_MODEL_ID.to_string()
}

fn default_instruction() -> String {
    QWEN3_RERANKER_DEFAULT_INSTRUCTION.to_string()
}

fn default_max_seq_len() -> usize {
    DEFAULT_RERANK_MAX_SEQ_LEN
}

fn default_max_candidates() -> usize {
    DEFAULT_RERANK_MAX_CANDIDATES
}

impl OnnxRerankerConfig {
    /// Preset configuration for `Qwen/Qwen3-Reranker-0.6B` ONNX (`model_q4.onnx` / `model_quantized.onnx`).
    pub fn qwen3_reranker_0_6b(onnx_path: PathBuf) -> Self {
        Self {
            onnx_path,
            tokenizer_path: None,
            model_id: QWEN3_RERANKER_0_6B_MODEL_ID.to_string(),
            instruction: QWEN3_RERANKER_DEFAULT_INSTRUCTION.to_string(),
            max_seq_len: DEFAULT_RERANK_MAX_SEQ_LEN,
            max_candidates: DEFAULT_RERANK_MAX_CANDIDATES,
            expected_onnx_sha256: None,
            expected_tokenizer_sha256: None,
        }
    }
}

/// Relevance probability (`0.0..=1.0`) scored by [`OnnxReranker`] for one `(query, document)` pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RerankScore {
    pub doc_id: String,
    pub probability: f32,
    pub latency_ms: f64,
}

/// Errors returned by [`OnnxReranker`].
#[derive(Debug, Error)]
pub enum RerankError {
    #[error("reranker weight security failure: {0}")]
    WeightSecurity(#[from] WeightSecurityError),

    #[error("ONNX reranker requires an '.onnx' artifact, got '.{actual}'")]
    NonOnnxModel { actual: String },

    #[error("refusing to load symlink artifact '{path}'")]
    SymlinkRejected { path: String },

    #[error("missing required {kind} artifact at '{path}'")]
    MissingArtifact { kind: String, path: String },

    #[error("invalid reranker configuration: {0}")]
    InvalidConfig(String),

    #[error("ONNX Runtime unavailable: {0}")]
    RuntimeUnavailable(String),

    #[error("tokenizer error: {0}")]
    Tokenization(String),

    #[error("ONNX reranker inference error: {0}")]
    Inference(String),

    #[error("I/O error while loading reranker artifact: {0}")]
    Io(#[from] std::io::Error),
}

/// Formats a `(instruction, query, document)` tuple into the official `Qwen/Qwen3-Reranker-0.6B`
/// chat-template prompt whose next-token logits discriminate `"yes"` vs `"no"`.
pub fn format_qwen3_reranker_prompt(instruction: &str, query: &str, document: &str) -> String {
    let q_trunc = truncate_utf8_chars(query.trim(), 240);
    let d_trunc = truncate_utf8_chars(document.trim(), 480);
    format!(
        "<|im_start|>system\n\
         Judge whether the Document meets the requirements based on the Query and the Instruct provided. Note that the answer can only be \"yes\" or \"no\".<|im_end|>\n\
         <|im_start|>user\n\
         <Instruct>: {instruction}\n\
         <Query>: {q_trunc}\n\
         <Document>: {d_trunc}<|im_end|>\n\
         <|im_start|>assistant\n\
         <think>\n\n\
         </think>\n\n"
    )
}

/// Converts raw `("yes", "no")` next-token logits into a numerically stable relevance probability in `[0, 1]`.
pub fn yes_no_logits_to_probability(yes_logit: f32, no_logit: f32) -> f32 {
    if !yes_logit.is_finite() || !no_logit.is_finite() {
        return 0.5;
    }
    let diff = (yes_logit - no_logit) as f64;
    let p = if diff >= 0.0 {
        1.0 / (1.0 + (-diff).exp())
    } else {
        let e = diff.exp();
        e / (1.0 + e)
    };
    (p as f32).clamp(0.0, 1.0)
}

fn truncate_utf8_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

#[derive(Debug, Default)]
struct RerankLruCache {
    entries: VecDeque<([u8; 32], f32)>,
    hits: u64,
}

impl RerankLruCache {
    fn get(&mut self, key: &[u8; 32]) -> Option<f32> {
        let pos = self.entries.iter().position(|(k, _)| k == key)?;
        let entry = self.entries.remove(pos)?;
        let val = entry.1;
        self.entries.push_back(entry);
        self.hits = self.hits.saturating_add(1);
        Some(val)
    }

    #[allow(dead_code)]
    fn insert(&mut self, key: [u8; 32], val: f32) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == &key) {
            self.entries.remove(pos);
        } else if self.entries.len() >= RERANK_CACHE_CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back((key, val));
    }
}

fn reject_if_symlink(path: &Path) -> Result<(), RerankError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(RerankError::SymlinkRejected {
            path: path.display().to_string(),
        }),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(RerankError::Io(e)),
    }
}

fn verify_file_sha256_streaming_optional(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<String, RerankError> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(RerankError::MissingArtifact {
                kind: "onnx".to_string(),
                path: path.display().to_string(),
            });
        }
        Err(e) => return Err(RerankError::Io(e)),
    };
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    if let Some(expected_raw) = expected_sha256 {
        let expected_norm = expected_raw.trim().to_ascii_lowercase();
        if expected_norm.len() != 64 || !expected_norm.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(RerankError::WeightSecurity(
                WeightSecurityError::MissingExpectedHash {
                    path: path.display().to_string(),
                },
            ));
        }
        if actual != expected_norm {
            return Err(RerankError::WeightSecurity(
                WeightSecurityError::HashMismatch {
                    path: path.display().to_string(),
                    expected: expected_norm,
                    actual,
                },
            ));
        }
    }
    Ok(actual)
}

fn verify_bytes_sha256_optional(
    path: &Path,
    bytes: &[u8],
    expected_sha256: Option<&str>,
) -> Result<String, RerankError> {
    let actual = hex::encode(Sha256::digest(bytes));
    if let Some(expected_raw) = expected_sha256 {
        let expected_norm = expected_raw.trim().to_ascii_lowercase();
        if expected_norm.len() != 64 || !expected_norm.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(RerankError::WeightSecurity(
                WeightSecurityError::MissingExpectedHash {
                    path: path.display().to_string(),
                },
            ));
        }
        if actual != expected_norm {
            return Err(RerankError::WeightSecurity(
                WeightSecurityError::HashMismatch {
                    path: path.display().to_string(),
                    expected: expected_norm,
                    actual,
                },
            ));
        }
    }
    Ok(actual)
}

fn resolve_tokenizer_path(
    onnx_path: &Path,
    explicit_tokenizer: Option<&Path>,
) -> Result<PathBuf, RerankError> {
    if let Some(tok) = explicit_tokenizer {
        reject_if_symlink(tok)?;
        if !tok.is_file() {
            return Err(RerankError::MissingArtifact {
                kind: "tokenizer.json".to_string(),
                path: tok.display().to_string(),
            });
        }
        return Ok(tok.to_path_buf());
    }

    let parent_dir = onnx_path.parent().unwrap_or_else(|| Path::new("."));
    let same_dir_tok = parent_dir.join("tokenizer.json");
    reject_if_symlink(&same_dir_tok)?;
    if same_dir_tok.is_file() {
        return Ok(same_dir_tok);
    }
    if let Some(grandparent) = parent_dir.parent() {
        let parent_tok = grandparent.join("tokenizer.json");
        reject_if_symlink(&parent_tok)?;
        if parent_tok.is_file() {
            return Ok(parent_tok);
        }
    }
    Err(RerankError::MissingArtifact {
        kind: "tokenizer.json".to_string(),
        path: same_dir_tok.display().to_string(),
    })
}

/// Air-gapped, CPU-only (`0 GB VRAM`, `NET TX: 0 B`) Cross-Encoder Reranker backed by
/// ONNX Runtime (`Qwen/Qwen3-Reranker-0.6B`).
pub struct OnnxReranker {
    mode: RerankEngineMode,
    model_id: String,
    #[cfg_attr(not(feature = "onnx-runtime"), allow(dead_code))]
    instruction: String,
    #[cfg_attr(not(feature = "onnx-runtime"), allow(dead_code))]
    max_seq_len: usize,
    #[cfg_attr(not(feature = "onnx-runtime"), allow(dead_code))]
    max_candidates: usize,
    #[cfg(feature = "onnx-runtime")]
    session: Option<Mutex<ort::session::Session>>,
    #[cfg(feature = "onnx-runtime")]
    tokenizer: Option<tokenizers::Tokenizer>,
    #[cfg(feature = "onnx-runtime")]
    expects_position_ids: bool,
    #[cfg(feature = "onnx-runtime")]
    past_kv_inputs: Vec<(String, usize, usize)>,
    #[cfg(feature = "onnx-runtime")]
    logits_output_idx: usize,
    #[cfg(feature = "onnx-runtime")]
    yes_token_id: usize,
    #[cfg(feature = "onnx-runtime")]
    no_token_id: usize,
    #[cfg(feature = "onnx-runtime")]
    pad_token_id: i64,
    cache: Mutex<RerankLruCache>,
    onnx_sha256: Option<String>,
    tokenizer_sha256: Option<String>,
}

impl std::fmt::Debug for OnnxReranker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnnxReranker")
            .field("mode", &self.mode)
            .field("model_id", &self.model_id)
            .field("max_seq_len", &self.max_seq_len)
            .field("max_candidates", &self.max_candidates)
            .field("onnx_sha256", &self.onnx_sha256)
            .finish()
    }
}

impl OnnxReranker {
    /// Loads a CPU ONNX reranker (`Qwen3-Reranker-0.6B`) after enforcing symlink rejection,
    /// `.onnx`-only pickle ban, and optional streaming SHA-256 verification.
    pub fn load(cfg: OnnxRerankerConfig) -> Result<Self, RerankError> {
        if cfg.max_seq_len == 0 {
            return Err(RerankError::InvalidConfig(
                "max_seq_len must be > 0".to_string(),
            ));
        }

        reject_if_symlink(&cfg.onnx_path)?;
        let fmt = validate_weight_extension(&cfg.onnx_path)?;
        if fmt != WeightFormat::Onnx {
            return Err(RerankError::NonOnnxModel {
                actual: fmt.as_str().to_string(),
            });
        }

        let onnx_sha256 = verify_file_sha256_streaming_optional(
            &cfg.onnx_path,
            cfg.expected_onnx_sha256.as_deref(),
        )?;

        let tok_path = resolve_tokenizer_path(&cfg.onnx_path, cfg.tokenizer_path.as_deref())?;
        let tok_bytes = fs::read(&tok_path)?;
        let tokenizer_sha256 = verify_bytes_sha256_optional(
            &tok_path,
            &tok_bytes,
            cfg.expected_tokenizer_sha256.as_deref(),
        )?;

        #[cfg(feature = "onnx-runtime")]
        {
            let tokenizer = tokenizers::from_bytes(&tok_bytes).map_err(|e| {
                RerankError::Tokenization(format!(
                    "failed to load tokenizer '{}': {e}",
                    tok_path.display()
                ))
            })?;

            let yes_token_id = tokenizer.token_to_id("yes").ok_or_else(|| {
                RerankError::Tokenization("tokenizer missing 'yes' token id".to_string())
            })? as usize;
            let no_token_id = tokenizer.token_to_id("no").ok_or_else(|| {
                RerankError::Tokenization("tokenizer missing 'no' token id".to_string())
            })? as usize;
            let pad_token_id = tokenizer
                .token_to_id("<|endoftext|>")
                .or_else(|| tokenizer.token_to_id("<pad>"))
                .unwrap_or(151643) as i64;

            let env = crate::guard_onnx::shared_cpu_ort_env()
                .map_err(RerankError::RuntimeUnavailable)?;
            let cpu_ep = ort::ep::CPU::default().with_arena_allocator(true).build();
            let perf_threads = detect_performance_cores().clamp(2, 8);

            let mut builder = ort::session::Session::builder(env)
                .map_err(|e| {
                    RerankError::RuntimeUnavailable(format!(
                        "failed to initialize ORT SessionBuilder: {e}"
                    ))
                })?
                .with_auto_device(ort::session::builder::AutoDevicePolicy::PreferCPU)
                .map_err(|e| {
                    RerankError::RuntimeUnavailable(format!(
                        "failed to enforce PreferCPU policy: {e}"
                    ))
                })?
                .with_execution_providers([cpu_ep])
                .map_err(|e| {
                    RerankError::RuntimeUnavailable(format!(
                        "failed to enforce CPUExecutionProvider: {e}"
                    ))
                })?
                .with_optimization_level(ort::session::builder::GraphOptimizationLevel::Level3)
                .map_err(|e| {
                    RerankError::RuntimeUnavailable(format!(
                        "failed to configure ORT Level3 optimization: {e}"
                    ))
                })?
                .with_intra_threads(perf_threads)
                .map_err(|e| {
                    RerankError::RuntimeUnavailable(format!(
                        "failed to configure ORT CPU intra threads: {e}"
                    ))
                })?
                .with_inter_threads(1)
                .map_err(|e| {
                    RerankError::RuntimeUnavailable(format!(
                        "failed to configure ORT CPU inter threads: {e}"
                    ))
                })?
                .with_parallel_execution(false)
                .map_err(|e| {
                    RerankError::RuntimeUnavailable(format!(
                        "failed to configure ORT sequential execution: {e}"
                    ))
                })?;

            let session = builder.commit_from_file(&cfg.onnx_path).map_err(|e| {
                RerankError::RuntimeUnavailable(format!(
                    "failed to commit ONNX reranker '{}': {e}",
                    cfg.onnx_path.display()
                ))
            })?;

            let expects_position_ids = session
                .inputs()
                .iter()
                .any(|inp| inp.name() == "position_ids");

            let mut past_kv_inputs: Vec<(String, usize, usize)> = Vec::new();
            for inp in session.inputs() {
                let name = inp.name();
                if name.starts_with("past_key_values.") {
                    let (kv_heads, head_dim) = inp
                        .dtype()
                        .tensor_shape()
                        .map(|shape| {
                            let h = shape.get(1).copied().filter(|&d| d > 0).unwrap_or(8) as usize;
                            let d = shape.get(3).copied().filter(|&d| d > 0).unwrap_or(128) as usize;
                            (h, d)
                        })
                        .unwrap_or((8, 128));
                    past_kv_inputs.push((name.to_string(), kv_heads, head_dim));
                }
            }

            let logits_output_idx = session
                .outputs()
                .iter()
                .position(|o| o.name() == "logits")
                .unwrap_or(0);

            Ok(Self {
                mode: RerankEngineMode::OnnxCpu,
                model_id: cfg.model_id,
                instruction: cfg.instruction,
                max_seq_len: cfg.max_seq_len,
                max_candidates: cfg.max_candidates.clamp(1, 32),
                session: Some(Mutex::new(session)),
                tokenizer: Some(tokenizer),
                expects_position_ids,
                past_kv_inputs,
                logits_output_idx,
                yes_token_id,
                no_token_id,
                pad_token_id,
                cache: Mutex::new(RerankLruCache::default()),
                onnx_sha256: Some(onnx_sha256),
                tokenizer_sha256: Some(tokenizer_sha256),
            })
        }

        #[cfg(not(feature = "onnx-runtime"))]
        {
            let _ = (&tok_bytes, &onnx_sha256, &tokenizer_sha256);
            Err(RerankError::RuntimeUnavailable(
                "vaegis-core compiled without 'onnx-runtime' Cargo feature".to_string(),
            ))
        }
    }

    pub fn mode(&self) -> RerankEngineMode {
        self.mode
    }

    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    pub fn max_candidates(&self) -> usize {
        self.max_candidates
    }

    pub fn onnx_sha256(&self) -> Option<&str> {
        self.onnx_sha256.as_deref()
    }

    pub fn tokenizer_sha256(&self) -> Option<&str> {
        self.tokenizer_sha256.as_deref()
    }

    fn cache_key(&self, query: &str, document: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.model_id.as_bytes());
        h.update(b"\x1f");
        h.update(query.as_bytes());
        h.update(b"\x1f");
        h.update(document.as_bytes());
        h.finalize().into()
    }

    /// Scores a single `(query, document)` pair into a relevance probability `0.0..=1.0`.
    pub fn score_pair(&self, query: &str, document: &str) -> Result<f32, RerankError> {
        if self.mode != RerankEngineMode::OnnxCpu {
            return Err(RerankError::RuntimeUnavailable(
                "reranker is disabled".to_string(),
            ));
        }
        let key = self.cache_key(query, document);
        if let Some(hit) = self.cache.lock().ok().and_then(|mut c| c.get(&key)) {
            return Ok(hit);
        }

        #[cfg(feature = "onnx-runtime")]
        {
            let prob = self.run_onnx_single(query, document)?;
            if let Ok(mut cache) = self.cache.lock() {
                cache.insert(key, prob);
            }
            Ok(prob)
        }

        #[cfg(not(feature = "onnx-runtime"))]
        {
            Err(RerankError::RuntimeUnavailable(
                "vaegis-core compiled without 'onnx-runtime' feature".to_string(),
            ))
        }
    }

    /// Scores and reorders `hits` in place using `Qwen3-Reranker-0.6B`, preserving pinned exact
    /// entity matches (`rrf_score >= 0.049`) at the top while blending cross-encoder probability
    /// with RRF rank for all semantic candidates (bounded to `self.max_candidates`).
    pub fn rerank_hits(
        &self,
        query: &str,
        hits: &mut Vec<RagHit>,
        top_k: usize,
    ) -> Result<Vec<RerankScore>, RerankError> {
        if hits.len() <= 1 || self.mode != RerankEngineMode::OnnxCpu {
            hits.truncate(top_k.max(1));
            return Ok(Vec::new());
        }

        let eval_count = hits.len().min(self.max_candidates);
        let mut scores = Vec::with_capacity(eval_count);
        let mut blended: Vec<(bool, f32, usize)> = Vec::with_capacity(hits.len());

        for (idx, hit) in hits.iter().enumerate() {
            let is_exact_pinned = hit.rrf_score >= 0.049;
            if idx < eval_count {
                let t0 = Instant::now();
                let doc_text = format!("{} — {}", hit.title, hit.snippet);
                let prob = self.score_pair(query, &doc_text)?;
                let latency_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                scores.push(RerankScore {
                    doc_id: hit.id.clone(),
                    probability: prob,
                    latency_ms,
                });
                // Blend cross-encoder probability (85%) with normalized RRF prior (15%).
                let rrf_norm = (hit.rrf_score / 0.045).clamp(0.0, 1.0);
                let combined = (0.85 * prob) + (0.15 * rrf_norm);
                blended.push((is_exact_pinned, combined, idx));
            } else {
                let rrf_norm = (hit.rrf_score / 0.045).clamp(0.0, 1.0);
                blended.push((is_exact_pinned, 0.15 * rrf_norm, idx));
            }
        }

        blended.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.total_cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        let original = std::mem::take(hits);
        let mut slots: Vec<Option<RagHit>> = original.into_iter().map(Some).collect();
        for (_pinned, combined, orig_idx) in blended.into_iter().take(top_k.max(1)) {
            if let Some(mut h) = slots[orig_idx].take() {
                if h.rrf_score < 0.049 {
                    h.rrf_score = combined;
                }
                hits.push(h);
            }
        }

        Ok(scores)
    }

    #[cfg(feature = "onnx-runtime")]
    fn run_onnx_single(&self, query: &str, document: &str) -> Result<f32, RerankError> {
        let tokenizer = self
            .tokenizer
            .as_ref()
            .ok_or_else(|| RerankError::RuntimeUnavailable("tokenizer not loaded".to_string()))?;
        let session_mutex = self
            .session
            .as_ref()
            .ok_or_else(|| RerankError::RuntimeUnavailable("ORT session not loaded".to_string()))?;

        let prompt = format_qwen3_reranker_prompt(&self.instruction, query, document);
        let opts = tokenizers::EncodeOptions::default()
            .with_add_special_tokens(false)
            .without_padding()
            .with_truncation(tokenizers::TruncationParams::new(self.max_seq_len));

        let encodings = tokenizer
            .encode(prompt, &opts)
            .wait()
            .map_err(|e| RerankError::Tokenization(format!("reranker tokenization failed: {e}")))?;

        let raw_ids = encodings
            .first()
            .map(|e| e.ids())
            .unwrap_or(&[]);
        if raw_ids.is_empty() {
            return Ok(0.5);
        }

        let seq_len = raw_ids.len().min(self.max_seq_len);
        let ids: Vec<i64> = raw_ids.iter().take(seq_len).map(|&v| v as i64).collect();
        let mask = vec![1_i64; seq_len];
        let pos: Vec<i64> = (0..seq_len as i64).collect();
        let _ = self.pad_token_id;

        let ids_tensor = ort::value::Tensor::from_array(([1_usize, seq_len], ids))
            .map_err(|e| RerankError::Inference(format!("failed to build input_ids: {e}")))?;
        let mask_tensor = ort::value::Tensor::from_array(([1_usize, seq_len], mask))
            .map_err(|e| RerankError::Inference(format!("failed to build attention_mask: {e}")))?;

        let mut named_inputs: Vec<(String, ort::session::SessionInputValue<'_>)> =
            Vec::with_capacity(3 + self.past_kv_inputs.len());
        named_inputs.push(("input_ids".to_string(), ids_tensor.into()));
        named_inputs.push(("attention_mask".to_string(), mask_tensor.into()));

        if self.expects_position_ids {
            let pos_tensor = ort::value::Tensor::from_array(([1_usize, seq_len], pos))
                .map_err(|e| {
                    RerankError::Inference(format!("failed to build position_ids: {e}"))
                })?;
            named_inputs.push(("position_ids".to_string(), pos_tensor.into()));
        }
        for (kv_name, kv_heads, head_dim) in &self.past_kv_inputs {
            let empty_kv = ort::value::Tensor::<f32>::from_array((
                [1_usize, *kv_heads, 0_usize, *head_dim],
                Vec::<f32>::new(),
            ))
            .map_err(|e| {
                RerankError::Inference(format!("failed to build empty KV '{kv_name}': {e}"))
            })?;
            named_inputs.push((kv_name.clone(), empty_kv.into()));
        }

        let mut session = session_mutex
            .lock()
            .map_err(|_| RerankError::Inference("ORT reranker mutex poisoned".to_string()))?;

        let outputs = session
            .run(named_inputs)
            .map_err(|e| RerankError::Inference(format!("ORT reranker inference failed: {e}")))?;

        let out_idx = self
            .logits_output_idx
            .min(outputs.len().saturating_sub(1));
        let (shape, data) = outputs[out_idx]
            .try_extract_tensor::<f32>()
            .map_err(|e| RerankError::Inference(format!("failed to extract logits tensor: {e}")))?;

        if shape.len() != 3 {
            return Err(RerankError::Inference(format!(
                "expected 3D logits [1, seq_len, vocab], got shape {:?}",
                shape
            )));
        }
        let out_seq = usize::try_from(shape[1]).unwrap_or(0);
        let vocab = usize::try_from(shape[2]).unwrap_or(0);
        if out_seq == 0 || vocab <= self.yes_token_id.max(self.no_token_id) {
            return Err(RerankError::Inference(format!(
                "invalid logits shape {:?} for yes={} no={}",
                shape, self.yes_token_id, self.no_token_id
            )));
        }

        let last_offset = (out_seq - 1) * vocab;
        let yes_logit = data[last_offset + self.yes_token_id];
        let no_logit = data[last_offset + self.no_token_id];
        Ok(yes_no_logits_to_probability(yes_logit, no_logit))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn yes_no_logit_probability_is_monotonic_and_bounded() {
        let p_high = yes_no_logits_to_probability(6.0, -2.0);
        let p_mid = yes_no_logits_to_probability(1.0, 1.0);
        let p_low = yes_no_logits_to_probability(-4.0, 4.0);
        assert!(p_high > 0.999);
        assert!((p_mid - 0.5).abs() < 1e-5);
        assert!(p_low < 0.001);
        assert!((yes_no_logits_to_probability(f32::NAN, 1.0) - 0.5).abs() < 1e-5);
    }

    #[test]
    fn prompt_template_matches_qwen3_reranker_chat_format() {
        let p = format_qwen3_reranker_prompt(
            QWEN3_RERANKER_DEFAULT_INSTRUCTION,
            "SQL injection CWE-89",
            "CWE-89 parameterized queries prevent SQL injection.",
        );
        assert!(p.contains("<|im_start|>system"));
        assert!(p.contains("can only be \"yes\" or \"no\""));
        assert!(p.contains("<Query>: SQL injection CWE-89"));
        assert!(p.ends_with("<|im_start|>assistant\n<think>\n\n</think>\n\n"));
    }

    #[test]
    fn rejects_pickle_and_symlink_artifacts_before_loading() {
        let dir = tempdir().unwrap();
        let bad_pt = dir.path().join("rerank.pt");
        fs::write(&bad_pt, b"pickle").unwrap();
        let err = OnnxReranker::load(OnnxRerankerConfig::qwen3_reranker_0_6b(bad_pt)).unwrap_err();
        assert!(matches!(err, RerankError::WeightSecurity(_)));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real = dir.path().join("real.onnx");
            fs::write(&real, b"onnx").unwrap();
            let link = dir.path().join("link.onnx");
            symlink(&real, &link).unwrap();
            let err2 = OnnxReranker::load(OnnxRerankerConfig::qwen3_reranker_0_6b(link)).unwrap_err();
            assert!(matches!(err2, RerankError::SymlinkRejected { .. }));
        }
    }

    #[test]
    fn optional_live_qwen3_reranker_if_env_set() {
        let Ok(raw_path) = std::env::var("VAEGIS_TEST_RERANK_ONNX") else {
            return;
        };
        let path = PathBuf::from(raw_path);
        if !path.is_file() {
            return;
        }
        let reranker = OnnxReranker::load(OnnxRerankerConfig::qwen3_reranker_0_6b(path))
            .expect("live Qwen3-Reranker-0.6B ONNX should load");
        assert_eq!(reranker.mode(), RerankEngineMode::OnnxCpu);
        let relevant = reranker
            .score_pair(
                "lỗ hổng thực thi mã từ xa Fortinet FortiWeb",
                "CVE-2026-142383 [CISA KEV]: Fortinet FortiWeb remote code execution vulnerability",
            )
            .expect("score relevant");
        let irrelevant = reranker
            .score_pair(
                "lỗ hổng thực thi mã từ xa Fortinet FortiWeb",
                "Philips Hue Bridge HomeKit Pair-Setup Default Password Authentication",
            )
            .expect("score irrelevant");
        assert!(
            relevant > irrelevant && relevant > 0.5,
            "expected relevant ({relevant:.4}) > irrelevant ({irrelevant:.4})"
        );
    }
}
