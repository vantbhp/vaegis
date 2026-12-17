//! Native CPU-Only Multilingual Dense Embedding Engine (`ort` ONNX Runtime, `0 GB VRAM`, `NET TX: 0 B`).
//!
//! Designed as a clean, reusable CPU embedding runtime supporting Matryoshka Representation Learning
//! (MRL) truncation, symmetric per-row INT8 quantization (`VAEGINT8`), optional SHA-256 weight pinning,
//! symlink & pickle rejection (CVE-2026-15976), dynamic 2D/3D ONNX output handling, and a bit-exact
//! deterministic signed-feature-hashing fallback compatible with `build_offline_snapshot.py`.

#[cfg(feature = "onnx-runtime")]
use crate::hw_probe::detect_performance_cores;
use crate::runtime::{validate_weight_extension, WeightFormat, WeightSecurityError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use thiserror::Error;

/// Canonical model identifier for Qwen3-Embedding-0.6B (VAegis Community primary embedder, Apache-2.0, MRL 32..=1024).
pub const QWEN3_EMBED_0_6B_MODEL_ID: &str = "Qwen3-Embedding-0.6B";

/// Default Matryoshka (MRL) truncated embedding dimension for `Qwen3-Embedding-0.6B`
/// (keeps 168K INT8 vectors compact at ~41 MiB while preserving multilingual VI/EN + code recall).
pub const QWEN3_EMBED_0_6B_DIM: usize = 256;

/// Default task instruction prefix for `Qwen3-Embedding-0.6B` query encoding.
pub const QWEN3_EMBED_DEFAULT_QUERY_PREFIX: &str = "Instruct: Given a cybersecurity or compliance query, retrieve relevant CVE, CWE, MITRE ATT&CK, OSV, or regulatory documents\nQuery: ";

/// Canonical model identifier for Snowflake Arctic Embed Medium v2.0 (Non-CN Enterprise option, MRL-capable).
pub const ARCTIC_EMBED_M_V2_MODEL_ID: &str = "snowflake-arctic-embed-m-v2.0";

/// Default Matryoshka (MRL) truncated embedding dimension for `snowflake-arctic-embed-m-v2.0`.
pub const ARCTIC_EMBED_M_V2_DIM: usize = 256;

/// Canonical model identifier for Multilingual E5 Small (`intfloat/multilingual-e5-small`).
pub const MULTILINGUAL_E5_SMALL_MODEL_ID: &str = "multilingual-e5-small";

/// Native dense embedding dimension for `multilingual-e5-small`.
pub const MULTILINGUAL_E5_SMALL_DIM: usize = 384;

/// Default dimension for the deterministic signed-feature-hashing offline fallback embedder.
pub const DETERMINISTIC_HASH_DEFAULT_DIM: usize = 128;

/// Maximum number of recent embedding vectors retained in the process-local in-memory LRU cache.
pub const EMBED_CACHE_CAPACITY: usize = 256;

/// Default micro-batch size for CPU ONNX document batch embedding (keeps L2/L3 cache hot).
#[cfg(feature = "onnx-runtime")]
const ONNX_EMBED_BATCH_SIZE: usize = 16;

/// Execution backend currently active inside [`OnnxEmbedder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbedEngineMode {
    /// Native CPU-only ONNX Runtime session (`0 GB VRAM`, `GraphOptimizationLevel::Level3`).
    OnnxCpu,
    /// Deterministic signed-feature-hashing fallback (BLAKE2b-64 unigrams + bigrams, zero model I/O).
    DeterministicHashFallback,
}

impl EmbedEngineMode {
    /// Compact human-readable status label suitable for CLI / TUI / Desktop badges.
    pub fn short_label(&self) -> &'static str {
        match self {
            EmbedEngineMode::OnnxCpu => "ONNX CPU",
            EmbedEngineMode::DeterministicHashFallback => "HASH FALLBACK",
        }
    }
}

/// Token pooling strategy applied when an ONNX embedding model emits 3D `last_hidden_state`
/// `[batch, seq_len, hidden_dim]` tensors rather than pre-pooled 2D `[batch, hidden_dim]` outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolingStrategy {
    /// First token (`CLS` / `<s>`) representation (used by Snowflake Arctic Embed v2.0, BGE).
    Cls,
    /// Attention-mask weighted mean pooling across non-padding tokens (used by Multilingual E5).
    Mean,
    /// Last non-padding token representation (used by causal-LM embedders such as `Qwen3-Embedding-0.6B`).
    LastToken,
}

/// Complete specification for a multilingual dense embedding model or deterministic hash fallback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddingModelSpec {
    pub model_id: String,
    pub output_dim: usize,
    pub max_seq_len: usize,
    pub pooling: PoolingStrategy,
    pub query_prefix: String,
    pub document_prefix: String,
    #[serde(default)]
    pub expected_onnx_sha256: Option<String>,
    #[serde(default)]
    pub expected_tokenizer_sha256: Option<String>,
}

impl EmbeddingModelSpec {
    /// Official preset for `Qwen/Qwen3-Embedding-0.6B` (VAegis Community primary multilingual
    /// embedder, Apache-2.0, `LastToken` pooling with `<|endoftext|>` EOS, MRL `32..=1024`, default `256D`).
    pub fn qwen3_embedding_0_6b(output_dim: usize) -> Self {
        let resolved_dim = if output_dim == 0 {
            QWEN3_EMBED_0_6B_DIM
        } else {
            output_dim.clamp(32, 1024)
        };
        Self {
            model_id: QWEN3_EMBED_0_6B_MODEL_ID.to_string(),
            output_dim: resolved_dim,
            max_seq_len: 512,
            pooling: PoolingStrategy::LastToken,
            query_prefix: QWEN3_EMBED_DEFAULT_QUERY_PREFIX.to_string(),
            document_prefix: String::new(),
            expected_onnx_sha256: None,
            expected_tokenizer_sha256: None,
        }
    }

    /// Official preset for `Snowflake/snowflake-arctic-embed-m-v2.0` (CLS pooling, MRL truncation,
    /// `"query: "` prefix on queries, empty prefix on documents).
    ///
    /// Leaves `expected_onnx_sha256` and `expected_tokenizer_sha256` as `None` by default;
    /// callers enforcing cryptographic pinning should supply verified 64-hex SHA-256 digests.
    pub fn snowflake_arctic_embed_m_v2(output_dim: usize) -> Self {
        let resolved_dim = if output_dim == 0 {
            ARCTIC_EMBED_M_V2_DIM
        } else {
            output_dim
        };
        Self {
            model_id: ARCTIC_EMBED_M_V2_MODEL_ID.to_string(),
            output_dim: resolved_dim,
            max_seq_len: 512,
            pooling: PoolingStrategy::Cls,
            query_prefix: "query: ".to_string(),
            document_prefix: String::new(),
            expected_onnx_sha256: None,
            expected_tokenizer_sha256: None,
        }
    }

    /// Official preset for `intfloat/multilingual-e5-small` (384D, Mean pooling,
    /// `"query: "` prefix on queries, `"passage: "` prefix on documents).
    pub fn multilingual_e5_small() -> Self {
        Self {
            model_id: MULTILINGUAL_E5_SMALL_MODEL_ID.to_string(),
            output_dim: MULTILINGUAL_E5_SMALL_DIM,
            max_seq_len: 512,
            pooling: PoolingStrategy::Mean,
            query_prefix: "query: ".to_string(),
            document_prefix: "passage: ".to_string(),
            expected_onnx_sha256: None,
            expected_tokenizer_sha256: None,
        }
    }

    /// Preset descriptor for the deterministic BLAKE2b signed-feature-hashing fallback embedder.
    pub fn deterministic_hash(dim: usize) -> Self {
        let resolved_dim = if dim == 0 {
            DETERMINISTIC_HASH_DEFAULT_DIM
        } else {
            dim
        };
        Self {
            model_id: format!("deterministic-hash-{resolved_dim}"),
            output_dim: resolved_dim,
            max_seq_len: 512,
            pooling: PoolingStrategy::Mean,
            query_prefix: String::new(),
            document_prefix: String::new(),
            expected_onnx_sha256: None,
            expected_tokenizer_sha256: None,
        }
    }

    /// Infers [`EmbeddingModelSpec`] (`model_id`, `output_dim`, `pooling`, query/document prefixes)
    /// from an ONNX model path (including parent folder names such as `.../arctic-embed-m-v2/onnx/model_int8.onnx`)
    /// and optional snapshot `manifest.json` metadata (`embed_model`, `vector_dim`).
    pub fn from_model_path_and_manifest(
        model_path: &Path,
        manifest_model: Option<&str>,
        manifest_dim: Option<usize>,
    ) -> Self {
        let path_lower = model_path.to_string_lossy().to_ascii_lowercase();
        let manifest_trimmed = manifest_model
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let manifest_lower = manifest_trimmed
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let valid_dim = manifest_dim.filter(|&d| d > 0);

        let hint = if !manifest_lower.is_empty() {
            format!("{manifest_lower} {path_lower}")
        } else {
            path_lower.clone()
        };

        if hint.contains("qwen3-embedding")
            || hint.contains("qwen3_embedding")
            || hint.contains("embed_qwen3")
            || hint.contains("embed-qwen3")
            || (hint.contains("qwen3") && hint.contains("embed"))
        {
            let dim = valid_dim.unwrap_or(QWEN3_EMBED_0_6B_DIM);
            return Self::qwen3_embedding_0_6b(dim);
        }

        if hint.contains("arctic-embed-m-v2")
            || hint.contains("arctic_embed_m_v2")
            || hint.contains("snowflake-arctic-embed")
            || hint.contains("arctic")
        {
            let dim = valid_dim.unwrap_or(ARCTIC_EMBED_M_V2_DIM);
            return Self::snowflake_arctic_embed_m_v2(dim);
        }

        if hint.contains("multilingual-e5")
            || hint.contains("multilingual_e5")
            || hint.contains("e5-small")
            || hint.contains("e5_small")
            || hint.contains("e5-base")
            || hint.contains("e5_base")
            || hint.contains("e5-large")
            || hint.contains("e5_large")
        {
            let mut spec = Self::multilingual_e5_small();
            if hint.contains("e5-large") || hint.contains("e5_large") {
                spec.model_id = manifest_trimmed
                    .map(canonical_model_basename)
                    .unwrap_or_else(|| "multilingual-e5-large".to_string());
                spec.output_dim = valid_dim.unwrap_or(1024);
            } else if hint.contains("e5-base") || hint.contains("e5_base") {
                spec.model_id = manifest_trimmed
                    .map(canonical_model_basename)
                    .unwrap_or_else(|| "multilingual-e5-base".to_string());
                spec.output_dim = valid_dim.unwrap_or(768);
            } else {
                spec.output_dim = valid_dim.unwrap_or(MULTILINGUAL_E5_SMALL_DIM);
            }
            return spec;
        }

        if manifest_lower.starts_with("deterministic-hash")
            || manifest_lower == "hash"
            || path_lower.contains("deterministic-hash")
        {
            let dim = valid_dim.unwrap_or(DETERMINISTIC_HASH_DEFAULT_DIM);
            return Self::deterministic_hash(dim);
        }

        let inferred_id = manifest_trimmed
            .map(canonical_model_basename)
            .or_else(|| infer_model_id_from_path(model_path))
            .unwrap_or_else(|| "custom-onnx-embed".to_string());

        let pooling = if hint.contains("bge") {
            PoolingStrategy::Cls
        } else {
            PoolingStrategy::Mean
        };

        Self {
            model_id: inferred_id,
            output_dim: valid_dim.unwrap_or(384),
            max_seq_len: 512,
            pooling,
            query_prefix: String::new(),
            document_prefix: String::new(),
            expected_onnx_sha256: None,
            expected_tokenizer_sha256: None,
        }
    }
}

/// Errors returned by [`OnnxEmbedder`].
#[derive(Debug, Error)]
pub enum EmbedError {
    #[error("embedding weight security failure: {0}")]
    WeightSecurity(#[from] WeightSecurityError),

    #[error("ONNX embedder requires an '.onnx' artifact, got '.{actual}'")]
    NonOnnxModel { actual: String },

    #[error("refusing to load symlink artifact '{path}'")]
    SymlinkRejected { path: String },

    #[error("missing required {kind} artifact at '{path}'")]
    MissingArtifact { kind: String, path: String },

    #[error("invalid embedding configuration: {0}")]
    InvalidConfig(String),

    #[error("ONNX Runtime unavailable: {0}")]
    RuntimeUnavailable(String),

    #[error("tokenizer error: {0}")]
    Tokenization(String),

    #[error("ONNX embedding inference error: {0}")]
    Inference(String),

    #[error("I/O error while loading embedding artifact: {0}")]
    Io(#[from] std::io::Error),
}

/// Configuration used to initialize a native CPU [`OnnxEmbedder`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnnxEmbedderConfig {
    pub onnx_path: PathBuf,
    #[serde(default)]
    pub tokenizer_path: Option<PathBuf>,
    pub spec: EmbeddingModelSpec,
}

// =============================================================================
// Pure-Rust Math, MRL Truncation, Quantization & Bit-Exact Hash Embedding
// =============================================================================

/// Truncates `vec` to `target_dim` (Matryoshka MRL truncation) and applies L2 normalization.
///
/// Non-finite (`NaN`/`Inf`) components are sanitized to `0.0` prior to normalization so the output
/// never propagates `NaN`. Returns an empty vector if `vec` is empty or `target_dim == 0`.
pub fn l2_normalize_truncate(vec: &[f32], target_dim: usize) -> Vec<f32> {
    if vec.is_empty() || target_dim == 0 {
        return Vec::new();
    }
    let len = vec.len().min(target_dim);
    let mut out = Vec::with_capacity(len);
    let mut sum_sq = 0.0_f64;

    for &raw in &vec[..len] {
        let v = if raw.is_finite() { raw } else { 0.0 };
        out.push(v);
        let vf = v as f64;
        sum_sq += vf * vf;
    }

    let norm = sum_sq.sqrt();
    if norm > 1e-12 && norm.is_finite() {
        let inv = 1.0_f64 / norm;
        for v in &mut out {
            *v = ((*v as f64) * inv) as f32;
        }
    } else {
        out.fill(0.0);
    }

    out
}

/// Applies symmetric per-row INT8 quantization (`q = round(x / scale)` clamped to `[-127, 127]`).
///
/// 100% compatible with the VAegis `VAEGINT8` sidecar binary format (`vectors_int8.bin`) and
/// `build_offline_snapshot.py::quantize_vector_int8`.
pub fn quantize_symmetric_int8(vec: &[f32]) -> (Vec<i8>, f32) {
    if vec.is_empty() {
        return (Vec::new(), 1.0);
    }

    let mut max_abs = 0.0_f64;
    for &raw in vec {
        if raw.is_finite() {
            let a = (raw as f64).abs();
            if a > max_abs {
                max_abs = a;
            }
        }
    }

    let scale_f64 = if max_abs > 1e-12 {
        max_abs / 127.0
    } else {
        1.0
    };
    let inv_scale = 1.0_f64 / scale_f64;

    let mut quantized = Vec::with_capacity(vec.len());
    for &raw in vec {
        let v = if raw.is_finite() { raw as f64 } else { 0.0 };
        let q = (v * inv_scale)
            .round_ties_even()
            .clamp(-127.0, 127.0) as i8;
        quantized.push(q);
    }

    (quantized, scale_f64 as f32)
}

/// Pools a 3D ONNX `last_hidden_state` buffer (`[batch_size, seq_len, hidden_dim]`) using
/// [`PoolingStrategy::Cls`] or attention-mask-weighted [`PoolingStrategy::Mean`], followed by
/// Matryoshka MRL truncation and L2 normalization via [`l2_normalize_truncate`].
pub fn pool_hidden_states(
    data: &[f32],
    batch_size: usize,
    seq_len: usize,
    hidden_dim: usize,
    attention_mask: &[i64],
    strategy: PoolingStrategy,
    target_dim: usize,
) -> Result<Vec<Vec<f32>>, EmbedError> {
    if batch_size == 0 || seq_len == 0 || hidden_dim == 0 {
        return Err(EmbedError::Inference(format!(
            "invalid 3D hidden state shape [{batch_size}, {seq_len}, {hidden_dim}]"
        )));
    }
    let expected = batch_size
        .checked_mul(seq_len)
        .and_then(|n| n.checked_mul(hidden_dim))
        .ok_or_else(|| EmbedError::Inference("hidden state dimension overflow".to_string()))?;
    if data.len() < expected {
        return Err(EmbedError::Inference(format!(
            "hidden state buffer too short: got {}, expected at least {}",
            data.len(),
            expected
        )));
    }

    let mut results = Vec::with_capacity(batch_size);
    match strategy {
        PoolingStrategy::Cls => {
            for row in 0..batch_size {
                let start = row * seq_len * hidden_dim;
                let cls_slice = &data[start..start + hidden_dim];
                results.push(l2_normalize_truncate(cls_slice, target_dim));
            }
        }
        PoolingStrategy::Mean => {
            let mut acc = vec![0.0_f64; hidden_dim];
            let mut mean_f32 = vec![0.0_f32; hidden_dim];
            for row in 0..batch_size {
                acc.fill(0.0);
                let mut valid_tokens = 0_usize;
                for tok in 0..seq_len {
                    let mask_val = attention_mask
                        .get(row * seq_len + tok)
                        .copied()
                        .unwrap_or(1);
                    if mask_val <= 0 {
                        continue;
                    }
                    valid_tokens += 1;
                    let base = (row * seq_len + tok) * hidden_dim;
                    for (h, acc_slot) in acc.iter_mut().enumerate() {
                        let v = data[base + h];
                        if v.is_finite() {
                            *acc_slot += v as f64;
                        }
                    }
                }
                let denom = valid_tokens.max(1) as f64;
                for (dst, &sum) in mean_f32.iter_mut().zip(acc.iter()) {
                    *dst = (sum / denom) as f32;
                }
                results.push(l2_normalize_truncate(&mean_f32, target_dim));
            }
        }
        PoolingStrategy::LastToken => {
            for row in 0..batch_size {
                let mut last_idx = 0_usize;
                for tok in 0..seq_len {
                    let mask_val = attention_mask
                        .get(row * seq_len + tok)
                        .copied()
                        .unwrap_or(1);
                    if mask_val > 0 {
                        last_idx = tok;
                    }
                }
                let start = (row * seq_len + last_idx) * hidden_dim;
                let slice = &data[start..start + hidden_dim];
                results.push(l2_normalize_truncate(slice, target_dim));
            }
        }
    }

    Ok(results)
}

/// Minimal zero-dependency RFC 7693 BLAKE2b (unkeyed, 8-byte digest read as little-endian `u64`).
/// Matches Python `int.from_bytes(hashlib.blake2b(data, digest_size=8).digest(), "little")` bit-for-bit.
fn blake2b_64(data: &[u8]) -> u64 {
    const IV: [u64; 8] = [
        0x6a09_e667_f3bc_c908,
        0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b,
        0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1,
        0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b,
        0x5be0_cd19_137e_2179,
    ];
    const SIGMA: [[usize; 16]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];

    #[inline(always)]
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }

    fn compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
        let mut m = [0_u64; 16];
        for (slot, chunk) in m.iter_mut().zip(block.as_chunks::<8>().0.iter()) {
            *slot = u64::from_le_bytes(*chunk);
        }

        let mut v = [0_u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }

        for round in 0..12 {
            let s = &SIGMA[round % 10];
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for (i, slot) in h.iter_mut().enumerate() {
            *slot ^= v[i] ^ v[i + 8];
        }
    }

    let mut h = IV;
    // Parameter block: fanout=1, depth=1, key_len=0, digest_len=8
    h[0] ^= 0x0101_0000 ^ 8;

    let mut block = [0_u8; 128];
    if data.is_empty() {
        compress(&mut h, &block, 0, true);
        return h[0];
    }

    let mut offset = 0_usize;
    while data.len() - offset > 128 {
        block.copy_from_slice(&data[offset..offset + 128]);
        offset += 128;
        compress(&mut h, &block, offset as u128, false);
    }

    let rem = data.len() - offset;
    block.fill(0);
    block[..rem].copy_from_slice(&data[offset..]);
    compress(&mut h, &block, data.len() as u128, true);
    h[0]
}

/// Extracts up to `max_tokens` ASCII `[a-zA-Z0-9_\-./]+` tokens from already-lowercased text,
/// matching `build_offline_snapshot.py::_TOKEN_RE.findall(text.lower())[:160]`.
fn extract_hash_tokens(lower: &str, max_tokens: usize) -> Vec<&str> {
    let bytes = lower.as_bytes();
    let mut tokens = Vec::new();
    let mut idx = 0_usize;

    while idx < bytes.len() && tokens.len() < max_tokens {
        while idx < bytes.len() && !is_hash_token_byte(bytes[idx]) {
            idx += 1;
        }
        let start = idx;
        while idx < bytes.len() && is_hash_token_byte(bytes[idx]) {
            idx += 1;
        }
        if idx > start {
            tokens.push(&lower[start..idx]);
        }
    }

    tokens
}

#[inline]
fn is_hash_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/')
}

/// Computes a deterministic signed-feature-hashing L2-normalized `f32` embedding (unigrams + bigrams).
///
/// Exact Rust port of `build_offline_snapshot.py::deterministic_hash_embedding` (`[a-zA-Z0-9_\-./]+`,
/// up to 160 tokens, BLAKE2b-64 signed bucket projection).
pub fn deterministic_hash_embed_f32(text: &str, dim: usize) -> Vec<f32> {
    const MAX_HASH_TOKENS: usize = 160;
    if dim == 0 {
        return Vec::new();
    }

    let lower = text.to_lowercase();
    let tokens = extract_hash_tokens(&lower, MAX_HASH_TOKENS);
    let mut vec = vec![0.0_f64; dim];

    if tokens.is_empty() {
        vec[0] = 1.0;
        return vec.into_iter().map(|v| v as f32).collect();
    }

    let dim_u64 = dim as u64;
    let mut prev = "";
    for (i, &tok) in tokens.iter().enumerate() {
        let h_val = blake2b_64(tok.as_bytes());
        let bucket = (h_val % dim_u64) as usize;
        vec[bucket] += if (h_val >> 63) == 0 { 1.0 } else { -1.0 };

        if i > 0 {
            let mut bigram = String::with_capacity(prev.len() + 2 + tok.len());
            bigram.push_str(prev);
            bigram.push_str("::");
            bigram.push_str(tok);
            let h2 = blake2b_64(bigram.as_bytes());
            let b2 = (h2 % dim_u64) as usize;
            vec[b2] += if (h2 >> 63) == 0 { 1.0 } else { -1.0 };
        }
        prev = tok;
    }

    let norm = vec.iter().map(|&v| v * v).sum::<f64>().sqrt();
    if norm > 0.0 && norm.is_finite() {
        let inv = 1.0_f64 / norm;
        vec.into_iter().map(|v| (v * inv) as f32).collect()
    } else {
        vec.into_iter().map(|v| v as f32).collect()
    }
}

/// Computes a deterministic signed-feature-hashing INT8 embedding compatible 100% with
/// `build_offline_snapshot.py` (`VAEGINT8` sidecars generated with `--embed-model deterministic-hash-*`).
pub fn deterministic_hash_embed_int8(text: &str, dim: usize) -> Vec<i8> {
    let f32_vec = deterministic_hash_embed_f32(text, dim);
    quantize_symmetric_int8(&f32_vec).0
}

// =============================================================================
// Bounded Process-Local LRU Cache & Security Helpers
// =============================================================================

#[derive(Debug, Default)]
struct EmbedLruCache {
    entries: VecDeque<([u8; 32], Vec<f32>)>,
    hits: u64,
}

impl EmbedLruCache {
    fn get(&mut self, key: &[u8; 32]) -> Option<Vec<f32>> {
        let pos = self.entries.iter().position(|(k, _)| k == key)?;
        let entry = self.entries.remove(pos)?;
        let val = entry.1.clone();
        self.entries.push_back(entry);
        self.hits = self.hits.saturating_add(1);
        Some(val)
    }

    fn insert(&mut self, key: [u8; 32], value: Vec<f32>) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == &key) {
            self.entries.remove(pos);
        } else if self.entries.len() >= EMBED_CACHE_CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back((key, value));
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.hits = 0;
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn hits(&self) -> u64 {
        self.hits
    }
}

fn reject_if_symlink(path: &Path) -> Result<(), EmbedError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(EmbedError::SymlinkRejected {
            path: path.display().to_string(),
        }),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(EmbedError::Io(e)),
    }
}

fn verify_file_sha256_streaming_optional(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<String, EmbedError> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(EmbedError::MissingArtifact {
                kind: "onnx".to_string(),
                path: path.display().to_string(),
            });
        }
        Err(e) => return Err(EmbedError::Io(e)),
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
            return Err(EmbedError::WeightSecurity(
                WeightSecurityError::MissingExpectedHash {
                    path: path.display().to_string(),
                },
            ));
        }
        if actual != expected_norm {
            return Err(EmbedError::WeightSecurity(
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
) -> Result<String, WeightSecurityError> {
    let actual = hex::encode(Sha256::digest(bytes));
    if let Some(expected_raw) = expected_sha256 {
        let expected_norm = expected_raw.trim().to_ascii_lowercase();
        if expected_norm.len() != 64 || !expected_norm.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(WeightSecurityError::MissingExpectedHash {
                path: path.display().to_string(),
            });
        }
        if actual != expected_norm {
            return Err(WeightSecurityError::HashMismatch {
                path: path.display().to_string(),
                expected: expected_norm,
                actual,
            });
        }
    }
    Ok(actual)
}

fn resolve_tokenizer_path(
    onnx_path: &Path,
    explicit_tokenizer: Option<&Path>,
) -> Result<PathBuf, EmbedError> {
    if let Some(tok) = explicit_tokenizer {
        reject_if_symlink(tok)?;
        if !tok.is_file() {
            return Err(EmbedError::MissingArtifact {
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

    Err(EmbedError::MissingArtifact {
        kind: "tokenizer.json".to_string(),
        path: same_dir_tok.display().to_string(),
    })
}

fn canonical_model_basename(raw: &str) -> String {
    let trimmed = raw.trim();
    let tail = trimmed.rsplit('/').next().unwrap_or(trimmed);
    tail.to_ascii_lowercase().replace('_', "-")
}

fn strip_quant_suffix(key: &str) -> &str {
    for suffix in ["-onnx", "-int8", "-q8", "-fp16", "-fp32"] {
        if let Some(stripped) = key.strip_suffix(suffix).filter(|s| !s.is_empty()) {
            return stripped;
        }
    }
    key
}

fn infer_model_id_from_path(model_path: &Path) -> Option<String> {
    let parent = model_path.parent()?;
    let parent_name = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if parent_name.eq_ignore_ascii_case("onnx") {
        let gp_name = parent
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty());
        if let Some(name) = gp_name {
            return Some(canonical_model_basename(name));
        }
    } else if !parent_name.is_empty() {
        return Some(canonical_model_basename(parent_name));
    }

    model_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(canonical_model_basename)
}

// =============================================================================
// Shared CPU-Only ONNX Runtime Environment (`ort = "2.0.0-rc.15"`)
// =============================================================================

/// Delegates to the single process-wide CPU-only ONNX Runtime environment in `guard_onnx`
/// so `AiGuardEngine` and `OnnxEmbedder` safely coexist in the same process.
#[cfg(feature = "onnx-runtime")]
pub(crate) fn shared_cpu_ort_env() -> Result<&'static ort::environment::Environment, String> {
    crate::guard_onnx::shared_cpu_ort_env()
}

// =============================================================================
// Native CPU ONNX Multilingual Embedder (`OnnxEmbedder`)
// =============================================================================

/// Air-gapped, CPU-only (`0 GB VRAM`, `NET TX: 0 B`) multilingual dense embedding engine
/// backed by ONNX Runtime (`ort`) or deterministic BLAKE2b signed-feature-hashing fallback.
pub struct OnnxEmbedder {
    mode: EmbedEngineMode,
    spec: EmbeddingModelSpec,
    #[cfg(feature = "onnx-runtime")]
    session: Option<Mutex<ort::session::Session>>,
    #[cfg(feature = "onnx-runtime")]
    tokenizer: Option<tokenizers::Tokenizer>,
    #[cfg(feature = "onnx-runtime")]
    expects_token_type_ids: bool,
    #[cfg(feature = "onnx-runtime")]
    expects_position_ids: bool,
    #[cfg(feature = "onnx-runtime")]
    past_kv_inputs: Vec<(String, usize, usize)>,
    #[cfg(feature = "onnx-runtime")]
    preferred_output_idx: usize,
    #[cfg(feature = "onnx-runtime")]
    pad_token_id: i64,
    #[cfg(feature = "onnx-runtime")]
    eos_token_id: Option<i64>,
    cache: Mutex<EmbedLruCache>,
    onnx_sha256: Option<String>,
    tokenizer_sha256: Option<String>,
}

impl std::fmt::Debug for OnnxEmbedder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("OnnxEmbedder");
        s.field("mode", &self.mode)
            .field("spec", &self.spec)
            .field("onnx_sha256", &self.onnx_sha256)
            .field("tokenizer_sha256", &self.tokenizer_sha256);
        #[cfg(feature = "onnx-runtime")]
        {
            s.field("expects_token_type_ids", &self.expects_token_type_ids)
                .field("preferred_output_idx", &self.preferred_output_idx)
                .field("pad_token_id", &self.pad_token_id);
        }
        s.finish()
    }
}

impl OnnxEmbedder {
    /// Loads a native CPU ONNX embedding model from disk after enforcing VAegis Layer-4 security
    /// invariants (no symlinks, no pickle formats, zero-TOCTOU in-memory read, optional SHA-256 lock).
    pub fn load(cfg: OnnxEmbedderConfig) -> Result<Self, EmbedError> {
        if cfg.spec.output_dim == 0 {
            return Err(EmbedError::InvalidConfig(
                "output_dim must be > 0".to_string(),
            ));
        }
        if cfg.spec.max_seq_len == 0 {
            return Err(EmbedError::InvalidConfig(
                "max_seq_len must be > 0".to_string(),
            ));
        }

        // 1. Reject symlinks BEFORE inspecting or reading files.
        reject_if_symlink(&cfg.onnx_path)?;

        // 2. Enforce CVE-2026-15976 pickle ban and strictly require `.onnx`.
        let fmt = validate_weight_extension(&cfg.onnx_path)?;
        if fmt != WeightFormat::Onnx {
            return Err(EmbedError::NonOnnxModel {
                actual: fmt.as_str().to_string(),
            });
        }

        // 3. Verify ONNX artifact via streaming SHA-256 (avoids double-buffering 500+ MiB weights).
        let onnx_sha256 = verify_file_sha256_streaming_optional(
            &cfg.onnx_path,
            cfg.spec.expected_onnx_sha256.as_deref(),
        )?;

        // 4. Resolve companion `tokenizer.json` (same directory or parent `../tokenizer.json`).
        let tok_path = resolve_tokenizer_path(&cfg.onnx_path, cfg.tokenizer_path.as_deref())?;
        let tok_bytes = fs::read(&tok_path)?;
        let tokenizer_sha256 = verify_bytes_sha256_optional(
            &tok_path,
            &tok_bytes,
            cfg.spec.expected_tokenizer_sha256.as_deref(),
        )?;

        // 5. Build CPU-only ORT session (`0 GB VRAM`, Level3 graph opt, P-core threads).
        #[cfg(feature = "onnx-runtime")]
        {
            let tokenizer = tokenizers::from_bytes(&tok_bytes).map_err(|e| {
                EmbedError::Tokenization(format!(
                    "failed to load tokenizer '{}': {e}",
                    tok_path.display()
                ))
            })?;

            let env = shared_cpu_ort_env().map_err(EmbedError::RuntimeUnavailable)?;
            let cpu_ep = ort::ep::CPU::default().with_arena_allocator(true).build();
            let perf_threads = detect_performance_cores().clamp(2, 8);

            let mut builder = ort::session::Session::builder(env)
                .map_err(|e| {
                    EmbedError::RuntimeUnavailable(format!(
                        "failed to initialize ORT SessionBuilder: {e}"
                    ))
                })?
                .with_auto_device(ort::session::builder::AutoDevicePolicy::PreferCPU)
                .map_err(|e| {
                    EmbedError::RuntimeUnavailable(format!(
                        "failed to enforce PreferCPU policy: {e}"
                    ))
                })?
                .with_execution_providers([cpu_ep])
                .map_err(|e| {
                    EmbedError::RuntimeUnavailable(format!(
                        "failed to enforce CPUExecutionProvider: {e}"
                    ))
                })?
                .with_optimization_level(ort::session::builder::GraphOptimizationLevel::Level3)
                .map_err(|e| {
                    EmbedError::RuntimeUnavailable(format!(
                        "failed to configure ORT Level3 optimization: {e}"
                    ))
                })?
                .with_intra_threads(perf_threads)
                .map_err(|e| {
                    EmbedError::RuntimeUnavailable(format!(
                        "failed to configure ORT CPU intra threads: {e}"
                    ))
                })?
                .with_inter_threads(1)
                .map_err(|e| {
                    EmbedError::RuntimeUnavailable(format!(
                        "failed to configure ORT CPU inter threads: {e}"
                    ))
                })?
                .with_parallel_execution(false)
                .map_err(|e| {
                    EmbedError::RuntimeUnavailable(format!(
                        "failed to configure ORT sequential execution: {e}"
                    ))
                })?;

            let session = builder.commit_from_file(&cfg.onnx_path).map_err(|e| {
                EmbedError::RuntimeUnavailable(format!(
                    "failed to commit ONNX model '{}': {e}",
                    cfg.onnx_path.display()
                ))
            })?;

            let expects_token_type_ids = session
                .inputs()
                .iter()
                .any(|inp| inp.name() == "token_type_ids");
            let expects_position_ids = session
                .inputs()
                .iter()
                .any(|inp| inp.name() == "position_ids");

            // Detect causal-LM ONNX exports (e.g. Qwen3-Embedding-0.6B-ONNX) that declare
            // `past_key_values.{i}.{key,value}` inputs with shape `[batch, num_kv_heads, past_len, head_dim]`.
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

            let preferred_output_idx = session
                .outputs()
                .iter()
                .position(|o| o.name() == "sentence_embedding")
                .or_else(|| {
                    session
                        .outputs()
                        .iter()
                        .position(|o| o.name() == "last_hidden_state")
                })
                .unwrap_or(0);

            let eos_token_id = tokenizer
                .token_to_id("<|endoftext|>")
                .or_else(|| tokenizer.token_to_id("</s>"))
                .map(|id| id as i64);

            let pad_token_id = tokenizer
                .token_to_id("<pad>")
                .or_else(|| tokenizer.token_to_id("[PAD]"))
                .or_else(|| tokenizer.token_to_id("<|endoftext|>"))
                .unwrap_or(1) as i64;

            Ok(Self {
                mode: EmbedEngineMode::OnnxCpu,
                spec: cfg.spec,
                session: Some(Mutex::new(session)),
                tokenizer: Some(tokenizer),
                expects_token_type_ids,
                expects_position_ids,
                past_kv_inputs,
                preferred_output_idx,
                pad_token_id,
                eos_token_id,
                cache: Mutex::new(EmbedLruCache::default()),
                onnx_sha256: Some(onnx_sha256),
                tokenizer_sha256: Some(tokenizer_sha256),
            })
        }

        #[cfg(not(feature = "onnx-runtime"))]
        {
            let _ = (&tok_bytes, &onnx_sha256, &tokenizer_sha256);
            Err(EmbedError::RuntimeUnavailable(
                "vaegis-core compiled without 'onnx-runtime' Cargo feature; rebuild with '--features onnx-runtime' or use OnnxEmbedder::fallback_hash()".to_string(),
            ))
        }
    }

    /// Creates a fast, zero-disk deterministic signed-feature-hashing fallback embedder.
    pub fn fallback_hash(dim: usize) -> Self {
        let spec = EmbeddingModelSpec::deterministic_hash(dim);
        Self {
            mode: EmbedEngineMode::DeterministicHashFallback,
            spec,
            #[cfg(feature = "onnx-runtime")]
            session: None,
            #[cfg(feature = "onnx-runtime")]
            tokenizer: None,
            #[cfg(feature = "onnx-runtime")]
            expects_token_type_ids: false,
            #[cfg(feature = "onnx-runtime")]
            expects_position_ids: false,
            #[cfg(feature = "onnx-runtime")]
            past_kv_inputs: Vec::new(),
            #[cfg(feature = "onnx-runtime")]
            preferred_output_idx: 0,
            #[cfg(feature = "onnx-runtime")]
            pad_token_id: 0,
            #[cfg(feature = "onnx-runtime")]
            eos_token_id: None,
            cache: Mutex::new(EmbedLruCache::default()),
            onnx_sha256: None,
            tokenizer_sha256: None,
        }
    }

    /// Active execution mode (`OnnxCpu` vs `DeterministicHashFallback`).
    pub fn mode(&self) -> EmbedEngineMode {
        self.mode
    }

    /// Active model specification (`model_id`, `output_dim`, `pooling`, prefixes).
    pub fn spec(&self) -> &EmbeddingModelSpec {
        &self.spec
    }

    /// Output vector dimension produced by this embedder.
    pub fn dim(&self) -> usize {
        self.spec.output_dim
    }

    /// Verified SHA-256 hex digest of the loaded ONNX model file (if loaded in `OnnxCpu` mode).
    pub fn onnx_sha256(&self) -> Option<&str> {
        self.onnx_sha256.as_deref()
    }

    /// Verified SHA-256 hex digest of the loaded `tokenizer.json` file (if loaded in `OnnxCpu` mode).
    pub fn tokenizer_sha256(&self) -> Option<&str> {
        self.tokenizer_sha256.as_deref()
    }

    /// Clears the in-memory 256-entry LRU embedding cache.
    pub fn clear_cache(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.clear();
        }
    }

    /// Returns the number of cached embedding vectors currently held in RAM.
    pub fn cache_len(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// Returns the cumulative number of LRU cache hits since creation or last [`Self::clear_cache`].
    pub fn cache_hits(&self) -> u64 {
        self.cache.lock().map(|c| c.hits()).unwrap_or(0)
    }

    /// Embeds a search query into an L2-normalized `f32` vector of length `self.dim()`,
    /// applying `spec.query_prefix` and checking the 256-entry LRU cache.
    pub fn embed_query_f32(&self, text: &str) -> Result<Vec<f32>, EmbedError> {
        self.embed_single_f32(b"query:", &self.spec.query_prefix, text)
    }

    /// Embeds a search query into a symmetric INT8 vector (`[-127, 127]`) of length `self.dim()`.
    pub fn embed_query_int8(&self, text: &str) -> Result<Vec<i8>, EmbedError> {
        let f32_vec = self.embed_query_f32(text)?;
        Ok(quantize_symmetric_int8(&f32_vec).0)
    }

    /// Embeds a knowledge document into an L2-normalized `f32` vector of length `self.dim()`,
    /// applying `spec.document_prefix` and checking the 256-entry LRU cache.
    pub fn embed_document_f32(&self, text: &str) -> Result<Vec<f32>, EmbedError> {
        self.embed_single_f32(b"doc:", &self.spec.document_prefix, text)
    }

    /// Embeds a knowledge document into a symmetric INT8 vector (`[-127, 127]`) of length `self.dim()`.
    pub fn embed_document_int8(&self, text: &str) -> Result<Vec<i8>, EmbedError> {
        let f32_vec = self.embed_document_f32(text)?;
        Ok(quantize_symmetric_int8(&f32_vec).0)
    }

    /// Embeds a batch of knowledge documents into symmetric INT8 vectors (`VAEGINT8`-ready).
    ///
    /// Uses padded micro-batches (`16` documents/pass) under `OnnxCpu` mode for high-throughput
    /// snapshot re-embedding without polluting the query LRU cache.
    pub fn embed_documents_int8_batch(&self, texts: &[&str]) -> Result<Vec<Vec<i8>>, EmbedError> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }

        match self.mode {
            EmbedEngineMode::DeterministicHashFallback => Ok(texts
                .iter()
                .map(|t| deterministic_hash_embed_int8(t, self.spec.output_dim))
                .collect()),
            EmbedEngineMode::OnnxCpu => {
                #[cfg(feature = "onnx-runtime")]
                {
                    let mut out = Vec::with_capacity(texts.len());
                    for chunk in texts.chunks(ONNX_EMBED_BATCH_SIZE) {
                        let f32_batch = self.run_onnx_batch(chunk, &self.spec.document_prefix)?;
                        for vec_f32 in f32_batch {
                            out.push(quantize_symmetric_int8(&vec_f32).0);
                        }
                    }
                    Ok(out)
                }
                #[cfg(not(feature = "onnx-runtime"))]
                {
                    Err(EmbedError::RuntimeUnavailable(
                        "OnnxCpu mode requires '--features onnx-runtime'".to_string(),
                    ))
                }
            }
        }
    }

    /// Verifies that this embedder's vector space strictly matches a snapshot's `manifest.json`
    /// `embed_model` and `vectors_int8.bin` dimension before allowing INT8 cosine similarity.
    ///
    /// Prevents cross-space corruption (e.g. dot-producting Arctic-256D vectors with Hash-128D
    /// or Multilingual-E5-384D vectors).
    pub fn matches_snapshot(&self, manifest_embed_model: Option<&str>, snapshot_dim: usize) -> bool {
        if snapshot_dim == 0 || snapshot_dim != self.spec.output_dim {
            return false;
        }

        let manifest_clean = manifest_embed_model
            .map(str::trim)
            .filter(|s| !s.is_empty());

        match (self.mode, manifest_clean) {
            // Legacy snapshot without `embed_model` metadata: only compatible with hash fallback
            // of the exact same dimension; never assumed compatible with a neural ONNX model.
            (EmbedEngineMode::DeterministicHashFallback, None) => true,
            (EmbedEngineMode::OnnxCpu, None) => false,
            (EmbedEngineMode::DeterministicHashFallback, Some(raw)) => {
                let snap_key = canonical_model_basename(raw);
                snap_key.starts_with("deterministic-hash") || snap_key == "hash"
            }
            (EmbedEngineMode::OnnxCpu, Some(raw)) => {
                let snap_key = canonical_model_basename(raw);
                if snap_key.starts_with("deterministic-hash") || snap_key == "hash" {
                    return false;
                }
                let self_key = canonical_model_basename(&self.spec.model_id);
                strip_quant_suffix(&snap_key) == strip_quant_suffix(&self_key)
            }
        }
    }

    fn cache_key(&self, role_tag: &[u8], text: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(role_tag);
        hasher.update(self.spec.model_id.as_bytes());
        hasher.update((self.spec.output_dim as u64).to_le_bytes());
        hasher.update(text.as_bytes());
        hasher.finalize().into()
    }

    fn embed_single_f32(
        &self,
        role_tag: &[u8],
        prefix: &str,
        text: &str,
    ) -> Result<Vec<f32>, EmbedError> {
        let key = self.cache_key(role_tag, text);
        let cached = self.cache.lock().ok().and_then(|mut c| c.get(&key));
        if let Some(hit) = cached {
            return Ok(hit);
        }

        let computed = match self.mode {
            EmbedEngineMode::DeterministicHashFallback => {
                deterministic_hash_embed_f32(text, self.spec.output_dim)
            }
            EmbedEngineMode::OnnxCpu => {
                #[cfg(feature = "onnx-runtime")]
                {
                    let mut batch = self.run_onnx_batch(&[text], prefix)?;
                    batch.pop().ok_or_else(|| {
                        EmbedError::Inference("ONNX embedder returned empty batch".to_string())
                    })?
                }
                #[cfg(not(feature = "onnx-runtime"))]
                {
                    let _ = prefix;
                    return Err(EmbedError::RuntimeUnavailable(
                        "OnnxCpu mode requires '--features onnx-runtime'".to_string(),
                    ));
                }
            }
        };

        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(key, computed.clone());
        }
        Ok(computed)
    }

    #[cfg(feature = "onnx-runtime")]
    fn run_onnx_batch(&self, texts: &[&str], prefix: &str) -> Result<Vec<Vec<f32>>, EmbedError> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        let tokenizer = self
            .tokenizer
            .as_ref()
            .ok_or_else(|| EmbedError::RuntimeUnavailable("tokenizer not loaded".to_string()))?;
        let session_mutex = self
            .session
            .as_ref()
            .ok_or_else(|| EmbedError::RuntimeUnavailable("ORT session not loaded".to_string()))?;

        let prefixed: Vec<String> = if prefix.is_empty() {
            texts.iter().map(|t| (*t).to_string()).collect()
        } else {
            texts.iter().map(|t| format!("{prefix}{t}")).collect()
        };

        let append_eos = self.spec.pooling == PoolingStrategy::LastToken && self.eos_token_id.is_some();
        let effective_limit = if append_eos {
            self.spec.max_seq_len.saturating_sub(1).max(1)
        } else {
            self.spec.max_seq_len
        };

        let opts = tokenizers::EncodeOptions::default()
            .with_add_special_tokens(true)
            .without_padding()
            .with_truncation(tokenizers::TruncationParams::new(effective_limit));

        let encodings = tokenizer
            .encode(prefixed, &opts)
            .wait()
            .map_err(|e| EmbedError::Tokenization(format!("batch tokenization failed: {e}")))?;

        let batch_size = encodings.len();
        if batch_size != texts.len() {
            return Err(EmbedError::Tokenization(format!(
                "tokenizer returned {batch_size} encodings for {} inputs",
                texts.len()
            )));
        }

        let max_seq_len = encodings
            .iter()
            .map(|enc| {
                let raw_len = enc.len().min(effective_limit);
                let needs_eos = append_eos
                    && self.eos_token_id.is_some_and(|eos| {
                        enc.ids().get(raw_len.saturating_sub(1)).copied().map(|v| v as i64) != Some(eos)
                    });
                (raw_len + usize::from(needs_eos)).min(self.spec.max_seq_len)
            })
            .max()
            .unwrap_or(1)
            .max(1);

        let total_elems = batch_size * max_seq_len;
        let mut flat_ids = vec![self.pad_token_id; total_elems];
        let mut flat_mask = vec![0_i64; total_elems];
        let mut flat_pos = if self.expects_position_ids {
            vec![0_i64; total_elems]
        } else {
            Vec::new()
        };
        let mut flat_types = if self.expects_token_type_ids {
            vec![0_i64; total_elems]
        } else {
            Vec::new()
        };

        for (row, enc) in encodings.iter().enumerate() {
            let ids = enc.ids();
            let base = row * max_seq_len;
            if ids.is_empty() {
                flat_ids[base] = self.eos_token_id.unwrap_or(self.pad_token_id);
                flat_mask[base] = 1;
                if self.expects_position_ids {
                    flat_pos[base] = 0;
                }
                continue;
            }
            let seq_len = ids.len().min(effective_limit);
            let mut written = 0_usize;
            for (i, &tok_id) in ids.iter().take(seq_len).enumerate() {
                flat_ids[base + i] = tok_id as i64;
                flat_mask[base + i] = 1;
                if self.expects_position_ids {
                    flat_pos[base + i] = i as i64;
                }
                written = i + 1;
            }
            if append_eos {
                if let Some(eos) = self.eos_token_id {
                    let already_eos = written > 0 && flat_ids[base + written - 1] == eos;
                    if !already_eos && written < max_seq_len {
                        flat_ids[base + written] = eos;
                        flat_mask[base + written] = 1;
                        if self.expects_position_ids {
                            flat_pos[base + written] = written as i64;
                        }
                    }
                }
            }
            let type_ids = self.expects_token_type_ids.then(|| enc.type_ids()).flatten();
            if let Some(tids) = type_ids {
                for (i, &tid) in tids.iter().take(seq_len).enumerate() {
                    flat_types[base + i] = tid as i64;
                }
            }
        }

        let ids_tensor = ort::value::Tensor::from_array(([batch_size, max_seq_len], flat_ids))
            .map_err(|e| EmbedError::Inference(format!("failed to build input_ids tensor: {e}")))?;
        let mask_tensor =
            ort::value::Tensor::from_array(([batch_size, max_seq_len], flat_mask.clone()))
                .map_err(|e| {
                    EmbedError::Inference(format!("failed to build attention_mask tensor: {e}"))
                })?;

        let mut named_inputs: Vec<(String, ort::session::SessionInputValue<'_>)> =
            Vec::with_capacity(3 + self.past_kv_inputs.len());
        named_inputs.push(("input_ids".to_string(), ids_tensor.into()));
        named_inputs.push(("attention_mask".to_string(), mask_tensor.into()));

        if self.expects_token_type_ids {
            let type_tensor =
                ort::value::Tensor::from_array(([batch_size, max_seq_len], flat_types)).map_err(
                    |e| {
                        EmbedError::Inference(format!(
                            "failed to build token_type_ids tensor: {e}"
                        ))
                    },
                )?;
            named_inputs.push(("token_type_ids".to_string(), type_tensor.into()));
        }
        if self.expects_position_ids {
            let pos_tensor = ort::value::Tensor::from_array(([batch_size, max_seq_len], flat_pos))
                .map_err(|e| {
                    EmbedError::Inference(format!("failed to build position_ids tensor: {e}"))
                })?;
            named_inputs.push(("position_ids".to_string(), pos_tensor.into()));
        }
        for (kv_name, kv_heads, head_dim) in &self.past_kv_inputs {
            let empty_kv = ort::value::Tensor::<f32>::from_array((
                [batch_size, *kv_heads, 0_usize, *head_dim],
                Vec::<f32>::new(),
            ))
            .map_err(|e| {
                EmbedError::Inference(format!("failed to build empty KV tensor '{kv_name}': {e}"))
            })?;
            named_inputs.push((kv_name.clone(), empty_kv.into()));
        }

        let mut session = session_mutex
            .lock()
            .map_err(|_| EmbedError::Inference("ORT session mutex poisoned".to_string()))?;

        let outputs = session
            .run(named_inputs)
            .map_err(|e| EmbedError::Inference(format!("ORT inference failed: {e}")))?;

        let out_idx = self.preferred_output_idx.min(outputs.len().saturating_sub(1));
        let (shape, data) = outputs[out_idx]
            .try_extract_tensor::<f32>()
            .map_err(|e| EmbedError::Inference(format!("failed to extract f32 output tensor: {e}")))?;

        match shape.len() {
            // Pre-pooled 2D output: [batch, hidden_dim]
            2 => {
                let out_batch = usize::try_from(shape[0]).unwrap_or(0);
                let hidden_dim = usize::try_from(shape[1]).unwrap_or(0);
                if out_batch != batch_size || hidden_dim == 0 {
                    return Err(EmbedError::Inference(format!(
                        "unexpected 2D ONNX output shape {:?} for batch_size={batch_size}",
                        shape
                    )));
                }
                let mut results = Vec::with_capacity(batch_size);
                for row in 0..batch_size {
                    let start = row * hidden_dim;
                    let end = start + hidden_dim;
                    if end > data.len() {
                        return Err(EmbedError::Inference(
                            "2D ONNX output buffer shorter than declared shape".to_string(),
                        ));
                    }
                    results.push(l2_normalize_truncate(
                        &data[start..end],
                        self.spec.output_dim,
                    ));
                }
                Ok(results)
            }
            // Token-level 3D output: [batch, seq_len, hidden_dim]
            3 => {
                let out_batch = usize::try_from(shape[0]).unwrap_or(0);
                let out_seq = usize::try_from(shape[1]).unwrap_or(0);
                let hidden_dim = usize::try_from(shape[2]).unwrap_or(0);
                if out_batch != batch_size || out_seq == 0 || hidden_dim == 0 {
                    return Err(EmbedError::Inference(format!(
                        "unexpected 3D ONNX output shape {:?} for batch_size={batch_size}",
                        shape
                    )));
                }
                pool_hidden_states(
                    data,
                    out_batch,
                    out_seq,
                    hidden_dim,
                    &flat_mask,
                    self.spec.pooling,
                    self.spec.output_dim,
                )
            }
            rank => Err(EmbedError::Inference(format!(
                "unsupported ONNX output tensor rank {rank} with shape {:?}",
                shape
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rag_offline::int8_cosine_similarity;
    use tempfile::tempdir;

    fn f32_cosine(a: &[f32], b: &[f32]) -> f32 {
        assert_eq!(a.len(), b.len());
        let mut dot = 0.0_f64;
        let mut na = 0.0_f64;
        let mut nb = 0.0_f64;
        for (&x, &y) in a.iter().zip(b.iter()) {
            dot += (x as f64) * (y as f64);
            na += (x as f64) * (x as f64);
            nb += (y as f64) * (y as f64);
        }
        (dot / (na.sqrt() * nb.sqrt())) as f32
    }

    #[test]
    fn l2_normalize_mrl_truncation_768_to_256_preserves_unit_norm() {
        let raw_768: Vec<f32> = (0..768)
            .map(|i| ((i as f32) * 0.037).sin() * 3.5 + ((i as f32) * 0.011).cos())
            .collect();

        let truncated = l2_normalize_truncate(&raw_768, 256);
        assert_eq!(truncated.len(), 256);

        let norm: f32 = truncated.iter().map(|v| v * v).sum::<f32>().sqrt();
        assert!(
            (norm - 1.0).abs() < 1e-5,
            "expected unit L2 norm (~1.0), got {norm}"
        );

        // Edge cases: all-zero and non-finite inputs never produce NaN
        let zeros = l2_normalize_truncate(&[0.0, 0.0, 0.0, 0.0], 2);
        assert_eq!(zeros, vec![0.0, 0.0]);
        let sanitized = l2_normalize_truncate(&[f32::NAN, 3.0, 4.0, f32::INFINITY], 3);
        assert_eq!(sanitized.len(), 3);
        assert!(sanitized.iter().all(|v| v.is_finite()));
        assert!((sanitized[1] - 0.6).abs() < 1e-5);
        assert!((sanitized[2] - 0.8).abs() < 1e-5);
    }

    #[test]
    fn symmetric_int8_quantization_round_trip_preserves_cosine_above_0_99() {
        let a_raw: Vec<f32> = (0..256).map(|i| ((i as f32) * 0.13).sin()).collect();
        let b_raw: Vec<f32> = (0..256)
            .map(|i| ((i as f32) * 0.13).sin() * 0.8 + ((i as f32) * 0.29).cos() * 0.2)
            .collect();

        let a = l2_normalize_truncate(&a_raw, 256);
        let b = l2_normalize_truncate(&b_raw, 256);
        let fp32_cos = f32_cosine(&a, &b);

        let (qa, scale_a) = quantize_symmetric_int8(&a);
        let (qb, scale_b) = quantize_symmetric_int8(&b);
        assert_eq!(qa.len(), 256);
        assert_eq!(qb.len(), 256);
        assert!(scale_a > 0.0 && scale_b > 0.0);
        assert!(qa.iter().all(|&v| (-127..=127).contains(&v)));

        // Dequantized round-trip fidelity vs original float vector
        let deq_a: Vec<f32> = qa.iter().map(|&q| (q as f32) * scale_a).collect();
        let roundtrip_cos = f32_cosine(&a, &deq_a);
        assert!(
            roundtrip_cos > 0.999,
            "expected round-trip cosine > 0.999, got {roundtrip_cos}"
        );

        // Pairwise INT8 cosine vs FP32 cosine
        let i8_cos = int8_cosine_similarity(&qa, &qb);
        assert!(
            i8_cos > 0.99 || (i8_cos - fp32_cos).abs() < 0.005,
            "expected INT8 cosine ({i8_cos}) to match FP32 cosine ({fp32_cos})"
        );
        assert!(
            (i8_cos - fp32_cos).abs() < 0.002,
            "expected quantization cosine error < 0.002, got {}",
            (i8_cos - fp32_cos).abs()
        );
    }

    #[test]
    fn deterministic_hash_embedder_is_deterministic_nonzero_and_matches_python_builder() {
        // Golden BLAKE2b-64 + build_offline_snapshot.py vectors verified against Python hashlib.blake2b
        assert_eq!(blake2b_64(b""), 13_020_603_013_274_838_756);
        assert_eq!(blake2b_64(b"hello"), 9_022_087_748_821_825_191);
        assert_eq!(
            blake2b_64(b"CWE-89 SQL injection"),
            5_005_979_252_352_444_966
        );

        let q_empty = deterministic_hash_embed_int8("", 16);
        assert_eq!(q_empty, vec![127, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        let q_sqli = deterministic_hash_embed_int8("CWE-89 SQL injection", 16);
        assert_eq!(
            q_sqli,
            vec![-63, 0, 0, 127, 63, 0, 0, 0, 0, 0, 0, 63, 0, 0, 0, 0]
        );

        let q_vn = deterministic_hash_embed_int8("Luật An ninh mạng 116/2025/QH15", 16);
        assert_eq!(
            q_vn,
            vec![0, 0, -127, -64, 0, 0, 64, 0, 0, 64, -64, 0, 0, 0, -64, 0]
        );

        // Determinism + nonzero norm on 128D
        let v1 = deterministic_hash_embed_int8("CVE-2026-15976 unsafe pickle torch.load", 128);
        let v2 = deterministic_hash_embed_int8("CVE-2026-15976 unsafe pickle torch.load", 128);
        assert_eq!(v1, v2);
        assert_eq!(v1.len(), 128);
        let energy: i32 = v1.iter().map(|&x| (x as i32) * (x as i32)).sum();
        assert!(energy > 0, "expected nonzero vector norm");
    }

    #[test]
    fn pool_hidden_states_supports_cls_and_masked_mean_pooling() {
        // batch=1, seq_len=3, hidden_dim=4; token 2 is padding (mask=0)
        let data: Vec<f32> = vec![
            1.0, 0.0, 0.0, 0.0, // token 0 (CLS)
            0.0, 3.0, 4.0, 0.0, // token 1 (real)
            99.0, 99.0, 99.0, 99.0, // token 2 (PAD -> must be ignored by Mean pooling)
        ];
        let mask = [1_i64, 1, 0];

        let cls = pool_hidden_states(&data, 1, 3, 4, &mask, PoolingStrategy::Cls, 4).unwrap();
        assert_eq!(cls.len(), 1);
        assert!((cls[0][0] - 1.0).abs() < 1e-5);
        assert!(cls[0][1].abs() < 1e-5);

        // Mean of token 0 [1,0,0,0] and token 1 [0,3,4,0] = [0.5, 1.5, 2.0, 0.0]
        // Norm = sqrt(0.25 + 2.25 + 4.0) = sqrt(6.5) = 2.5495098
        let mean = pool_hidden_states(&data, 1, 3, 4, &mask, PoolingStrategy::Mean, 4).unwrap();
        let expected_norm = 6.5_f32.sqrt();
        assert!((mean[0][0] - 0.5 / expected_norm).abs() < 1e-5);
        assert!((mean[0][1] - 1.5 / expected_norm).abs() < 1e-5);
        assert!((mean[0][2] - 2.0 / expected_norm).abs() < 1e-5);
        assert!(mean[0][3].abs() < 1e-5);
    }

    #[test]
    fn rejects_pickle_extensions_non_onnx_symlinks_and_sha256_mismatch() {
        let dir = tempdir().unwrap();

        // 1. Reject pickle extensions (.pt, .pkl)
        for bad_name in ["embed.pt", "weights.pkl"] {
            let bad_path = dir.path().join(bad_name);
            fs::write(&bad_path, b"pickle_payload").unwrap();
            let err = OnnxEmbedder::load(OnnxEmbedderConfig {
                onnx_path: bad_path,
                tokenizer_path: None,
                spec: EmbeddingModelSpec::snowflake_arctic_embed_m_v2(256),
            })
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    EmbedError::WeightSecurity(WeightSecurityError::ForbiddenPickleFormat { .. })
                ),
                "expected ForbiddenPickleFormat for {bad_name}, got {err:?}"
            );
        }

        // 2. Reject non-ONNX safe format (.gguf)
        let gguf_path = dir.path().join("model.gguf");
        fs::write(&gguf_path, b"GGUF").unwrap();
        let err = OnnxEmbedder::load(OnnxEmbedderConfig {
            onnx_path: gguf_path,
            tokenizer_path: None,
            spec: EmbeddingModelSpec::snowflake_arctic_embed_m_v2(256),
        })
        .unwrap_err();
        assert!(matches!(err, EmbedError::NonOnnxModel { .. }));

        // 3. Reject symlink ONNX artifact and symlink tokenizer.json (Unix)
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let real_onnx = dir.path().join("real.onnx");
            fs::write(&real_onnx, b"ONNX_DUMMY").unwrap();
            let link_onnx = dir.path().join("symlink.onnx");
            symlink(&real_onnx, &link_onnx).unwrap();

            let err = OnnxEmbedder::load(OnnxEmbedderConfig {
                onnx_path: link_onnx,
                tokenizer_path: None,
                spec: EmbeddingModelSpec::snowflake_arctic_embed_m_v2(256),
            })
            .unwrap_err();
            assert!(
                matches!(err, EmbedError::SymlinkRejected { .. }),
                "expected SymlinkRejected for ONNX symlink, got {err:?}"
            );

            let real_tok = dir.path().join("real_tok.json");
            fs::write(&real_tok, b"{}").unwrap();
            let link_tok = dir.path().join("tokenizer.json");
            symlink(&real_tok, &link_tok).unwrap();

            let err_tok = OnnxEmbedder::load(OnnxEmbedderConfig {
                onnx_path: real_onnx.clone(),
                tokenizer_path: None,
                spec: EmbeddingModelSpec::snowflake_arctic_embed_m_v2(256),
            })
            .unwrap_err();
            assert!(
                matches!(err_tok, EmbedError::SymlinkRejected { .. }),
                "expected SymlinkRejected for tokenizer symlink, got {err_tok:?}"
            );
            let _ = fs::remove_file(&link_tok);
        }

        // 4. Reject SHA-256 mismatch (fail closed before ORT/tokenizer load)
        let onnx_file = dir.path().join("embed.onnx");
        fs::write(&onnx_file, b"TAMPERED_EMBED_ONNX").unwrap();
        let mut spec = EmbeddingModelSpec::snowflake_arctic_embed_m_v2(256);
        spec.expected_onnx_sha256 = Some("0".repeat(64));
        let err = OnnxEmbedder::load(OnnxEmbedderConfig {
            onnx_path: onnx_file,
            tokenizer_path: None,
            spec,
        })
        .unwrap_err();
        assert!(
            matches!(
                err,
                EmbedError::WeightSecurity(WeightSecurityError::HashMismatch { .. })
            ),
            "expected HashMismatch, got {err:?}"
        );
    }

    #[test]
    fn preset_auto_detection_from_model_path_and_manifest() {
        let arctic_path =
            Path::new("/models/snowflake-arctic-embed-m-v2.0/onnx/model_int8.onnx");
        let arctic = EmbeddingModelSpec::from_model_path_and_manifest(arctic_path, None, None);
        assert_eq!(arctic.model_id, ARCTIC_EMBED_M_V2_MODEL_ID);
        assert_eq!(arctic.output_dim, 256);
        assert_eq!(arctic.pooling, PoolingStrategy::Cls);
        assert_eq!(arctic.query_prefix, "query: ");
        assert_eq!(arctic.document_prefix, "");
        assert_eq!(arctic.expected_onnx_sha256, None);

        // Manifest dim override (e.g. full 768D Arctic)
        let arctic_768 = EmbeddingModelSpec::from_model_path_and_manifest(
            Path::new("/tmp/model_int8.onnx"),
            Some("Snowflake/snowflake-arctic-embed-m-v2.0"),
            Some(768),
        );
        assert_eq!(arctic_768.model_id, ARCTIC_EMBED_M_V2_MODEL_ID);
        assert_eq!(arctic_768.output_dim, 768);
        assert_eq!(arctic_768.pooling, PoolingStrategy::Cls);

        // Qwen3-Embedding-0.6B auto-detection & LastToken pooling test
        let qwen_path = Path::new("/models/embed_qwen3_0.6b/onnx/model_int8.onnx");
        let qwen = EmbeddingModelSpec::from_model_path_and_manifest(qwen_path, None, None);
        assert_eq!(qwen.model_id, QWEN3_EMBED_0_6B_MODEL_ID);
        assert_eq!(qwen.output_dim, QWEN3_EMBED_0_6B_DIM);
        assert_eq!(qwen.pooling, PoolingStrategy::LastToken);
        assert!(qwen.query_prefix.starts_with("Instruct:"));
        assert!(qwen.document_prefix.is_empty());

        let hidden = vec![
            1.0_f32, 0.0, 0.0, 0.0, // tok 0
            0.0, 2.0, 0.0, 0.0, // tok 1 (last non-pad!)
            0.0, 0.0, 9.0, 0.0, // tok 2 (pad)
        ];
        let mask = vec![1_i64, 1, 0];
        let pooled =
            pool_hidden_states(&hidden, 1, 3, 4, &mask, PoolingStrategy::LastToken, 4).unwrap();
        assert_eq!(pooled[0], vec![0.0, 1.0, 0.0, 0.0]);

        // Multilingual E5 Small auto-detection
        let e5_path = Path::new("/models/intfloat/multilingual-e5-small/onnx/model_int8.onnx");
        let e5 = EmbeddingModelSpec::from_model_path_and_manifest(e5_path, None, None);
        assert_eq!(e5.model_id, MULTILINGUAL_E5_SMALL_MODEL_ID);
        assert_eq!(e5.output_dim, 384);
        assert_eq!(e5.pooling, PoolingStrategy::Mean);
        assert_eq!(e5.query_prefix, "query: ");
        assert_eq!(e5.document_prefix, "passage: ");
    }

    #[test]
    fn matches_snapshot_accepts_compatible_and_rejects_mismatched_spaces() {
        // Fallback Hash-128D
        let hash_128 = OnnxEmbedder::fallback_hash(128);
        assert!(hash_128.matches_snapshot(Some("deterministic-hash-128"), 128));
        assert!(hash_128.matches_snapshot(None, 128));
        assert!(!hash_128.matches_snapshot(Some("deterministic-hash-128"), 256));
        assert!(!hash_128.matches_snapshot(Some("snowflake-arctic-embed-m-v2.0"), 128));
        assert!(!hash_128.matches_snapshot(Some("snowflake-arctic-embed-m-v2.0"), 256));
        assert!(!hash_128.matches_snapshot(Some("multilingual-e5-small"), 384));

        // Simulated OnnxCpu Arctic-256D embedder (verified purely on space-matching logic)
        let arctic_256 = OnnxEmbedder {
            mode: EmbedEngineMode::OnnxCpu,
            spec: EmbeddingModelSpec::snowflake_arctic_embed_m_v2(256),
            #[cfg(feature = "onnx-runtime")]
            session: None,
            #[cfg(feature = "onnx-runtime")]
            tokenizer: None,
            #[cfg(feature = "onnx-runtime")]
            expects_token_type_ids: false,
            #[cfg(feature = "onnx-runtime")]
            expects_position_ids: false,
            #[cfg(feature = "onnx-runtime")]
            past_kv_inputs: Vec::new(),
            #[cfg(feature = "onnx-runtime")]
            preferred_output_idx: 0,
            #[cfg(feature = "onnx-runtime")]
            pad_token_id: 1,
            #[cfg(feature = "onnx-runtime")]
            eos_token_id: None,
            cache: Mutex::new(EmbedLruCache::default()),
            onnx_sha256: None,
            tokenizer_sha256: None,
        };
        assert!(arctic_256.matches_snapshot(Some("snowflake-arctic-embed-m-v2.0"), 256));
        assert!(arctic_256.matches_snapshot(Some("Snowflake/snowflake-arctic-embed-m-v2.0"), 256));
        assert!(!arctic_256.matches_snapshot(Some("snowflake-arctic-embed-m-v2.0"), 768));
        assert!(!arctic_256.matches_snapshot(Some("deterministic-hash-128"), 128));
        assert!(!arctic_256.matches_snapshot(Some("deterministic-hash-256"), 256));
        assert!(!arctic_256.matches_snapshot(Some("multilingual-e5-small"), 384));
        assert!(!arctic_256.matches_snapshot(None, 256));
    }

    #[test]
    fn fallback_mode_lru_cache_hits_and_batch_embedding() {
        let embedder = OnnxEmbedder::fallback_hash(128);
        assert_eq!(embedder.mode(), EmbedEngineMode::DeterministicHashFallback);
        assert_eq!(embedder.dim(), 128);
        assert_eq!(embedder.cache_len(), 0);
        assert_eq!(embedder.cache_hits(), 0);

        let q1 = embedder.embed_query_f32("CWE-89 SQL injection").unwrap();
        assert_eq!(q1.len(), 128);
        assert_eq!(embedder.cache_len(), 1);
        assert_eq!(embedder.cache_hits(), 0);

        // Repeat query must hit LRU cache
        let q2 = embedder.embed_query_f32("CWE-89 SQL injection").unwrap();
        assert_eq!(q1, q2);
        assert_eq!(embedder.cache_hits(), 1);

        // INT8 query shares the cached f32 vector (2nd hit)
        let q_i8 = embedder.embed_query_int8("CWE-89 SQL injection").unwrap();
        assert_eq!(q_i8.len(), 128);
        assert_eq!(embedder.cache_hits(), 2);

        // Document embedding uses separate role tag in cache
        let d_i8 = embedder
            .embed_document_int8("CWE-89 SQL injection")
            .unwrap();
        assert_eq!(d_i8, q_i8);
        assert_eq!(embedder.cache_len(), 2);

        // Batch embedding matches single document embedding
        let batch = embedder
            .embed_documents_int8_batch(&[
                "CWE-89 SQL injection",
                "Luật An ninh mạng 116/2025/QH15",
            ])
            .unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0], d_i8);
        assert_eq!(
            batch[1],
            deterministic_hash_embed_int8("Luật An ninh mạng 116/2025/QH15", 128)
        );

        embedder.clear_cache();
        assert_eq!(embedder.cache_len(), 0);
        assert_eq!(embedder.cache_hits(), 0);
    }

    #[test]
    fn resolves_tokenizer_in_parent_directory_huggingface_layout() {
        let dir = tempdir().unwrap();
        let onnx_dir = dir.path().join("onnx");
        fs::create_dir_all(&onnx_dir).unwrap();
        let onnx_path = onnx_dir.join("model_int8.onnx");
        let parent_tok = dir.path().join("tokenizer.json");
        fs::write(&onnx_path, b"DUMMY_ONNX").unwrap();
        fs::write(&parent_tok, b"{}").unwrap();

        let resolved = resolve_tokenizer_path(&onnx_path, None).unwrap();
        assert_eq!(resolved, parent_tok);
    }

    #[cfg(feature = "onnx-runtime")]
    #[test]
    fn optional_live_onnx_cpu_embedder_if_env_set() {
        let Some(raw_path) = std::env::var_os("VAEGIS_TEST_EMBED_ONNX") else {
            eprintln!(
                "SKIP optional_live_onnx_cpu_embedder_if_env_set: VAEGIS_TEST_EMBED_ONNX is not set"
            );
            return;
        };
        let onnx_path = PathBuf::from(raw_path);
        if !onnx_path.is_file() {
            eprintln!(
                "SKIP optional_live_onnx_cpu_embedder_if_env_set: model not found at {}",
                onnx_path.display()
            );
            return;
        }

        let spec = EmbeddingModelSpec::from_model_path_and_manifest(&onnx_path, None, None);
        let expected_dim = spec.output_dim;
        let embedder = OnnxEmbedder::load(OnnxEmbedderConfig {
            onnx_path,
            tokenizer_path: None,
            spec,
        })
        .expect("live CPU ONNX embedder should load cleanly");

        assert_eq!(embedder.mode(), EmbedEngineMode::OnnxCpu);
        assert_eq!(embedder.dim(), expected_dim);
        assert!(embedder.onnx_sha256().is_some());

        let q_vi = embedder
            .embed_query_int8("Lỗ hổng SQL injection và truy vấn tham số hóa")
            .expect("embed VI query");
        let doc_en_related = embedder
            .embed_document_int8(
                "CWE-89 SQL Injection remediation requires parameterized prepared statements.",
            )
            .expect("embed EN related doc");
        let doc_unrelated = embedder
            .embed_document_int8("Tropical weather forecast with light rain in coastal cities.")
            .expect("embed unrelated doc");

        assert_eq!(q_vi.len(), expected_dim);
        let sim_related = int8_cosine_similarity(&q_vi, &doc_en_related);
        let sim_unrelated = int8_cosine_similarity(&q_vi, &doc_unrelated);
        eprintln!(
            "LIVE ONNX EMBED ({}) dim={} sim_related={:.4} sim_unrelated={:.4}",
            embedder.spec().model_id,
            expected_dim,
            sim_related,
            sim_unrelated
        );
        assert!(
            sim_related > sim_unrelated,
            "expected cross-lingual related doc ({sim_related:.4}) > unrelated ({sim_unrelated:.4})"
        );

        let batch = embedder
            .embed_documents_int8_batch(&[
                "CWE-89 SQL Injection remediation requires parameterized prepared statements.",
                "Tropical weather forecast with light rain in coastal cities.",
            ])
            .expect("batch embed documents");
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].len(), expected_dim);
    }
}
