//! Unified cross-platform paths and safe read-only file context reader shared by
//! VAegis CLI, TUI, MCP server, Local Proxy, and Desktop App (`VAegis.app`).

use crate::guard_deterministic::SecretRedactor;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const MAX_CONTEXT_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_CONTEXT_RADIUS: usize = 50;

#[derive(Debug, Error)]
pub enum PathContextError {
    #[error("refusing to read symlink target '{path}'")]
    SymlinkRejected { path: String },
    #[error("file '{path}' exceeds safe context read cap ({size} > {max} bytes)")]
    FileTooLarge { path: String, size: u64, max: u64 },
    #[error("io error reading '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
}

/// Canonical cross-platform directories for all VAegis components (CLI, TUI, MCP, Proxy, Desktop).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub snapshot_dir: PathBuf,
    pub models_dir: PathBuf,
    pub bin_dir: PathBuf,
}

impl PlatformPaths {
    /// Canonical hash-chained audit ledger shared across CLI, TUI, Desktop, Proxy, Watch, and MCP.
    pub fn audit_log_path(&self) -> PathBuf {
        self.data_dir.join("audit_trail.jsonl")
    }

    /// Canonical user configuration file (`config.toml`).
    pub fn config_file_path(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    /// Canonical shared baseline/suppression ledger (`baseline.json`).
    pub fn baseline_file_path(&self) -> PathBuf {
        self.data_dir.join("baseline.json")
    }

    /// Canonical shared multi-host SSH fleet inventory (`fleet.toml`).
    pub fn fleet_file_path(&self) -> PathBuf {
        self.config_dir.join("fleet.toml")
    }

    /// Canonical local canary/honeytoken tripwire registry (`canaries.json`, `0o600`).
    pub fn canary_registry_path(&self) -> PathBuf {
        self.data_dir.join("canaries.json")
    }

    /// Canonical cryptographic SHA-256 MCP tool-schema pin ledger (`mcp_schema_pins.json`, `0o600`).
    pub fn mcp_pin_registry_path(&self) -> PathBuf {
        self.data_dir.join("mcp_schema_pins.json")
    }

    /// Canonical PID file for opt-in managed local loopback `llama-server`.
    pub fn llm_pid_file_path(&self) -> PathBuf {
        self.data_dir.join("llm_server.pid")
    }

    /// Canonical log file for opt-in managed local loopback `llama-server`.
    pub fn llm_log_file_path(&self) -> PathBuf {
        self.data_dir.join("llm_server.log")
    }

    /// Canonical offline advisory snapshot directory (`advisories/`).
    pub fn advisories_dir(&self) -> PathBuf {
        self.data_dir.join("advisories")
    }

    /// Canonical offline advisory snapshot JSON path.
    pub fn advisory_db_path(&self) -> PathBuf {
        self.advisories_dir().join("osv_kev_snapshot.json")
    }

    /// Canonical SHA-256 sidecar for the offline advisory snapshot.
    pub fn advisory_db_sha256_path(&self) -> PathBuf {
        self.advisories_dir().join("osv_kev_snapshot.json.sha256")
    }

    /// Legacy desktop config directory (`~/.config/vaegis`) used in Desktop v1.0.0 before unification.
    pub fn legacy_desktop_config_dir(&self) -> Option<PathBuf> {
        let home = env::var("HOME")
            .ok()
            .or_else(|| env::var("USERPROFILE").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let candidate = PathBuf::from(home).join(".config").join("vaegis");
        if candidate == self.config_dir || candidate == self.data_dir {
            None
        } else {
            Some(candidate)
        }
    }
}

fn non_empty_env<F>(lookup: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Pure resolver parameterized by OS & environment lookup for deterministic unit testing.
pub fn resolve_platform_paths_for<F>(os: &str, lookup: F) -> PlatformPaths
where
    F: Fn(&str) -> Option<String>,
{
    match os {
        "windows" => {
            let user_profile = non_empty_env(&lookup, "USERPROFILE");
            let config_dir = non_empty_env(&lookup, "APPDATA")
                .map(|p| PathBuf::from(p).join("VAegis"))
                .or_else(|| {
                    user_profile
                        .as_ref()
                        .map(|u| PathBuf::from(u).join("AppData").join("Roaming").join("VAegis"))
                })
                .unwrap_or_else(|| PathBuf::from(".vaegis").join("config"));

            let data_dir = non_empty_env(&lookup, "LOCALAPPDATA")
                .map(|p| PathBuf::from(p).join("VAegis"))
                .or_else(|| {
                    user_profile
                        .as_ref()
                        .map(|u| PathBuf::from(u).join("AppData").join("Local").join("VAegis"))
                })
                .unwrap_or_else(|| PathBuf::from(".vaegis").join("data"));

            let cache_dir = data_dir.join("cache");
            let snapshot_dir = data_dir.join("snapshots");
            let models_dir = data_dir.join("models");
            let bin_dir = data_dir.join("bin");

            PlatformPaths {
                config_dir,
                data_dir,
                cache_dir,
                snapshot_dir,
                models_dir,
                bin_dir,
            }
        }
        "macos" => {
            let home = non_empty_env(&lookup, "HOME");
            let app_support = home.as_ref().map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("Application Support")
                    .join("VAegis")
            });

            let config_dir = app_support
                .clone()
                .unwrap_or_else(|| PathBuf::from(".vaegis").join("config"));
            let data_dir = app_support.unwrap_or_else(|| PathBuf::from(".vaegis").join("data"));
            let cache_dir = home
                .as_ref()
                .map(|h| PathBuf::from(h).join("Library").join("Caches").join("VAegis"))
                .unwrap_or_else(|| PathBuf::from(".vaegis").join("cache"));
            let snapshot_dir = data_dir.join("snapshots");
            let models_dir = data_dir.join("models");
            let bin_dir = home
                .as_ref()
                .map(|h| PathBuf::from(h).join(".local").join("bin"))
                .unwrap_or_else(|| PathBuf::from(".vaegis").join("bin"));

            PlatformPaths {
                config_dir,
                data_dir,
                cache_dir,
                snapshot_dir,
                models_dir,
                bin_dir,
            }
        }
        _ => {
            let home = non_empty_env(&lookup, "HOME");
            let config_dir = non_empty_env(&lookup, "XDG_CONFIG_HOME")
                .map(|p| PathBuf::from(p).join("vaegis"))
                .or_else(|| {
                    home.as_ref()
                        .map(|h| PathBuf::from(h).join(".config").join("vaegis"))
                })
                .unwrap_or_else(|| PathBuf::from(".vaegis").join("config"));

            let data_dir = non_empty_env(&lookup, "XDG_DATA_HOME")
                .map(|p| PathBuf::from(p).join("vaegis"))
                .or_else(|| {
                    home.as_ref()
                        .map(|h| PathBuf::from(h).join(".local").join("share").join("vaegis"))
                })
                .unwrap_or_else(|| PathBuf::from(".vaegis").join("data"));

            let cache_dir = non_empty_env(&lookup, "XDG_CACHE_HOME")
                .map(|p| PathBuf::from(p).join("vaegis"))
                .or_else(|| {
                    home.as_ref()
                        .map(|h| PathBuf::from(h).join(".cache").join("vaegis"))
                })
                .unwrap_or_else(|| PathBuf::from(".vaegis").join("cache"));

            let snapshot_dir = data_dir.join("snapshots");
            let models_dir = data_dir.join("models");
            let bin_dir = home
                .as_ref()
                .map(|h| PathBuf::from(h).join(".local").join("bin"))
                .unwrap_or_else(|| PathBuf::from(".vaegis").join("bin"));

            PlatformPaths {
                config_dir,
                data_dir,
                cache_dir,
                snapshot_dir,
                models_dir,
                bin_dir,
            }
        }
    }
}

/// Resolves canonical `PlatformPaths` for the current host OS.
pub fn default_platform_paths() -> PlatformPaths {
    resolve_platform_paths_for(env::consts::OS, |key| env::var(key).ok())
}

/// Safely copies a v1.0.0 legacy desktop `audit_trail.jsonl` (if present and regular file)
/// into the unified `PlatformPaths::audit_log_path()` only when the unified file does not yet exist.
/// Never deletes or modifies the legacy file.
pub fn migrate_legacy_desktop_audit_if_needed(paths: &PlatformPaths) -> bool {
    let target = paths.audit_log_path();
    if target.exists() {
        return false;
    }
    let Some(legacy_dir) = paths.legacy_desktop_config_dir() else {
        return false;
    };
    let legacy_file = legacy_dir.join("audit_trail.jsonl");
    let Ok(meta) = fs::symlink_metadata(&legacy_file) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
        return false;
    }
    if let Some(parent) = target.parent() {
        if fs::create_dir_all(parent).is_err() {
            return false;
        }
    }
    if fs::copy(&legacy_file, &target).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o600));
        }
        return true;
    }
    false
}

/// Single line inside a read-only, secret-redacted source context window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextLine {
    pub line_number: usize,
    pub content: String,
    pub is_highlighted: bool,
    pub redactions_applied: usize,
}

/// Read-only `±radius` line context excerpt around a security finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileContextWindow {
    pub file_path: String,
    pub window_start: usize,
    pub window_end: usize,
    pub highlight_start: usize,
    pub highlight_end: usize,
    pub total_lines: usize,
    pub total_redactions: usize,
    pub lines: Vec<ContextLine>,
}

/// Reads a `±radius` line window around `[line_start, line_end]` strictly read-only,
/// rejecting symlinks and oversized files, and scrubbing secrets via `SecretRedactor`.
pub fn read_file_context(
    path: &Path,
    line_start: usize,
    line_end: usize,
    radius: usize,
) -> Result<FileContextWindow, PathContextError> {
    let display = path.display().to_string();
    let meta = fs::symlink_metadata(path).map_err(|source| PathContextError::Io {
        path: display.clone(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(PathContextError::SymlinkRejected { path: display });
    }
    if meta.len() > MAX_CONTEXT_FILE_BYTES {
        return Err(PathContextError::FileTooLarge {
            path: display,
            size: meta.len(),
            max: MAX_CONTEXT_FILE_BYTES,
        });
    }

    let raw = fs::read(path).map_err(|source| PathContextError::Io {
        path: display.clone(),
        source,
    })?;
    let text = String::from_utf8_lossy(&raw);
    let raw_lines: Vec<&str> = text.lines().collect();
    let total_lines = raw_lines.len();
    if total_lines == 0 {
        return Ok(FileContextWindow {
            file_path: display,
            window_start: 0,
            window_end: 0,
            highlight_start: line_start,
            highlight_end: line_end.max(line_start),
            total_lines: 0,
            total_redactions: 0,
            lines: Vec::new(),
        });
    }

    let clamped_radius = radius.min(MAX_CONTEXT_RADIUS);
    let hl_start = line_start.max(1).min(total_lines);
    let hl_end = line_end.max(hl_start).min(total_lines);
    let win_start = hl_start.saturating_sub(clamped_radius).max(1);
    let win_end = (hl_end + clamped_radius).min(total_lines);

    // Always-on credential masking BEFORE slicing the ±radius window so multi-line secrets
    // (such as PEM private keys straddling the window edge) can never leak partially unredacted.
    let redactor = SecretRedactor::new();
    let (full_redacted, full_hits) = redactor.redact_preserving_lines(&text);
    let redacted_lines: Vec<&str> = full_redacted.lines().collect();

    let mut total_redactions = 0usize;
    let mut out_lines = Vec::with_capacity(win_end.saturating_sub(win_start) + 1);

    for line_number in win_start..=win_end {
        let idx = line_number - 1;
        let orig_line = raw_lines.get(idx).copied().unwrap_or("");
        let safe_line = redacted_lines
            .get(idx)
            .copied()
            .unwrap_or(orig_line)
            .to_string();
        // Count per-line redactions accurately (multi-line hits count at least 1 if line changed).
        let (_, line_hits) = redactor.redact(orig_line);
        let redactions_applied = if !line_hits.is_empty() {
            line_hits.len()
        } else if safe_line != orig_line {
            1
        } else {
            0
        };
        total_redactions += redactions_applied;
        out_lines.push(ContextLine {
            line_number,
            content: safe_line,
            is_highlighted: line_number >= hl_start && line_number <= hl_end,
            redactions_applied,
        });
    }
    let _ = full_hits;

    Ok(FileContextWindow {
        file_path: display,
        window_start: win_start,
        window_end: win_end,
        highlight_start: hl_start,
        highlight_end: hl_end,
        total_lines,
        total_redactions,
        lines: out_lines,
    })
}

/// Canonical filename for the pinned Community CPU ONNX Prompt Guard model.
pub const PINNED_GUARD_ONNX_FILENAME: &str = "vaegis-guard-enterprise-noncn-int8.onnx";

/// Maximum directory depth searched by `discover_local_models` (prevents unbounded scans).
pub const MAX_MODEL_DISCOVERY_DEPTH: usize = 3;

/// Result of safely scanning a local models/vault directory for ONNX Guard, ONNX Embedding,
/// and GGUF LLM artifacts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredLocalModels {
    pub guard_onnx_candidates: Vec<PathBuf>,
    #[serde(default)]
    pub embed_onnx_candidates: Vec<PathBuf>,
    #[serde(default)]
    pub rerank_onnx_candidates: Vec<PathBuf>,
    pub llm_gguf_candidates: Vec<PathBuf>,
    pub preferred_guard_onnx: Option<PathBuf>,
    #[serde(default)]
    pub preferred_embed_onnx: Option<PathBuf>,
    #[serde(default)]
    pub preferred_rerank_onnx: Option<PathBuf>,
    pub preferred_llm_gguf: Option<PathBuf>,
    pub rejected_pickle_count: usize,
}

fn is_rerank_onnx_path(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    if s.contains("guard") || s.contains("mdeberta") || s.contains("deberta") {
        return false;
    }
    s.contains("rerank") || s.contains("cross-encoder") || s.contains("cross_encoder")
}

fn is_embedding_onnx_path(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    if s.contains("guard") || s.contains("mdeberta") || s.contains("deberta") || is_rerank_onnx_path(path) {
        return false;
    }
    s.contains("embed")
        || s.contains("arctic")
        || s.contains("e5-")
        || s.contains("e5_")
        || s.contains("bge-")
        || s.contains("bge_")
        || s.contains("minilm")
        || s.contains("nomic")
}

fn rerank_onnx_priority(path: &Path) -> (u8, u8, String) {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let path_str = path.to_string_lossy().to_ascii_lowercase();
    let has_tokenizer = path
        .parent()
        .map(|p| {
            p.join("tokenizer.json").is_file()
                || p.parent()
                    .map(|pp| pp.join("tokenizer.json").is_file())
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    let model_rank = if path_str.contains("qwen3") && has_tokenizer {
        0
    } else if has_tokenizer {
        1
    } else {
        2
    };
    let quant_rank = if fname.contains("q4") || fname.contains("int8") {
        0
    } else if fname.contains("quantized") {
        1
    } else {
        2
    };
    (model_rank, quant_rank, path_str)
}

fn embed_onnx_priority(path: &Path) -> (u8, u8, String) {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let path_str = path.to_string_lossy().to_ascii_lowercase();
    let has_tokenizer = path
        .parent()
        .map(|p| {
            p.join("tokenizer.json").is_file()
                || p.parent()
                    .map(|pp| pp.join("tokenizer.json").is_file())
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    // Prioritize Community AIBOM primary `Qwen3-Embedding-0.6B` first, followed by Arctic-v2 (Non-CN option).
    let model_rank = if path_str.contains("qwen3") && fname.contains("int8") && has_tokenizer {
        0
    } else if path_str.contains("qwen3") && has_tokenizer {
        1
    } else if path_str.contains("arctic-embed-m-v2") && fname.contains("int8") && has_tokenizer {
        2
    } else if path_str.contains("arctic") && fname.contains("int8") && has_tokenizer {
        3
    } else if (path_str.contains("e5") || path_str.contains("embed"))
        && fname.contains("int8")
        && has_tokenizer
    {
        4
    } else if has_tokenizer {
        5
    } else {
        6
    };
    let quant_rank = if fname.contains("int8") || fname.contains("qint8") {
        0
    } else if fname.contains("uint8") || fname.contains("quantized") {
        1
    } else {
        2
    };
    (model_rank, quant_rank, path_str)
}

fn is_forbidden_pickle_ext(ext_lower: &str) -> bool {
    matches!(ext_lower, "bin" | "pt" | "pth" | "ckpt" | "pkl" | "pickle")
}

fn guard_onnx_priority(path: &Path) -> (u8, u8, String) {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let has_tokenizer = path
        .parent()
        .map(|p| p.join("tokenizer.json").is_file())
        .unwrap_or(false);
    let exact_rank = if fname == PINNED_GUARD_ONNX_FILENAME && has_tokenizer {
        0
    } else if fname.contains("noncn") && fname.contains("int8") && has_tokenizer {
        1
    } else if fname.contains("guard") && fname.contains("int8") && has_tokenizer {
        2
    } else if has_tokenizer {
        3
    } else {
        4
    };
    let path_str = path.to_string_lossy().to_ascii_lowercase();
    let dir_rank = if path_str.contains("guard_enterprise_noncn") || path_str.contains("/guard/") {
        0
    } else {
        1
    };
    (exact_rank, dir_rank, path_str)
}

fn llm_gguf_priority(path: &Path) -> (u8, u8, String) {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let path_str = path.to_string_lossy().to_ascii_lowercase();
    let clean_rank = if path_str.contains("gguf_clean") || path_str.contains("clean") {
        0
    } else {
        1
    };
    let quant_rank = if fname.contains("vaegis-4b-looped") && fname.contains("q4_k_m") {
        0
    } else if fname.contains("vaegis-4b-looped") && fname.contains("q8_0") {
        1
    } else if fname.contains("vaegis") && fname.contains("q4") {
        2
    } else if fname.contains("q4_k_m") {
        3
    } else {
        4
    };
    (clean_rank, quant_rank, path_str)
}

fn walk_models_recursive(
    dir: &Path,
    depth: usize,
    out: &mut DiscoveredLocalModels,
) {
    if depth > MAX_MODEL_DISCOVERY_DEPTH {
        return;
    }
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        // Security invariant: never follow symlinks during local model discovery.
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if name.starts_with('.') || name == "datasets" || name == "checkpoints" || name == "eval_external" {
                continue;
            }
            walk_models_recursive(&path, depth + 1, out);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if is_forbidden_pickle_ext(&ext) {
            out.rejected_pickle_count += 1;
            continue;
        }
        if ext == "onnx" {
            if is_rerank_onnx_path(&path) {
                out.rerank_onnx_candidates.push(path);
            } else if is_embedding_onnx_path(&path) {
                out.embed_onnx_candidates.push(path);
            } else {
                out.guard_onnx_candidates.push(path);
            }
        } else if ext == "gguf" {
            out.llm_gguf_candidates.push(path);
        }
    }
}

/// Safely scans `models_dir` (up to depth 3, zero network egress, zero symlink traversal,
/// CVE-2026-15976 pickle ban enforced) to discover pinned ONNX Guard, ONNX Embedding, ONNX Reranker, and GGUF LLM weights.
pub fn discover_local_models(models_dir: &Path) -> DiscoveredLocalModels {
    let mut out = DiscoveredLocalModels::default();
    if !models_dir.is_dir() {
        return out;
    }
    walk_models_recursive(models_dir, 0, &mut out);
    out.guard_onnx_candidates.sort_by_key(|p| guard_onnx_priority(p));
    out.embed_onnx_candidates.sort_by_key(|p| embed_onnx_priority(p));
    out.rerank_onnx_candidates.sort_by_key(|p| rerank_onnx_priority(p));
    out.llm_gguf_candidates.sort_by_key(|p| llm_gguf_priority(p));
    out.preferred_guard_onnx = out.guard_onnx_candidates.first().cloned();
    out.preferred_embed_onnx = out.embed_onnx_candidates.first().cloned();
    out.preferred_rerank_onnx = out.rerank_onnx_candidates.first().cloned();
    out.preferred_llm_gguf = out.llm_gguf_candidates.first().cloned();
    out
}

/// Returns true if `dir` is a non-symlink directory containing a valid VAegis offline RAG snapshot
/// (`documents.jsonl` or an initialized `tantivy_index/` directory).
pub fn is_valid_rag_snapshot_dir(dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    dir.join("documents.jsonl").is_file() || dir.join("tantivy_index").is_dir()
}

fn find_newest_rag_snapshot_in_container(container: &Path) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(container).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    if is_valid_rag_snapshot_dir(container) {
        return Some(container.to_path_buf());
    }
    let mut candidates: Vec<(std::time::SystemTime, String, PathBuf)> = Vec::new();
    let entries = fs::read_dir(container).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || name.starts_with('_') {
            continue;
        }
        if !is_valid_rag_snapshot_dir(&path) {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        candidates.push((mtime, name.to_string(), path));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    candidates.into_iter().next().map(|(_, _, p)| p)
}

fn expand_tilde_local(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Ok(home) = env::var("HOME").or_else(|_| env::var("USERPROFILE")) {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(trimmed)
}

/// Shared cross-component offline RAG snapshot discovery (CLI, TUI, MCP, Desktop).
///
/// Precedence:
/// 1. Explicit `--snapshot` argument (if valid)
/// 2. `VAEGIS_RAG_SNAPSHOT_DIR` environment variable
/// 3. Configured `rag_snapshot_dir` from `config.toml`
/// 4. Platform default `paths.snapshot_dir` (direct snapshot or newest subdir)
/// 5. `<models_dir>/snapshots/*` and `<models_dir>/../snapshots/*`
/// 6. Legacy `<models_dir>/datasets/rag_snapshot`
pub fn discover_best_rag_snapshot(
    explicit: Option<&Path>,
    config_snapshot_dir: Option<&str>,
    models_dir: Option<&str>,
    default_snapshot_dir: &Path,
) -> Option<PathBuf> {
    if let Some(exp) = explicit {
        if let Some(found) = find_newest_rag_snapshot_in_container(exp) {
            return Some(found);
        }
    }

    if let Ok(env_dir) = env::var("VAEGIS_RAG_SNAPSHOT_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            let p = expand_tilde_local(trimmed);
            if let Some(found) = find_newest_rag_snapshot_in_container(&p) {
                return Some(found);
            }
        }
    }

    if let Some(cfg_dir) = config_snapshot_dir {
        let trimmed = cfg_dir.trim();
        if !trimmed.is_empty() {
            let p = expand_tilde_local(trimmed);
            if let Some(found) = find_newest_rag_snapshot_in_container(&p) {
                return Some(found);
            }
        }
    }

    if let Some(found) = find_newest_rag_snapshot_in_container(default_snapshot_dir) {
        return Some(found);
    }

    if let Some(mdir) = models_dir {
        let trimmed = mdir.trim();
        if !trimmed.is_empty() {
            let vault_root = expand_tilde_local(trimmed);
            if let Some(found) =
                find_newest_rag_snapshot_in_container(&vault_root.join("snapshots"))
            {
                return Some(found);
            }
            if let Some(parent) = vault_root.parent() {
                if let Some(found) =
                    find_newest_rag_snapshot_in_container(&parent.join("snapshots"))
                {
                    return Some(found);
                }
            }
            let legacy = vault_root.join("datasets").join("rag_snapshot");
            if is_valid_rag_snapshot_dir(&legacy) {
                return Some(legacy);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn resolves_canonical_paths_across_macos_linux_windows() {
        let mac = resolve_platform_paths_for("macos", |k| match k {
            "HOME" => Some("/Users/tester".to_string()),
            _ => None,
        });
        assert_eq!(
            mac.audit_log_path(),
            PathBuf::from("/Users/tester/Library/Application Support/VAegis/audit_trail.jsonl")
        );
        assert_eq!(
            mac.config_file_path(),
            PathBuf::from("/Users/tester/Library/Application Support/VAegis/config.toml")
        );
        assert_eq!(
            mac.baseline_file_path(),
            PathBuf::from("/Users/tester/Library/Application Support/VAegis/baseline.json")
        );

        let linux = resolve_platform_paths_for("linux", |k| match k {
            "HOME" => Some("/home/tester".to_string()),
            _ => None,
        });
        assert_eq!(
            linux.audit_log_path(),
            PathBuf::from("/home/tester/.local/share/vaegis/audit_trail.jsonl")
        );
        assert_eq!(
            linux.config_file_path(),
            PathBuf::from("/home/tester/.config/vaegis/config.toml")
        );

        let win = resolve_platform_paths_for("windows", |k| match k {
            "APPDATA" => Some("C:\\Users\\tester\\AppData\\Roaming".to_string()),
            "LOCALAPPDATA" => Some("C:\\Users\\tester\\AppData\\Local".to_string()),
            _ => None,
        });
        assert!(win
            .audit_log_path()
            .to_string_lossy()
            .ends_with("audit_trail.jsonl"));
    }

    #[test]
    fn read_file_context_extracts_window_redacts_secrets_and_rejects_symlinks() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("sample.py");
        let mut content = String::new();
        for i in 1..=60 {
            if i == 30 {
                content.push_str("AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\"\n");
            } else {
                content.push_str(&format!("line_{i} = {i}\n"));
            }
        }
        fs::write(&file, content).unwrap();

        let ctx = read_file_context(&file, 30, 30, 25).unwrap();
        assert_eq!(ctx.window_start, 5);
        assert_eq!(ctx.window_end, 55);
        assert_eq!(ctx.lines.len(), 51);
        assert!(ctx.total_redactions >= 1);
        let hl = ctx.lines.iter().find(|l| l.line_number == 30).unwrap();
        assert!(hl.is_highlighted);
        assert!(!hl.content.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(hl.content.contains("[REDACTED"));

        #[cfg(unix)]
        {
            let link = dir.path().join("link.py");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            let err = read_file_context(&link, 1, 1, 5).unwrap_err();
            assert!(matches!(err, PathContextError::SymlinkRejected { .. }));
        }
    }

    #[test]
    fn read_file_context_masks_multiline_pem_straddling_window_boundary() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("pem_boundary.txt");
        let mut lines = Vec::new();
        for i in 1..=30 {
            lines.push(format!("normal_line_{i} = {i}"));
        }
        // Place a multi-line PEM private key across lines 3..=6, while window starts at line 5
        lines[2] = format!("-----BEGIN {}-----", "PRIVATE KEY");
        lines[3] = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==".to_string();
        lines[4] = "SECRET_BODY_LINE_INSIDE_WINDOW_MUST_BE_MASKED".to_string();
        lines[5] = format!("-----END {}-----", "PRIVATE KEY");
        fs::write(&file, lines.join("\n")).unwrap();

        // Highlight line 10 with radius 5 -> window is lines 5..=15 (starts in the middle of the PEM block!)
        let ctx = read_file_context(&file, 10, 10, 5).unwrap();
        assert_eq!(ctx.window_start, 5);
        assert_eq!(ctx.window_end, 15);
        assert!(ctx.total_redactions >= 1);
        for line in &ctx.lines {
            assert!(
                !line.content.contains("SECRET_BODY_LINE_INSIDE_WINDOW_MUST_BE_MASKED"),
                "boundary-straddling PEM secret leaked on line {}",
                line.line_number
            );
        }
    }

    #[test]
    fn discover_local_models_finds_nested_onnx_gguf_and_blocks_pickles_and_symlinks() {
        let dir = tempdir().unwrap();
        let guard_dir = dir
            .path()
            .join("wave1_outputs")
            .join("guard_enterprise_noncn");
        let gguf_dir = dir.path().join("wave1_outputs").join("gguf_clean");
        fs::create_dir_all(&guard_dir).unwrap();
        fs::create_dir_all(&gguf_dir).unwrap();

        let guard_onnx = guard_dir.join(PINNED_GUARD_ONNX_FILENAME);
        fs::write(&guard_onnx, b"fake-onnx").unwrap();
        fs::write(guard_dir.join("tokenizer.json"), b"{}").unwrap();
        fs::write(guard_dir.join("other-fp32.onnx"), b"fake-fp32").unwrap();

        let gguf_q4 = gguf_dir.join("VAegis-4B-Looped-Q4_K_M.gguf");
        let gguf_q8 = gguf_dir.join("VAegis-4B-Looped-Q8_0.gguf");
        fs::write(&gguf_q4, b"fake-q4").unwrap();
        fs::write(&gguf_q8, b"fake-q8").unwrap();

        // Forbidden pickle file must be counted & excluded
        fs::write(dir.path().join("unsafe.pkl"), b"pickle").unwrap();

        #[cfg(unix)]
        {
            let link_gguf = dir.path().join("symlinked.gguf");
            std::os::unix::fs::symlink(&gguf_q4, &link_gguf).unwrap();
        }

        let found = discover_local_models(dir.path());
        assert_eq!(found.preferred_guard_onnx.as_deref(), Some(guard_onnx.as_path()));
        assert_eq!(found.preferred_llm_gguf.as_deref(), Some(gguf_q4.as_path()));
        assert_eq!(found.guard_onnx_candidates.len(), 2);
        assert_eq!(found.llm_gguf_candidates.len(), 2);
        assert_eq!(found.rejected_pickle_count, 1);
    }
}
