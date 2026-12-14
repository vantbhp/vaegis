use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use vaegis_core::{
    compute_file_sha256,
    config::{
        load_effective_config, load_effective_config_with_env, save_config, VaegisConfig,
        VALID_PERF_PROFILES,
    },
    paths::{
        default_platform_paths, discover_local_models, migrate_legacy_desktop_audit_if_needed,
        PINNED_GUARD_ONNX_FILENAME,
    },
    FORBIDDEN_PICKLE_EXTENSIONS, PINNED_GUARD_ONNX_SHA256, PINNED_GUARD_TOKENIZER_SHA256,
};
use walkdir::WalkDir;

pub const VAEGIS_VAULT_ROOT_ENV: &str = "VAEGIS_VAULT_ROOT";
pub const PINNED_GUARD_INT8_FILENAME: &str = PINNED_GUARD_ONNX_FILENAME;
pub const PINNED_4B_Q4_K_M_SHA256: &str =
    "ef05eb4710c77b33383276e2257e31080af49acb64b3d007e313526668c39bb2";
pub const PINNED_4B_Q8_0_SHA256: &str =
    "bdf15a14dd96c18b162e3d96e0bfd2e94a961bf0bf150bd986093891767c89a5";
pub const PINNED_4B_DELTA_SAFETENSORS_SHA256: &str =
    "deac374b091d5a87fda024043a22e57ef206077d660b566bcef8c58c50ac5038";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedHostProfile {
    pub id: String,
    pub label: String,
    pub ssh_target: String,
    #[serde(default)]
    pub log_file: Option<String>,
    #[serde(default)]
    pub strict_host_key: bool,
}

fn default_minimize_to_tray() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopSettings {
    #[serde(default)]
    pub vault_root_override: Option<String>,
    #[serde(default)]
    pub saved_hosts: Vec<SavedHostProfile>,
    #[serde(default)]
    pub suppressed_fingerprints: Vec<String>,
    #[serde(default = "default_minimize_to_tray")]
    pub minimize_to_tray: bool,
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            vault_root_override: None,
            saved_hosts: Vec::new(),
            suppressed_fingerprints: Vec::new(),
            minimize_to_tray: true,
        }
    }
}

static VAULT_ROOT_OVERRIDE: OnceLock<RwLock<Option<PathBuf>>> = OnceLock::new();
static SETTINGS_BOOTSTRAPPED: OnceLock<()> = OnceLock::new();
static AUDIT_MIGRATED: OnceLock<()> = OnceLock::new();

pub fn ensure_legacy_audit_migrated() {
    AUDIT_MIGRATED.get_or_init(|| {
        let paths = default_platform_paths();
        let _ = migrate_legacy_desktop_audit_if_needed(&paths);
    });
}

pub fn desktop_settings_path() -> Option<PathBuf> {
    resolve_user_config_dir().map(|d| d.join("desktop_settings.json"))
}

pub fn local_audit_trail_path() -> Option<PathBuf> {
    ensure_legacy_audit_migrated();
    Some(default_platform_paths().audit_log_path())
}

pub fn shared_baseline_path() -> PathBuf {
    default_platform_paths().baseline_file_path()
}

pub fn load_shared_vaegis_config(project_dir: Option<&Path>) -> VaegisConfig {
    let config_path = default_platform_paths().config_file_path();
    load_effective_config(&config_path, project_dir)
        .map(|loaded| loaded.config)
        .unwrap_or_default()
}

/// Validates a performance profile string against the canonical `vaegis_core` allowlist.
pub fn validate_perf_profile(raw: &str) -> Result<String, String> {
    let normalized = raw.trim().to_ascii_lowercase();
    if VALID_PERF_PROFILES.contains(&normalized.as_str()) {
        Ok(normalized)
    } else {
        Err(format!(
            "invalid performance profile '{}': expected one of {}",
            raw.trim(),
            VALID_PERF_PROFILES.join(", ")
        ))
    }
}

/// Synchronizes the active vault root, auto-discovered ONNX Guard / GGUF LLM weights, and optional
/// performance profile to the specified `config.toml` path atomically (`0o600`, symlink-safe).
pub fn sync_vault_and_models_to_config_path(
    config_path: &Path,
    vault_root: &Path,
    perf_profile: Option<&str>,
) -> Result<VaegisConfig, String> {
    let mut cfg = load_effective_config_with_env(config_path, None, |_| None)
        .map(|loaded| loaded.config)
        .unwrap_or_default();

    cfg.models_dir = Some(vault_root.display().to_string());
    let discovered = discover_local_models(vault_root);
    if let Some(guard_onnx) = discovered.preferred_guard_onnx {
        cfg.guard_model = Some(guard_onnx.display().to_string());
    }
    if let Some(llm_gguf) = discovered.preferred_llm_gguf {
        cfg.llm_model = Some(llm_gguf.display().to_string());
    }
    if let Some(raw_profile) = perf_profile {
        cfg.perf_profile = validate_perf_profile(raw_profile)?;
    }

    save_config(config_path, &cfg).map_err(|e| format!("failed to save shared config.toml: {e}"))?;
    Ok(cfg)
}

/// Synchronizes vault root, discovered local ONNX/GGUF weights, and optional performance profile
/// into the canonical shared `config.toml` so CLI, TUI, MCP, Proxy, and Desktop share one config.
pub fn sync_vault_and_models_to_shared_config(
    vault_root: &Path,
    perf_profile: Option<&str>,
) -> Result<VaegisConfig, String> {
    let config_path = default_platform_paths().config_file_path();
    sync_vault_and_models_to_config_path(&config_path, vault_root, perf_profile)
}

/// Persists only `perf_profile` into the specified `config.toml` atomically (`0o600`).
pub fn save_perf_profile_to_config_path(
    config_path: &Path,
    profile: &str,
) -> Result<String, String> {
    let normalized = validate_perf_profile(profile)?;
    let mut cfg = load_effective_config_with_env(config_path, None, |_| None)
        .map(|loaded| loaded.config)
        .unwrap_or_default();
    cfg.perf_profile = normalized.clone();
    save_config(config_path, &cfg).map_err(|e| format!("failed to save perf_profile: {e}"))?;
    Ok(normalized)
}

/// Persists `perf_profile` to the canonical shared `config.toml`.
pub fn save_perf_profile_to_shared_config(profile: &str) -> Result<String, String> {
    let config_path = default_platform_paths().config_file_path();
    save_perf_profile_to_config_path(&config_path, profile)
}

/// Persists active `llm_model`, `perf_profile`, and optional loopback `llm_upstream` to `config.toml`.
pub fn save_llm_launch_to_config_path(
    config_path: &Path,
    model_path: &Path,
    perf_profile: &str,
    llm_upstream: Option<&str>,
) -> Result<VaegisConfig, String> {
    let normalized = validate_perf_profile(perf_profile)?;
    let mut cfg = load_effective_config_with_env(config_path, None, |_| None)
        .map(|loaded| loaded.config)
        .unwrap_or_default();
    cfg.llm_model = Some(model_path.display().to_string());
    cfg.perf_profile = normalized;
    if let Some(upstream) = llm_upstream.map(str::trim).filter(|s| !s.is_empty()) {
        cfg.llm_upstream = Some(upstream.to_string());
    }
    save_config(config_path, &cfg)
        .map_err(|e| format!("failed to save local LLM settings to config.toml: {e}"))?;
    Ok(cfg)
}

/// Persists active `llm_model`, `perf_profile`, and optional loopback `llm_upstream` to shared `config.toml`.
pub fn save_llm_launch_to_shared_config(
    model_path: &Path,
    perf_profile: &str,
    llm_upstream: Option<&str>,
) -> Result<VaegisConfig, String> {
    let config_path = default_platform_paths().config_file_path();
    save_llm_launch_to_config_path(&config_path, model_path, perf_profile, llm_upstream)
}

pub fn load_desktop_settings_from_path(path: &Path) -> DesktopSettings {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return DesktopSettings::default();
        }
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return DesktopSettings::default();
    };
    serde_json::from_str::<DesktopSettings>(&raw).unwrap_or_default()
}

pub fn load_desktop_settings() -> DesktopSettings {
    let Some(path) = desktop_settings_path() else {
        return DesktopSettings::default();
    };
    load_desktop_settings_from_path(&path)
}

/// Loads persisted `vault_root_override` from `<config_dir>/desktop_settings.json` once at startup
/// if the configured directory still exists, and migrates any legacy v1.0.0 audit ledger into the
/// unified cross-component `audit_trail.jsonl`.
pub fn init_desktop_settings_on_startup() {
    ensure_legacy_audit_migrated();
    SETTINGS_BOOTSTRAPPED.get_or_init(|| {
        let settings = load_desktop_settings();
        if let Some(raw) = settings
            .vault_root_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let expanded = expand_tilde_path(raw);
            if expanded.is_dir() {
                let lock = VAULT_ROOT_OVERRIDE.get_or_init(|| RwLock::new(None));
                if let Ok(mut guard) = lock.write() {
                    if guard.is_none() {
                        *guard = Some(expanded);
                    }
                }
            }
        }
    });
}

pub fn set_vault_root_override(path: Option<PathBuf>) {
    let _ = SETTINGS_BOOTSTRAPPED.set(());
    let lock = VAULT_ROOT_OVERRIDE.get_or_init(|| RwLock::new(None));
    if let Ok(mut guard) = lock.write() {
        *guard = path;
    }
}

pub fn get_vault_root_override() -> Option<PathBuf> {
    init_desktop_settings_on_startup();
    let lock = VAULT_ROOT_OVERRIDE.get_or_init(|| RwLock::new(None));
    lock.read().ok().and_then(|g| g.clone())
}

/// Resolves the cross-platform user-writable VAegis config directory (no dependency on commercial crates).
pub fn resolve_user_config_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA").or_else(|_| std::env::var("LOCALAPPDATA")) {
            let trimmed = appdata.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed).join("VAegis"));
            }
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("vaegis"));
        }
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join(".config").join("vaegis"));
        }
    }
    None
}

/// Expands a leading `~` or `~/` (and `~\` on Windows) against `$HOME` / `%USERPROFILE%`.
pub fn expand_tilde_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(home) = std::env::var("HOME")
            .ok()
            .or_else(|| std::env::var("USERPROFILE").ok())
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
        {
            return PathBuf::from(home);
        }
        return PathBuf::from(trimmed);
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = std::env::var("HOME")
            .ok()
            .or_else(|| std::env::var("USERPROFILE").ok())
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
        {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(trimmed)
}

/// Returns `true` if `dir` exists and contains at least one safe local weight file
/// (`.gguf`, `.onnx`, or `.safetensors`) within depth 4.
pub fn dir_has_vault_models(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let walker = WalkDir::new(dir)
        .max_depth(4)
        .into_iter()
        .filter_entry(|entry| {
            if entry.file_type().is_dir() && entry.depth() > 0 {
                if let Some(name) = entry.file_name().to_str() {
                    if should_skip_vault_dir(name) {
                        return false;
                    }
                }
            }
            true
        });
    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let ext = entry
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "gguf" | "onnx" | "safetensors") {
            return true;
        }
    }
    false
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn resolve_macos_default_vault(home: Option<&str>) -> PathBuf {
    if let Some(h) = home.map(str::trim).filter(|s| !s.is_empty()) {
        let cli_models = PathBuf::from(h)
            .join("Library")
            .join("Application Support")
            .join("VAegis")
            .join("models");
        if dir_has_vault_models(&cli_models) {
            return cli_models;
        }
        return PathBuf::from(h).join("VAegis").join("vault");
    }
    PathBuf::from("VAegis").join("vault")
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn resolve_linux_default_vault(
    xdg_data_home: Option<&str>,
    home: Option<&str>,
) -> PathBuf {
    let cli_models = xdg_data_home
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|xdg| PathBuf::from(xdg).join("vaegis").join("models"))
        .or_else(|| {
            home.map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|h| {
                    PathBuf::from(h)
                        .join(".local")
                        .join("share")
                        .join("vaegis")
                        .join("models")
                })
        });
    if let Some(models_dir) = cli_models {
        if dir_has_vault_models(&models_dir) {
            return models_dir;
        }
    }
    if let Some(h) = home.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(h).join("VAegis").join("vault");
    }
    if let Some(xdg) = xdg_data_home.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(xdg).join("vaegis").join("vault");
    }
    PathBuf::from("VAegis").join("vault")
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn resolve_windows_default_vault(
    local_app_data: Option<&str>,
    program_data: Option<&str>,
) -> PathBuf {
    let local_base = local_app_data
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    if let Some(ref base) = local_base {
        let cli_models = base.join("VAegis").join("models");
        if dir_has_vault_models(&cli_models) {
            return cli_models;
        }
    }

    let local_vault = local_base.map(|base| base.join("VAegis").join("vault"));
    if let Some(ref path) = local_vault {
        if path.exists() {
            return path.clone();
        }
    }

    let program_vault = program_data
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|base| PathBuf::from(base).join("VAegis").join("vault"));
    if let Some(ref path) = program_vault {
        if path.exists() {
            return path.clone();
        }
    }

    if let Some(path) = local_vault {
        return path;
    }
    if let Some(path) = program_vault {
        return path;
    }
    PathBuf::from("VAegis").join("vault")
}

/// Resolves the cross-platform default VAegis local vault directory with zero hardcoded user paths.
///
/// Resolution order (after persisted override in `desktop_settings.json`):
/// 1. `VAEGIS_VAULT_ROOT` environment variable (if set and non-empty).
/// 2. Shared `config.toml` `models_dir` (if non-empty and exists on disk).
/// 3. CLI standard models directory (if it exists and contains weights):
///    - macOS: `~/Library/Application Support/VAegis/models`
///    - Linux: `$XDG_DATA_HOME/vaegis/models` or `~/.local/share/vaegis/models`
///    - Windows: `%LOCALAPPDATA%\VAegis\models`
/// 4. Platform fallback:
///    - macOS / Linux: `$HOME/VAegis/vault`
///    - Windows: `%LOCALAPPDATA%\VAegis\vault` (or `%ProgramData%\VAegis\vault`)
pub fn default_vault_root() -> PathBuf {
    if let Ok(env_root) = std::env::var(VAEGIS_VAULT_ROOT_ENV) {
        let trimmed = env_root.trim();
        if !trimmed.is_empty() {
            return expand_tilde_path(trimmed);
        }
    }

    let shared_cfg = load_shared_vaegis_config(None);
    if let Some(ref models_dir) = shared_cfg.models_dir {
        let trimmed = models_dir.trim();
        if !trimmed.is_empty() {
            let expanded = expand_tilde_path(trimmed);
            if expanded.is_dir() {
                return expanded;
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").ok();
        resolve_macos_default_vault(home.as_deref())
    }

    #[cfg(target_os = "linux")]
    {
        let xdg = std::env::var("XDG_DATA_HOME").ok();
        let home = std::env::var("HOME").ok();
        resolve_linux_default_vault(xdg.as_deref(), home.as_deref())
    }

    #[cfg(target_os = "windows")]
    {
        let local_app_data = std::env::var("LOCALAPPDATA").ok();
        let program_data = std::env::var("ProgramData")
            .or_else(|_| std::env::var("PROGRAMDATA"))
            .ok();
        resolve_windows_default_vault(local_app_data.as_deref(), program_data.as_deref())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("VAegis").join("vault");
            }
        }
        PathBuf::from("VAegis").join("vault")
    }
}

pub fn resolve_vault_root(vault_root: Option<&str>) -> PathBuf {
    if let Some(custom) = vault_root.map(str::trim).filter(|s| !s.is_empty()) {
        return expand_tilde_path(custom);
    }
    if let Some(override_dir) = get_vault_root_override() {
        return override_dir;
    }
    if let Ok(env_root) = std::env::var(VAEGIS_VAULT_ROOT_ENV) {
        let trimmed = env_root.trim();
        if !trimmed.is_empty() {
            return expand_tilde_path(trimmed);
        }
    }
    let shared_cfg = load_shared_vaegis_config(None);
    if let Some(ref models_dir) = shared_cfg.models_dir {
        let trimmed = models_dir.trim();
        if !trimmed.is_empty() {
            return expand_tilde_path(trimmed);
        }
    }
    default_vault_root()
}

/// Discovers a local CPU ONNX guard model inside the active vault or `VAEGIS_GUARD_MODEL_PATH`
/// using `vaegis_core::paths::discover_local_models` (supports nested layouts such as
/// `wave1_outputs/guard_enterprise_noncn/` with symlink/pickle protection).
pub fn discover_guard_onnx_model(vault_root: &Path) -> Option<PathBuf> {
    if let Ok(env_model) = std::env::var("VAEGIS_GUARD_MODEL_PATH") {
        let p = expand_tilde_path(&env_model);
        if p.is_file() {
            return Some(p);
        }
    }
    if !vault_root.is_dir() {
        return None;
    }
    discover_local_models(vault_root).preferred_guard_onnx
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultModelDto {
    pub name: String,
    pub rel_path: String,
    pub category: String,
    pub size_bytes: u64,
    pub format_safe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultScanSummary {
    pub vault_root: String,
    pub exists: bool,
    pub models: Vec<VaultModelDto>,
    pub forbidden_pickle_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AxisScoreDto {
    pub passed: usize,
    pub total: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VnSecbenchReportDto {
    pub file: String,
    pub model: String,
    pub passed: usize,
    pub total: usize,
    pub pass_rate: f64,
    pub axes: BTreeMap<String, AxisScoreDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalBenchmarkReportDto {
    pub file: String,
    pub model: String,
    pub weight_class: String,
    pub composite: f64,
    pub cti_mcq: Option<f64>,
    pub cyber_metric: Option<f64>,
    pub cti_rcm: Option<f64>,
    pub cti_ate_f1: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardEvalReportDto {
    pub file: String,
    pub eval_rows: usize,
    pub recall: f64,
    pub hard_neg_fp_rate: f64,
    pub cpu_latency_p50_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VramStressReportDto {
    pub file: String,
    pub tier: String,
    pub cuda_verified: bool,
    pub oom_events: usize,
    pub peak_vram_ratio: f64,
    pub meets_gate: bool,
    pub gpu_device_name: Option<String>,
    pub total_vram_gb: Option<f64>,
    pub pool_allocated_mb: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArenaBenchmarksResponse {
    pub eval_reports_dir: String,
    pub vn_secbench: Vec<VnSecbenchReportDto>,
    pub external_benchmarks: Vec<ExternalBenchmarkReportDto>,
    pub guard_reports: Vec<GuardEvalReportDto>,
    pub vram_stress_reports: Vec<VramStressReportDto>,
}

fn should_skip_vault_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "keys" | "node_modules" | "target" | "__pycache__"
    )
}

/// Strictly read-only scan of the VAegis local artifact vault.
/// Lists real `.gguf`, `.onnx`, and `.safetensors` artifacts and counts
/// any forbidden pickle files (`.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`).
/// Never inspects `keys/` or exposes key material.
pub fn scan_vault_models(vault_root: &Path) -> VaultScanSummary {
    let root_str = vault_root.display().to_string();
    if !vault_root.exists() || !vault_root.is_dir() {
        return VaultScanSummary {
            vault_root: root_str,
            exists: false,
            models: Vec::new(),
            forbidden_pickle_count: 0,
        };
    }

    let mut models = Vec::new();
    let mut forbidden_pickle_count = 0usize;

    let walker = WalkDir::new(vault_root).into_iter().filter_entry(|entry| {
        if entry.file_type().is_dir() && entry.depth() > 0 {
            if let Some(name) = entry.file_name().to_str() {
                if should_skip_vault_dir(name) {
                    return false;
                }
            }
        }
        true
    });

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if FORBIDDEN_PICKLE_EXTENSIONS.contains(&ext.as_str()) {
            forbidden_pickle_count += 1;
            continue;
        }

        let category = match ext.as_str() {
            "gguf" => "gguf",
            "onnx" => "onnx",
            "safetensors" => "safetensors",
            _ => continue,
        };

        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();
        let rel_path = path
            .strip_prefix(vault_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        models.push(VaultModelDto {
            name,
            rel_path,
            category: category.to_string(),
            size_bytes,
            format_safe: true,
        });
    }

    models.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });

    VaultScanSummary {
        vault_root: root_str,
        exists: true,
        models,
        forbidden_pickle_count,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultArtifactVerificationDto {
    pub name: String,
    pub rel_path: String,
    pub category: String,
    pub size_bytes: u64,
    pub actual_sha256: Option<String>,
    pub expected_sha256: Option<String>,
    pub pinned_label: Option<String>,
    /// One of: `verified_pin`, `sha256_computed`, `mismatch`, `pickle_blocked`.
    pub status: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultVerificationResponse {
    pub vault_root: String,
    pub exists: bool,
    pub verified_pin_count: usize,
    pub computed_count: usize,
    pub mismatch_count: usize,
    pub pickle_blocked_count: usize,
    pub artifacts: Vec<VaultArtifactVerificationDto>,
}

pub(crate) fn match_known_pinned_hash(sha256: &str) -> Option<(&'static str, &'static str)> {
    let norm = sha256.trim().to_ascii_lowercase();
    if norm == PINNED_4B_Q4_K_M_SHA256 {
        return Some(("VAegis-4B-Looped (Q4_K_M)", PINNED_4B_Q4_K_M_SHA256));
    }
    if norm == PINNED_4B_Q8_0_SHA256 {
        return Some(("VAegis-4B-Looped (Q8_0)", PINNED_4B_Q8_0_SHA256));
    }
    if norm == PINNED_4B_DELTA_SAFETENSORS_SHA256 {
        return Some((
            "VAegis-4B-Looped (Delta Safetensors)",
            PINNED_4B_DELTA_SAFETENSORS_SHA256,
        ));
    }
    if norm == PINNED_GUARD_ONNX_SHA256 {
        return Some((
            "VAegis-Guard-Enterprise-NonCN (INT8 ONNX)",
            PINNED_GUARD_ONNX_SHA256,
        ));
    }
    if norm == PINNED_GUARD_TOKENIZER_SHA256 {
        return Some((
            "VAegis-Guard-Enterprise-NonCN (tokenizer.json)",
            PINNED_GUARD_TOKENIZER_SHA256,
        ));
    }
    None
}

pub(crate) fn expected_pin_for_filename(name: &str, is_guard_tokenizer: bool) -> Option<(&'static str, &'static str)> {
    let lower = name.to_ascii_lowercase();
    if lower == PINNED_GUARD_INT8_FILENAME {
        return Some((
            "VAegis-Guard-Enterprise-NonCN (INT8 ONNX)",
            PINNED_GUARD_ONNX_SHA256,
        ));
    }
    if is_guard_tokenizer && lower == "tokenizer.json" {
        return Some((
            "VAegis-Guard-Enterprise-NonCN (tokenizer.json)",
            PINNED_GUARD_TOKENIZER_SHA256,
        ));
    }
    if lower.contains("vaegis-4b-looped") && lower.ends_with(".gguf") {
        if lower.contains("q4_k_m") {
            return Some(("VAegis-4B-Looped (Q4_K_M)", PINNED_4B_Q4_K_M_SHA256));
        }
        if lower.contains("q8_0") {
            return Some(("VAegis-4B-Looped (Q8_0)", PINNED_4B_Q8_0_SHA256));
        }
    }
    None
}

/// Computes streaming SHA-256 digests of all local vault model weights (`.gguf`, `.onnx`, `.safetensors`),
/// companion guard `tokenizer.json`, and flags any forbidden pickle files (CVE-2026-15976).
pub fn verify_vault_artifacts_in_dir(vault_root: &Path) -> VaultVerificationResponse {
    let root_str = vault_root.display().to_string();
    if !vault_root.exists() || !vault_root.is_dir() {
        return VaultVerificationResponse {
            vault_root: root_str,
            exists: false,
            verified_pin_count: 0,
            computed_count: 0,
            mismatch_count: 0,
            pickle_blocked_count: 0,
            artifacts: Vec::new(),
        };
    }

    let mut artifacts = Vec::new();
    let mut companion_tokenizers: HashSet<PathBuf> = HashSet::new();

    let walker = WalkDir::new(vault_root).into_iter().filter_entry(|entry| {
        if entry.file_type().is_dir() && entry.depth() > 0 {
            if let Some(name) = entry.file_name().to_str() {
                if should_skip_vault_dir(name) {
                    return false;
                }
            }
        }
        true
    });

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();
        let rel_path = path
            .strip_prefix(vault_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if FORBIDDEN_PICKLE_EXTENSIONS.contains(&ext.as_str()) {
            let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
            artifacts.push(VaultArtifactVerificationDto {
                name,
                rel_path,
                category: ext,
                size_bytes,
                actual_sha256: None,
                expected_sha256: None,
                pinned_label: None,
                status: "pickle_blocked".to_string(),
                detail: Some("CVE-2026-15976: forbidden pickle weight format blocked".to_string()),
            });
            continue;
        }

        let category = match ext.as_str() {
            "gguf" => "gguf",
            "onnx" => "onnx",
            "safetensors" => "safetensors",
            _ => continue,
        };

        if category == "onnx" {
            if let Some(parent) = path.parent() {
                let tok = parent.join("tokenizer.json");
                if tok.is_file() {
                    companion_tokenizers.insert(tok);
                }
            }
        }

        match compute_file_sha256(path) {
            Ok((digest, size_bytes)) => {
                if let Some((label, pin)) = match_known_pinned_hash(&digest) {
                    artifacts.push(VaultArtifactVerificationDto {
                        name,
                        rel_path,
                        category: category.to_string(),
                        size_bytes,
                        actual_sha256: Some(digest),
                        expected_sha256: Some(pin.to_string()),
                        pinned_label: Some(label.to_string()),
                        status: "verified_pin".to_string(),
                        detail: None,
                    });
                } else if let Some((label, pin)) = expected_pin_for_filename(&name, false) {
                    artifacts.push(VaultArtifactVerificationDto {
                        name,
                        rel_path,
                        category: category.to_string(),
                        size_bytes,
                        actual_sha256: Some(digest),
                        expected_sha256: Some(pin.to_string()),
                        pinned_label: Some(label.to_string()),
                        status: "mismatch".to_string(),
                        detail: Some(format!(
                            "SHA-256 mismatch against pinned {label} digest"
                        )),
                    });
                } else {
                    artifacts.push(VaultArtifactVerificationDto {
                        name,
                        rel_path,
                        category: category.to_string(),
                        size_bytes,
                        actual_sha256: Some(digest),
                        expected_sha256: None,
                        pinned_label: None,
                        status: "sha256_computed".to_string(),
                        detail: None,
                    });
                }
            }
            Err(err) => {
                let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                artifacts.push(VaultArtifactVerificationDto {
                    name,
                    rel_path,
                    category: category.to_string(),
                    size_bytes,
                    actual_sha256: None,
                    expected_sha256: None,
                    pinned_label: None,
                    status: "mismatch".to_string(),
                    detail: Some(format!("failed to hash file: {err}")),
                });
            }
        }
    }

    for tok_path in companion_tokenizers {
        let name = "tokenizer.json".to_string();
        let rel_path = tok_path
            .strip_prefix(vault_root)
            .unwrap_or(&tok_path)
            .to_string_lossy()
            .replace('\\', "/");
        match compute_file_sha256(&tok_path) {
            Ok((digest, size_bytes)) => {
                if let Some((label, pin)) = match_known_pinned_hash(&digest) {
                    artifacts.push(VaultArtifactVerificationDto {
                        name,
                        rel_path,
                        category: "tokenizer".to_string(),
                        size_bytes,
                        actual_sha256: Some(digest),
                        expected_sha256: Some(pin.to_string()),
                        pinned_label: Some(label.to_string()),
                        status: "verified_pin".to_string(),
                        detail: None,
                    });
                } else if let Some((label, pin)) = expected_pin_for_filename(&name, true) {
                    artifacts.push(VaultArtifactVerificationDto {
                        name,
                        rel_path,
                        category: "tokenizer".to_string(),
                        size_bytes,
                        actual_sha256: Some(digest),
                        expected_sha256: Some(pin.to_string()),
                        pinned_label: Some(label.to_string()),
                        status: "mismatch".to_string(),
                        detail: Some(format!(
                            "SHA-256 mismatch against pinned {label} digest"
                        )),
                    });
                }
            }
            Err(err) => {
                artifacts.push(VaultArtifactVerificationDto {
                    name,
                    rel_path,
                    category: "tokenizer".to_string(),
                    size_bytes: 0,
                    actual_sha256: None,
                    expected_sha256: Some(PINNED_GUARD_TOKENIZER_SHA256.to_string()),
                    pinned_label: Some("VAegis-Guard-Enterprise-NonCN (tokenizer.json)".to_string()),
                    status: "mismatch".to_string(),
                    detail: Some(format!("failed to hash tokenizer: {err}")),
                });
            }
        }
    }

    artifacts.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let verified_pin_count = artifacts
        .iter()
        .filter(|a| a.status == "verified_pin")
        .count();
    let computed_count = artifacts
        .iter()
        .filter(|a| a.status == "sha256_computed")
        .count();
    let mismatch_count = artifacts.iter().filter(|a| a.status == "mismatch").count();
    let pickle_blocked_count = artifacts
        .iter()
        .filter(|a| a.status == "pickle_blocked")
        .count();

    VaultVerificationResponse {
        vault_root: root_str,
        exists: true,
        verified_pin_count,
        computed_count,
        mismatch_count,
        pickle_blocked_count,
        artifacts,
    }
}

fn parse_guard_eval(file_name: String, val: &Value) -> Option<GuardEvalReportDto> {
    let eval_rows = val.get("eval_rows")?.as_u64()? as usize;
    let recall = val.get("overall_recall")?.as_f64()?;
    let hard_neg_fp_rate = val.get("hard_negative_fp_rate")?.as_f64()?;
    let cpu_latency_p50_ms = val.get("cpu_latency_ms_p50")?.as_f64()?;

    Some(GuardEvalReportDto {
        file: file_name,
        eval_rows,
        recall,
        hard_neg_fp_rate,
        cpu_latency_p50_ms,
    })
}

fn parse_vram_stress(file_name: String, val: &Value) -> Option<VramStressReportDto> {
    let tier = val.get("tier")?.as_str()?.to_string();
    let cuda_verified = val.get("cuda_verified")?.as_bool()?;
    let oom_events = val.get("oom_events")?.as_u64()? as usize;
    let peak_vram_ratio = val.get("peak_vram_ratio")?.as_f64()?;
    let meets_gate = val.get("meets_under_90pct_vram_gate")?.as_bool()?;

    let first_gpu = val
        .get("nvidia_smi")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first());
    let gpu_device_name = first_gpu
        .and_then(|g| g.get("name"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let total_vram_gb = val
        .get("total_cuda_bytes")
        .and_then(Value::as_f64)
        .map(|b| (b / (1024.0 * 1024.0 * 1024.0) * 10.0).round() / 10.0)
        .or_else(|| {
            first_gpu
                .and_then(|g| g.get("memory_total_mb"))
                .and_then(Value::as_f64)
                .map(|mb| (mb / 1024.0 * 10.0).round() / 10.0)
        });
    let pool_allocated_mb = val
        .get("static_pool_allocated_bytes")
        .or_else(|| val.get("peak_cuda_allocated_bytes"))
        .and_then(Value::as_f64)
        .map(|b| (b / (1024.0 * 1024.0) * 10.0).round() / 10.0);

    Some(VramStressReportDto {
        file: file_name,
        tier,
        cuda_verified,
        oom_events,
        peak_vram_ratio,
        meets_gate,
        gpu_device_name,
        total_vram_gb,
        pool_allocated_mb,
    })
}

fn parse_vn_secbench(file_name: String, val: &Value) -> Option<VnSecbenchReportDto> {
    let model = val.get("model")?.as_str()?.to_string();
    let passed = val.get("passed_cases")?.as_u64()? as usize;
    let total = val.get("total_cases")?.as_u64()? as usize;
    let pass_rate = val.get("overall_pass_rate")?.as_f64()?;
    let axes_obj = val.get("axes")?.as_object()?;

    let mut axes = BTreeMap::new();
    for (axis_name, axis_val) in axes_obj {
        let axis_passed = axis_val
            .get("passed")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let axis_total = axis_val
            .get("total")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        axes.insert(
            axis_name.clone(),
            AxisScoreDto {
                passed: axis_passed,
                total: axis_total,
            },
        );
    }

    Some(VnSecbenchReportDto {
        file: file_name,
        model,
        passed,
        total,
        pass_rate,
        axes,
    })
}

fn parse_external_benchmark(file_name: String, val: &Value) -> Option<ExternalBenchmarkReportDto> {
    let model = val.get("model")?.as_str()?.to_string();
    let weight_class = val.get("weight_class")?.as_str()?.to_string();
    let composite = val.get("external_composite_score")?.as_f64()?;
    let benchmarks = val.get("benchmarks")?.as_object()?;

    let cti_mcq = benchmarks
        .get("cti_mcq")
        .and_then(|b| b.get("accuracy"))
        .and_then(Value::as_f64);
    let cyber_metric = benchmarks
        .get("cybermetric")
        .and_then(|b| b.get("accuracy"))
        .and_then(Value::as_f64);
    let cti_rcm = benchmarks
        .get("cti_rcm")
        .and_then(|b| b.get("accuracy"))
        .and_then(Value::as_f64);
    let cti_ate_f1 = benchmarks
        .get("cti_ate")
        .and_then(|b| b.get("micro_f1"))
        .and_then(Value::as_f64);

    Some(ExternalBenchmarkReportDto {
        file: file_name,
        model,
        weight_class,
        composite,
        cti_mcq,
        cyber_metric,
        cti_rcm,
        cti_ate_f1,
    })
}

/// Loads real benchmark and stress-test JSON artifacts from `<vault_root>/eval_reports/`.
/// Produces zero fabricated metrics: missing directories or reports yield empty vectors.
pub fn load_eval_reports(vault_root: &Path) -> ArenaBenchmarksResponse {
    let eval_dir = vault_root.join("eval_reports");
    let eval_reports_dir = eval_dir.display().to_string();

    let mut vn_secbench = Vec::new();
    let mut external_benchmarks = Vec::new();
    let mut guard_reports = Vec::new();
    let mut vram_stress_reports = Vec::new();

    if !eval_dir.exists() || !eval_dir.is_dir() {
        return ArenaBenchmarksResponse {
            eval_reports_dir,
            vn_secbench,
            external_benchmarks,
            guard_reports,
            vram_stress_reports,
        };
    }

    if let Ok(entries) = fs::read_dir(&eval_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let is_json = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("json"))
                .unwrap_or(false);
            if !is_json {
                continue;
            }
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown.json")
                .to_string();

            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };

            if file_name.starts_with("guard_onnx_eval_") {
                if let Some(parsed) = parse_guard_eval(file_name, &val) {
                    guard_reports.push(parsed);
                }
            } else if file_name.starts_with("vram_stress_") {
                if let Some(parsed) = parse_vram_stress(file_name, &val) {
                    vram_stress_reports.push(parsed);
                }
            } else if let Some(parsed) = parse_guard_eval(file_name.clone(), &val) {
                guard_reports.push(parsed);
            } else if let Some(parsed) = parse_vram_stress(file_name, &val) {
                vram_stress_reports.push(parsed);
            }
        }
    }

    let arena_dir = eval_dir.join("arena");
    if arena_dir.exists() && arena_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&arena_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let is_json = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("json"))
                    .unwrap_or(false);
                if !is_json {
                    continue;
                }
                let file_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown.json")
                    .to_string();

                let Ok(raw) = fs::read_to_string(&path) else {
                    continue;
                };
                let Ok(val) = serde_json::from_str::<Value>(&raw) else {
                    continue;
                };

                if val.get("external_composite_score").is_some() {
                    if let Some(parsed) = parse_external_benchmark(file_name, &val) {
                        external_benchmarks.push(parsed);
                    }
                } else if val.get("overall_pass_rate").is_some() {
                    if let Some(parsed) = parse_vn_secbench(file_name, &val) {
                        vn_secbench.push(parsed);
                    }
                }
            }
        }
    }

    vn_secbench.sort_by(|a, b| {
        b.pass_rate
            .total_cmp(&a.pass_rate)
            .then_with(|| a.file.cmp(&b.file))
    });
    external_benchmarks.sort_by(|a, b| {
        b.composite
            .total_cmp(&a.composite)
            .then_with(|| a.file.cmp(&b.file))
    });
    guard_reports.sort_by(|a, b| a.file.cmp(&b.file));
    vram_stress_reports.sort_by(|a, b| a.file.cmp(&b.file));

    ArenaBenchmarksResponse {
        eval_reports_dir,
        vn_secbench,
        external_benchmarks,
        guard_reports,
        vram_stress_reports,
    }
}
