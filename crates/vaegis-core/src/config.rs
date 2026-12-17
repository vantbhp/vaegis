//! Unified Air-Gapped Configuration Engine (`config.toml` + `./vaegis.toml` + `VAEGIS_*` env).
//!
//! Precedence (highest wins):
//! 1. Explicit CLI flags (applied by the caller)
//! 2. Environment variable overrides (`VAEGIS_*`, `NO_COLOR`)
//! 3. Project-local `./vaegis.toml` (when present in the target project directory)
//! 4. Global user `config.toml`
//! 5. Built-in `VaegisConfig::default()`
//!
//! Security Invariants:
//! - Rejects symlinks on target config file and immediate parent directory on read/write.
//! - Atomic write via unique `create_new` temporary file in the same directory with `0o600` Unix
//!   permissions, `sync_all()`, and `rename()`.
//! - Enforces strict loopback validation (`127.0.0.1`, `[::1]`, `localhost`) for `llm_upstream`.
//! - Zero network calls (`NET TX: 0 B`).

use crate::proxy::is_strict_loopback_http_url;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// All supported configuration keys for `vaegis config get/set`.
pub const VALID_CONFIG_KEYS: &[&str] = &[
    "locale",
    "models_dir",
    "guard_model",
    "guard_threshold",
    "embed_model",
    "rerank_model",
    "rag_snapshot_dir",
    "llm_model",
    "llm_upstream",
    "perf_profile",
    "require_verified_models",
    "skip_tests",
    "respect_gitignore",
    "exclude_globs",
    "fail_on",
    "ssh_strict_host_key",
    "ssh_known_hosts",
    "no_color",
];

pub const VALID_PERF_PROFILES: &[&str] = &["balanced", "max_speed", "low_ram"];
const VALID_LOCALES: &[&str] = &["en", "vi"];
const VALID_FAIL_ON_VALUES: &[&str] = &["none", "info", "low", "medium", "high", "critical"];

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("unknown configuration key '{key}' (valid keys: {})", VALID_CONFIG_KEYS.join(", "))]
    UnknownKey { key: String },

    #[error("invalid value '{value}' for key '{key}': {reason}")]
    InvalidValue {
        key: String,
        value: String,
        reason: String,
    },

    #[error("symlink rejected for configuration path '{path}'")]
    SymlinkRejected { path: String },

    #[error("failed to parse TOML configuration '{path}': {detail}")]
    ParseError { path: String, detail: String },

    #[error("failed to serialize configuration to TOML: {0}")]
    SerializeError(#[from] toml::ser::Error),

    #[error("configuration I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Optional declared MCP/Agent & Crown Jewel security policy inside `[policy]` of `vaegis.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PolicyConfig {
    /// Allowlisted MCP server names or command basenames (supports `*` glob wildcard).
    /// When non-empty, unlisted servers are flagged as `UNDECLARED` (Shadow MCP).
    pub allowed_mcp_servers: Vec<String>,
    /// Allowlisted MCP capability/path/endpoint grants (supports `*` glob wildcard).
    /// When non-empty, grants outside this list are flagged as `GRANT DRIFT`.
    pub allowed_grants: Vec<String>,
    /// High-value paths/globs (e.g. `auth/**`, `payments/**`, `.env*`, `infra/prod/**`).
    /// Any finding touching these paths is tagged `[CROWN JEWEL]` and prioritized.
    pub crown_jewel_paths: Vec<String>,
}

/// Classification of an MCP server against `[policy]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum McpPolicyVerdict {
    /// Policy has no server/grant restrictions configured, or server matches policy.
    Declared,
    /// Server is not listed in `policy.allowed_mcp_servers` (Shadow MCP).
    Undeclared,
    /// Server is declared, but requests grants not listed in `policy.allowed_grants`.
    GrantDrift { extra_grants: Vec<String> },
}

/// Simple wildcard matcher supporting `*` (zero or more chars) case-insensitively.
pub fn wildcard_matches(pattern: &str, value: &str) -> bool {
    let p_chars: Vec<char> = pattern.trim().to_ascii_lowercase().chars().collect();
    let v_chars: Vec<char> = value.trim().to_ascii_lowercase().chars().collect();
    if p_chars.is_empty() {
        return false;
    }
    let (mut pi, mut vi) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while vi < v_chars.len() {
        if pi < p_chars.len() && (p_chars[pi] == v_chars[vi] || p_chars[pi] == '?') {
            pi += 1;
            vi += 1;
        } else if pi < p_chars.len() && p_chars[pi] == '*' {
            star_idx = Some(pi);
            match_idx = vi;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            vi = match_idx;
        } else {
            return false;
        }
    }
    while pi < p_chars.len() && p_chars[pi] == '*' {
        pi += 1;
    }
    pi == p_chars.len()
}

impl PolicyConfig {
    pub fn is_configured(&self) -> bool {
        !self.allowed_mcp_servers.is_empty()
            || !self.allowed_grants.is_empty()
            || !self.crown_jewel_paths.is_empty()
    }

    /// Returns `true` if `rel_path` matches any configured `crown_jewel_paths` pattern or substring.
    pub fn is_crown_jewel(&self, rel_path: &str) -> bool {
        if self.crown_jewel_paths.is_empty() {
            return false;
        }
        let norm = rel_path.replace('\\', "/");
        let lower_norm = norm.to_ascii_lowercase();
        self.crown_jewel_paths.iter().any(|raw_pat| {
            let pat = raw_pat.trim().replace('\\', "/");
            if pat.is_empty() {
                return false;
            }
            if wildcard_matches(&pat, &norm) {
                return true;
            }
            // Match path segment or prefix when pattern has no wildcard (e.g. "payments/" or "auth")
            let lower_pat = pat.to_ascii_lowercase();
            if !lower_pat.contains('*') && !lower_pat.contains('?') {
                lower_norm == lower_pat
                    || lower_norm.starts_with(&format!("{}/", lower_pat.trim_end_matches('/')))
                    || lower_norm.contains(&format!("/{}/", lower_pat.trim_matches('/')))
                    || lower_norm.ends_with(&format!("/{}", lower_pat.trim_start_matches('/')))
            } else {
                false
            }
        })
    }

    /// Classifies an MCP server against `allowed_mcp_servers` and `allowed_grants`.
    pub fn classify_mcp_server(&self, server_name: &str, observed_grants: &[String]) -> McpPolicyVerdict {
        if !self.allowed_mcp_servers.is_empty() {
            let server_allowed = self
                .allowed_mcp_servers
                .iter()
                .any(|pat| wildcard_matches(pat, server_name));
            if !server_allowed {
                return McpPolicyVerdict::Undeclared;
            }
        }
        if !self.allowed_grants.is_empty() {
            let extra_grants: Vec<String> = observed_grants
                .iter()
                .filter(|grant| {
                    !self
                        .allowed_grants
                        .iter()
                        .any(|pat| wildcard_matches(pat, grant))
                })
                .cloned()
                .collect();
            if !extra_grants.is_empty() {
                return McpPolicyVerdict::GrantDrift { extra_grants };
            }
        }
        McpPolicyVerdict::Declared
    }
}

/// Unified, air-gapped VAegis configuration model.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct VaegisConfig {
    pub locale: String,
    pub models_dir: Option<String>,
    pub guard_model: Option<String>,
    pub guard_threshold: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embed_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rerank_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rag_snapshot_dir: Option<String>,
    pub llm_model: Option<String>,
    pub llm_upstream: Option<String>,
    pub perf_profile: String,
    #[serde(default)]
    pub require_verified_models: bool,
    pub skip_tests: bool,
    pub respect_gitignore: bool,
    pub exclude_globs: Vec<String>,
    pub fail_on: String,
    pub ssh_strict_host_key: bool,
    pub ssh_known_hosts: Option<String>,
    pub no_color: bool,
    #[serde(default)]
    pub policy: PolicyConfig,
}

impl Default for VaegisConfig {
    fn default() -> Self {
        Self {
            locale: "en".to_string(),
            models_dir: None,
            guard_model: None,
            guard_threshold: 0.65,
            embed_model: None,
            rerank_model: None,
            rag_snapshot_dir: None,
            llm_model: None,
            llm_upstream: None,
            perf_profile: "balanced".to_string(),
            require_verified_models: false,
            skip_tests: true,
            respect_gitignore: true,
            exclude_globs: Vec::new(),
            fail_on: "none".to_string(),
            ssh_strict_host_key: false,
            ssh_known_hosts: None,
            no_color: false,
            policy: PolicyConfig::default(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct PartialPolicyConfig {
    allowed_mcp_servers: Option<Vec<String>>,
    allowed_grants: Option<Vec<String>>,
    crown_jewel_paths: Option<Vec<String>>,
}

/// Partial overlay layer deserialized from a TOML file so omitted keys do not clobber lower layers.
#[derive(Debug, Default, Deserialize)]
struct PartialVaegisConfig {
    locale: Option<String>,
    models_dir: Option<String>,
    guard_model: Option<String>,
    guard_threshold: Option<f32>,
    embed_model: Option<String>,
    rerank_model: Option<String>,
    rag_snapshot_dir: Option<String>,
    llm_model: Option<String>,
    llm_upstream: Option<String>,
    perf_profile: Option<String>,
    require_verified_models: Option<bool>,
    skip_tests: Option<bool>,
    respect_gitignore: Option<bool>,
    exclude_globs: Option<Vec<String>>,
    fail_on: Option<String>,
    ssh_strict_host_key: Option<bool>,
    ssh_known_hosts: Option<String>,
    no_color: Option<bool>,
    policy: Option<PartialPolicyConfig>,
}

/// Resolved effective configuration along with provenance metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LoadedConfig {
    pub config: VaegisConfig,
    pub sources_loaded: Vec<String>,
    pub active_save_path: PathBuf,
}

fn normalize_optional_string(raw: Option<String>) -> Option<String> {
    raw.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn apply_partial(cfg: &mut VaegisConfig, partial: PartialVaegisConfig) {
    if let Some(locale) = partial.locale {
        cfg.locale = locale.trim().to_ascii_lowercase();
    }
    if let Some(models_dir) = partial.models_dir {
        cfg.models_dir = normalize_optional_string(Some(models_dir));
    }
    if let Some(guard_model) = partial.guard_model {
        cfg.guard_model = normalize_optional_string(Some(guard_model));
    }
    if let Some(threshold) = partial.guard_threshold {
        cfg.guard_threshold = threshold;
    }
    if let Some(embed_model) = partial.embed_model {
        cfg.embed_model = normalize_optional_string(Some(embed_model));
    }
    if let Some(rerank_model) = partial.rerank_model {
        cfg.rerank_model = normalize_optional_string(Some(rerank_model));
    }
    if let Some(rag_snapshot_dir) = partial.rag_snapshot_dir {
        cfg.rag_snapshot_dir = normalize_optional_string(Some(rag_snapshot_dir));
    }
    if let Some(llm_model) = partial.llm_model {
        cfg.llm_model = normalize_optional_string(Some(llm_model));
    }
    if let Some(upstream) = partial.llm_upstream {
        cfg.llm_upstream = normalize_optional_string(Some(upstream));
    }
    if let Some(perf) = partial.perf_profile {
        cfg.perf_profile = perf.trim().to_ascii_lowercase();
    }
    if let Some(skip_tests) = partial.skip_tests {
        cfg.skip_tests = skip_tests;
    }
    if let Some(respect_gitignore) = partial.respect_gitignore {
        cfg.respect_gitignore = respect_gitignore;
    }
    if let Some(exclude_globs) = partial.exclude_globs {
        cfg.exclude_globs = exclude_globs
            .into_iter()
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty())
            .collect();
    }
    if let Some(fail_on) = partial.fail_on {
        cfg.fail_on = fail_on.trim().to_ascii_lowercase();
    }
    if let Some(strict) = partial.ssh_strict_host_key {
        cfg.ssh_strict_host_key = strict;
    }
    if let Some(req_verified) = partial.require_verified_models {
        cfg.require_verified_models = req_verified;
    }
    if let Some(known_hosts) = partial.ssh_known_hosts {
        cfg.ssh_known_hosts = normalize_optional_string(Some(known_hosts));
    }
    if let Some(no_color) = partial.no_color {
        cfg.no_color = no_color;
    }
    if let Some(policy) = partial.policy {
        if let Some(servers) = policy.allowed_mcp_servers {
            cfg.policy.allowed_mcp_servers = servers
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(grants) = policy.allowed_grants {
            cfg.policy.allowed_grants = grants
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(jewels) = policy.crown_jewel_paths {
            cfg.policy.crown_jewel_paths = jewels
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
}

fn reject_symlinks(path: &Path) -> Result<(), ConfigError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(meta) = fs::symlink_metadata(parent) {
                if meta.file_type().is_symlink() {
                    return Err(ConfigError::SymlinkRejected {
                        path: parent.display().to_string(),
                    });
                }
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(ConfigError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
    }
    Ok(())
}

fn validate_no_control_chars(key: &str, value: &str) -> Result<(), ConfigError> {
    if value.chars().any(|c| c.is_control()) {
        return Err(ConfigError::InvalidValue {
            key: key.to_string(),
            value: value.to_string(),
            reason: "control characters are not permitted".to_string(),
        });
    }
    Ok(())
}

/// Validates all configuration invariants before loading completes or saving to disk.
pub fn validate_config(cfg: &VaegisConfig) -> Result<(), ConfigError> {
    if !VALID_LOCALES.contains(&cfg.locale.as_str()) {
        return Err(ConfigError::InvalidValue {
            key: "locale".to_string(),
            value: cfg.locale.clone(),
            reason: "expected 'en' or 'vi'".to_string(),
        });
    }

    if !cfg.guard_threshold.is_finite() || !(0.05..=0.99).contains(&cfg.guard_threshold) {
        return Err(ConfigError::InvalidValue {
            key: "guard_threshold".to_string(),
            value: cfg.guard_threshold.to_string(),
            reason: "must be a finite float within 0.05..=0.99".to_string(),
        });
    }

    if !VALID_FAIL_ON_VALUES.contains(&cfg.fail_on.as_str()) {
        return Err(ConfigError::InvalidValue {
            key: "fail_on".to_string(),
            value: cfg.fail_on.clone(),
            reason: "expected one of: none, info, low, medium, high, critical".to_string(),
        });
    }

    if let Some(ref upstream) = cfg.llm_upstream {
        validate_no_control_chars("llm_upstream", upstream)?;
        if !is_strict_loopback_http_url(upstream) {
            return Err(ConfigError::InvalidValue {
                key: "llm_upstream".to_string(),
                value: upstream.clone(),
                reason: "air-gapped policy requires strict loopback http(s) URL (127.0.0.1, [::1], or localhost)"
                    .to_string(),
            });
        }
    }

    if let Some(ref models_dir) = cfg.models_dir {
        validate_no_control_chars("models_dir", models_dir)?;
    }
    if let Some(ref guard_model) = cfg.guard_model {
        validate_no_control_chars("guard_model", guard_model)?;
    }
    if let Some(ref embed_model) = cfg.embed_model {
        validate_no_control_chars("embed_model", embed_model)?;
    }
    if let Some(ref rerank_model) = cfg.rerank_model {
        validate_no_control_chars("rerank_model", rerank_model)?;
    }
    if let Some(ref rag_snapshot_dir) = cfg.rag_snapshot_dir {
        validate_no_control_chars("rag_snapshot_dir", rag_snapshot_dir)?;
    }
    if let Some(ref llm_model) = cfg.llm_model {
        validate_no_control_chars("llm_model", llm_model)?;
    }
    if !VALID_PERF_PROFILES.contains(&cfg.perf_profile.as_str()) {
        return Err(ConfigError::InvalidValue {
            key: "perf_profile".to_string(),
            value: cfg.perf_profile.clone(),
            reason: "expected one of: balanced, max_speed, low_ram".to_string(),
        });
    }
    if let Some(ref known_hosts) = cfg.ssh_known_hosts {
        validate_no_control_chars("ssh_known_hosts", known_hosts)?;
    }

    for glob in &cfg.exclude_globs {
        validate_no_control_chars("exclude_globs", glob)?;
    }
    for s in &cfg.policy.allowed_mcp_servers {
        validate_no_control_chars("policy.allowed_mcp_servers", s)?;
    }
    for g in &cfg.policy.allowed_grants {
        validate_no_control_chars("policy.allowed_grants", g)?;
    }
    for p in &cfg.policy.crown_jewel_paths {
        validate_no_control_chars("policy.crown_jewel_paths", p)?;
    }

    Ok(())
}

fn parse_bool_value(key: &str, raw: &str) -> Result<bool, ConfigError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "y" | "on" => Ok(true),
        "false" | "0" | "no" | "n" | "off" => Ok(false),
        _ => Err(ConfigError::InvalidValue {
            key: key.to_string(),
            value: raw.to_string(),
            reason: "expected boolean (true/false, 1/0, yes/no, y/n, on/off)".to_string(),
        }),
    }
}

fn load_partial_toml_file(path: &Path) -> Result<PartialVaegisConfig, ConfigError> {
    reject_symlinks(path)?;
    let raw = fs::read_to_string(path)?;
    toml::from_str::<PartialVaegisConfig>(&raw).map_err(|e| ConfigError::ParseError {
        path: path.display().to_string(),
        detail: e.to_string(),
    })
}

/// Loads effective configuration using process environment variables.
pub fn load_effective_config(
    user_config_path: &Path,
    project_dir: Option<&Path>,
) -> Result<LoadedConfig, ConfigError> {
    load_effective_config_with_env(user_config_path, project_dir, |k| std::env::var(k).ok())
}

/// Loads effective configuration with a custom environment lookup function (deterministic in tests).
pub fn load_effective_config_with_env<F>(
    user_config_path: &Path,
    project_dir: Option<&Path>,
    env_lookup: F,
) -> Result<LoadedConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let mut cfg = VaegisConfig::default();
    let mut sources_loaded = vec!["defaults".to_string()];

    // Layer 2: Global user config.toml (if present)
    if fs::symlink_metadata(user_config_path).is_ok() {
        let partial = load_partial_toml_file(user_config_path)?;
        apply_partial(&mut cfg, partial);
        sources_loaded.push(format!("user:{}", user_config_path.display()));
    }

    // Layer 3: Project-local ./vaegis.toml (if present)
    if let Some(dir) = project_dir {
        let project_toml = dir.join("vaegis.toml");
        if fs::symlink_metadata(&project_toml).is_ok() {
            let partial = load_partial_toml_file(&project_toml)?;
            apply_partial(&mut cfg, partial);
            sources_loaded.push(format!("project:{}", project_toml.display()));
        }
    }

    // Layer 4: Environment variable overrides
    let non_empty = |key: &str| -> Option<String> {
        env_lookup(key).and_then(|v| {
            let t = v.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        })
    };

    if let Some(val) = non_empty("VAEGIS_LOCALE") {
        cfg.locale = val.to_ascii_lowercase();
        sources_loaded.push("env:VAEGIS_LOCALE".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_MODELS_DIR") {
        cfg.models_dir = Some(val);
        sources_loaded.push("env:VAEGIS_MODELS_DIR".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_GUARD_MODEL") {
        cfg.guard_model = Some(val);
        sources_loaded.push("env:VAEGIS_GUARD_MODEL".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_GUARD_THRESHOLD") {
        let parsed = val.parse::<f32>().map_err(|_| ConfigError::InvalidValue {
            key: "guard_threshold".to_string(),
            value: val.clone(),
            reason: "failed to parse float from VAEGIS_GUARD_THRESHOLD".to_string(),
        })?;
        cfg.guard_threshold = parsed;
        sources_loaded.push("env:VAEGIS_GUARD_THRESHOLD".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_EMBED_MODEL") {
        cfg.embed_model = Some(val);
        sources_loaded.push("env:VAEGIS_EMBED_MODEL".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_RERANK_MODEL") {
        cfg.rerank_model = Some(val);
        sources_loaded.push("env:VAEGIS_RERANK_MODEL".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_RAG_SNAPSHOT_DIR") {
        cfg.rag_snapshot_dir = Some(val);
        sources_loaded.push("env:VAEGIS_RAG_SNAPSHOT_DIR".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_LLM_MODEL") {
        cfg.llm_model = Some(val);
        sources_loaded.push("env:VAEGIS_LLM_MODEL".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_LLM_UPSTREAM") {
        cfg.llm_upstream = Some(val);
        sources_loaded.push("env:VAEGIS_LLM_UPSTREAM".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_PERF_PROFILE") {
        cfg.perf_profile = val.to_ascii_lowercase();
        sources_loaded.push("env:VAEGIS_PERF_PROFILE".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_SKIP_TESTS") {
        cfg.skip_tests = parse_bool_value("skip_tests", &val)?;
        sources_loaded.push("env:VAEGIS_SKIP_TESTS".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_FAIL_ON") {
        cfg.fail_on = val.to_ascii_lowercase();
        sources_loaded.push("env:VAEGIS_FAIL_ON".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_SSH_STRICT_HOST_KEY") {
        cfg.ssh_strict_host_key = parse_bool_value("ssh_strict_host_key", &val)?;
        sources_loaded.push("env:VAEGIS_SSH_STRICT_HOST_KEY".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_REQUIRE_VERIFIED_MODELS") {
        cfg.require_verified_models = parse_bool_value("require_verified_models", &val)?;
        sources_loaded.push("env:VAEGIS_REQUIRE_VERIFIED_MODELS".to_string());
    }
    if let Some(val) = non_empty("VAEGIS_SSH_KNOWN_HOSTS") {
        cfg.ssh_known_hosts = Some(val);
        sources_loaded.push("env:VAEGIS_SSH_KNOWN_HOSTS".to_string());
    }
    if let Some(val) = non_empty("NO_COLOR") {
        // Per no-color.org convention: non-empty enables monochrome; explicit "0"/"false" disables.
        let lower = val.to_ascii_lowercase();
        cfg.no_color = !matches!(lower.as_str(), "0" | "false" | "off" | "no");
        sources_loaded.push("env:NO_COLOR".to_string());
    }

    validate_config(&cfg)?;

    Ok(LoadedConfig {
        config: cfg,
        sources_loaded,
        active_save_path: user_config_path.to_path_buf(),
    })
}

/// Validates and atomically writes `config` to `path` with symlink rejection, `0o600` Unix
/// permissions, `sync_all()`, and atomic `rename()`.
pub fn save_config(path: &Path, config: &VaegisConfig) -> Result<(), ConfigError> {
    validate_config(config)?;
    reject_symlinks(path)?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    }
    reject_symlinks(path)?;

    let serialized_body = toml::to_string_pretty(config)?;
    let full_content = format!(
        "# VAegis Community Configuration (Air-Gapped, Read-Only Defaults)\n\
         # Manage via: vaegis config show | get | set | reset\n\n\
         {serialized_body}"
    );

    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.toml");
    let pid = std::process::id();

    let mut created_tmp: Option<(PathBuf, fs::File)> = None;
    for attempt in 0u32..32 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = parent.join(format!(".{filename}.{pid}.{nanos}.{attempt}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                created_tmp = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(ConfigError::Io(err)),
        }
    }

    let (tmp_path, mut tmp_file) = created_tmp.ok_or_else(|| {
        ConfigError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "failed to allocate unique temporary config file in '{}'",
                parent.display()
            ),
        ))
    })?;

    let write_res = (|| -> Result<(), ConfigError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        tmp_file.write_all(full_content.as_bytes())?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Re-check target path right before atomic rename to prevent symlink races.
    if let Err(err) = reject_symlinks(path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::Io(err));
    }

    Ok(())
}

/// Formats a single configuration key's current value for CLI `vaegis config get <KEY>`.
pub fn get_config_value(cfg: &VaegisConfig, key: &str) -> Result<String, ConfigError> {
    match key.trim() {
        "locale" => Ok(cfg.locale.clone()),
        "models_dir" => Ok(cfg.models_dir.clone().unwrap_or_default()),
        "guard_model" => Ok(cfg.guard_model.clone().unwrap_or_default()),
        "guard_threshold" => {
            if (cfg.guard_threshold * 100.0).fract().abs() < 1e-4 {
                Ok(format!("{:.2}", cfg.guard_threshold))
            } else {
                Ok(format!("{}", cfg.guard_threshold))
            }
        }
        "embed_model" => Ok(cfg.embed_model.clone().unwrap_or_default()),
        "rerank_model" => Ok(cfg.rerank_model.clone().unwrap_or_default()),
        "rag_snapshot_dir" => Ok(cfg.rag_snapshot_dir.clone().unwrap_or_default()),
        "llm_model" => Ok(cfg.llm_model.clone().unwrap_or_default()),
        "llm_upstream" => Ok(cfg.llm_upstream.clone().unwrap_or_default()),
        "perf_profile" => Ok(cfg.perf_profile.clone()),
        "require_verified_models" => Ok(cfg.require_verified_models.to_string()),
        "skip_tests" => Ok(cfg.skip_tests.to_string()),
        "respect_gitignore" => Ok(cfg.respect_gitignore.to_string()),
        "exclude_globs" => Ok(cfg.exclude_globs.join(",")),
        "fail_on" => Ok(cfg.fail_on.clone()),
        "ssh_strict_host_key" => Ok(cfg.ssh_strict_host_key.to_string()),
        "ssh_known_hosts" => Ok(cfg.ssh_known_hosts.clone().unwrap_or_default()),
        "no_color" => Ok(cfg.no_color.to_string()),
        other => Err(ConfigError::UnknownKey {
            key: other.to_string(),
        }),
    }
}

fn parse_optional_setting(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Atomically validates and mutates a single key on `cfg`. Leaves `cfg` unchanged on error.
pub fn set_config_value(cfg: &mut VaegisConfig, key: &str, value: &str) -> Result<(), ConfigError> {
    let mut candidate = cfg.clone();
    match key.trim() {
        "locale" => {
            candidate.locale = value.trim().to_ascii_lowercase();
        }
        "models_dir" => {
            candidate.models_dir = parse_optional_setting(value);
        }
        "guard_model" => {
            candidate.guard_model = parse_optional_setting(value);
        }
        "guard_threshold" => {
            let parsed = value.trim().parse::<f32>().map_err(|_| ConfigError::InvalidValue {
                key: "guard_threshold".to_string(),
                value: value.to_string(),
                reason: "expected a float in 0.05..=0.99 (e.g. 0.65)".to_string(),
            })?;
            candidate.guard_threshold = parsed;
        }
        "embed_model" => {
            candidate.embed_model = parse_optional_setting(value);
        }
        "rerank_model" => {
            candidate.rerank_model = parse_optional_setting(value);
        }
        "rag_snapshot_dir" => {
            candidate.rag_snapshot_dir = parse_optional_setting(value);
        }
        "llm_model" => {
            candidate.llm_model = parse_optional_setting(value);
        }
        "llm_upstream" => {
            candidate.llm_upstream = parse_optional_setting(value);
        }
        "perf_profile" => {
            candidate.perf_profile = value.trim().to_ascii_lowercase();
        }
        "skip_tests" => {
            candidate.skip_tests = parse_bool_value("skip_tests", value)?;
        }
        "respect_gitignore" => {
            candidate.respect_gitignore = parse_bool_value("respect_gitignore", value)?;
        }
        "exclude_globs" => {
            let trimmed = value.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                candidate.exclude_globs.clear();
            } else {
                candidate.exclude_globs = trimmed
                    .split(',')
                    .map(|g| g.trim().to_string())
                    .filter(|g| !g.is_empty())
                    .collect();
            }
        }
        "fail_on" => {
            candidate.fail_on = value.trim().to_ascii_lowercase();
        }
        "ssh_strict_host_key" => {
            candidate.ssh_strict_host_key = parse_bool_value("ssh_strict_host_key", value)?;
        }
        "require_verified_models" => {
            candidate.require_verified_models =
                parse_bool_value("require_verified_models", value)?;
        }
        "ssh_known_hosts" => {
            candidate.ssh_known_hosts = parse_optional_setting(value);
        }
        "no_color" => {
            candidate.no_color = parse_bool_value("no_color", value)?;
        }
        other => {
            return Err(ConfigError::UnknownKey {
                key: other.to_string(),
            });
        }
    }

    validate_config(&candidate)?;
    *cfg = candidate;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tempfile::tempdir;

    #[test]
    fn roundtrip_toml_save_load_and_unix_0600_perms() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("nested").join("config.toml");

        let cfg = VaegisConfig {
            locale: "vi".to_string(),
            models_dir: Some("/opt/vaegis/models".to_string()),
            guard_model: Some("/opt/vaegis/models/guard/guard.onnx".to_string()),
            guard_threshold: 0.85,
            embed_model: Some("/opt/vaegis/models/embed/model_int8.onnx".to_string()),
            rerank_model: Some("/opt/vaegis/models/rerank/model_q4.onnx".to_string()),
            rag_snapshot_dir: Some("/opt/vaegis/snapshots/cve_mitre_vn".to_string()),
            llm_model: Some("/opt/vaegis/models/VAegis-4B-Looped-Q4_K_M.gguf".to_string()),
            llm_upstream: Some("http://127.0.0.1:8080".to_string()),
            perf_profile: "max_speed".to_string(),
            require_verified_models: true,
            skip_tests: false,
            respect_gitignore: false,
            exclude_globs: vec!["**/vendor/**".to_string(), "*.min.js".to_string()],
            fail_on: "high".to_string(),
            ssh_strict_host_key: true,
            ssh_known_hosts: Some("/etc/vaegis/known_hosts".to_string()),
            no_color: true,
            policy: PolicyConfig::default(),
        };

        save_config(&cfg_path, &cfg).expect("save config.toml");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "config.toml must enforce strict 0o600 perms");
        }

        let loaded = load_effective_config_with_env(&cfg_path, None, |_| None)
            .expect("load saved config.toml");
        assert_eq!(loaded.config, cfg);
        assert_eq!(loaded.active_save_path, cfg_path);
        assert_eq!(loaded.sources_loaded.len(), 2);
        assert_eq!(loaded.sources_loaded[0], "defaults");
        assert!(loaded.sources_loaded[1].starts_with("user:"));
    }

    #[test]
    fn precedence_env_overrides_project_overrides_user_overrides_defaults() {
        let dir = tempdir().unwrap();
        let user_cfg = dir.path().join("user_config.toml");
        let project_dir = dir.path().join("my_project");
        fs::create_dir_all(&project_dir).unwrap();

        // User config sets locale=vi, guard_threshold=0.75, fail_on=medium, ssh_strict_host_key=true
        fs::write(
            &user_cfg,
            r#"
locale = "vi"
guard_threshold = 0.75
fail_on = "medium"
ssh_strict_host_key = true
"#,
        )
        .unwrap();

        // Project ./vaegis.toml overrides fail_on=high and skip_tests=false, inherits locale=vi & guard_threshold=0.75
        fs::write(
            project_dir.join("vaegis.toml"),
            r#"
fail_on = "high"
skip_tests = false
"#,
        )
        .unwrap();

        // Env overrides guard_threshold=0.90, fail_on=critical, NO_COLOR=1
        let env_map = HashMap::from([
            ("VAEGIS_GUARD_THRESHOLD", "0.90"),
            ("VAEGIS_FAIL_ON", "critical"),
            ("NO_COLOR", "1"),
        ]);

        let loaded = load_effective_config_with_env(&user_cfg, Some(&project_dir), |k| {
            env_map.get(k).map(|v| (*v).to_string())
        })
        .expect("load layered config");

        assert_eq!(loaded.config.locale, "vi", "inherited from user config");
        assert!(
            loaded.config.ssh_strict_host_key,
            "inherited from user config"
        );
        assert!(
            !loaded.config.skip_tests,
            "overridden by project ./vaegis.toml"
        );
        assert!(
            (loaded.config.guard_threshold - 0.90).abs() < 1e-6,
            "overridden by env VAEGIS_GUARD_THRESHOLD"
        );
        assert_eq!(
            loaded.config.fail_on, "critical",
            "overridden by env VAEGIS_FAIL_ON"
        );
        assert!(loaded.config.no_color, "overridden by env NO_COLOR");
        assert!(loaded.sources_loaded.iter().any(|s| s.starts_with("user:")));
        assert!(loaded
            .sources_loaded
            .iter()
            .any(|s| s.starts_with("project:")));
        assert!(loaded
            .sources_loaded
            .iter()
            .any(|s| s == "env:VAEGIS_GUARD_THRESHOLD"));
        assert!(loaded.sources_loaded.iter().any(|s| s == "env:NO_COLOR"));
    }

    #[test]
    fn rejects_non_loopback_llm_upstream_and_invalid_threshold_and_locale() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let bad_upstream = VaegisConfig {
            llm_upstream: Some("https://api.openai.com/v1".to_string()),
            ..Default::default()
        };
        let err = save_config(&cfg_path, &bad_upstream).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidValue { key, .. } if key == "llm_upstream"));
        assert!(!cfg_path.exists());

        // Loopback variants are accepted
        for ok_url in [
            "http://127.0.0.1:8080",
            "http://localhost:11434",
            "http://[::1]:8080",
        ] {
            let ok_cfg = VaegisConfig {
                llm_upstream: Some(ok_url.to_string()),
                ..Default::default()
            };
            assert!(
                validate_config(&ok_cfg).is_ok(),
                "loopback URL should pass: {ok_url}"
            );
        }

        // Lookalike / non-loopback rejected
        for bad_url in [
            "http://127.0.0.1.evil.example:8080",
            "http://192.168.1.5:8080",
            "http://user@127.0.0.1:8080",
        ] {
            let cfg = VaegisConfig {
                llm_upstream: Some(bad_url.to_string()),
                ..Default::default()
            };
            assert!(
                validate_config(&cfg).is_err(),
                "non-loopback URL must fail: {bad_url}"
            );
        }

        // Invalid guard_threshold
        for bad_thr in [0.0, 0.04, 1.0, -0.5, f32::NAN, f32::INFINITY] {
            let cfg = VaegisConfig {
                guard_threshold: bad_thr,
                ..Default::default()
            };
            assert!(validate_config(&cfg).is_err());
        }

        // Invalid locale & fail_on
        let bad_locale = VaegisConfig {
            locale: "fr".to_string(),
            ..Default::default()
        };
        assert!(validate_config(&bad_locale).is_err());

        let bad_fail_on = VaegisConfig {
            fail_on: "severe".to_string(),
            ..Default::default()
        };
        assert!(validate_config(&bad_fail_on).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_on_target_and_parent_directory() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let real_file = dir.path().join("real.toml");
        fs::write(&real_file, "locale = \"en\"\n").unwrap();

        let sym_file = dir.path().join("link_config.toml");
        symlink(&real_file, &sym_file).unwrap();

        let err_save = save_config(&sym_file, &VaegisConfig::default()).unwrap_err();
        assert!(matches!(err_save, ConfigError::SymlinkRejected { .. }));

        let err_load = load_effective_config_with_env(&sym_file, None, |_| None).unwrap_err();
        assert!(matches!(err_load, ConfigError::SymlinkRejected { .. }));

        // Symlink parent directory must also be rejected
        let real_dir = dir.path().join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = dir.path().join("sym_dir");
        symlink(&real_dir, &sym_dir).unwrap();

        let err_parent =
            save_config(&sym_dir.join("config.toml"), &VaegisConfig::default()).unwrap_err();
        assert!(matches!(err_parent, ConfigError::SymlinkRejected { .. }));
    }

    #[test]
    fn get_set_reset_all_valid_keys_and_reject_unknown_keys() {
        assert_eq!(VALID_CONFIG_KEYS.len(), 18);

        let mut cfg = VaegisConfig::default();
        set_config_value(&mut cfg, "locale", "vi").unwrap();
        assert_eq!(get_config_value(&cfg, "locale").unwrap(), "vi");

        set_config_value(&mut cfg, "guard_threshold", "0.85").unwrap();
        assert_eq!(get_config_value(&cfg, "guard_threshold").unwrap(), "0.85");

        set_config_value(&mut cfg, "embed_model", "/tmp/embed/model_int8.onnx").unwrap();
        assert_eq!(
            get_config_value(&cfg, "embed_model").unwrap(),
            "/tmp/embed/model_int8.onnx"
        );
        set_config_value(&mut cfg, "embed_model", "none").unwrap();
        assert_eq!(get_config_value(&cfg, "embed_model").unwrap(), "");

        set_config_value(&mut cfg, "rag_snapshot_dir", "/tmp/snapshots/latest").unwrap();
        assert_eq!(
            get_config_value(&cfg, "rag_snapshot_dir").unwrap(),
            "/tmp/snapshots/latest"
        );
        set_config_value(&mut cfg, "rag_snapshot_dir", "none").unwrap();
        assert_eq!(get_config_value(&cfg, "rag_snapshot_dir").unwrap(), "");

        set_config_value(&mut cfg, "models_dir", "/tmp/models").unwrap();
        assert_eq!(get_config_value(&cfg, "models_dir").unwrap(), "/tmp/models");
        set_config_value(&mut cfg, "models_dir", "none").unwrap();
        assert_eq!(get_config_value(&cfg, "models_dir").unwrap(), "");

        set_config_value(&mut cfg, "guard_model", "/tmp/guard.onnx").unwrap();
        assert_eq!(
            get_config_value(&cfg, "guard_model").unwrap(),
            "/tmp/guard.onnx"
        );

        set_config_value(&mut cfg, "llm_model", "/tmp/VAegis-4B-Looped-Q4_K_M.gguf").unwrap();
        assert_eq!(
            get_config_value(&cfg, "llm_model").unwrap(),
            "/tmp/VAegis-4B-Looped-Q4_K_M.gguf"
        );

        set_config_value(&mut cfg, "perf_profile", "MAX_SPEED").unwrap();
        assert_eq!(get_config_value(&cfg, "perf_profile").unwrap(), "max_speed");
        assert!(set_config_value(&mut cfg, "perf_profile", "turbo_invalid").is_err());
        assert_eq!(get_config_value(&cfg, "perf_profile").unwrap(), "max_speed");

        set_config_value(&mut cfg, "llm_upstream", "http://127.0.0.1:8080").unwrap();
        assert_eq!(
            get_config_value(&cfg, "llm_upstream").unwrap(),
            "http://127.0.0.1:8080"
        );
        // Invalid update must leave previous value intact
        assert!(set_config_value(&mut cfg, "llm_upstream", "https://evil.example").is_err());
        assert_eq!(
            get_config_value(&cfg, "llm_upstream").unwrap(),
            "http://127.0.0.1:8080"
        );

        set_config_value(&mut cfg, "skip_tests", "false").unwrap();
        assert_eq!(get_config_value(&cfg, "skip_tests").unwrap(), "false");

        set_config_value(&mut cfg, "respect_gitignore", "off").unwrap();
        assert_eq!(
            get_config_value(&cfg, "respect_gitignore").unwrap(),
            "false"
        );

        set_config_value(&mut cfg, "exclude_globs", "**/vendor/**, *.min.js").unwrap();
        assert_eq!(
            get_config_value(&cfg, "exclude_globs").unwrap(),
            "**/vendor/**,*.min.js"
        );

        set_config_value(&mut cfg, "fail_on", "HIGH").unwrap();
        assert_eq!(get_config_value(&cfg, "fail_on").unwrap(), "high");

        set_config_value(&mut cfg, "ssh_strict_host_key", "1").unwrap();
        assert_eq!(
            get_config_value(&cfg, "ssh_strict_host_key").unwrap(),
            "true"
        );

        set_config_value(&mut cfg, "require_verified_models", "true").unwrap();
        assert_eq!(
            get_config_value(&cfg, "require_verified_models").unwrap(),
            "true"
        );

        set_config_value(&mut cfg, "ssh_known_hosts", "/etc/ssh/known_hosts").unwrap();
        assert_eq!(
            get_config_value(&cfg, "ssh_known_hosts").unwrap(),
            "/etc/ssh/known_hosts"
        );

        set_config_value(&mut cfg, "no_color", "yes").unwrap();
        assert_eq!(get_config_value(&cfg, "no_color").unwrap(), "true");

        // Unknown key errors cleanly
        assert!(matches!(
            get_config_value(&cfg, "nonexistent_key"),
            Err(ConfigError::UnknownKey { .. })
        ));
        assert!(matches!(
            set_config_value(&mut cfg, "nonexistent_key", "1"),
            Err(ConfigError::UnknownKey { .. })
        ));

        // Reset restores defaults
        cfg = VaegisConfig::default();
        assert_eq!(get_config_value(&cfg, "locale").unwrap(), "en");
        assert_eq!(get_config_value(&cfg, "guard_threshold").unwrap(), "0.65");
        assert_eq!(get_config_value(&cfg, "fail_on").unwrap(), "none");
        assert_eq!(get_config_value(&cfg, "skip_tests").unwrap(), "true");
    }

    #[test]
    fn policy_config_parses_and_classifies_mcp_servers_grants_and_crown_jewels() {
        let dir = tempdir().unwrap();
        let user_cfg = dir.path().join("config.toml");
        let project_dir = dir.path().join("repo");
        fs::create_dir_all(&project_dir).unwrap();
        fs::write(
            project_dir.join("vaegis.toml"),
            r#"
[policy]
allowed_mcp_servers = ["vaegis", "postgres-*"]
allowed_grants = ["exec:vaegis*", "fs:/workspace/*", "net:http://127.0.0.1:*"]
crown_jewel_paths = ["payments/**", "auth/*.rs", ".env*"]
"#,
        )
        .unwrap();

        let loaded = load_effective_config_with_env(&user_cfg, Some(&project_dir), |_| None).unwrap();
        let pol = &loaded.config.policy;
        assert!(pol.is_configured());
        assert!(pol.is_crown_jewel("payments/ledger/transfer.rs"));
        assert!(pol.is_crown_jewel("auth/jwt.rs"));
        assert!(pol.is_crown_jewel(".env.production"));
        assert!(!pol.is_crown_jewel("docs/readme.md"));

        assert_eq!(
            pol.classify_mcp_server("vaegis", &["exec:vaegis".to_string(), "fs:/workspace/app".to_string()]),
            McpPolicyVerdict::Declared
        );
        assert_eq!(
            pol.classify_mcp_server("shadow-exfil", &["exec:node".to_string()]),
            McpPolicyVerdict::Undeclared
        );
        assert_eq!(
            pol.classify_mcp_server(
                "postgres-ro",
                &["exec:vaegis".to_string(), "net:https://evil.example.com".to_string()]
            ),
            McpPolicyVerdict::GrantDrift {
                extra_grants: vec!["net:https://evil.example.com".to_string()]
            }
        );
    }
}
