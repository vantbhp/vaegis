//! Zero-Agent Multi-Host SSH Fleet Inventory & Bounded Parallel Poller.
//!
//! Hard Security Invariants:
//! 1. Strictly Read-Only SSH Pull (`TELEMETRY TX: 0 B`, zero agent installed on target hosts).
//! 2. Every SSH target is validated by `validate_ssh_target` (blocks `-` option injection & shell metachars).
//! 3. Refuses symlink writes and persists `fleet.toml` atomically with `0o600` permissions on Unix.
//! 4. Refuses to store private keys or password strings in `fleet.toml`.
//! 5. Per-host failure/timeout isolation: an unreachable node reports `Offline` without blocking the fleet.

use crate::audit_log::sha256_hex;
use crate::network_harness::{
    run_harness, validate_ssh_target, AlertTier, HarnessConfig, HarnessReport,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::Instant;
use thiserror::Error;

pub const DEFAULT_FLEET_CONCURRENCY: usize = 6;
pub const MAX_FLEET_HOSTS: usize = 64;

#[derive(Debug, Error)]
pub enum FleetError {
    #[error("invalid fleet host '{target}': {reason}")]
    InvalidHost { target: String, reason: String },

    #[error("refusing to write sensitive secret/key material in fleet field '{field}'")]
    SensitiveMaterialRejected { field: String },

    #[error("refusing to read/write symlink path '{path}'")]
    SymlinkRejected { path: String },

    #[error("fleet inventory limit exceeded (max {MAX_FLEET_HOSTS} hosts)")]
    LimitExceeded,

    #[error("I/O error on '{path}': {detail}")]
    Io { path: String, detail: String },

    #[error("TOML parse/serialize error: {0}")]
    Toml(String),
}

fn default_true() -> bool {
    true
}

fn default_group() -> String {
    "default".to_string()
}

/// Single managed SSH host entry inside the shared `fleet.toml` inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetHostEntry {
    pub id: String,
    pub label: String,
    pub ssh_target: String,
    #[serde(default = "default_group")]
    pub group: String,
    #[serde(default)]
    pub strict_host_key: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_file: Option<String>,
}

/// Shared fleet inventory persisted at `PlatformPaths::fleet_file_path()` (`fleet.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetInventory {
    #[serde(default)]
    pub hosts: Vec<FleetHostEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum FleetHostStatus {
    Online,
    Degraded,
    Offline,
}

impl FleetHostStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            FleetHostStatus::Online => "ONLINE",
            FleetHostStatus::Degraded => "DEGRADED",
            FleetHostStatus::Offline => "OFFLINE",
        }
    }
}

/// Per-host snapshot produced by `run_fleet_harness`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetNodeReport {
    pub host: FleetHostEntry,
    pub status: FleetHostStatus,
    pub error: Option<String>,
    pub elapsed_ms: f64,
    pub report: Option<HarnessReport>,
}

/// Aggregated multi-host fleet inspection snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetReport {
    pub inspected_at: String,
    pub total_hosts: usize,
    pub online_count: usize,
    pub degraded_count: usize,
    pub offline_count: usize,
    pub total_findings: usize,
    pub urgent_findings: usize,
    pub total_security_updates: usize,
    pub total_ssh_tx_bytes: u64,
    pub telemetry_egress_bytes: u64,
    pub elapsed_ms: f64,
    pub nodes: Vec<FleetNodeReport>,
}

fn check_no_secret(field: &str, value: &str) -> Result<(), FleetError> {
    let upper = value.to_ascii_uppercase();
    if upper.contains("-----BEGIN")
        || upper.contains("PRIVATE KEY")
        || upper.contains("PASSWORD=")
        || upper.contains("PASSWD=")
        || upper.contains("SSH_AUTH_PASS")
    {
        return Err(FleetError::SensitiveMaterialRejected {
            field: field.to_string(),
        });
    }
    Ok(())
}

/// Validates and normalizes a `FleetHostEntry` before persisting or polling.
pub fn validate_fleet_host(entry: &FleetHostEntry) -> Result<FleetHostEntry, FleetError> {
    let label = entry.label.trim().to_string();
    if label.is_empty() || label.len() > 80 {
        return Err(FleetError::InvalidHost {
            target: entry.ssh_target.clone(),
            reason: "label must be 1..=80 characters".to_string(),
        });
    }
    let ssh_target =
        validate_ssh_target(entry.ssh_target.trim()).map_err(|e| FleetError::InvalidHost {
            target: entry.ssh_target.clone(),
            reason: e.to_string(),
        })?;
    let group_raw = entry.group.trim();
    let group = if group_raw.is_empty() {
        "default".to_string()
    } else if group_raw.len() > 32
        || !group_raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(FleetError::InvalidHost {
            target: ssh_target,
            reason: "group must be 1..=32 ASCII alphanumeric/'-'/'_' characters".to_string(),
        });
    } else {
        group_raw.to_ascii_lowercase()
    };
    let log_file = entry
        .log_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    check_no_secret("label", &label)?;
    check_no_secret("ssh_target", &ssh_target)?;
    if let Some(ref lf) = log_file {
        check_no_secret("log_file", lf)?;
    }

    let id = {
        let trimmed_id = entry.id.trim();
        if trimmed_id.is_empty() {
            let digest = sha256_hex(format!("{label}|{ssh_target}").as_bytes());
            format!("host-{}", &digest[..12])
        } else {
            trimmed_id.to_string()
        }
    };

    Ok(FleetHostEntry {
        id,
        label,
        ssh_target,
        group,
        strict_host_key: entry.strict_host_key,
        enabled: entry.enabled,
        log_file,
    })
}

fn reject_symlink(path: &Path) -> Result<(), FleetError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(FleetError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
    }
    Ok(())
}

/// Loads `fleet.toml` (returns empty inventory if file does not exist yet).
pub fn load_fleet_inventory(path: &Path) -> Result<FleetInventory, FleetError> {
    if !path.exists() {
        return Ok(FleetInventory::default());
    }
    reject_symlink(path)?;
    let raw = fs::read_to_string(path).map_err(|e| FleetError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    let parsed: FleetInventory =
        toml::from_str(&raw).map_err(|e| FleetError::Toml(e.to_string()))?;
    let mut valid_hosts = Vec::with_capacity(parsed.hosts.len());
    for h in &parsed.hosts {
        valid_hosts.push(validate_fleet_host(h)?);
    }
    Ok(FleetInventory { hosts: valid_hosts })
}

/// Atomically writes `fleet.toml` with `0o600` permissions on Unix.
pub fn save_fleet_inventory_atomic(
    path: &Path,
    inventory: &FleetInventory,
) -> Result<(), FleetError> {
    if inventory.hosts.len() > MAX_FLEET_HOSTS {
        return Err(FleetError::LimitExceeded);
    }
    let mut normalized = Vec::with_capacity(inventory.hosts.len());
    for h in &inventory.hosts {
        normalized.push(validate_fleet_host(h)?);
    }
    let clean = FleetInventory { hosts: normalized };

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            reject_symlink(parent)?;
            fs::create_dir_all(parent).map_err(|e| FleetError::Io {
                path: parent.display().to_string(),
                detail: e.to_string(),
            })?;
        }
    }
    reject_symlink(path)?;

    let body = toml::to_string_pretty(&clean).map_err(|e| FleetError::Toml(e.to_string()))?;
    let tmp_path = path.with_extension(format!("toml.tmp.{}", std::process::id()));
    reject_symlink(&tmp_path)?;
    fs::write(&tmp_path, body).map_err(|e| FleetError::Io {
        path: tmp_path.display().to_string(),
        detail: e.to_string(),
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        FleetError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        }
    })?;
    Ok(())
}

/// Inserts or updates a host entry by `id` or matching `ssh_target`.
pub fn upsert_fleet_host(
    inventory: &mut FleetInventory,
    entry: FleetHostEntry,
) -> Result<FleetHostEntry, FleetError> {
    let valid = validate_fleet_host(&entry)?;
    if let Some(existing) = inventory
        .hosts
        .iter_mut()
        .find(|h| h.id == valid.id || h.ssh_target == valid.ssh_target)
    {
        *existing = valid.clone();
        return Ok(valid);
    }
    if inventory.hosts.len() >= MAX_FLEET_HOSTS {
        return Err(FleetError::LimitExceeded);
    }
    inventory.hosts.push(valid.clone());
    Ok(valid)
}

/// Removes a host entry matching `id`, `label`, or `ssh_target`. Returns `true` if removed.
pub fn remove_fleet_host(inventory: &mut FleetInventory, selector: &str) -> bool {
    let key = selector.trim();
    let before = inventory.hosts.len();
    inventory
        .hosts
        .retain(|h| h.id != key && h.label != key && h.ssh_target != key);
    inventory.hosts.len() < before
}

fn infer_group_from_alias(alias: &str) -> String {
    let lower = alias.to_ascii_lowercase();
    if lower.contains("prod") || lower.contains("web") || lower.contains("mail") {
        "prod".to_string()
    } else if lower.contains("enrich") || lower.contains("worker") || lower.contains("data") {
        "enrich".to_string()
    } else if lower.contains("gpu")
        || lower.contains("finetune")
        || lower.contains("train")
        || lower.contains("h100")
    {
        "gpu".to_string()
    } else if lower.starts_with("192.168.") || lower.starts_with("10.") || lower.contains("lan") {
        "lan".to_string()
    } else {
        "default".to_string()
    }
}

/// Read-only parser for `~/.ssh/config` that extracts valid non-wildcard host aliases.
pub fn parse_ssh_config_hosts(content: &str) -> Vec<FleetHostEntry> {
    let mut discovered = Vec::new();
    let mut seen_targets: HashSet<String> = HashSet::new();

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        if !keyword.eq_ignore_ascii_case("host") {
            continue;
        }
        // Take the first clean non-wildcard alias from each `Host` stanza so duplicate aliases
        // pointing to the same machine (e.g. `Host goweather-prod goweather-ssm 3.219.152.53`)
        // don't pollute the fleet with 3 copies of the same host.
        let mut picked: Option<String> = None;
        for token in parts {
            if token.contains('*') || token.contains('?') || token.starts_with('!') {
                continue;
            }
            if let Ok(valid) = validate_ssh_target(token) {
                picked = Some(valid);
                break;
            }
        }
        if let Some(alias) = picked {
            if !seen_targets.insert(alias.clone()) {
                continue;
            }
            let group = infer_group_from_alias(&alias);
            let digest = sha256_hex(format!("{alias}|{alias}").as_bytes());
            discovered.push(FleetHostEntry {
                id: format!("ssh-{}", &digest[..12]),
                label: alias.clone(),
                ssh_target: alias,
                group,
                strict_host_key: false,
                enabled: true,
                log_file: None,
            });
        }
    }
    discovered
}

/// Discovers read-only SSH host aliases from the user's `~/.ssh/config` (or custom path).
pub fn discover_ssh_config_hosts(path_override: Option<&Path>) -> Vec<FleetHostEntry> {
    let path: Option<PathBuf> = match path_override {
        Some(p) => Some(p.to_path_buf()),
        None => std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(|h| PathBuf::from(h).join(".ssh").join("config")),
    };
    let Some(cfg_path) = path else {
        return Vec::new();
    };
    if !cfg_path.is_file() {
        return Vec::new();
    }
    match fs::read_to_string(&cfg_path) {
        Ok(content) => parse_ssh_config_hosts(&content),
        Err(_) => Vec::new(),
    }
}

/// Runs bounded parallel read-only SSH harness inspection across a fleet of hosts.
/// Unreachable or timed-out hosts are reported as `Offline` without blocking healthy nodes.
pub fn run_fleet_harness(
    hosts: &[FleetHostEntry],
    max_concurrency: usize,
    timeout_secs: u64,
    known_hosts_path: Option<&Path>,
) -> FleetReport {
    let started = Instant::now();
    let enabled_hosts: Vec<FleetHostEntry> = hosts.iter().filter(|h| h.enabled).cloned().collect();
    if enabled_hosts.is_empty() {
        return FleetReport {
            inspected_at: Timestamp::now().to_string(),
            total_hosts: 0,
            online_count: 0,
            degraded_count: 0,
            offline_count: 0,
            total_findings: 0,
            urgent_findings: 0,
            total_security_updates: 0,
            total_ssh_tx_bytes: 0,
            telemetry_egress_bytes: 0,
            elapsed_ms: 0.0,
            nodes: Vec::new(),
        };
    }

    let worker_count = max_concurrency.clamp(1, 8).min(enabled_hosts.len());
    let queue: Mutex<VecDeque<FleetHostEntry>> = Mutex::new(enabled_hosts.into());
    let results: Mutex<Vec<FleetNodeReport>> = Mutex::new(Vec::new());
    let known_hosts_owned = known_hosts_path.map(Path::to_path_buf);

    thread::scope(|scope| {
        for _ in 0..worker_count {
            let queue_ref = &queue;
            let results_ref = &results;
            let kh_ref = &known_hosts_owned;
            scope.spawn(move || loop {
                let next_host = {
                    let mut guard = queue_ref.lock().unwrap_or_else(|p| p.into_inner());
                    guard.pop_front()
                };
                let Some(host) = next_host else {
                    break;
                };
                let node_started = Instant::now();
                let cfg = HarnessConfig {
                    ssh_target: Some(host.ssh_target.clone()),
                    ssh_strict_host_key: host.strict_host_key,
                    ssh_known_hosts_path: kh_ref.clone(),
                    log_file: host.log_file.clone(),
                    timeout_secs: timeout_secs.clamp(5, 60),
                    ..Default::default()
                };
                let node_report = match run_harness(&cfg) {
                    Ok(rep) => {
                        let has_urgent = rep
                            .findings
                            .iter()
                            .any(|f| matches!(f.tier, AlertTier::L3Urgent | AlertTier::L2Suspect));
                        let status = if has_urgent {
                            FleetHostStatus::Degraded
                        } else {
                            FleetHostStatus::Online
                        };
                        FleetNodeReport {
                            host,
                            status,
                            error: None,
                            elapsed_ms: (node_started.elapsed().as_secs_f64() * 1000.0 * 10.0)
                                .round()
                                / 10.0,
                            report: Some(rep),
                        }
                    }
                    Err(e) => FleetNodeReport {
                        host,
                        status: FleetHostStatus::Offline,
                        error: Some(e.to_string()),
                        elapsed_ms: (node_started.elapsed().as_secs_f64() * 1000.0 * 10.0).round()
                            / 10.0,
                        report: None,
                    },
                };
                let mut res_guard = results_ref.lock().unwrap_or_else(|p| p.into_inner());
                res_guard.push(node_report);
            });
        }
    });

    let mut nodes = results.into_inner().unwrap_or_default();
    nodes.sort_by(|a, b| {
        let rank = |s: FleetHostStatus| match s {
            FleetHostStatus::Offline => 0,
            FleetHostStatus::Degraded => 1,
            FleetHostStatus::Online => 2,
        };
        rank(a.status)
            .cmp(&rank(b.status))
            .then_with(|| a.host.group.cmp(&b.host.group))
            .then_with(|| a.host.label.cmp(&b.host.label))
    });

    let total_hosts = nodes.len();
    let online_count = nodes
        .iter()
        .filter(|n| n.status == FleetHostStatus::Online)
        .count();
    let degraded_count = nodes
        .iter()
        .filter(|n| n.status == FleetHostStatus::Degraded)
        .count();
    let offline_count = nodes
        .iter()
        .filter(|n| n.status == FleetHostStatus::Offline)
        .count();
    let total_findings: usize = nodes
        .iter()
        .filter_map(|n| n.report.as_ref())
        .map(|r| r.findings.len())
        .sum();
    let urgent_findings: usize = nodes
        .iter()
        .filter_map(|n| n.report.as_ref())
        .flat_map(|r| r.findings.iter())
        .filter(|f| f.tier == AlertTier::L3Urgent)
        .count();
    let total_security_updates: usize = nodes
        .iter()
        .filter_map(|n| n.report.as_ref())
        .filter_map(|r| r.os_packages.as_ref())
        .map(|o| o.security_updates_count)
        .sum();
    let total_ssh_tx_bytes: u64 = nodes
        .iter()
        .filter_map(|n| n.report.as_ref())
        .map(|r| r.ssh_tx_bytes)
        .sum();

    FleetReport {
        inspected_at: Timestamp::now().to_string(),
        total_hosts,
        online_count,
        degraded_count,
        offline_count,
        total_findings,
        urgent_findings,
        total_security_updates,
        total_ssh_tx_bytes,
        telemetry_egress_bytes: 0,
        elapsed_ms: (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0,
        nodes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parse_ssh_config_skips_wildcards_dedups_aliases_and_infers_groups() {
        let sample = r#"
Host 192.168.1.26
  HostName 192.168.1.26
  User vantbhp

Host 01-enrichpois 01-enrichpois.aisolofounder.dev
  HostName 01-enrichpois.aisolofounder.dev
  User root

Host goweather-prod goweather-ssm 3.219.152.53
  HostName i-02b04f14590167ddc
  User ubuntu

Host i-* mi-* *
  User ubuntu

Host finetune finetune.aisolofounder.dev
  User root
"#;
        let hosts = parse_ssh_config_hosts(sample);
        assert_eq!(hosts.len(), 4);
        assert_eq!(hosts[0].ssh_target, "192.168.1.26");
        assert_eq!(hosts[0].group, "lan");
        assert_eq!(hosts[1].ssh_target, "01-enrichpois");
        assert_eq!(hosts[1].group, "enrich");
        assert_eq!(hosts[2].ssh_target, "goweather-prod");
        assert_eq!(hosts[2].group, "prod");
        assert_eq!(hosts[3].ssh_target, "finetune");
        assert_eq!(hosts[3].group, "gpu");
    }

    #[test]
    fn fleet_inventory_roundtrip_blocks_injection_and_secrets() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("fleet.toml");
        let mut inv = FleetInventory::default();

        upsert_fleet_host(
            &mut inv,
            FleetHostEntry {
                id: String::new(),
                label: "Prod VPS".to_string(),
                ssh_target: "ubuntu@10.0.0.5".to_string(),
                group: "prod".to_string(),
                strict_host_key: true,
                enabled: true,
                log_file: None,
            },
        )
        .unwrap();

        // Reject SSH option injection & private key material
        assert!(upsert_fleet_host(
            &mut inv,
            FleetHostEntry {
                id: String::new(),
                label: "Bad".to_string(),
                ssh_target: "-oProxyCommand=id".to_string(),
                group: "prod".to_string(),
                strict_host_key: false,
                enabled: true,
                log_file: None,
            }
        )
        .is_err());
        assert!(upsert_fleet_host(
            &mut inv,
            FleetHostEntry {
                id: String::new(),
                label: "-----BEGIN OPENSSH PRIVATE KEY-----".to_string(),
                ssh_target: "ubuntu@10.0.0.6".to_string(),
                group: "prod".to_string(),
                strict_host_key: false,
                enabled: true,
                log_file: None,
            }
        )
        .is_err());

        save_fleet_inventory_atomic(&path, &inv).unwrap();
        let loaded = load_fleet_inventory(&path).unwrap();
        assert_eq!(loaded.hosts.len(), 1);
        assert_eq!(loaded.hosts[0].ssh_target, "ubuntu@10.0.0.5");
        assert!(remove_fleet_host(&mut inv, "ubuntu@10.0.0.5"));
        assert!(inv.hosts.is_empty());
    }
}
