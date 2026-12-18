//! Zero-Agent Multi-Host SSH Fleet Inventory & Bounded Parallel Poller.
//!
//! Hard Security Invariants:
//! 1. Strictly Read-Only SSH Pull (`TELEMETRY TX: 0 B`, zero agent installed on target hosts).
//! 2. Every SSH target is validated by `validate_ssh_target` (blocks `-` option injection & shell metachars).
//! 3. Refuses symlink writes and persists `fleet.toml` atomically with `0o600` permissions on Unix.
//! 4. Refuses to store private keys or password strings in `fleet.toml`.
//! 5. Per-host failure/timeout isolation: an unreachable node reports `Offline` without blocking the fleet.

use crate::audit_log::sha256_hex;
use crate::models::Severity;
use crate::network_harness::{
    run_harness, validate_ssh_target, AlertTier, HarnessConfig, HarnessReport,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fs;
use std::net::IpAddr;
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

/// Deterministic cross-host fleet correlation classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetCorrelationKind {
    /// Same remote IP attacking, scanning, or accessing >= 2 managed hosts suspiciously.
    CoordinatedMultiHostIp,
    /// Same suspicious executable SHA-256 hash observed across >= 2 managed hosts.
    SharedSuspiciousBinaryHash,
    /// Same suspected DGA or periodic C2 beaconing domain observed across >= 2 managed hosts.
    SharedC2OrDgaDomain,
    /// IP belonging to Fleet Host A observed pivoting via SSH / auth into Fleet Host B.
    LateralSshPivot,
}

impl FleetCorrelationKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FleetCorrelationKind::CoordinatedMultiHostIp => "COORDINATED_MULTI_HOST_IP",
            FleetCorrelationKind::SharedSuspiciousBinaryHash => "SHARED_SUSPICIOUS_BINARY_HASH",
            FleetCorrelationKind::SharedC2OrDgaDomain => "SHARED_C2_OR_DGA_DOMAIN",
            FleetCorrelationKind::LateralSshPivot => "LATERAL_SSH_PIVOT",
        }
    }
}

/// Cross-host lateral movement or coordinated campaign finding synthesized across fleet nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetCorrelationFinding {
    pub id: String,
    pub kind: FleetCorrelationKind,
    pub severity: Severity,
    pub indicator: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_hosts: Vec<String>,
    pub summary: String,
    pub mitre_attack: String,
    pub suggested_containment_cmd: String,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub correlations: Vec<FleetCorrelationFinding>,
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
        // pointing to the same machine (e.g. `Host app-prod app-ssm 198.51.100.10`)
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
            correlations: Vec::new(),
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

    let correlations = correlate_fleet_nodes(&nodes);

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
        correlations,
    }
}

fn host_display_label(host: &FleetHostEntry) -> String {
    let trimmed = host.label.trim();
    if trimmed.is_empty() {
        host.ssh_target.clone()
    } else {
        trimmed.to_string()
    }
}

/// Extracts a normalized non-loopback, non-unspecified IP literal from `ip`, `ip:port`, or `[ipv6]:port`.
fn extract_non_loopback_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return None;
    }

    let candidate = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if trimmed.parse::<IpAddr>().is_ok() {
        trimmed
    } else if let Some((left, right)) = trimmed.rsplit_once(':') {
        if right.bytes().all(|b| b.is_ascii_digit()) && !right.is_empty() {
            left
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let without_zone = candidate.split('%').next().unwrap_or(candidate);
    let ip: IpAddr = without_zone.parse().ok()?;
    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }
    Some(ip.to_string())
}

fn extract_endpoint_port(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let after = rest.split_once("]:")?.1;
        return after.parse::<u16>().ok();
    }
    let (_, port_str) = trimmed.rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

fn extract_ssh_target_ip(ssh_target: &str) -> Option<String> {
    let host_part = ssh_target.trim().rsplit('@').next().unwrap_or("");
    extract_non_loopback_ip(host_part)
}

fn sanitize_fleet_shell_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.starts_with('-') {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn node_has_suspicious_activity(rep: &HarnessReport) -> bool {
    let suspicious_procs = rep
        .processes
        .as_ref()
        .is_some_and(|p| p.suspicious_count > 0);
    let urgent_findings = rep
        .findings
        .iter()
        .any(|f| f.tier == AlertTier::L3Urgent);
    suspicious_procs || urgent_findings
}

#[derive(Default)]
struct MultiHostIpEvidence {
    failed_auth: usize,
    accepted_logins: usize,
    has_urgent: bool,
    signals: BTreeSet<String>,
}

#[derive(Default)]
struct DomainHostEvidence {
    beaconing: bool,
    dga: bool,
    max_entropy: f64,
}

#[derive(Default)]
struct PivotEvidence {
    failed_auth: usize,
    accepted_logins: usize,
    active_ssh_sockets: usize,
    has_risk_or_suspicious_proc: bool,
    details: BTreeSet<String>,
}

/// Deterministic cross-host correlation engine analyzing collected `FleetNodeReport` snapshots for:
/// 1. `CoordinatedMultiHostIp` (same remote IP attacking/scanning >= 2 hosts)
/// 2. `SharedSuspiciousBinaryHash` (same suspicious executable SHA-256 across >= 2 hosts)
/// 3. `SharedC2OrDgaDomain` (same DGA/beaconing domain across >= 2 hosts)
/// 4. `LateralSshPivot` (Fleet Host A's IP appearing in Host B's SSH/auth telemetry)
pub fn correlate_fleet_nodes(nodes: &[FleetNodeReport]) -> Vec<FleetCorrelationFinding> {
    if nodes.len() < 2 {
        return Vec::new();
    }

    // Index known non-loopback IP addresses belonging to each managed fleet host.
    let mut fleet_ip_owners: BTreeMap<String, Vec<(String, String, bool)>> = BTreeMap::new();
    for node in nodes {
        let host_id = node.host.id.clone();
        let host_label = host_display_label(&node.host);
        let host_suspicious = node
            .report
            .as_ref()
            .is_some_and(node_has_suspicious_activity);

        let mut known_ips: BTreeSet<String> = BTreeSet::new();
        if let Some(ip) = extract_ssh_target_ip(&node.host.ssh_target) {
            known_ips.insert(ip);
        }
        if let Some(ref rep) = node.report {
            if let Some(ref socks) = rep.sockets {
                for s in &socks.sockets {
                    if let Some(ip) = extract_non_loopback_ip(&s.local_addr) {
                        known_ips.insert(ip);
                    }
                }
            }
            if let Some(ref flows) = rep.network_flows {
                for fl in &flows.flows {
                    if let Some(ip) = extract_non_loopback_ip(&fl.local_endpoint) {
                        known_ips.insert(ip);
                    }
                }
            }
        }
        for ip in known_ips {
            let owners = fleet_ip_owners.entry(ip).or_default();
            if !owners.iter().any(|(id, _, _)| id == &host_id) {
                owners.push((host_id.clone(), host_label.clone(), host_suspicious));
            }
        }
    }

    let mut ip_to_hosts: BTreeMap<String, BTreeMap<String, MultiHostIpEvidence>> = BTreeMap::new();
    let mut hash_to_hosts: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    let mut domain_to_hosts: BTreeMap<String, BTreeMap<String, DomainHostEvidence>> =
        BTreeMap::new();
    let mut pivots: BTreeMap<(String, String, String), PivotEvidence> = BTreeMap::new();

    for node in nodes {
        let Some(ref rep) = node.report else {
            continue;
        };
        let host_id = node.host.id.as_str();
        let host_label = host_display_label(&node.host);
        let dst_suspicious = node_has_suspicious_activity(rep);

        // 1) IP access telemetry (SSH auth, active peer sockets, risk signals).
        if let Some(ref ip_access) = rep.ip_access {
            for entry in &ip_access.entries {
                let Some(norm_ip) = extract_non_loopback_ip(&entry.ip) else {
                    continue;
                };

                // Check Lateral SSH Pivot against other managed fleet peers.
                if let Some(owners) = fleet_ip_owners.get(&norm_ip) {
                    let is_ssh_or_auth = entry.local_ports.contains(&22)
                        || entry
                            .processes
                            .iter()
                            .any(|p| p.to_ascii_lowercase().contains("ssh"))
                        || entry.failed_auth_count > 0
                        || entry.accepted_logins > 0
                        || !entry.risk_signals.is_empty();
                    if is_ssh_or_auth {
                        for (src_id, src_label, src_suspicious) in owners {
                            if src_id != host_id && src_label != &host_label {
                                let piv = pivots
                                    .entry((
                                        src_label.clone(),
                                        host_label.clone(),
                                        norm_ip.clone(),
                                    ))
                                    .or_default();
                                piv.failed_auth =
                                    piv.failed_auth.saturating_add(entry.failed_auth_count);
                                piv.accepted_logins =
                                    piv.accepted_logins.saturating_add(entry.accepted_logins);
                                if entry.local_ports.contains(&22) {
                                    piv.active_ssh_sockets = piv
                                        .active_ssh_sockets
                                        .saturating_add(entry.active_sockets);
                                }
                                if entry.failed_auth_count > 0
                                    || !entry.risk_signals.is_empty()
                                    || *src_suspicious
                                    || dst_suspicious
                                {
                                    piv.has_risk_or_suspicious_proc = true;
                                }
                                for sig in &entry.risk_signals {
                                    piv.details.insert(sig.clone());
                                }
                            }
                        }
                    }
                }

                // Track suspicious remote IPs for CoordinatedMultiHostIp.
                if entry.failed_auth_count > 0 || !entry.risk_signals.is_empty() {
                    let ev = ip_to_hosts
                        .entry(norm_ip)
                        .or_default()
                        .entry(host_label.clone())
                        .or_default();
                    ev.failed_auth = ev.failed_auth.saturating_add(entry.failed_auth_count);
                    ev.accepted_logins = ev.accepted_logins.saturating_add(entry.accepted_logins);
                    for sig in &entry.risk_signals {
                        ev.signals.insert(sig.clone());
                    }
                }
            }
        }

        // 2) Active sockets (suspicious remote peers + SSH peer pivots).
        if let Some(ref socks) = rep.sockets {
            for s in &socks.sockets {
                let Some(remote_ip) = extract_non_loopback_ip(&s.remote_addr) else {
                    continue;
                };
                let local_port = extract_endpoint_port(&s.local_addr);
                let is_ssh_sock = local_port == Some(22)
                    || s.remote_port == Some(22)
                    || s.proc_name.to_ascii_lowercase().contains("ssh");

                if is_ssh_sock {
                    if let Some(owners) = fleet_ip_owners.get(&remote_ip) {
                        for (src_id, src_label, src_suspicious) in owners {
                            if src_id != host_id && src_label != &host_label {
                                let piv = pivots
                                    .entry((
                                        src_label.clone(),
                                        host_label.clone(),
                                        remote_ip.clone(),
                                    ))
                                    .or_default();
                                piv.active_ssh_sockets = piv.active_ssh_sockets.saturating_add(1);
                                if !s.suspicious_reasons.is_empty()
                                    || *src_suspicious
                                    || dst_suspicious
                                {
                                    piv.has_risk_or_suspicious_proc = true;
                                }
                                for r in &s.suspicious_reasons {
                                    piv.details.insert(r.clone());
                                }
                            }
                        }
                    }
                }

                if !s.suspicious_reasons.is_empty() {
                    let ev = ip_to_hosts
                        .entry(remote_ip)
                        .or_default()
                        .entry(host_label.clone())
                        .or_default();
                    for r in &s.suspicious_reasons {
                        ev.signals.insert(r.clone());
                    }
                }
            }
        }

        // 3) Network flows (suspicious remote peers + SSH peer pivots).
        if let Some(ref flows) = rep.network_flows {
            for fl in &flows.flows {
                let Some(remote_ip) = extract_non_loopback_ip(&fl.remote_ip) else {
                    continue;
                };
                let is_ssh_flow = fl.service_port == Some(22)
                    || fl.remote_port == Some(22)
                    || fl.proc_name.to_ascii_lowercase().contains("ssh");
                if is_ssh_flow {
                    if let Some(owners) = fleet_ip_owners.get(&remote_ip) {
                        for (src_id, src_label, src_suspicious) in owners {
                            if src_id != host_id && src_label != &host_label {
                                let piv = pivots
                                    .entry((
                                        src_label.clone(),
                                        host_label.clone(),
                                        remote_ip.clone(),
                                    ))
                                    .or_default();
                                piv.active_ssh_sockets =
                                    piv.active_ssh_sockets.saturating_add(fl.conn_count.max(1));
                                if !fl.suspicious_reasons.is_empty()
                                    || *src_suspicious
                                    || dst_suspicious
                                {
                                    piv.has_risk_or_suspicious_proc = true;
                                }
                                for r in &fl.suspicious_reasons {
                                    piv.details.insert(r.clone());
                                }
                            }
                        }
                    }
                }
                if !fl.suspicious_reasons.is_empty() {
                    let ev = ip_to_hosts
                        .entry(remote_ip)
                        .or_default()
                        .entry(host_label.clone())
                        .or_default();
                    for r in &fl.suspicious_reasons {
                        ev.signals.insert(r.clone());
                    }
                }
            }
        }

        // 4) Suspicious processes with executable SHA-256 hashes.
        if let Some(ref procs) = rep.processes {
            for p in &procs.processes {
                if !p.suspicious_reasons.is_empty() {
                    if let Some(ref sha) = p.exe_sha256 {
                        let norm_sha = sha.trim().to_ascii_lowercase();
                        if norm_sha.len() >= 16 {
                            hash_to_hosts
                                .entry(norm_sha)
                                .or_default()
                                .entry(host_label.clone())
                                .or_default()
                                .insert(p.name.clone());
                        }
                    }
                }
            }
        }

        // 5) DNS DGA / Beaconing analyses.
        if let Some(ref dns) = rep.dns_analysis {
            for a in &dns.analyses {
                if a.dga_suspect || a.beaconing_suspect {
                    let norm_dom = a.domain.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !norm_dom.is_empty() {
                        let ev = domain_to_hosts
                            .entry(norm_dom)
                            .or_default()
                            .entry(host_label.clone())
                            .or_default();
                        ev.dga |= a.dga_suspect;
                        ev.beaconing |= a.beaconing_suspect;
                        if a.shannon_entropy > ev.max_entropy {
                            ev.max_entropy = a.shannon_entropy;
                        }
                    }
                }
            }
        }

        // 6) Harness findings anchors (IPs, SHA-256 hashes, C2/DGA domains).
        for f in &rep.findings {
            if f.tier == AlertTier::L1Noise {
                continue;
            }
            if let Some(ref raw_ip) = f.anchor.ip_or_socket {
                if let Some(norm_ip) = extract_non_loopback_ip(raw_ip) {
                    let ev = ip_to_hosts
                        .entry(norm_ip)
                        .or_default()
                        .entry(host_label.clone())
                        .or_default();
                    if f.tier == AlertTier::L3Urgent {
                        ev.has_urgent = true;
                    }
                    ev.signals.insert(f.category.clone());
                }
            }
            if let Some(ref sha) = f.anchor.sha256 {
                let norm_sha = sha.trim().to_ascii_lowercase();
                if norm_sha.len() >= 16 {
                    hash_to_hosts
                        .entry(norm_sha)
                        .or_default()
                        .entry(host_label.clone())
                        .or_default()
                        .insert(f.title.clone());
                }
            }
            if let Some(ref dom) = f.anchor.domain {
                let norm_dom = dom.trim().trim_end_matches('.').to_ascii_lowercase();
                if !norm_dom.is_empty() {
                    let ev = domain_to_hosts
                        .entry(norm_dom)
                        .or_default()
                        .entry(host_label.clone())
                        .or_default();
                    if f.category.to_ascii_lowercase().contains("beacon") {
                        ev.beaconing = true;
                    } else {
                        ev.dga = true;
                    }
                }
            }
        }
    }

    let mut findings: Vec<FleetCorrelationFinding> = Vec::new();

    // Synthesize LateralSshPivot findings.
    for ((src_host, dst_host, pivot_ip), ev) in pivots {
        let severity = if ev.has_risk_or_suspicious_proc || ev.failed_auth > 0 {
            Severity::Critical
        } else {
            Severity::High
        };
        let detail_suffix = if ev.details.is_empty() {
            String::new()
        } else {
            let joined: Vec<&str> = ev.details.iter().take(3).map(String::as_str).collect();
            format!(" Signals: [{}].", joined.join(", "))
        };
        findings.push(FleetCorrelationFinding {
            id: String::new(),
            kind: FleetCorrelationKind::LateralSshPivot,
            severity,
            indicator: format!("{src_host} ({pivot_ip}) -> {dst_host}"),
            affected_hosts: vec![src_host.clone(), dst_host.clone()],
            summary: format!(
                "Managed fleet host `{src_host}` (`{pivot_ip}`) appeared in SSH/authentication telemetry of peer host `{dst_host}` (failed_auth={}, accepted_logins={}, active_ssh_sockets={}).{detail_suffix}",
                ev.failed_auth, ev.accepted_logins, ev.active_ssh_sockets
            ),
            mitre_attack: "T1021.004".to_string(),
            suggested_containment_cmd: "# Read-only HITL: inspect `/var/log/auth.log` and active SSH sessions (`who -a && ss -tpn '( sport = :22 or dport = :22 )'`) on both fleet peers; revoke compromised SSH keys if unauthorized.".to_string(),
        });
    }

    // Synthesize CoordinatedMultiHostIp findings.
    for (ip, host_map) in ip_to_hosts {
        if host_map.len() < 2 {
            continue;
        }
        let affected_hosts: Vec<String> = host_map.keys().cloned().collect();
        let total_failed: usize = host_map.values().map(|e| e.failed_auth).sum();
        let any_compromise_pattern = host_map
            .values()
            .any(|e| e.failed_auth > 0 && e.accepted_logins > 0);
        let any_urgent = host_map.values().any(|e| e.has_urgent);
        let severity = if affected_hosts.len() >= 3 || any_compromise_pattern || any_urgent {
            Severity::Critical
        } else {
            Severity::High
        };
        let safe_ip = sanitize_fleet_shell_token(&ip).unwrap_or_else(|| "<IP>".to_string());
        findings.push(FleetCorrelationFinding {
            id: String::new(),
            kind: FleetCorrelationKind::CoordinatedMultiHostIp,
            severity,
            indicator: ip.clone(),
            affected_hosts: affected_hosts.clone(),
            summary: format!(
                "Remote IP `{ip}` generated coordinated suspicious/attack activity across {} fleet hosts ({}; total_failed_auth={total_failed}).",
                affected_hosts.len(),
                affected_hosts.join(", ")
            ),
            mitre_attack: "T1595".to_string(),
            suggested_containment_cmd: format!(
                "# Read-only HITL: review auth/network logs on affected hosts then block coordinated source -> sudo ufw deny from {safe_ip}"
            ),
        });
    }

    // Synthesize SharedSuspiciousBinaryHash findings.
    for (sha, host_map) in hash_to_hosts {
        if host_map.len() < 2 {
            continue;
        }
        let affected_hosts: Vec<String> = host_map.keys().cloned().collect();
        let sample_names: Vec<String> = host_map
            .values()
            .flat_map(|s| s.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(4)
            .collect();
        findings.push(FleetCorrelationFinding {
            id: String::new(),
            kind: FleetCorrelationKind::SharedSuspiciousBinaryHash,
            severity: Severity::Critical,
            indicator: sha.clone(),
            affected_hosts: affected_hosts.clone(),
            summary: format!(
                "Identical suspicious executable SHA-256 `{sha}` ({}) was observed across {} fleet hosts ({}), indicating multi-host implant or lateral payload staging.",
                sample_names.join(", "),
                affected_hosts.len(),
                affected_hosts.join(", ")
            ),
            mitre_attack: "T1105".to_string(),
            suggested_containment_cmd: "# Read-only HITL: capture forensic binary copy (`sha256sum`, `ls -la /proc/<pid>/exe`) and isolate affected hosts prior to process termination.".to_string(),
        });
    }

    // Synthesize SharedC2OrDgaDomain findings.
    for (domain, host_map) in domain_to_hosts {
        if host_map.len() < 2 {
            continue;
        }
        let affected_hosts: Vec<String> = host_map.keys().cloned().collect();
        let any_beaconing = host_map.values().any(|e| e.beaconing);
        let any_dga = host_map.values().any(|e| e.dga);
        let severity = if any_beaconing || affected_hosts.len() >= 3 {
            Severity::Critical
        } else {
            Severity::High
        };
        let label_kind = match (any_dga, any_beaconing) {
            (true, true) => "DGA + periodic C2 beaconing",
            (false, true) => "periodic C2 beaconing",
            _ => "high-entropy DGA / suspicious C2",
        };
        let safe_dom =
            sanitize_fleet_shell_token(&domain).unwrap_or_else(|| "<domain>".to_string());
        findings.push(FleetCorrelationFinding {
            id: String::new(),
            kind: FleetCorrelationKind::SharedC2OrDgaDomain,
            severity,
            indicator: domain.clone(),
            affected_hosts: affected_hosts.clone(),
            summary: format!(
                "Suspected {label_kind} domain `{domain}` was contacted by {} fleet hosts ({}), indicating shared C2 infrastructure across the fleet.",
                affected_hosts.len(),
                affected_hosts.join(", ")
            ),
            mitre_attack: "T1071".to_string(),
            suggested_containment_cmd: format!(
                "# Read-only HITL: sinkhole `{safe_dom}` on internal DNS resolvers and inspect outbound sockets/processes across affected hosts."
            ),
        });
    }

    // Sort deterministically by `(severity desc, affected_hosts desc, kind asc, indicator asc)`.
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.affected_hosts.len().cmp(&a.affected_hosts.len()))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.indicator.cmp(&b.indicator))
    });

    for (idx, item) in findings.iter_mut().enumerate() {
        item.id = format!("VAEGIS-FLEET-CORR-{:03}", idx + 1);
    }

    findings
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
  User ops

Host 01-enrichpois 01-enrichpois.example.internal
  HostName 01-enrichpois.example.internal
  User root

Host app-prod app-ssm 198.51.100.10
  HostName i-0123456789abcdef0
  User ubuntu

Host i-* mi-* *
  User ubuntu

Host finetune finetune.example.internal
  User root
"#;
        let hosts = parse_ssh_config_hosts(sample);
        assert_eq!(hosts.len(), 4);
        assert_eq!(hosts[0].ssh_target, "192.168.1.26");
        assert_eq!(hosts[0].group, "lan");
        assert_eq!(hosts[1].ssh_target, "01-enrichpois");
        assert_eq!(hosts[1].group, "enrich");
        assert_eq!(hosts[2].ssh_target, "app-prod");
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

    fn synthetic_harness_report(target: &str) -> HarnessReport {
        HarnessReport {
            mode: "ssh".to_string(),
            target: target.to_string(),
            read_only: true,
            net_tx_bytes: 0,
            ssh_tx_bytes: 0,
            telemetry_egress_bytes: 0,
            tool_steps_executed: 3,
            max_tool_steps: 9,
            timeout_secs: 15,
            elapsed_ms: 120.0,
            inspected_at: "2026-12-15T10:00:00Z".to_string(),
            processes: None,
            sockets: None,
            dns_analysis: None,
            log_slice: None,
            os_packages: None,
            ip_access: None,
            host_telemetry: None,
            network_flows: None,
            baseline_hits: Vec::new(),
            findings: Vec::new(),
            batch_summary: None,
            prompt_injection_quarantined_count: 0,
            secrets_redacted_count: 0,
            verified_findings_count: 0,
            unverified_findings_count: 0,
            notes: Vec::new(),
            tool_trace: Vec::new(),
        }
    }

    #[test]
    fn correlate_fleet_nodes_detects_all_four_cross_host_campaign_patterns() {
        use crate::network_harness::{
            DnsBeaconResult, DnsDomainAnalysis, IpAccessEntry, IpAccessResult, ProcLineageResult,
            ProcessEntry,
        };

        let shared_bin_hash =
            "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567".to_string();
        let shared_c2 = "xk9q7m2p4v8z1w3r.c2-fleet.example".to_string();
        let attacker_ip = "203.0.113.55".to_string();

        // Host A (10.10.0.11): attacked by attacker_ip, runs suspicious binary, contacts shared C2.
        let mut rep_a = synthetic_harness_report("ubuntu@10.10.0.11");
        rep_a.ip_access = Some(IpAccessResult {
            target: "ubuntu@10.10.0.11".to_string(),
            total_unique_ips: 1,
            public_ips_count: 1,
            active_peer_ips_count: 1,
            failed_auth_total: 12,
            accepted_auth_total: 0,
            prompt_injections_quarantined: 0,
            secrets_redacted: 0,
            entries: vec![IpAccessEntry {
                ip: attacker_ip.clone(),
                scope: "PUBLIC".to_string(),
                active_sockets: 1,
                local_ports: vec![22],
                processes: vec!["sshd".to_string()],
                accepted_logins: 0,
                failed_auth_count: 12,
                users_targeted: vec!["root".to_string()],
                last_seen: Some("2026-12-15T10:00:00Z".to_string()),
                risk_signals: vec!["ssh_brute_force".to_string()],
            }],
            notes: Vec::new(),
        });
        rep_a.processes = Some(ProcLineageResult {
            target: "ubuntu@10.10.0.11".to_string(),
            total_observed: 1,
            suspicious_count: 1,
            secrets_redacted: 0,
            processes: vec![ProcessEntry {
                pid: 4100,
                ppid: Some(1),
                user: "ubuntu".to_string(),
                name: "kworker_tmp".to_string(),
                exe_path: Some("/tmp/.kworker_tmp".to_string()),
                cmdline: "/tmp/.kworker_tmp --daemon".to_string(),
                exe_sha256: Some(shared_bin_hash.clone()),
                lineage: vec!["systemd".to_string()],
                suspicious_reasons: vec!["exec_from_tmp".to_string()],
                cpu_pct: 5.0,
                mem_pct: 1.0,
                rss_kb: 4096,
                codesign_status: None,
            }],
            notes: Vec::new(),
        });
        rep_a.dns_analysis = Some(DnsBeaconResult {
            window_secs: 3600,
            total_queries: 10,
            unique_domains: 1,
            dga_suspects: 1,
            beaconing_suspects: 1,
            elapsed_ms: 1.0,
            analyses: vec![DnsDomainAnalysis {
                domain: shared_c2.clone(),
                query_count: 10,
                max_label: "xk9q7m2p4v8z1w3r".to_string(),
                max_label_len: 16,
                shannon_entropy: 3.9,
                dga_suspect: true,
                mean_interval_secs: Some(30.0),
                interval_stddev_secs: Some(0.5),
                interval_cv: Some(0.017),
                beaconing_suspect: true,
            }],
        });

        // Host B (10.10.0.12): also hit by attacker_ip, ALSO sees Host A (10.10.0.11) pivoting via SSH
        // with auth fail, runs same suspicious binary hash, and queries the same C2 domain!
        let mut rep_b = synthetic_harness_report("ubuntu@10.10.0.12");
        rep_b.ip_access = Some(IpAccessResult {
            target: "ubuntu@10.10.0.12".to_string(),
            total_unique_ips: 2,
            public_ips_count: 1,
            active_peer_ips_count: 2,
            failed_auth_total: 15,
            accepted_auth_total: 1,
            prompt_injections_quarantined: 0,
            secrets_redacted: 0,
            entries: vec![
                IpAccessEntry {
                    ip: attacker_ip.clone(),
                    scope: "PUBLIC".to_string(),
                    active_sockets: 1,
                    local_ports: vec![22],
                    processes: vec!["sshd".to_string()],
                    accepted_logins: 0,
                    failed_auth_count: 10,
                    users_targeted: vec!["admin".to_string()],
                    last_seen: Some("2026-12-15T10:01:00Z".to_string()),
                    risk_signals: vec!["ssh_brute_force".to_string()],
                },
                IpAccessEntry {
                    ip: "10.10.0.11".to_string(),
                    scope: "PRIVATE".to_string(),
                    active_sockets: 1,
                    local_ports: vec![22],
                    processes: vec!["sshd".to_string()],
                    accepted_logins: 1,
                    failed_auth_count: 5,
                    users_targeted: vec!["ubuntu".to_string()],
                    last_seen: Some("2026-12-15T10:02:00Z".to_string()),
                    risk_signals: vec!["lateral_ssh_retry".to_string()],
                },
            ],
            notes: Vec::new(),
        });
        rep_b.processes = Some(ProcLineageResult {
            target: "ubuntu@10.10.0.12".to_string(),
            total_observed: 1,
            suspicious_count: 1,
            secrets_redacted: 0,
            processes: vec![ProcessEntry {
                pid: 8821,
                ppid: Some(1),
                user: "ubuntu".to_string(),
                name: "kworker_tmp".to_string(),
                exe_path: Some("/dev/shm/.kworker_tmp".to_string()),
                cmdline: "/dev/shm/.kworker_tmp --daemon".to_string(),
                exe_sha256: Some(shared_bin_hash.clone()),
                lineage: vec!["sshd".to_string()],
                suspicious_reasons: vec!["exec_from_dev_shm".to_string()],
                cpu_pct: 4.0,
                mem_pct: 1.0,
                rss_kb: 4096,
                codesign_status: None,
            }],
            notes: Vec::new(),
        });
        rep_b.dns_analysis = Some(DnsBeaconResult {
            window_secs: 3600,
            total_queries: 8,
            unique_domains: 1,
            dga_suspects: 1,
            beaconing_suspects: 1,
            elapsed_ms: 1.0,
            analyses: vec![DnsDomainAnalysis {
                domain: shared_c2.clone(),
                query_count: 8,
                max_label: "xk9q7m2p4v8z1w3r".to_string(),
                max_label_len: 16,
                shannon_entropy: 3.9,
                dga_suspect: true,
                mean_interval_secs: Some(30.0),
                interval_stddev_secs: Some(0.4),
                interval_cv: Some(0.013),
                beaconing_suspect: true,
            }],
        });

        let nodes = vec![
            FleetNodeReport {
                host: FleetHostEntry {
                    id: "host-a".to_string(),
                    label: "web-prod-01".to_string(),
                    ssh_target: "ubuntu@10.10.0.11".to_string(),
                    group: "prod".to_string(),
                    strict_host_key: true,
                    enabled: true,
                    log_file: None,
                },
                status: FleetHostStatus::Degraded,
                error: None,
                elapsed_ms: 120.0,
                report: Some(rep_a),
            },
            FleetNodeReport {
                host: FleetHostEntry {
                    id: "host-b".to_string(),
                    label: "db-prod-02".to_string(),
                    ssh_target: "ubuntu@10.10.0.12".to_string(),
                    group: "prod".to_string(),
                    strict_host_key: true,
                    enabled: true,
                    log_file: None,
                },
                status: FleetHostStatus::Degraded,
                error: None,
                elapsed_ms: 135.0,
                report: Some(rep_b),
            },
        ];

        let correlations = correlate_fleet_nodes(&nodes);
        assert_eq!(correlations.len(), 4, "expected all 4 correlation kinds: {correlations:?}");

        let coord = correlations
            .iter()
            .find(|c| c.kind == FleetCorrelationKind::CoordinatedMultiHostIp)
            .expect("CoordinatedMultiHostIp");
        assert_eq!(coord.indicator, attacker_ip);
        assert_eq!(coord.mitre_attack, "T1595");
        assert_eq!(coord.affected_hosts.len(), 2);

        let shared_bin = correlations
            .iter()
            .find(|c| c.kind == FleetCorrelationKind::SharedSuspiciousBinaryHash)
            .expect("SharedSuspiciousBinaryHash");
        assert_eq!(shared_bin.indicator, shared_bin_hash);
        assert_eq!(shared_bin.severity, Severity::Critical);
        assert_eq!(shared_bin.mitre_attack, "T1105");

        let c2 = correlations
            .iter()
            .find(|c| c.kind == FleetCorrelationKind::SharedC2OrDgaDomain)
            .expect("SharedC2OrDgaDomain");
        assert_eq!(c2.indicator, shared_c2);
        assert_eq!(c2.severity, Severity::Critical);
        assert_eq!(c2.mitre_attack, "T1071");

        let pivot = correlations
            .iter()
            .find(|c| c.kind == FleetCorrelationKind::LateralSshPivot)
            .expect("LateralSshPivot");
        assert!(pivot.indicator.contains("web-prod-01"));
        assert!(pivot.indicator.contains("db-prod-02"));
        assert_eq!(pivot.severity, Severity::Critical);
        assert_eq!(pivot.mitre_attack, "T1021.004");

        // All IDs must follow VAEGIS-FLEET-CORR-00N sequence and carry read-only HITL playbooks.
        for (idx, c) in correlations.iter().enumerate() {
            assert_eq!(c.id, format!("VAEGIS-FLEET-CORR-{:03}", idx + 1));
            assert!(c.suggested_containment_cmd.contains("Read-only HITL"));
        }

        // Backward-compatible JSON roundtrip: legacy JSON without `correlations` deserializes cleanly.
        let legacy_json = r#"{
            "inspected_at": "2026-12-15T10:00:00Z",
            "total_hosts": 0,
            "online_count": 0,
            "degraded_count": 0,
            "offline_count": 0,
            "total_findings": 0,
            "urgent_findings": 0,
            "total_security_updates": 0,
            "total_ssh_tx_bytes": 0,
            "telemetry_egress_bytes": 0,
            "elapsed_ms": 0.0,
            "nodes": []
        }"#;
        let parsed: FleetReport = serde_json::from_str(legacy_json).expect("legacy FleetReport JSON");
        assert!(parsed.correlations.is_empty());
        let reserialized = serde_json::to_string(&parsed).unwrap();
        assert!(!reserialized.contains("correlations"), "empty correlations must be skipped in JSON");
    }
}
