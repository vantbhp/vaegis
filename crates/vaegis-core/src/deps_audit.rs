//! Offline lockfile SBOM, CVE/CISA-KEV vulnerability matcher, CycloneDX 1.6 exporter,
//! and strictly opt-in online OSV/registry freshness checker (`NET TX: 0 B` by default).

use crate::models::{
    AlertSourceKind, BlindSpot, ComplianceTag, EvidenceSnippet, RemediationDiff, Severity,
    VerificationStatus, VerifiedAlert,
};
use ignore::WalkBuilder;
use jiff::Timestamp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

const MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;
const OSV_QUERYBATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const OSV_BATCH_LIMIT: usize = 250;
/// Build/snapshot date of the embedded offline CISA KEV + MITRE CTID ATT&CK catalog.
pub const EMBEDDED_KEV_CATALOG_DATE: &str = "2026-12-13";
/// Number of days after which an unrefreshed offline KEV catalog emits a staleness warning.
pub const KEV_STALE_DAYS: i64 = 30;

#[derive(Debug, Error)]
pub enum DepsAuditError {
    #[error("target path '{path}' does not exist or cannot be accessed: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("refusing to access symlink '{path}'")]
    SymlinkRejected { path: String },
    #[error("advisory snapshot integrity check failed for '{path}': {reason}")]
    SnapshotIntegrityFailed { path: String, reason: String },
    #[error("failed to parse advisory snapshot '{path}': {reason}")]
    SnapshotParse { path: String, reason: String },
    #[error("online advisory or registry request failed: {0}")]
    Network(String),
}

/// Supported dependency lockfile ecosystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DependencyEcosystem {
    Cargo,
    Npm,
    PyPi,
    Go,
    Maven,
}

impl DependencyEcosystem {
    pub fn as_str(&self) -> &'static str {
        match self {
            DependencyEcosystem::Cargo => "cargo",
            DependencyEcosystem::Npm => "npm",
            DependencyEcosystem::PyPi => "pypi",
            DependencyEcosystem::Go => "go",
            DependencyEcosystem::Maven => "maven",
        }
    }

    pub fn osv_ecosystem(&self) -> &'static str {
        match self {
            DependencyEcosystem::Cargo => "crates.io",
            DependencyEcosystem::Npm => "npm",
            DependencyEcosystem::PyPi => "PyPI",
            DependencyEcosystem::Go => "Go",
            DependencyEcosystem::Maven => "Maven",
        }
    }

    pub fn build_purl(&self, name: &str, version: &str) -> String {
        let clean_ver = version.trim();
        match self {
            DependencyEcosystem::Cargo => format!("pkg:cargo/{}@{}", name.trim(), clean_ver),
            DependencyEcosystem::Npm => {
                let trimmed = name.trim();
                if let Some(rest) = trimmed.strip_prefix('@') {
                    format!("pkg:npm/%40{}@{}", rest, clean_ver)
                } else {
                    format!("pkg:npm/{}@{}", trimmed, clean_ver)
                }
            }
            DependencyEcosystem::PyPi => {
                format!(
                    "pkg:pypi/{}@{}",
                    normalize_pypi_name(name.trim()),
                    clean_ver
                )
            }
            DependencyEcosystem::Go => format!("pkg:golang/{}@{}", name.trim(), clean_ver),
            DependencyEcosystem::Maven => {
                let trimmed = name.trim();
                if let Some((group, artifact)) = trimmed.split_once(':') {
                    format!("pkg:maven/{}/{}@{}", group, artifact, clean_ver)
                } else {
                    format!("pkg:maven/{}@{}", trimmed, clean_ver)
                }
            }
        }
    }
}

impl fmt::Display for DependencyEcosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single locked third-party dependency extracted from a manifest or lockfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedDependency {
    pub ecosystem: DependencyEcosystem,
    pub name: String,
    pub version: String,
    pub file_path: String,
    pub line_number: usize,
    pub purl: String,
}

/// Curated offline vulnerability advisory entry (embedded or SHA-256-verified snapshot).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineAdvisory {
    pub id: String,
    pub cve_id: Option<String>,
    pub ecosystem: DependencyEcosystem,
    pub package: String,
    pub affected_below: String,
    pub fixed_in: String,
    pub severity: Severity,
    pub is_cisa_kev: bool,
    pub title: String,
    pub summary: String,
}

/// Outdated dependency discovered via opt-in online registry check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutdatedFinding {
    pub ecosystem: DependencyEcosystem,
    pub package: String,
    pub current_version: String,
    pub latest_version: String,
    pub file_path: String,
    pub line_number: usize,
}

/// Offline CISA KEV + MITRE CTID ATT&CK enrichment metadata for a CVE/advisory.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct KevAttackMetadata {
    pub is_cisa_kev: bool,
    pub kev_date_added: Option<String>,
    pub kev_ransomware_use: bool,
    pub attack_techniques: Vec<String>,
}

/// Offline KEV catalog freshness report (strictly `NET TX: 0 B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevFreshnessStatus {
    pub source: String,
    pub catalog_date: String,
    pub age_days: i64,
    pub stale: bool,
    pub threshold_days: i64,
}

/// Looks up offline CISA KEV + MITRE CTID ATT&CK enrichment for a CVE or advisory ID.
pub fn lookup_kev_and_attack_metadata(
    cve_id: Option<&str>,
    advisory_id: &str,
) -> KevAttackMetadata {
    let key = cve_id.unwrap_or(advisory_id).trim().to_ascii_uppercase();
    match key.as_str() {
        "CVE-2021-44228" => KevAttackMetadata {
            is_cisa_kev: true,
            kev_date_added: Some("2021-12-10".to_string()),
            kev_ransomware_use: true,
            attack_techniques: vec!["T1190".to_string(), "T1059".to_string(), "T1195.001".to_string()],
        },
        "CVE-2022-22965" => KevAttackMetadata {
            is_cisa_kev: true,
            kev_date_added: Some("2022-04-04".to_string()),
            kev_ransomware_use: true,
            attack_techniques: vec!["T1190".to_string(), "T1505.003".to_string(), "T1195.001".to_string()],
        },
        "CVE-2025-29927" => KevAttackMetadata {
            is_cisa_kev: true,
            kev_date_added: Some("2025-03-26".to_string()),
            kev_ransomware_use: false,
            attack_techniques: vec!["T1190".to_string(), "T1078".to_string(), "T1195.001".to_string()],
        },
        "CVE-2025-62518" | "CVE-2024-45405" => KevAttackMetadata {
            is_cisa_kev: false,
            kev_date_added: None,
            kev_ransomware_use: false,
            attack_techniques: vec!["T1195.001".to_string(), "T1203".to_string()],
        },
        "CVE-2024-45337" => KevAttackMetadata {
            is_cisa_kev: false,
            kev_date_added: None,
            kev_ransomware_use: false,
            attack_techniques: vec!["T1078".to_string(), "T1190".to_string()],
        },
        "CVE-2024-42005" => KevAttackMetadata {
            is_cisa_kev: false,
            kev_date_added: None,
            kev_ransomware_use: false,
            attack_techniques: vec!["T1190".to_string(), "T1552".to_string()],
        },
        "CVE-2021-23337" | "CVE-2020-14343" | "CVE-2022-42889" | "CVE-2022-23529" => KevAttackMetadata {
            is_cisa_kev: false,
            kev_date_added: None,
            kev_ransomware_use: false,
            attack_techniques: vec!["T1059".to_string(), "T1203".to_string(), "T1195.001".to_string()],
        },
        "CVE-2024-39338" => KevAttackMetadata {
            is_cisa_kev: false,
            kev_date_added: None,
            kev_ransomware_use: false,
            attack_techniques: vec!["T1190".to_string(), "T1552.005".to_string()],
        },
        "CVE-2024-27308" | "CVE-2024-32650" | "CVE-2024-37890" | "CVE-2024-45338" => KevAttackMetadata {
            is_cisa_kev: false,
            kev_date_added: None,
            kev_ransomware_use: false,
            attack_techniques: vec!["T1499".to_string(), "T1195.001".to_string()],
        },
        _ => KevAttackMetadata {
            is_cisa_kev: false,
            kev_date_added: None,
            kev_ransomware_use: false,
            attack_techniques: vec!["T1195.001".to_string()],
        },
    }
}

fn parse_iso_date_to_epoch_days(date_str: &str) -> Option<i64> {
    let date_part = date_str.split('T').next().unwrap_or(date_str).trim();
    let mut parts = date_part.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Howard Hinnant civil-from-days inverse algorithm (UTC days since 1970-01-01)
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Checks freshness of the offline CISA KEV + advisory catalog (embedded or verified snapshot).
/// Strictly offline (`NET TX: 0 B`). Flags `stale: true` if older than `KEV_STALE_DAYS` (30 days).
pub fn check_kev_catalog_freshness(snapshot_path: Option<&Path>) -> KevFreshnessStatus {
    let mut source = "embedded-kev-ctid".to_string();
    let mut catalog_date = EMBEDDED_KEV_CATALOG_DATE.to_string();

    if let Some(path) = snapshot_path {
        if path.exists() {
            if let Ok(raw) = fs::read_to_string(path) {
                if let Ok(env) = serde_json::from_str::<AdvisorySnapshotFile>(&raw) {
                    if !env.updated_at.trim().is_empty() {
                        source = format!("snapshot:{}", path.display());
                        catalog_date = env.updated_at;
                    }
                }
            }
        }
    }

    let now_str = Timestamp::now().to_string();
    let age_days = match (
        parse_iso_date_to_epoch_days(&now_str),
        parse_iso_date_to_epoch_days(&catalog_date),
    ) {
        (Some(now_d), Some(cat_d)) => (now_d - cat_d).max(0),
        _ => 0,
    };

    KevFreshnessStatus {
        source,
        catalog_date,
        age_days,
        stale: age_days > KEV_STALE_DAYS,
        threshold_days: KEV_STALE_DAYS,
    }
}

/// Complete offline dependency & vulnerability audit report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepsAuditReport {
    pub target_path: String,
    pub lockfiles_scanned: usize,
    pub dependencies: Vec<LockedDependency>,
    pub alerts: Vec<VerifiedAlert>,
    pub outdated: Vec<OutdatedFinding>,
    pub advisory_db_source: String,
    pub air_gapped: bool,
    pub net_tx_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blind_spots: Vec<BlindSpot>,
}

/// Summary returned after an opt-in online OSV snapshot refresh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryUpdateSummary {
    pub queried_packages: usize,
    pub advisories_written: usize,
    pub output_json: PathBuf,
    pub output_sha256: PathBuf,
    pub sha256: String,
    pub net_tx_bytes: u64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdvisorySnapshotFile {
    schema_version: u32,
    updated_at: String,
    source: String,
    advisories: Vec<OfflineAdvisory>,
}

fn normalize_pypi_name(name: &str) -> String {
    name.trim()
        .to_ascii_lowercase()
        .replace(['_', '.'], "-")
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | "dist"
            | "build"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".next"
            | ".nuxt"
            | ".turbo"
            | "vendor"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedVersion {
    nums: Vec<u64>,
    prerelease: Option<String>,
}

fn parse_version(raw: &str) -> Option<ParsedVersion> {
    let trimmed = raw
        .trim()
        .trim_start_matches(['v', 'V', '=', '~', '^', '>', '<']);
    if trimmed.is_empty() || trimmed.starts_with('$') || trimmed == "*" {
        return None;
    }

    // Strip build metadata (+...) per SemVer 2.0.0.
    let without_build = trimmed.split('+').next().unwrap_or(trimmed).trim();
    if without_build.is_empty() {
        return None;
    }

    let (core_part, pre_from_dash) = match without_build.split_once('-') {
        Some((core, pre)) => (core, Some(pre.to_string())),
        None => (without_build, None),
    };

    let mut nums = Vec::new();
    let mut inline_pre: Option<String> = None;

    for segment in core_part.split('.') {
        let seg = segment.trim();
        if seg.is_empty() {
            return None;
        }
        let digit_len = seg.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digit_len == 0 {
            if nums.is_empty() {
                return None;
            }
            inline_pre = Some(seg.to_string());
            break;
        }
        let val = seg[..digit_len].parse::<u64>().ok()?;
        nums.push(val);
        if digit_len < seg.len() {
            inline_pre = Some(seg[digit_len..].to_string());
            break;
        }
    }

    if nums.is_empty() {
        return None;
    }

    let prerelease = match (inline_pre, pre_from_dash) {
        (Some(a), Some(b)) => Some(format!("{a}.{b}")),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    Some(ParsedVersion { nums, prerelease })
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    let a_parts: Vec<&str> = a.split('.').collect();
    let b_parts: Vec<&str> = b.split('.').collect();
    let max_len = a_parts.len().max(b_parts.len());

    for i in 0..max_len {
        match (a_parts.get(i), b_parts.get(i)) {
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(&pa), Some(&pb)) => {
                if pa == pb {
                    continue;
                }
                match (pa.parse::<u64>(), pb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => {
                        let ord = na.cmp(&nb);
                        if ord != std::cmp::Ordering::Equal {
                            return ord;
                        }
                    }
                    (Ok(_), Err(_)) => return std::cmp::Ordering::Less,
                    (Err(_), Ok(_)) => return std::cmp::Ordering::Greater,
                    (Err(_), Err(_)) => {
                        let ord = pa.cmp(pb);
                        if ord != std::cmp::Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
            (None, None) => break,
        }
    }

    std::cmp::Ordering::Equal
}

/// Safe SemVer comparator handling `v` prefixes, 2–4 numeric segments, and pre-release tags.
/// Returns `true` strictly when both versions parse and `current < fixed_in`.
pub fn version_lt(current: &str, fixed_in: &str) -> bool {
    let Some(cur) = parse_version(current) else {
        return false;
    };
    let Some(fix) = parse_version(fixed_in) else {
        return false;
    };

    let max_len = cur.nums.len().max(fix.nums.len());
    for i in 0..max_len {
        let ca = cur.nums.get(i).copied().unwrap_or(0);
        let fa = fix.nums.get(i).copied().unwrap_or(0);
        if ca < fa {
            return true;
        }
        if ca > fa {
            return false;
        }
    }

    match (&cur.prerelease, &fix.prerelease) {
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => false,
        (Some(a), Some(b)) => compare_prerelease(a, b) == std::cmp::Ordering::Less,
    }
}

/// Returns VAegis's curated, high-signal embedded offline CVE / CISA KEV / RustSec advisory table.
pub fn embedded_advisories() -> Vec<OfflineAdvisory> {
    vec![
        // ---- Cargo / RustSec ----
        OfflineAdvisory {
            id: "RUSTSEC-2024-0357".to_string(),
            cve_id: Some("CVE-2024-5535".to_string()),
            ecosystem: DependencyEcosystem::Cargo,
            package: "openssl".to_string(),
            affected_below: "0.10.66".to_string(),
            fixed_in: "0.10.66".to_string(),
            severity: Severity::High,
            is_cisa_kev: false,
            title: "OpenSSL crate SSL_select_next_proto buffer overread".to_string(),
            summary: "Bundled OpenSSL bindings below 0.10.66 are vulnerable to memory disclosure via SSL_select_next_proto.".to_string(),
        },
        OfflineAdvisory {
            id: "RUSTSEC-2024-0336".to_string(),
            cve_id: Some("CVE-2024-32650".to_string()),
            ecosystem: DependencyEcosystem::Cargo,
            package: "rustls".to_string(),
            affected_below: "0.23.5".to_string(),
            fixed_in: "0.23.5".to_string(),
            severity: Severity::High,
            is_cisa_kev: false,
            title: "rustls infinite loop DoS on crafted TLS ClientHello".to_string(),
            summary: "rustls prior to 0.23.5 can enter an infinite loop upon receiving a malformed TLS message, causing denial of service.".to_string(),
        },
        OfflineAdvisory {
            id: "RUSTSEC-2024-0332".to_string(),
            cve_id: Some("CVE-2024-27308".to_string()),
            ecosystem: DependencyEcosystem::Cargo,
            package: "h2".to_string(),
            affected_below: "0.4.4".to_string(),
            fixed_in: "0.4.4".to_string(),
            severity: Severity::High,
            is_cisa_kev: false,
            title: "h2 HTTP/2 CONTINUATION flood resource exhaustion".to_string(),
            summary: "h2 below 0.4.4 does not limit incoming HTTP/2 CONTINUATION frames, allowing remote memory and CPU exhaustion.".to_string(),
        },
        OfflineAdvisory {
            id: "RUSTSEC-2024-0388".to_string(),
            cve_id: Some("CVE-2024-45405".to_string()),
            ecosystem: DependencyEcosystem::Cargo,
            package: "tar".to_string(),
            affected_below: "0.4.43".to_string(),
            fixed_in: "0.4.43".to_string(),
            severity: Severity::High,
            is_cisa_kev: false,
            title: "tar crate path traversal / PAX header extraction flaw".to_string(),
            summary: "tar versions prior to 0.4.43 can mishandle crafted archive headers during unpack.".to_string(),
        },
        OfflineAdvisory {
            id: "RUSTSEC-2025-0111".to_string(),
            cve_id: Some("CVE-2025-62518".to_string()),
            ecosystem: DependencyEcosystem::Cargo,
            package: "tokio-tar".to_string(),
            affected_below: "0.4.0".to_string(),
            fixed_in: "0.4.0".to_string(),
            severity: Severity::Critical,
            is_cisa_kev: false,
            title: "tokio-tar PAX header desynchronization (TARmageddon)".to_string(),
            summary: "tokio-tar prior to 0.4.0 is vulnerable to nested tar smuggling via PAX size header desynchronization.".to_string(),
        },
        OfflineAdvisory {
            id: "RUSTSEC-2023-0071".to_string(),
            cve_id: Some("CVE-2023-49092".to_string()),
            ecosystem: DependencyEcosystem::Cargo,
            package: "rsa".to_string(),
            affected_below: "0.9.7".to_string(),
            fixed_in: "0.9.7".to_string(),
            severity: Severity::Medium,
            is_cisa_kev: false,
            title: "Marvin Attack timing side-channel in rsa crate".to_string(),
            summary: "rsa versions below 0.9.7 expose PKCS#1 v1.5 decryption timing side-channel.".to_string(),
        },
        OfflineAdvisory {
            id: "RUSTSEC-2024-0320".to_string(),
            cve_id: None,
            ecosystem: DependencyEcosystem::Cargo,
            package: "serde_yaml".to_string(),
            affected_below: "0.10.0".to_string(),
            fixed_in: "0.10.0".to_string(),
            severity: Severity::Medium,
            is_cisa_kev: false,
            title: "serde_yaml is unmaintained (migrate to serde_yml or yaml-rust2)".to_string(),
            summary: "serde_yaml has been deprecated and archived upstream with unresolved soundness/DoS concerns.".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-3749-ghw9-m3mg".to_string(),
            cve_id: Some("CVE-2024-23638".to_string()),
            ecosystem: DependencyEcosystem::Cargo,
            package: "hyper".to_string(),
            affected_below: "0.14.28".to_string(),
            fixed_in: "0.14.28".to_string(),
            severity: Severity::High,
            is_cisa_kev: false,
            title: "hyper HTTP/1 request smuggling / header parsing issue".to_string(),
            summary: "hyper versions prior to 0.14.28 contain HTTP parsing flaws that can lead to request smuggling or DoS.".to_string(),
        },
        // ---- npm ----
        OfflineAdvisory {
            id: "GHSA-f82v-jwr5-mffw".to_string(),
            cve_id: Some("CVE-2025-29927".to_string()),
            ecosystem: DependencyEcosystem::Npm,
            package: "next".to_string(),
            affected_below: "15.2.3".to_string(),
            fixed_in: "15.2.3".to_string(),
            severity: Severity::Critical,
            is_cisa_kev: true,
            title: "Next.js Middleware Authorization Bypass (CISA KEV)".to_string(),
            summary: "Next.js versions below 15.2.3 allow bypassing middleware authorization checks via crafted x-middleware-subrequest header.".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-35jh-r3h4-6jhm".to_string(),
            cve_id: Some("CVE-2021-23337".to_string()),
            ecosystem: DependencyEcosystem::Npm,
            package: "lodash".to_string(),
            affected_below: "4.17.21".to_string(),
            fixed_in: "4.17.21".to_string(),
            severity: Severity::High,
            is_cisa_kev: false,
            title: "lodash Command Injection via template function".to_string(),
            summary: "lodash prior to 4.17.21 is vulnerable to command injection via the template() function.".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-8hc4-vh64-cxmj".to_string(),
            cve_id: Some("CVE-2024-39338".to_string()),
            ecosystem: DependencyEcosystem::Npm,
            package: "axios".to_string(),
            affected_below: "1.7.4".to_string(),
            fixed_in: "1.7.4".to_string(),
            severity: Severity::High,
            is_cisa_kev: false,
            title: "axios Server-Side Request Forgery (SSRF) via protocol-relative path".to_string(),
            summary: "axios below 1.7.4 allows SSRF and credential leakage when unexpected path URLs override baseURL.".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-xvch-5gv4-984h".to_string(),
            cve_id: Some("CVE-2021-44906".to_string()),
            ecosystem: DependencyEcosystem::Npm,
            package: "minimist".to_string(),
            affected_below: "1.2.6".to_string(),
            fixed_in: "1.2.6".to_string(),
            severity: Severity::Critical,
            is_cisa_kev: false,
            title: "minimist Prototype Pollution".to_string(),
            summary: "minimist versions prior to 1.2.6 allow prototype pollution via crafted CLI arguments.".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-27h2-hvpr-p74q".to_string(),
            cve_id: Some("CVE-2022-23529".to_string()),
            ecosystem: DependencyEcosystem::Npm,
            package: "jsonwebtoken".to_string(),
            affected_below: "9.0.0".to_string(),
            fixed_in: "9.0.0".to_string(),
            severity: Severity::High,
            is_cisa_kev: false,
            title: "jsonwebtoken unrestricted key type / RCE via malicious secretOrPublicKey".to_string(),
            summary: "jsonwebtoken below 9.0.0 allows arbitrary file write or verification bypass when untrusted key material is passed to jwt.verify().".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-rv95-896h-c2vc".to_string(),
            cve_id: Some("CVE-2024-29041".to_string()),
            ecosystem: DependencyEcosystem::Npm,
            package: "express".to_string(),
            affected_below: "4.19.2".to_string(),
            fixed_in: "4.19.2".to_string(),
            severity: Severity::Medium,
            is_cisa_kev: false,
            title: "Express.js open redirect and XSS in malformed redirect URLs".to_string(),
            summary: "express versions prior to 4.19.2 mishandle untrusted redirect URLs passed to res.redirect().".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-3h5v-q93c-6h6q".to_string(),
            cve_id: Some("CVE-2024-37890".to_string()),
            ecosystem: DependencyEcosystem::Npm,
            package: "ws".to_string(),
            affected_below: "8.17.1".to_string(),
            fixed_in: "8.17.1".to_string(),
            severity: Severity::High,
            is_cisa_kev: false,
            title: "ws WebSocket server crash via excessive Upgrade headers".to_string(),
            summary: "ws prior to 8.17.1 crashes with unhandled TypeError on crafted HTTP Upgrade header floods.".to_string(),
        },
        // ---- PyPI ----
        OfflineAdvisory {
            id: "GHSA-34jh-p97f-mpxf".to_string(),
            cve_id: Some("CVE-2024-37891".to_string()),
            ecosystem: DependencyEcosystem::PyPi,
            package: "urllib3".to_string(),
            affected_below: "2.2.2".to_string(),
            fixed_in: "2.2.2".to_string(),
            severity: Severity::Medium,
            is_cisa_kev: false,
            title: "urllib3 Proxy-Authorization header leak across cross-origin redirects".to_string(),
            summary: "urllib3 versions prior to 2.2.2 fail to strip Proxy-Authorization headers on cross-origin HTTP redirects.".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-h4gh-qq45-vh27".to_string(),
            cve_id: Some("CVE-2024-6119".to_string()),
            ecosystem: DependencyEcosystem::PyPi,
            package: "cryptography".to_string(),
            affected_below: "43.0.1".to_string(),
            fixed_in: "43.0.1".to_string(),
            severity: Severity::High,
            is_cisa_kev: false,
            title: "Python cryptography OpenSSL X.509 certificate verification crash".to_string(),
            summary: "cryptography prior to 43.0.1 bundles vulnerable OpenSSL routines susceptible to DoS on crafted certificates.".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-44wm-f244-xhp3".to_string(),
            cve_id: Some("CVE-2024-28219".to_string()),
            ecosystem: DependencyEcosystem::PyPi,
            package: "pillow".to_string(),
            affected_below: "10.3.0".to_string(),
            fixed_in: "10.3.0".to_string(),
            severity: Severity::High,
            is_cisa_kev: false,
            title: "Pillow buffer overflow in _imagingcms.c".to_string(),
            summary: "Pillow below 10.3.0 contains a buffer overflow when processing crafted ICC color profiles.".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-9wx4-h78v-vm56".to_string(),
            cve_id: Some("CVE-2024-35195".to_string()),
            ecosystem: DependencyEcosystem::PyPi,
            package: "requests".to_string(),
            affected_below: "2.32.2".to_string(),
            fixed_in: "2.32.2".to_string(),
            severity: Severity::Medium,
            is_cisa_kev: false,
            title: "requests TLS certificate verification bypass on reused sessions".to_string(),
            summary: "requests prior to 2.32.2 can bypass TLS verification after an initial unverified session request to the same host.".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-8q59-q68h-6hv4".to_string(),
            cve_id: Some("CVE-2020-14343".to_string()),
            ecosystem: DependencyEcosystem::PyPi,
            package: "pyyaml".to_string(),
            affected_below: "6.0.1".to_string(),
            fixed_in: "6.0.1".to_string(),
            severity: Severity::Critical,
            is_cisa_kev: false,
            title: "PyYAML arbitrary code execution via unsafe full_load".to_string(),
            summary: "PyYAML below 6.0.1 suffers from deserialization RCE and build vulnerabilities.".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-795c-9xpc-xwqx".to_string(),
            cve_id: Some("CVE-2024-42005".to_string()),
            ecosystem: DependencyEcosystem::PyPi,
            package: "django".to_string(),
            affected_below: "4.2.15".to_string(),
            fixed_in: "4.2.15".to_string(),
            severity: Severity::Critical,
            is_cisa_kev: false,
            title: "Django SQL injection via QuerySet.values() JSONField alias".to_string(),
            summary: "Django versions below 4.2.15 are vulnerable to SQL injection when untrusted JSON keys are passed to QuerySet.values().".to_string(),
        },
        // ---- Go ----
        OfflineAdvisory {
            id: "GO-2024-3333".to_string(),
            cve_id: Some("CVE-2024-45338".to_string()),
            ecosystem: DependencyEcosystem::Go,
            package: "golang.org/x/net".to_string(),
            affected_below: "0.33.0".to_string(),
            fixed_in: "0.33.0".to_string(),
            severity: Severity::High,
            is_cisa_kev: false,
            title: "golang.org/x/net HTML parser quadratic complexity DoS".to_string(),
            summary: "golang.org/x/net prior to v0.33.0 suffers from non-linear HTML parsing CPU exhaustion.".to_string(),
        },
        OfflineAdvisory {
            id: "GO-2024-3321".to_string(),
            cve_id: Some("CVE-2024-45337".to_string()),
            ecosystem: DependencyEcosystem::Go,
            package: "golang.org/x/crypto".to_string(),
            affected_below: "0.31.0".to_string(),
            fixed_in: "0.31.0".to_string(),
            severity: Severity::Critical,
            is_cisa_kev: false,
            title: "golang.org/x/crypto SSH PublicKeyCallback authorization bypass".to_string(),
            summary: "golang.org/x/crypto prior to v0.31.0 allows SSH authentication bypass when server code misuses PublicKeyCallback.".to_string(),
        },
        // ---- Maven / Java ----
        OfflineAdvisory {
            id: "GHSA-jfh8-c2jp-5v3q".to_string(),
            cve_id: Some("CVE-2021-44228".to_string()),
            ecosystem: DependencyEcosystem::Maven,
            package: "org.apache.logging.log4j:log4j-core".to_string(),
            affected_below: "2.17.1".to_string(),
            fixed_in: "2.17.1".to_string(),
            severity: Severity::Critical,
            is_cisa_kev: true,
            title: "Apache Log4j2 JNDI Remote Code Execution (Log4Shell / CISA KEV)".to_string(),
            summary: "log4j-core below 2.17.1 allows unauthenticated remote code execution via JNDI lookup injection.".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-599f-7c49-w659".to_string(),
            cve_id: Some("CVE-2022-42889".to_string()),
            ecosystem: DependencyEcosystem::Maven,
            package: "org.apache.commons:commons-text".to_string(),
            affected_below: "1.10.0".to_string(),
            fixed_in: "1.10.0".to_string(),
            severity: Severity::Critical,
            is_cisa_kev: false,
            title: "Apache Commons Text StringSubstitutor RCE (Text4Shell)".to_string(),
            summary: "commons-text prior to 1.10.0 executes untrusted script/dns/url interpolations in StringSubstitutor.".to_string(),
        },
        OfflineAdvisory {
            id: "GHSA-36p3-wjmg-h94x".to_string(),
            cve_id: Some("CVE-2022-22965".to_string()),
            ecosystem: DependencyEcosystem::Maven,
            package: "org.springframework:spring-beans".to_string(),
            affected_below: "5.3.18".to_string(),
            fixed_in: "5.3.18".to_string(),
            severity: Severity::Critical,
            is_cisa_kev: true,
            title: "Spring Framework ClassLoader Manipulation RCE (Spring4Shell / CISA KEV)".to_string(),
            summary: "spring-beans prior to 5.3.18 permits remote code execution via data binding to ClassLoader properties.".to_string(),
        },
    ]
}

fn verify_and_load_snapshot(path: &Path) -> Result<Vec<OfflineAdvisory>, DepsAuditError> {
    let display = path.display().to_string();
    let meta = fs::symlink_metadata(path).map_err(|source| DepsAuditError::Io {
        path: display.clone(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(DepsAuditError::SymlinkRejected { path: display });
    }

    let sidecar_path = PathBuf::from(format!("{}.sha256", path.display()));
    let sidecar_meta = fs::symlink_metadata(&sidecar_path).map_err(|_| {
        DepsAuditError::SnapshotIntegrityFailed {
            path: display.clone(),
            reason: format!(
                "missing required SHA-256 sidecar '{}'",
                sidecar_path.display()
            ),
        }
    })?;
    if sidecar_meta.file_type().is_symlink() {
        return Err(DepsAuditError::SymlinkRejected {
            path: sidecar_path.display().to_string(),
        });
    }

    let sidecar_text =
        fs::read_to_string(&sidecar_path).map_err(|source| DepsAuditError::Io {
            path: sidecar_path.display().to_string(),
            source,
        })?;
    let expected_hex = sidecar_text
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if expected_hex.len() != 64 || !expected_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(DepsAuditError::SnapshotIntegrityFailed {
            path: display,
            reason: "invalid SHA-256 hex digest in sidecar".to_string(),
        });
    }

    let raw_bytes = fs::read(path).map_err(|source| DepsAuditError::Io {
        path: display.clone(),
        source,
    })?;
    let actual_hex = hex::encode(Sha256::digest(&raw_bytes));
    if actual_hex != expected_hex {
        return Err(DepsAuditError::SnapshotIntegrityFailed {
            path: display,
            reason: format!(
                "SHA-256 mismatch (expected {expected_hex}, actual {actual_hex})"
            ),
        });
    }

    if let Ok(envelope) = serde_json::from_slice::<AdvisorySnapshotFile>(&raw_bytes) {
        return Ok(envelope.advisories);
    }
    serde_json::from_slice::<Vec<OfflineAdvisory>>(&raw_bytes).map_err(|e| {
        DepsAuditError::SnapshotParse {
            path: display,
            reason: e.to_string(),
        }
    })
}

/// Parses `Cargo.lock` using the `toml` crate and maps each package to its exact line number.
pub fn parse_cargo_lock(rel_path: &str, content: &str) -> Vec<LockedDependency> {
    #[derive(Deserialize)]
    struct CargoLockDoc {
        #[serde(default)]
        package: Vec<CargoLockPkg>,
    }
    #[derive(Deserialize)]
    struct CargoLockPkg {
        name: String,
        version: String,
    }

    let Ok(doc) = toml::from_str::<CargoLockDoc>(content) else {
        return Vec::new();
    };

    // Build line-number index for `name = "..."` followed shortly by `version = "..."`.
    let lines: Vec<&str> = content.lines().collect();
    let mut line_map: HashMap<(String, String), usize> = HashMap::new();
    let mut cur_name: Option<(String, usize)> = None;
    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed == "[[package]]" {
            cur_name = None;
        } else if let Some(rest) = trimmed.strip_prefix("name = \"") {
            if let Some(name) = rest.strip_suffix('"') {
                cur_name = Some((name.to_string(), idx + 1));
            }
        } else if let Some(rest) = trimmed.strip_prefix("version = \"") {
            if let Some(ver) = rest.strip_suffix('"') {
                if let Some((ref name, name_line)) = cur_name {
                    line_map
                        .entry((name.clone(), ver.to_string()))
                        .or_insert(name_line);
                }
            }
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for pkg in doc.package {
        if !seen.insert((pkg.name.clone(), pkg.version.clone())) {
            continue;
        }
        let line_number = line_map
            .get(&(pkg.name.clone(), pkg.version.clone()))
            .copied()
            .unwrap_or(1);
        let purl = DependencyEcosystem::Cargo.build_purl(&pkg.name, &pkg.version);
        out.push(LockedDependency {
            ecosystem: DependencyEcosystem::Cargo,
            name: pkg.name,
            version: pkg.version,
            file_path: rel_path.to_string(),
            line_number,
            purl,
        });
    }
    out
}

fn find_json_package_line(lines: &[&str], pkg_key: &str, version: &str) -> usize {
    let key_needle = format!("\"{pkg_key}\"");
    let ver_needle = format!("\"version\": \"{version}\"");
    let ver_needle_compact = format!("\"version\":\"{version}\"");

    for (idx, line) in lines.iter().enumerate() {
        if line.contains(&key_needle) {
            let end = (idx + 12).min(lines.len());
            for probe in &lines[idx..end] {
                if probe.contains(&ver_needle) || probe.contains(&ver_needle_compact) {
                    return idx + 1;
                }
            }
            return idx + 1;
        }
    }
    1
}

/// Parses `package-lock.json` (lockfile v2/v3 `packages` and v1 `dependencies`) via `serde_json`.
pub fn parse_package_lock_json(rel_path: &str, content: &str) -> Vec<LockedDependency> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };

    let lines: Vec<&str> = content.lines().collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    if let Some(packages) = root.get("packages").and_then(|v| v.as_object()) {
        for (raw_key, entry) in packages {
            if raw_key.is_empty() {
                continue;
            }
            let Some(version) = entry.get("version").and_then(|v| v.as_str()) else {
                continue;
            };
            let pkg_name = raw_key
                .rsplit("node_modules/")
                .next()
                .unwrap_or(raw_key)
                .trim();
            if pkg_name.is_empty() || version.is_empty() {
                continue;
            }
            if !seen.insert((pkg_name.to_string(), version.to_string())) {
                continue;
            }
            let line_number = find_json_package_line(&lines, raw_key, version);
            let purl = DependencyEcosystem::Npm.build_purl(pkg_name, version);
            out.push(LockedDependency {
                ecosystem: DependencyEcosystem::Npm,
                name: pkg_name.to_string(),
                version: version.to_string(),
                file_path: rel_path.to_string(),
                line_number,
                purl,
            });
        }
    }

    if out.is_empty() {
        if let Some(deps) = root.get("dependencies").and_then(|v| v.as_object()) {
            for (pkg_name, entry) in deps {
                let Some(version) = entry.get("version").and_then(|v| v.as_str()) else {
                    continue;
                };
                if !seen.insert((pkg_name.clone(), version.to_string())) {
                    continue;
                }
                let line_number = find_json_package_line(&lines, pkg_name, version);
                let purl = DependencyEcosystem::Npm.build_purl(pkg_name, version);
                out.push(LockedDependency {
                    ecosystem: DependencyEcosystem::Npm,
                    name: pkg_name.clone(),
                    version: version.to_string(),
                    file_path: rel_path.to_string(),
                    line_number,
                    purl,
                });
            }
        }
    }

    out
}

fn parse_pnpm_package_key(raw_key: &str) -> Option<(String, String)> {
    let trimmed = raw_key
        .trim()
        .trim_end_matches(':')
        .trim()
        .trim_matches('\'')
        .trim_matches('"')
        .trim_start_matches('/');
    if trimmed.is_empty() {
        return None;
    }

    // Strip pnpm v9 peer dependency suffix like `1.91.0(react@19.3.1)` before splitting `@`.
    let no_peers = trimmed.split('(').next().unwrap_or(trimmed).trim();

    // Handle `name@version` or `@scope/name@version`
    if let Some(at_pos) = no_peers.rfind('@') {
        if at_pos > 0 {
            let name = no_peers[..at_pos].trim();
            let raw_ver = no_peers[at_pos + 1..].trim();
            let ver = raw_ver.split('_').next().unwrap_or(raw_ver).trim();
            if !name.is_empty() && ver.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                return Some((name.to_string(), ver.to_string()));
            }
        }
    }

    // Handle legacy pnpm v5/v6 `/name/1.2.3` or `/@scope/name/1.2.3`
    if let Some(slash_pos) = no_peers.rfind('/') {
        if slash_pos > 0 {
            let name = no_peers[..slash_pos].trim();
            let raw_ver = no_peers[slash_pos + 1..].trim();
            let ver = raw_ver.split('_').next().unwrap_or(raw_ver).trim();
            if !name.is_empty() && ver.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                return Some((name.to_string(), ver.to_string()));
            }
        }
    }

    None
}

/// State-machine line parser for `pnpm-lock.yaml` extracting `packages:` / `snapshots:` entries.
pub fn parse_pnpm_lock_yaml(rel_path: &str, content: &str) -> Vec<LockedDependency> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Other,
        PackagesOrSnapshots,
    }

    let mut section = Section::Other;
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
        if indent == 0 {
            if trimmed == "packages:" || trimmed == "snapshots:" {
                section = Section::PackagesOrSnapshots;
            } else {
                section = Section::Other;
            }
            continue;
        }

        if section == Section::PackagesOrSnapshots && indent == 2 && trimmed.ends_with(':') {
            if let Some((name, version)) = parse_pnpm_package_key(trimmed) {
                if seen.insert((name.clone(), version.clone())) {
                    let purl = DependencyEcosystem::Npm.build_purl(&name, &version);
                    out.push(LockedDependency {
                        ecosystem: DependencyEcosystem::Npm,
                        name,
                        version,
                        file_path: rel_path.to_string(),
                        line_number: idx + 1,
                        purl,
                    });
                }
            }
        }
    }

    out
}

/// Parses `go.mod` single-line and block `require` directives.
pub fn parse_go_mod(rel_path: &str, content: &str) -> Vec<LockedDependency> {
    let mut in_require_block = false;
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let no_comment = raw_line.split("//").next().unwrap_or(raw_line).trim();
        if no_comment.is_empty() {
            continue;
        }

        if no_comment.starts_with("require") && no_comment.contains('(') {
            in_require_block = true;
            continue;
        }

        if in_require_block {
            if no_comment.starts_with(')') {
                in_require_block = false;
                continue;
            }
            let parts: Vec<&str> = no_comment.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = parts[0].trim_matches('"');
                let version = parts[1].trim_start_matches('v');
                if !name.is_empty()
                    && !version.is_empty()
                    && seen.insert((name.to_string(), version.to_string()))
                {
                    let purl = DependencyEcosystem::Go.build_purl(name, version);
                    out.push(LockedDependency {
                        ecosystem: DependencyEcosystem::Go,
                        name: name.to_string(),
                        version: version.to_string(),
                        file_path: rel_path.to_string(),
                        line_number: idx + 1,
                        purl,
                    });
                }
            }
            continue;
        }

        if let Some(rest) = no_comment.strip_prefix("require ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = parts[0].trim_matches('"');
                let version = parts[1].trim_start_matches('v');
                if !name.is_empty()
                    && !version.is_empty()
                    && seen.insert((name.to_string(), version.to_string()))
                {
                    let purl = DependencyEcosystem::Go.build_purl(name, version);
                    out.push(LockedDependency {
                        ecosystem: DependencyEcosystem::Go,
                        name: name.to_string(),
                        version: version.to_string(),
                        file_path: rel_path.to_string(),
                        line_number: idx + 1,
                        purl,
                    });
                }
            }
        }
    }

    out
}

/// Parses `requirements.txt` pinned/bounded Python dependencies (`pkg==ver`, `pkg>=ver`, `pkg~=ver`).
pub fn parse_requirements_txt(rel_path: &str, content: &str) -> Vec<LockedDependency> {
    let req_re = Regex::new(
        r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:==|>=|~=)\s*([0-9][A-Za-z0-9._+-]*)",
    )
    .expect("valid requirements regex");

    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let stripped = raw_line.split('#').next().unwrap_or(raw_line).trim();
        if stripped.is_empty()
            || stripped.starts_with('-')
            || stripped.starts_with("http://")
            || stripped.starts_with("https://")
            || stripped.starts_with("git+")
        {
            continue;
        }
        // Strip environment markers `; python_version < ...`
        let before_marker = stripped.split(';').next().unwrap_or(stripped).trim();
        if let Some(caps) = req_re.captures(before_marker) {
            let name = normalize_pypi_name(&caps[1]);
            let version = caps[2].trim().to_string();
            if seen.insert((name.clone(), version.clone())) {
                let purl = DependencyEcosystem::PyPi.build_purl(&name, &version);
                out.push(LockedDependency {
                    ecosystem: DependencyEcosystem::PyPi,
                    name,
                    version,
                    file_path: rel_path.to_string(),
                    line_number: idx + 1,
                    purl,
                });
            }
        }
    }

    out
}

/// Parses Maven `pom.xml` `<dependency>` blocks extracting `<groupId>`, `<artifactId>`, `<version>`.
pub fn parse_pom_xml(rel_path: &str, content: &str) -> Vec<LockedDependency> {
    let dep_re = Regex::new(r"(?s)<dependency\b[^>]*>(.*?)</dependency>").expect("valid dep regex");
    let group_re = Regex::new(r"<groupId>\s*([^<\s]+)\s*</groupId>").expect("valid groupId regex");
    let artifact_re =
        Regex::new(r"<artifactId>\s*([^<\s]+)\s*</artifactId>").expect("valid artifactId regex");
    let version_re =
        Regex::new(r"<version>\s*([^<\s]+)\s*</version>").expect("valid version regex");

    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for m in dep_re.find_iter(content) {
        let block = m.as_str();
        let Some(group) = group_re.captures(block).map(|c| c[1].trim().to_string()) else {
            continue;
        };
        let Some(artifact) = artifact_re
            .captures(block)
            .map(|c| c[1].trim().to_string())
        else {
            continue;
        };
        let Some(version) = version_re
            .captures(block)
            .map(|c| c[1].trim().to_string())
        else {
            continue;
        };
        // Skip unresolved Maven property placeholders like `${project.version}`.
        if version.contains("${") {
            continue;
        }

        let name = format!("{group}:{artifact}");
        if !seen.insert((name.clone(), version.clone())) {
            continue;
        }

        let line_number = content[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
        let purl = DependencyEcosystem::Maven.build_purl(&name, &version);
        out.push(LockedDependency {
            ecosystem: DependencyEcosystem::Maven,
            name,
            version,
            file_path: rel_path.to_string(),
            line_number,
            purl,
        });
    }

    out
}

fn is_supported_lockfile(file_name: &str) -> bool {
    matches!(
        file_name,
        "Cargo.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "go.mod"
            | "requirements.txt"
            | "pom.xml"
    )
}

fn advisory_matches_dep(adv: &OfflineAdvisory, dep: &LockedDependency) -> bool {
    if adv.ecosystem != dep.ecosystem {
        return false;
    }
    let name_matches = match dep.ecosystem {
        DependencyEcosystem::PyPi => {
            normalize_pypi_name(&adv.package) == normalize_pypi_name(&dep.name)
        }
        DependencyEcosystem::Maven => {
            if adv.package.eq_ignore_ascii_case(&dep.name) {
                true
            } else if let Some((_, artifact)) = dep.name.split_once(':') {
                adv.package.eq_ignore_ascii_case(artifact)
            } else {
                false
            }
        }
        _ => adv.package.eq_ignore_ascii_case(&dep.name),
    };
    if !name_matches {
        return false;
    }
    version_lt(&dep.version, &adv.affected_below)
}

fn suggested_upgrade_cmd(dep: &LockedDependency, fixed_in: &str) -> String {
    match dep.ecosystem {
        DependencyEcosystem::Cargo => {
            format!("cargo update -p {} --precise {}", dep.name, fixed_in)
        }
        DependencyEcosystem::Npm => {
            if dep.file_path.ends_with("pnpm-lock.yaml") {
                format!("pnpm up {}@{}", dep.name, fixed_in)
            } else {
                format!("npm install {}@^{}", dep.name, fixed_in)
            }
        }
        DependencyEcosystem::PyPi => {
            format!("pip install --upgrade \"{}\">={}", dep.name, fixed_in)
        }
        DependencyEcosystem::Go => {
            let v_fixed = if fixed_in.starts_with('v') {
                fixed_in.to_string()
            } else {
                format!("v{fixed_in}")
            };
            format!("go get {}@{} && go mod tidy", dep.name, v_fixed)
        }
        DependencyEcosystem::Maven => {
            format!(
                "mvn versions:use-dep-version -Dincludes={} -DdepVersion={}",
                dep.name, fixed_in
            )
        }
    }
}

fn sanitize_rule_token(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_uppercase()
            } else {
                '-'
            }
        })
        .collect()
}

/// Performs a strictly offline (`NET TX: 0 B`), read-only lockfile SBOM and CVE/KEV audit.
pub fn audit_dependencies(
    target_dir: &Path,
    advisory_snapshot_path: Option<&Path>,
) -> Result<DepsAuditReport, DepsAuditError> {
    let canonical_root = fs::canonicalize(target_dir).map_err(|source| DepsAuditError::Io {
        path: target_dir.display().to_string(),
        source,
    })?;

    let mut advisories = embedded_advisories();
    let mut advisory_db_source = "embedded-offline-v1".to_string();

    if let Some(snap_path) = advisory_snapshot_path {
        if snap_path.exists() {
            let extra = verify_and_load_snapshot(snap_path)?;
            let mut merged: BTreeMap<(DependencyEcosystem, String, String), OfflineAdvisory> =
                BTreeMap::new();
            for adv in advisories {
                merged.insert(
                    (adv.ecosystem, adv.package.to_ascii_lowercase(), adv.id.clone()),
                    adv,
                );
            }
            for adv in extra {
                merged.insert(
                    (adv.ecosystem, adv.package.to_ascii_lowercase(), adv.id.clone()),
                    adv,
                );
            }
            advisories = merged.into_values().collect();
            advisory_db_source = format!("embedded+snapshot:{}", snap_path.display());
        }
    }

    let mut walk_builder = WalkBuilder::new(&canonical_root);
    walk_builder
        .hidden(false)
        .follow_links(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .ignore(true)
        .require_git(false)
        .add_custom_ignore_filename(".vaegisignore");

    walk_builder.filter_entry(|e| {
        if e.depth() > 0 && e.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
            if let Some(name) = e.file_name().to_str() {
                if should_skip_dir(name) {
                    return false;
                }
            }
        }
        true
    });

    let mut lockfiles_scanned = 0usize;
    let mut dependencies = Vec::new();
    let mut file_lines_cache: HashMap<String, Vec<String>> = HashMap::new();
    let mut blind_spots: Vec<BlindSpot> = Vec::new();

    for entry_res in walk_builder.build() {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                blind_spots.push(BlindSpot {
                    path: canonical_root.display().to_string(),
                    stage: "deps".to_string(),
                    reason: format!("directory_walk_error: {err}"),
                });
                continue;
            }
        };
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_supported_lockfile(file_name) {
            continue;
        }
        let rel_str = if canonical_root.is_file() {
            file_name.to_string()
        } else {
            path.strip_prefix(&canonical_root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/")
        };
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) => {
                blind_spots.push(BlindSpot {
                    path: rel_str,
                    stage: "deps".to_string(),
                    reason: format!("metadata_unreadable: {err}"),
                });
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            blind_spots.push(BlindSpot {
                path: rel_str,
                stage: "deps".to_string(),
                reason: "symlink_rejected".to_string(),
            });
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_LOCKFILE_BYTES {
            blind_spots.push(BlindSpot {
                path: rel_str,
                stage: "deps".to_string(),
                reason: format!("lockfile_too_large ({} bytes > 16 MiB)", meta.len()),
            });
            continue;
        }
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(err) => {
                blind_spots.push(BlindSpot {
                    path: rel_str,
                    stage: "deps".to_string(),
                    reason: format!("unreadable_lockfile: {err}"),
                });
                continue;
            }
        };

        // Detect malformed Cargo.lock / package-lock.json explicitly as blind spots instead of silently returning 0 deps.
        if file_name == "Cargo.lock" && toml::from_str::<toml::Value>(&content).is_err() {
            blind_spots.push(BlindSpot {
                path: rel_str.clone(),
                stage: "deps".to_string(),
                reason: "malformed_cargo_lock_toml".to_string(),
            });
            continue;
        }
        if file_name == "package-lock.json" && serde_json::from_str::<serde_json::Value>(&content).is_err() {
            blind_spots.push(BlindSpot {
                path: rel_str.clone(),
                stage: "deps".to_string(),
                reason: "malformed_package_lock_json".to_string(),
            });
            continue;
        }

        let parsed = match file_name {
            "Cargo.lock" => parse_cargo_lock(&rel_str, &content),
            "package-lock.json" => parse_package_lock_json(&rel_str, &content),
            "pnpm-lock.yaml" => parse_pnpm_lock_yaml(&rel_str, &content),
            "go.mod" => parse_go_mod(&rel_str, &content),
            "requirements.txt" => parse_requirements_txt(&rel_str, &content),
            "pom.xml" => parse_pom_xml(&rel_str, &content),
            _ => Vec::new(),
        };

        lockfiles_scanned += 1;
        file_lines_cache.insert(
            rel_str,
            content.lines().map(|l| l.to_string()).collect(),
        );
        dependencies.extend(parsed);
    }

    let mut alerts = Vec::new();
    for dep in &dependencies {
        for adv in &advisories {
            if !advisory_matches_dep(adv, dep) {
                continue;
            }
            let exact_line = file_lines_cache
                .get(&dep.file_path)
                .and_then(|lines| lines.get(dep.line_number.saturating_sub(1)))
                .cloned()
                .unwrap_or_else(|| format!("{} {}", dep.name, dep.version));

            let cmd = suggested_upgrade_cmd(dep, &adv.fixed_in);
            let removed_line = format!("{}@{}", dep.name, dep.version);
            let added_line = format!("{}@{}", dep.name, adv.fixed_in);
            let unified_diff = format!(
                "- {}\n+ {}\n# HITL upgrade command:\n# {}",
                removed_line, added_line, cmd
            );
            let kev_meta = lookup_kev_and_attack_metadata(adv.cve_id.as_deref(), &adv.id);
            let is_kev = adv.is_cisa_kev || kev_meta.is_cisa_kev;
            let is_ransomware = kev_meta.kev_ransomware_use;
            let kev_badge = if is_ransomware {
                " [KEV-RANSOMWARE]"
            } else if is_kev {
                " [KEV]"
            } else {
                ""
            };
            let mitre_joined = if kev_meta.attack_techniques.is_empty() {
                "T1195.001".to_string()
            } else {
                kev_meta.attack_techniques.join(", ")
            };
            let kev_note = if let Some(ref dt) = kev_meta.kev_date_added {
                format!(" | CISA KEV added {dt}")
            } else {
                String::new()
            };
            let rule_token = sanitize_rule_token(adv.cve_id.as_deref().unwrap_or(&adv.id));
            let alert_id = format!("VAEGIS-DEPS-{}-{:04}", rule_token, alerts.len() + 1);

            alerts.push(VerifiedAlert {
                id: alert_id,
                title: format!(
                    "Vulnerable {} dependency {} {} < {} ({}){}",
                    dep.ecosystem, dep.name, dep.version, adv.fixed_in, adv.id, kev_badge
                ),
                severity: adv.severity,
                cwe_id: "CWE-1395".to_string(),
                cve_id: adv.cve_id.clone(),
                mitre_attack: Some(mitre_joined),
                compliance_tags: vec![ComplianceTag::Tt09Nhnn, ComplianceTag::LuatAnm],
                evidence: EvidenceSnippet {
                    file_path: dep.file_path.clone(),
                    line_start: dep.line_number,
                    line_end: dep.line_number,
                    code_lines: vec![exact_line.clone()],
                    verified: true,
                    verification_note: Some(format!(
                        "Verified in {} ({}){}",
                        dep.file_path, advisory_db_source, kev_note
                    )),
                },
                why_it_matters: format!("{}: {}", adv.title, adv.summary),
                remediation: RemediationDiff {
                    title: format!("Upgrade {} to >= {}", dep.name, adv.fixed_in),
                    removed_lines: vec![removed_line],
                    added_lines: vec![added_line],
                    unified_diff,
                },
                verification_status: VerificationStatus::Verified,
                false_positive: false,
                source_kind: AlertSourceKind::DependencyCve,
                exact_quote: Some(exact_line),
                redaction_hits: Vec::new(),
                suggested_containment_cmd: Some(cmd),
                package_name: Some(dep.name.clone()),
                package_version: Some(dep.version.clone()),
                fixed_in: Some(adv.fixed_in.clone()),
                evidence_source: Some(format!("lockfile:{} ({})", dep.ecosystem, advisory_db_source)),
                is_cisa_kev: is_kev,
                kev_ransomware: is_ransomware,
                crown_jewel: false,
            });
        }
    }

    // Sort KEV-Ransomware first, then CISA KEV, then highest severity, then deterministic file/line/id.
    alerts.sort_by(|a, b| {
        b.kev_ransomware
            .cmp(&a.kev_ransomware)
            .then_with(|| b.is_cisa_kev.cmp(&a.is_cisa_kev))
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.evidence.file_path.cmp(&b.evidence.file_path))
            .then_with(|| a.evidence.line_start.cmp(&b.evidence.line_start))
            .then_with(|| a.id.cmp(&b.id))
    });

    Ok(DepsAuditReport {
        target_path: canonical_root.display().to_string(),
        lockfiles_scanned,
        dependencies,
        alerts,
        outdated: Vec::new(),
        advisory_db_source,
        air_gapped: true,
        net_tx_bytes: 0,
        blind_spots,
    })
}

/// Exports a `DepsAuditReport` as a valid CycloneDX 1.6 JSON Software Bill of Materials (SBOM).
pub fn export_cyclonedx_sbom(report: &DepsAuditReport) -> serde_json::Value {
    let mut hasher = Sha256::new();
    hasher.update(report.target_path.as_bytes());
    for dep in &report.dependencies {
        hasher.update(dep.purl.as_bytes());
    }
    let digest = hex::encode(hasher.finalize());
    let serial_number = format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &digest[0..8],
        &digest[8..12],
        &digest[12..16],
        &digest[16..20],
        &digest[20..32]
    );

    let components: Vec<serde_json::Value> = report
        .dependencies
        .iter()
        .map(|dep| {
            serde_json::json!({
                "type": "library",
                "bom-ref": dep.purl,
                "name": dep.name,
                "version": dep.version,
                "purl": dep.purl,
                "properties": [
                    { "name": "vaegis:ecosystem", "value": dep.ecosystem.as_str() },
                    { "name": "vaegis:lockfile", "value": dep.file_path },
                    { "name": "vaegis:line", "value": dep.line_number.to_string() }
                ]
            })
        })
        .collect();

    let purl_by_pkg: HashMap<(&str, &str), &str> = report
        .dependencies
        .iter()
        .map(|d| ((d.name.as_str(), d.version.as_str()), d.purl.as_str()))
        .collect();

    let vulnerabilities: Vec<serde_json::Value> = report
        .alerts
        .iter()
        .map(|alert| {
            let vuln_id = alert.cve_id.as_deref().unwrap_or(&alert.id);
            let severity_str = match alert.severity {
                Severity::Critical => "critical",
                Severity::High => "high",
                Severity::Medium => "medium",
                Severity::Low => "low",
                Severity::Info => "info",
            };
            let affected_ref = alert
                .package_name
                .as_deref()
                .zip(alert.package_version.as_deref())
                .and_then(|(n, v)| purl_by_pkg.get(&(n, v)).copied())
                .unwrap_or(&alert.evidence.file_path);

            serde_json::json!({
                "id": vuln_id,
                "source": {
                    "name": report.advisory_db_source
                },
                "ratings": [
                    {
                        "severity": severity_str
                    }
                ],
                "description": alert.why_it_matters,
                "recommendation": alert.remediation.title,
                "affects": [
                    { "ref": affected_ref }
                ]
            })
        })
        .collect();

    let project_name = Path::new(&report.target_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("workspace");

    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": Timestamp::now().to_string(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "VAegis",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": project_name
            }
        },
        "components": components,
        "vulnerabilities": vulnerabilities
    })
}

fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), DepsAuditError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(DepsAuditError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| DepsAuditError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("snapshot");
    let tmp_path = path.with_file_name(format!(".{file_name}.vaegis-tmp-{}", std::process::id()));
    fs::write(&tmp_path, bytes).map_err(|source| DepsAuditError::Io {
        path: tmp_path.display().to_string(),
        source,
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    fs::rename(&tmp_path, path).map_err(|source| DepsAuditError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(())
}

/// Strictly opt-in online refresh against OSV (`https://api.osv.dev/v1/querybatch`).
/// NEVER invoked by `audit_dependencies`. Writes atomic `0o600` JSON + `.sha256` sidecar.
pub async fn update_advisory_snapshot_online(
    deps: &[LockedDependency],
    output_json: &Path,
    output_sha256: &Path,
) -> Result<AdvisoryUpdateSummary, DepsAuditError> {
    // Deduplicate (ecosystem, name, version)
    let mut unique_deps: Vec<&LockedDependency> = Vec::new();
    let mut seen = HashSet::new();
    for dep in deps {
        if seen.insert((dep.ecosystem, dep.name.as_str(), dep.version.as_str())) {
            unique_deps.push(dep);
        }
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(format!("VAegis-DepsAudit/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| DepsAuditError::Network(e.to_string()))?;

    let mut fetched_advisories: Vec<OfflineAdvisory> = Vec::new();
    let mut net_tx_bytes = 0u64;

    for chunk in unique_deps.chunks(OSV_BATCH_LIMIT) {
        let queries: Vec<serde_json::Value> = chunk
            .iter()
            .map(|dep| {
                serde_json::json!({
                    "version": dep.version,
                    "package": {
                        "name": dep.name,
                        "ecosystem": dep.ecosystem.osv_ecosystem()
                    }
                })
            })
            .collect();
        let payload = serde_json::json!({ "queries": queries });
        let body_bytes =
            serde_json::to_vec(&payload).map_err(|e| DepsAuditError::Network(e.to_string()))?;
        net_tx_bytes += body_bytes.len() as u64;

        let resp = client
            .post(OSV_QUERYBATCH_URL)
            .header("content-type", "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| DepsAuditError::Network(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(DepsAuditError::Network(format!(
                "OSV querybatch HTTP {}",
                resp.status()
            )));
        }

        let parsed: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| DepsAuditError::Network(e.to_string()))?;

        if let Some(results) = parsed.get("results").and_then(|v| v.as_array()) {
            for (dep, res_item) in chunk.iter().zip(results.iter()) {
                let Some(vulns) = res_item.get("vulns").and_then(|v| v.as_array()) else {
                    continue;
                };
                for v in vulns {
                    let Some(id) = v.get("id").and_then(|x| x.as_str()) else {
                        continue;
                    };
                    let cve_id = v
                        .get("aliases")
                        .and_then(|a| a.as_array())
                        .and_then(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str())
                                .find(|s| s.starts_with("CVE-"))
                                .map(|s| s.to_string())
                        })
                        .or_else(|| {
                            if id.starts_with("CVE-") {
                                Some(id.to_string())
                            } else {
                                None
                            }
                        });
                    let summary = v
                        .get("summary")
                        .and_then(|s| s.as_str())
                        .unwrap_or("Vulnerability reported by OSV")
                        .to_string();
                    let fixed_in = extract_osv_fixed_version(v)
                        .unwrap_or_else(|| format!("{}.1-patch", dep.version));

                    fetched_advisories.push(OfflineAdvisory {
                        id: id.to_string(),
                        cve_id,
                        ecosystem: dep.ecosystem,
                        package: dep.name.clone(),
                        affected_below: fixed_in.clone(),
                        fixed_in,
                        severity: Severity::High,
                        is_cisa_kev: false,
                        title: format!("OSV Advisory {id} for {}", dep.name),
                        summary,
                    });
                }
            }
        }
    }

    let updated_at = Timestamp::now().to_string();
    let envelope = AdvisorySnapshotFile {
        schema_version: 1,
        updated_at: updated_at.clone(),
        source: "osv.dev/v1/querybatch".to_string(),
        advisories: fetched_advisories,
    };

    let json_bytes =
        serde_json::to_vec_pretty(&envelope).map_err(|e| DepsAuditError::Network(e.to_string()))?;
    let sha256 = hex::encode(Sha256::digest(&json_bytes));
    let sidecar_content = format!(
        "{}  {}\n",
        sha256,
        output_json
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("osv_kev_snapshot.json")
    );

    write_atomic_private(output_json, &json_bytes)?;
    write_atomic_private(output_sha256, sidecar_content.as_bytes())?;

    Ok(AdvisoryUpdateSummary {
        queried_packages: unique_deps.len(),
        advisories_written: envelope.advisories.len(),
        output_json: output_json.to_path_buf(),
        output_sha256: output_sha256.to_path_buf(),
        sha256,
        net_tx_bytes,
        updated_at,
    })
}

fn extract_osv_fixed_version(vuln: &serde_json::Value) -> Option<String> {
    let affected = vuln.get("affected")?.as_array()?;
    for aff in affected {
        let Some(ranges) = aff.get("ranges").and_then(|r| r.as_array()) else {
            continue;
        };
        for range in ranges {
            let Some(events) = range.get("events").and_then(|e| e.as_array()) else {
                continue;
            };
            for ev in events {
                if let Some(fixed) = ev.get("fixed").and_then(|f| f.as_str()) {
                    if !fixed.trim().is_empty() {
                        return Some(fixed.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

/// Strictly opt-in online outdated-version check against crates.io, npmjs, and PyPI registries.
/// NEVER invoked by `audit_dependencies`. Returns `(outdated_findings, net_tx_bytes)`.
pub async fn check_outdated_online(
    deps: &[LockedDependency],
) -> Result<(Vec<OutdatedFinding>, u64), DepsAuditError> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(format!("VAegis-DepsAudit/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| DepsAuditError::Network(e.to_string()))?;

    let mut latest_cache: HashMap<(DependencyEcosystem, String), Option<String>> = HashMap::new();
    let mut net_tx_bytes = 0u64;
    let mut findings = Vec::new();

    for dep in deps {
        let key = (dep.ecosystem, dep.name.clone());
        let latest = if let Some(cached) = latest_cache.get(&key) {
            cached.clone()
        } else {
            let url_opt = match dep.ecosystem {
                DependencyEcosystem::Cargo => {
                    Some(format!("https://crates.io/api/v1/crates/{}", dep.name))
                }
                DependencyEcosystem::Npm => {
                    Some(format!("https://registry.npmjs.org/{}/latest", dep.name))
                }
                DependencyEcosystem::PyPi => {
                    Some(format!("https://pypi.org/pypi/{}/json", dep.name))
                }
                DependencyEcosystem::Go | DependencyEcosystem::Maven => None,
            };

            let fetched = if let Some(url) = url_opt {
                net_tx_bytes += url.len() as u64 + 48;
                match client.get(&url).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        match resp.json::<serde_json::Value>().await {
                            Ok(val) => match dep.ecosystem {
                                DependencyEcosystem::Cargo => val
                                    .pointer("/crate/max_stable_version")
                                    .or_else(|| val.pointer("/crate/max_version"))
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string()),
                                DependencyEcosystem::Npm => val
                                    .get("version")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string()),
                                DependencyEcosystem::PyPi => val
                                    .pointer("/info/version")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string()),
                                _ => None,
                            },
                            Err(_) => None,
                        }
                    }
                    _ => None,
                }
            } else {
                None
            };
            latest_cache.insert(key, fetched.clone());
            fetched
        };

        if let Some(latest_ver) = latest {
            if version_lt(&dep.version, &latest_ver) {
                findings.push(OutdatedFinding {
                    ecosystem: dep.ecosystem,
                    package: dep.name.clone(),
                    current_version: dep.version.clone(),
                    latest_version: latest_ver,
                    file_path: dep.file_path.clone(),
                    line_number: dep.line_number,
                });
            }
        }
    }

    Ok((findings, net_tx_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn semver_comparator_handles_v_prefix_components_and_prerelease() {
        assert!(version_lt("1.2.3", "1.2.4"));
        assert!(version_lt("v0.30.0", "0.31.0"));
        assert!(version_lt("1.2", "1.2.1"));
        assert!(version_lt("2.17.0", "2.17.1"));
        assert!(version_lt("15.2.3-rc.1", "15.2.3"));
        assert!(!version_lt("15.2.3", "15.2.3"));
        assert!(!version_lt("15.2.4", "15.2.3"));
        assert!(!version_lt("1.13.1", "0.14.28"));
        assert!(!version_lt("${project.version}", "2.17.1"));
    }

    #[test]
    fn parses_all_six_lockfile_ecosystems_and_detects_known_cves() {
        let dir = tempdir().unwrap();

        fs::write(
            dir.path().join("Cargo.lock"),
            r#"version = 3

[[package]]
name = "h2"
version = "0.4.2"

[[package]]
name = "rustls"
version = "0.23.49"
"#,
        )
        .unwrap();

        fs::write(
            dir.path().join("package-lock.json"),
            r#"{
  "name": "demo",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "demo", "version": "1.0.0" },
    "node_modules/next": { "version": "15.2.1" },
    "node_modules/lodash": { "version": "4.17.21" }
  }
}"#,
        )
        .unwrap();

        fs::write(
            dir.path().join("pnpm-lock.yaml"),
            r#"lockfileVersion: '9.0'
packages:
  'axios@1.7.2':
    resolution: {integrity: sha512-abc}
  '@types/react@19.3.3':
    resolution: {integrity: sha512-def}
snapshots:
  'axios@1.7.2': {}
"#,
        )
        .unwrap();

        fs::write(
            dir.path().join("go.mod"),
            r#"module example.com/app

go 1.23

require (
    golang.org/x/crypto v0.29.0
    golang.org/x/net v0.34.0 // indirect
)
"#,
        )
        .unwrap();

        fs::write(
            dir.path().join("requirements.txt"),
            "# comment\n-e .\nrequests[security]==2.31.0\nurllib3==2.2.3\n",
        )
        .unwrap();

        fs::write(
            dir.path().join("pom.xml"),
            r#"<project>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>prop-version</artifactId>
      <version>${project.version}</version>
    </dependency>
  </dependencies>
</project>"#,
        )
        .unwrap();

        let report = audit_dependencies(dir.path(), None).unwrap();
        assert_eq!(report.lockfiles_scanned, 6);
        assert!(report.air_gapped);
        assert_eq!(report.net_tx_bytes, 0);

        let alert_pkgs: HashSet<&str> = report
            .alerts
            .iter()
            .filter_map(|a| a.package_name.as_deref())
            .collect();
        assert!(alert_pkgs.contains("h2"));
        assert!(alert_pkgs.contains("next"));
        assert!(alert_pkgs.contains("axios"));
        assert!(alert_pkgs.contains("golang.org/x/crypto"));
        assert!(alert_pkgs.contains("requests"));
        assert!(alert_pkgs.contains("org.apache.logging.log4j:log4j-core"));

        // Clean versions must NOT trigger alerts.
        assert!(!alert_pkgs.contains("rustls"));
        assert!(!alert_pkgs.contains("lodash"));
        assert!(!alert_pkgs.contains("golang.org/x/net"));
        assert!(!alert_pkgs.contains("urllib3"));

        for alert in &report.alerts {
            assert_eq!(alert.source_kind, AlertSourceKind::DependencyCve);
            assert!(alert.verification_status.is_verified());
            assert!(alert.exact_quote.is_some());
            assert!(alert.suggested_containment_cmd.is_some());
            assert!(alert.fixed_in.is_some());
        }

        // Verify CycloneDX 1.6 SBOM export
        let sbom = export_cyclonedx_sbom(&report);
        assert_eq!(sbom["bomFormat"], "CycloneDX");
        assert_eq!(sbom["specVersion"], "1.6");
        assert_eq!(
            sbom["components"].as_array().unwrap().len(),
            report.dependencies.len()
        );
        assert_eq!(
            sbom["vulnerabilities"].as_array().unwrap().len(),
            report.alerts.len()
        );
    }

    #[test]
    fn verifies_sha256_advisory_snapshot_and_rejects_tampering() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("requirements.txt"),
            "custom-internal-pkg==1.0.0\n",
        )
        .unwrap();

        let snap_path = dir.path().join("osv_kev_snapshot.json");
        let sidecar_path = dir.path().join("osv_kev_snapshot.json.sha256");

        let custom_advisories = vec![OfflineAdvisory {
            id: "OSV-2026-9999".to_string(),
            cve_id: Some("CVE-2026-9999".to_string()),
            ecosystem: DependencyEcosystem::PyPi,
            package: "custom-internal-pkg".to_string(),
            affected_below: "1.2.0".to_string(),
            fixed_in: "1.2.0".to_string(),
            severity: Severity::Critical,
            is_cisa_kev: true,
            title: "Custom Internal RCE".to_string(),
            summary: "Test custom snapshot advisory".to_string(),
        }];

        let bytes = serde_json::to_vec_pretty(&custom_advisories).unwrap();
        let digest = hex::encode(Sha256::digest(&bytes));
        fs::write(&snap_path, &bytes).unwrap();
        fs::write(&sidecar_path, format!("{digest}  osv_kev_snapshot.json\n")).unwrap();

        let ok_report = audit_dependencies(dir.path(), Some(&snap_path)).unwrap();
        assert_eq!(ok_report.alerts.len(), 1);
        assert_eq!(ok_report.alerts[0].cve_id.as_deref(), Some("CVE-2026-9999"));

        // Tamper with snapshot -> fail closed
        fs::write(&snap_path, b"[]").unwrap();
        let err = audit_dependencies(dir.path(), Some(&snap_path)).unwrap_err();
        assert!(matches!(err, DepsAuditError::SnapshotIntegrityFailed { .. }));
    }

    #[test]
    fn dogfoods_cleanly_on_vaegis_public_workspace() {
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let report = audit_dependencies(&workspace_root, None).unwrap();
        assert!(report.lockfiles_scanned >= 1);
        assert!(report.dependencies.len() >= 10);
        assert!(report.air_gapped);
        assert_eq!(report.net_tx_bytes, 0);
        assert!(
            report.alerts.is_empty(),
            "unexpected dependency alerts on vaegis-public: {:?}",
            report.alerts
        );
    }

    #[test]
    fn enriches_kev_ransomware_ctid_attack_and_reports_malformed_lockfile_blind_spots() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("pom.xml"),
            r#"<project><dependencies><dependency>
<groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version>
</dependency></dependencies></project>"#,
        )
        .unwrap();
        fs::write(dir.path().join("Cargo.lock"), "not = [valid toml").unwrap();

        let report = audit_dependencies(dir.path(), None).unwrap();
        assert_eq!(report.alerts.len(), 1);
        let log4j = &report.alerts[0];
        assert!(log4j.is_cisa_kev);
        assert!(log4j.kev_ransomware);
        assert!(log4j.title.contains("[KEV-RANSOMWARE]"));
        assert!(log4j.mitre_attack.as_deref().unwrap_or("").contains("T1190"));
        assert!(report
            .blind_spots
            .iter()
            .any(|bs| bs.path == "Cargo.lock" && bs.reason == "malformed_cargo_lock_toml"));

        let freshness = check_kev_catalog_freshness(None);
        assert_eq!(freshness.catalog_date, EMBEDDED_KEV_CATALOG_DATE);
        assert!(!freshness.stale);
    }
}
