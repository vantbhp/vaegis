//! Unified line-independent baseline & TTL suppression store shared across
//! VAegis CLI, TUI, and Desktop App (`VAegis.app`).

use crate::audit_log::sha256_hex;
use crate::models::VerifiedAlert;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;
use thiserror::Error;

pub const BASELINE_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Error)]
pub enum BaselineError {
    #[error("refusing to access symlinked baseline file '{path}'")]
    SymlinkRejected { path: String },
    #[error("baseline parse error in '{path}': {source}")]
    Parse {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("baseline io error for '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
}

/// Supported mute / baseline TTL presets for operator HITL suppression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineTtl {
    Days7,
    Days30,
    Days90,
    Permanent,
}

impl BaselineTtl {
    pub fn as_days(&self) -> Option<i64> {
        match self {
            BaselineTtl::Days7 => Some(7),
            BaselineTtl::Days30 => Some(30),
            BaselineTtl::Days90 => Some(90),
            BaselineTtl::Permanent => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            BaselineTtl::Days7 => "7 days",
            BaselineTtl::Days30 => "30 days",
            BaselineTtl::Days90 => "90 days",
            BaselineTtl::Permanent => "Permanent",
        }
    }

    pub fn expires_at_from(&self, now: Timestamp) -> Option<String> {
        let days = self.as_days()?;
        let dur = SignedDuration::from_hours(days * 24);
        now.checked_add(dur).ok().map(|t| t.to_string())
    }
}

/// Canonical suppression entry (line-independent fingerprint + reason + optional TTL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub fingerprint: String,
    pub rule_id: String,
    pub file: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default = "default_actor_mode")]
    pub actor_mode: String,
}

fn default_actor_mode() -> String {
    "cli".to_string()
}

/// Legacy v1 CLI baseline entry (`{ rule_id, file, evidence_sha256 }`) accepted on read.
#[derive(Debug, Clone, Deserialize)]
struct LegacyV1BaselineEntry {
    rule_id: String,
    file: String,
    evidence_sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
struct LegacyV1BaselineFile {
    #[serde(default)]
    entries: Vec<LegacyV1BaselineEntry>,
}

/// On-disk baseline store (`schema_version = 2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineStore {
    pub schema_version: u32,
    pub updated_at: String,
    pub entries: Vec<BaselineEntry>,
}

impl Default for BaselineStore {
    fn default() -> Self {
        Self {
            schema_version: BASELINE_SCHEMA_VERSION,
            updated_at: Timestamp::now().to_string(),
            entries: Vec::new(),
        }
    }
}

/// Extracts canonical rule prefix (e.g. `VAEGIS-SQLI-001` from `VAEGIS-SQLI-001-0001`).
pub fn canonical_rule_id(alert_id: &str) -> String {
    let trimmed = alert_id.trim();
    if let Some((prefix, tail)) = trimmed.rsplit_once('-') {
        if tail.len() == 4 && tail.chars().all(|c| c.is_ascii_digit()) && !prefix.is_empty() {
            return prefix.to_string();
        }
    }
    trimmed.to_string()
}

/// Computes a stable, line-number-independent SHA-256 fingerprint for a finding.
/// Inserting or deleting unrelated lines above a finding preserves the fingerprint.
pub fn compute_alert_fingerprint(rule_id: &str, file_path: &str, snippet: &str) -> String {
    let norm_rule = canonical_rule_id(rule_id);
    let norm_file = file_path.trim().replace('\\', "/");
    let norm_snippet: String = snippet
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    let material = format!("{norm_rule}|{norm_file}|{norm_snippet}");
    sha256_hex(material.as_bytes())
}

/// Computes the canonical fingerprint directly from a `VerifiedAlert`.
pub fn alert_fingerprint(alert: &VerifiedAlert) -> String {
    let snippet = alert.evidence.code_lines.join("\n");
    compute_alert_fingerprint(&alert.id, &alert.evidence.file_path, &snippet)
}

/// Returns `true` when a baseline entry has not expired at `now`.
pub fn is_entry_active(entry: &BaselineEntry, now: Timestamp) -> bool {
    let Some(ref raw_exp) = entry.expires_at else {
        return true;
    };
    let trimmed = raw_exp.trim();
    if trimmed.is_empty() {
        return true;
    }
    match trimmed.parse::<Timestamp>() {
        Ok(exp) => exp > now,
        Err(_) => true,
    }
}

/// Loads `BaselineStore` from disk, transparently upgrading legacy v1 CLI baseline files.
pub fn load_baseline(path: &Path) -> Result<BaselineStore, BaselineError> {
    let display = path.display().to_string();
    if !path.exists() {
        return Ok(BaselineStore::default());
    }
    let meta = fs::symlink_metadata(path).map_err(|source| BaselineError::Io {
        path: display.clone(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(BaselineError::SymlinkRejected { path: display });
    }
    let raw = fs::read_to_string(path).map_err(|source| BaselineError::Io {
        path: display.clone(),
        source,
    })?;
    if raw.trim().is_empty() {
        return Ok(BaselineStore::default());
    }

    if let Ok(store) = serde_json::from_str::<BaselineStore>(&raw) {
        return Ok(store);
    }

    // Backwards-compatible load of v1 CLI baseline (`{ entries: [{ rule_id, file, evidence_sha256 }] }`)
    let legacy =
        serde_json::from_str::<LegacyV1BaselineFile>(&raw).map_err(|source| BaselineError::Parse {
            path: display,
            source,
        })?;
    let now = Timestamp::now().to_string();
    let entries = legacy
        .entries
        .into_iter()
        .map(|e| {
            let material = format!(
                "{}|{}|{}",
                canonical_rule_id(&e.rule_id),
                e.file.trim().replace('\\', "/"),
                e.evidence_sha256.trim()
            );
            BaselineEntry {
                fingerprint: sha256_hex(material.as_bytes()),
                rule_id: canonical_rule_id(&e.rule_id),
                file: e.file,
                reason: "Migrated from v1 baseline".to_string(),
                created_at: now.clone(),
                expires_at: None,
                actor_mode: "cli".to_string(),
            }
        })
        .collect();
    Ok(BaselineStore {
        schema_version: BASELINE_SCHEMA_VERSION,
        updated_at: now,
        entries,
    })
}

/// Saves `BaselineStore` atomically with `0o600` permissions on Unix and symlink rejection.
pub fn save_baseline_atomic(path: &Path, store: &BaselineStore) -> Result<(), BaselineError> {
    let display = path.display().to_string();
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(BaselineError::SymlinkRejected { path: display });
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| BaselineError::Io {
                path: parent.display().to_string(),
                source,
            })?;
        }
    }
    let tmp_path = path.with_extension("json.tmp");
    if let Ok(meta) = fs::symlink_metadata(&tmp_path) {
        if meta.file_type().is_symlink() {
            return Err(BaselineError::SymlinkRejected {
                path: tmp_path.display().to_string(),
            });
        }
    }

    let mut to_write = store.clone();
    to_write.schema_version = BASELINE_SCHEMA_VERSION;
    to_write.updated_at = Timestamp::now().to_string();
    let encoded = serde_json::to_string_pretty(&to_write).map_err(|source| BaselineError::Parse {
        path: display.clone(),
        source,
    })?;
    fs::write(&tmp_path, format!("{encoded}\n")).map_err(|source| BaselineError::Io {
        path: tmp_path.display().to_string(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_path, path).map_err(|source| BaselineError::Io {
        path: display,
        source,
    })?;
    Ok(())
}

/// Upserts a suppression entry by fingerprint and saves atomically.
pub fn upsert_baseline_entry(path: &Path, entry: BaselineEntry) -> Result<BaselineStore, BaselineError> {
    let mut store = load_baseline(path)?;
    if let Some(existing) = store
        .entries
        .iter_mut()
        .find(|e| e.fingerprint == entry.fingerprint)
    {
        *existing = entry;
    } else {
        store.entries.push(entry);
    }
    save_baseline_atomic(path, &store)?;
    Ok(store)
}

/// Removes a suppression entry by fingerprint and saves atomically.
pub fn remove_baseline_entry(path: &Path, fingerprint: &str) -> Result<BaselineStore, BaselineError> {
    let mut store = load_baseline(path)?;
    store.entries.retain(|e| e.fingerprint != fingerprint);
    save_baseline_atomic(path, &store)?;
    Ok(store)
}

/// Collects the set of currently active (non-expired) fingerprints at `now`.
pub fn active_baseline_fingerprints(store: &BaselineStore, now: Timestamp) -> HashSet<String> {
    store
        .entries
        .iter()
        .filter(|e| is_entry_active(e, now))
        .map(|e| e.fingerprint.clone())
        .collect()
}

/// Removes active baselined findings from `alerts` and returns how many were suppressed.
pub fn apply_baseline_store(alerts: &mut Vec<VerifiedAlert>, store: &BaselineStore) -> usize {
    let active = active_baseline_fingerprints(store, Timestamp::now());
    if active.is_empty() {
        return 0;
    }
    let before = alerts.len();
    alerts.retain(|a| !active.contains(&alert_fingerprint(a)));
    before.saturating_sub(alerts.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn fingerprint_is_line_independent_and_normalizes_whitespace() {
        let fp1 = compute_alert_fingerprint(
            "VAEGIS-SQLI-001-0001",
            "src\\db.py",
            "  cursor.execute(f\"SELECT * FROM u WHERE id={uid}\")  ",
        );
        let fp2 = compute_alert_fingerprint(
            "VAEGIS-SQLI-001-0099",
            "src/db.py",
            "cursor.execute(f\"SELECT * FROM u WHERE id={uid}\")",
        );
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 64);
    }

    #[test]
    fn ttl_expiration_and_atomic_roundtrip_work() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("baseline.json");
        let now = Timestamp::now();
        let expired = now.checked_sub(SignedDuration::from_hours(1)).unwrap().to_string();
        let future = BaselineTtl::Days7.expires_at_from(now);

        let e_expired = BaselineEntry {
            fingerprint: "a".repeat(64),
            rule_id: "VAEGIS-SQLI-001".to_string(),
            file: "a.py".to_string(),
            reason: "old mute".to_string(),
            created_at: now.to_string(),
            expires_at: Some(expired),
            actor_mode: "tui".to_string(),
        };
        let e_active = BaselineEntry {
            fingerprint: "b".repeat(64),
            rule_id: "VAEGIS-IAC-DOCKER-001".to_string(),
            file: "Dockerfile".to_string(),
            reason: "accepted during migration".to_string(),
            created_at: now.to_string(),
            expires_at: future,
            actor_mode: "desktop".to_string(),
        };

        upsert_baseline_entry(&path, e_expired).unwrap();
        let store = upsert_baseline_entry(&path, e_active).unwrap();
        assert_eq!(store.entries.len(), 2);

        let loaded = load_baseline(&path).unwrap();
        let active = active_baseline_fingerprints(&loaded, now);
        assert!(!active.contains(&"a".repeat(64)));
        assert!(active.contains(&"b".repeat(64)));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
