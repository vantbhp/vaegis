//! Tamper-Evident Local Hash-Chained Audit Trail (`JSONL`).
//!
//! Security Invariants:
//! - Append-only JSONL ledger where each entry commits to `prev_hash` and its own canonical
//!   SHA-256 `entry_hash` (`seq == 1` starts from `GENESIS_PREV_HASH = "0".repeat(64)`).
//! - Rejects symlinks on target file and parent directory before reading or appending.
//! - Enforces `0o600` owner-only file permissions on Unix and `sync_all()` durability on append.
//! - Zero network calls (`NET TX: 0 B`).

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use thiserror::Error;

/// Current audit entry schema version.
pub const AUDIT_SCHEMA_VERSION: &str = "1.0";

/// 64-zero SHA-256 genesis anchor for entry `seq == 1`.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Allowed actor modes recorded in the local audit trail.
pub const VALID_ACTOR_MODES: &[&str] = &[
    "cli",
    "tui",
    "desktop",
    "proxy",
    "watch",
    "mcp",
    "mcp_proxy",
];

#[derive(Debug, Error)]
pub enum AuditLogError {
    #[error("symlink rejected for audit trail path '{path}'")]
    SymlinkRejected { path: String },

    #[error("invalid actor_mode '{mode}': expected one of cli, tui, desktop, proxy, watch, mcp, mcp_proxy")]
    InvalidActorMode { mode: String },

    #[error("audit trail '{path}' has corrupted tail at line {line}: {detail}")]
    CorruptedTail {
        path: String,
        line: usize,
        detail: String,
    },

    #[error("failed to serialize audit entry: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("audit trail I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Input event metadata passed by callers when appending to the audit ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventInput {
    pub actor_mode: String,
    pub action: String,
    pub target_sha256: String,
    pub verdict_summary: String,
    pub redaction_count: usize,
    pub net_tx_bytes: u64,
}

/// Single immutable record persisted as one JSON line in the local hash-chained audit trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub seq: u64,
    pub timestamp_utc: String,
    pub schema_version: String,
    pub actor_mode: String,
    pub action: String,
    pub target_sha256: String,
    pub verdict_summary: String,
    pub redaction_count: usize,
    pub net_tx_bytes: u64,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Result of verifying the complete hash chain of a local audit JSONL ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainVerification {
    pub valid: bool,
    pub total_entries: usize,
    pub broken_at_seq: Option<u64>,
    pub head_hash: String,
    pub error_detail: Option<String>,
}

/// Canonical subset of `AuditLogEntry` excluding `entry_hash`, serialized in fixed field order.
#[derive(Serialize)]
struct CanonicalAuditPayload<'a> {
    seq: u64,
    timestamp_utc: &'a str,
    schema_version: &'a str,
    actor_mode: &'a str,
    action: &'a str,
    target_sha256: &'a str,
    verdict_summary: &'a str,
    redaction_count: usize,
    net_tx_bytes: u64,
    prev_hash: &'a str,
}

/// Computes lowercase hex SHA-256 digest of an arbitrary byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Computes the deterministic SHA-256 `entry_hash` over all fields of `entry` except `entry_hash`.
pub fn compute_audit_entry_hash(entry: &AuditLogEntry) -> Result<String, AuditLogError> {
    let payload = CanonicalAuditPayload {
        seq: entry.seq,
        timestamp_utc: &entry.timestamp_utc,
        schema_version: &entry.schema_version,
        actor_mode: &entry.actor_mode,
        action: &entry.action,
        target_sha256: &entry.target_sha256,
        verdict_summary: &entry.verdict_summary,
        redaction_count: entry.redaction_count,
        net_tx_bytes: entry.net_tx_bytes,
        prev_hash: &entry.prev_hash,
    };
    let canonical = serde_json::to_vec(&payload)?;
    Ok(sha256_hex(&canonical))
}

fn audit_write_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn reject_symlinks(path: &Path) -> Result<(), AuditLogError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(meta) = fs::symlink_metadata(parent) {
                if meta.file_type().is_symlink() {
                    return Err(AuditLogError::SymlinkRejected {
                        path: parent.display().to_string(),
                    });
                }
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AuditLogError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
    }
    Ok(())
}

/// Appends a new hash-chained `AuditLogEntry` to `path` (creating parent dirs and file with
/// `0o600` permissions on Unix) and fsyncs to disk.
pub fn append_audit_entry(
    path: &Path,
    input: &AuditEventInput,
) -> Result<AuditLogEntry, AuditLogError> {
    if !VALID_ACTOR_MODES.contains(&input.actor_mode.as_str()) {
        return Err(AuditLogError::InvalidActorMode {
            mode: input.actor_mode.clone(),
        });
    }

    let _guard = audit_write_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    reject_symlinks(path)?;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }
    reject_symlinks(path)?;

    // Determine next seq and prev_hash from existing ledger tail (if file exists & is non-empty).
    let (next_seq, prev_hash) = if path.exists() {
        let existing = File::open(path)?;
        let reader = BufReader::new(existing);
        let mut last_line: Option<(usize, String)> = None;
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res?;
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                last_line = Some((idx + 1, trimmed.to_string()));
            }
        }
        if let Some((line_no, raw)) = last_line {
            let tail: AuditLogEntry =
                serde_json::from_str(&raw).map_err(|e| AuditLogError::CorruptedTail {
                    path: path.display().to_string(),
                    line: line_no,
                    detail: e.to_string(),
                })?;
            (tail.seq.saturating_add(1), tail.entry_hash)
        } else {
            (1u64, GENESIS_PREV_HASH.to_string())
        }
    } else {
        (1u64, GENESIS_PREV_HASH.to_string())
    };

    let mut entry = AuditLogEntry {
        seq: next_seq,
        timestamp_utc: Timestamp::now().to_string(),
        schema_version: AUDIT_SCHEMA_VERSION.to_string(),
        actor_mode: input.actor_mode.clone(),
        action: input.action.clone(),
        target_sha256: input.target_sha256.clone(),
        verdict_summary: input.verdict_summary.clone(),
        redaction_count: input.redaction_count,
        net_tx_bytes: input.net_tx_bytes,
        prev_hash,
        entry_hash: String::new(),
    };
    entry.entry_hash = compute_audit_entry_hash(&entry)?;

    let mut open_opts = OpenOptions::new();
    open_opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let mut file = open_opts.open(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }

    let line_json = serde_json::to_string(&entry)?;
    writeln!(file, "{line_json}")?;
    file.sync_all()?;

    Ok(entry)
}

/// Verifies sequential numbering, `prev_hash` linkage, and per-entry SHA-256 integrity across
/// the entire audit trail JSONL file at `path`.
pub fn verify_audit_chain(path: &Path) -> Result<AuditChainVerification, AuditLogError> {
    reject_symlinks(path)?;

    let file = File::open(path)?;
    let reader = BufReader::new(file);

    let mut expected_seq: u64 = 1;
    let mut expected_prev_hash = GENESIS_PREV_HASH.to_string();
    let mut total_entries: usize = 0;

    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        total_entries += 1;

        let entry: AuditLogEntry = match serde_json::from_str(trimmed) {
            Ok(e) => e,
            Err(err) => {
                return Ok(AuditChainVerification {
                    valid: false,
                    total_entries,
                    broken_at_seq: Some(expected_seq),
                    head_hash: expected_prev_hash,
                    error_detail: Some(format!(
                        "JSON parse error at expected seq {expected_seq}: {err}"
                    )),
                });
            }
        };

        if entry.seq != expected_seq {
            return Ok(AuditChainVerification {
                valid: false,
                total_entries,
                broken_at_seq: Some(expected_seq),
                head_hash: expected_prev_hash,
                error_detail: Some(format!(
                    "sequence gap/mismatch: expected seq {expected_seq}, found {}",
                    entry.seq
                )),
            });
        }

        if entry.prev_hash != expected_prev_hash {
            let detail = format!(
                "prev_hash mismatch at seq {}: expected {}, found {}",
                entry.seq, expected_prev_hash, entry.prev_hash
            );
            return Ok(AuditChainVerification {
                valid: false,
                total_entries,
                broken_at_seq: Some(entry.seq),
                head_hash: expected_prev_hash,
                error_detail: Some(detail),
            });
        }

        let recomputed = compute_audit_entry_hash(&entry)?;
        if entry.entry_hash != recomputed {
            return Ok(AuditChainVerification {
                valid: false,
                total_entries,
                broken_at_seq: Some(entry.seq),
                head_hash: expected_prev_hash,
                error_detail: Some(format!(
                    "entry_hash mismatch at seq {}: expected {}, stored {}",
                    entry.seq, recomputed, entry.entry_hash
                )),
            });
        }

        expected_prev_hash = entry.entry_hash;
        expected_seq += 1;
    }

    Ok(AuditChainVerification {
        valid: true,
        total_entries,
        broken_at_seq: None,
        head_hash: expected_prev_hash,
        error_detail: None,
    })
}

/// Reads recent audit log entries (newest first) with optional `actor_mode` filter,
/// rejecting symlinked ledger paths.
pub fn read_audit_entries(
    path: &Path,
    limit: usize,
    actor_filter: Option<&str>,
) -> Result<Vec<AuditLogEntry>, AuditLogError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(AuditLogError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    let raw = fs::read_to_string(path)?;
    let norm_filter = actor_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let mut entries: Vec<AuditLogEntry> = raw
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<AuditLogEntry>(line).ok())
        .filter(|entry| match &norm_filter {
            Some(actor) => entry.actor_mode.eq_ignore_ascii_case(actor),
            None => true,
        })
        .collect();
    entries.reverse();
    if limit > 0 && entries.len() > limit {
        entries.truncate(limit);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn hash_chain_verifies_valid_and_detects_single_byte_tampering_at_seq_2() {
        let dir = tempdir().unwrap();
        let ledger = dir.path().join("audit.jsonl");

        let e1 = append_audit_entry(
            &ledger,
            &AuditEventInput {
                actor_mode: "cli".to_string(),
                action: "scan".to_string(),
                target_sha256: sha256_hex(b"repo-alpha"),
                verdict_summary: "0 alerts across 12 files".to_string(),
                redaction_count: 0,
                net_tx_bytes: 0,
            },
        )
        .unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev_hash, GENESIS_PREV_HASH);

        let e2 = append_audit_entry(
            &ledger,
            &AuditEventInput {
                actor_mode: "proxy".to_string(),
                action: "triage".to_string(),
                target_sha256: sha256_hex(b"snippet-beta"),
                verdict_summary: "BLOCKED prompt injection".to_string(),
                redaction_count: 2,
                net_tx_bytes: 0,
            },
        )
        .unwrap();
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);

        let e3 = append_audit_entry(
            &ledger,
            &AuditEventInput {
                actor_mode: "desktop".to_string(),
                action: "inspect".to_string(),
                target_sha256: sha256_hex(b"localhost"),
                verdict_summary: "1 verified finding".to_string(),
                redaction_count: 1,
                net_tx_bytes: 0,
            },
        )
        .unwrap();
        assert_eq!(e3.seq, 3);
        assert_eq!(e3.prev_hash, e2.entry_hash);

        // Clean chain MUST verify valid
        let ok = verify_audit_chain(&ledger).unwrap();
        assert!(ok.valid, "expected valid chain: {ok:?}");
        assert_eq!(ok.total_entries, 3);
        assert_eq!(ok.broken_at_seq, None);
        assert_eq!(ok.head_hash, e3.entry_hash);

        // Enforce 0o600 permissions on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&ledger).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Mutate 1 byte inside entry #2 ("BLOCKED" -> "bLOCKED")
        let raw = fs::read_to_string(&ledger).unwrap();
        let mut lines: Vec<String> = raw.lines().map(ToString::to_string).collect();
        assert_eq!(lines.len(), 3);
        lines[1] = lines[1].replacen("BLOCKED", "bLOCKED", 1);
        fs::write(&ledger, format!("{}\n", lines.join("\n"))).unwrap();

        let tampered = verify_audit_chain(&ledger).unwrap();
        assert!(!tampered.valid, "tampered chain must fail verification");
        assert_eq!(tampered.broken_at_seq, Some(2));
        assert!(tampered
            .error_detail
            .as_deref()
            .unwrap_or("")
            .contains("entry_hash mismatch"));
    }

    #[test]
    fn rejects_invalid_actor_mode_and_symlinks() {
        let dir = tempdir().unwrap();
        let ledger = dir.path().join("audit.jsonl");

        let bad = append_audit_entry(
            &ledger,
            &AuditEventInput {
                actor_mode: "unknown_actor".to_string(),
                action: "scan".to_string(),
                target_sha256: sha256_hex(b"x"),
                verdict_summary: "none".to_string(),
                redaction_count: 0,
                net_tx_bytes: 0,
            },
        )
        .unwrap_err();
        assert!(matches!(bad, AuditLogError::InvalidActorMode { .. }));

        #[cfg(unix)]
        {
            let real_target = dir.path().join("real.jsonl");
            fs::write(&real_target, "").unwrap();
            let link_path = dir.path().join("link.jsonl");
            std::os::unix::fs::symlink(&real_target, &link_path).unwrap();

            let err = append_audit_entry(
                &link_path,
                &AuditEventInput {
                    actor_mode: "cli".to_string(),
                    action: "scan".to_string(),
                    target_sha256: sha256_hex(b"x"),
                    verdict_summary: "none".to_string(),
                    redaction_count: 0,
                    net_tx_bytes: 0,
                },
            )
            .unwrap_err();
            assert!(matches!(err, AuditLogError::SymlinkRejected { .. }));

            let verify_err = verify_audit_chain(&link_path).unwrap_err();
            assert!(matches!(verify_err, AuditLogError::SymlinkRejected { .. }));
        }
    }
}
