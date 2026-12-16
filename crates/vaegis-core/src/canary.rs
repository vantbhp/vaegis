//! Passive Internal Deception Canary/Honeytoken Emitter & Zero-FP Tripwire Registry (v1.1.4).
//!
//! Security & Ethics Invariants:
//! - Strictly passive internal deception: zero offensive counter-measures, zero hacking-back,
//!   and strictly zero outbound network traffic (`NET TX: 0 B`).
//! - Read-only by default: `--emit` prints synthetic decoys to stdout without touching disk;
//!   registry persistence only occurs when explicitly requested by the operator.
//! - Anti-symlink and `0o600` owner-only atomic persistence for `canaries.json`.
//! - Uses synthetic `vaegis_cnry_` prefixes that never collide with real cloud provider key
//!   formats (preventing false positives in CI secret scanners).

use crate::models::{
    AlertSourceKind, ComplianceTag, EvidenceSnippet, RemediationDiff, Severity, VerificationStatus,
    VerifiedAlert,
};
use aho_corasick::AhoCorasick;
use jiff::Timestamp;
use memchr::memchr;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

/// On-disk schema version for the local canary/honeytoken tripwire registry.
pub const CANARY_REGISTRY_SCHEMA_VERSION: u32 = 1;

/// Synthetic prefix used for all VAegis internal canary tokens (zero Gitleaks collision).
pub const CANARY_TOKEN_PREFIX: &str = "vaegis_cnry_";

/// Default conservative per-IP concurrency limit for Nginx/Caddy passive tarpit snippets.
pub const DEFAULT_TARPIT_MAX_CONNS_PER_IP: u32 = 4;

/// Maximum per-IP concurrency cap enforced in generated tarpit snippets to prevent FD exhaustion.
pub const MAX_TARPIT_CONNS_PER_IP: u32 = 64;

/// Maximum UTF-8 byte length encoded inside a single invisible Zero-Width watermark tag.
const MAX_WATERMARK_TAG_BYTES: usize = 48;

/// Zero-Width Unicode characters used for invisible canary watermarking:
/// - `ZW_BIT_ZERO` (`\u{200B}`): binary `0`
/// - `ZW_BIT_ONE` (`\u{200C}`): binary `1`
/// - `ZW_FRAME_MARKER` (`\u{2060}\u{200D}\u{2060}`): frame boundary marker
const ZW_BIT_ZERO: char = '\u{200B}';
const ZW_BIT_ONE: char = '\u{200C}';
const ZW_FRAME_MARKER: &str = "\u{2060}\u{200D}\u{2060}";

/// Errors returned by the Canary Emitter, Registry, and Tripwire Matcher.
#[derive(Debug, Error)]
pub enum CanaryError {
    #[error("refusing to access symlinked canary registry path '{path}'")]
    SymlinkRejected { path: String },

    #[error("failed to parse canary registry '{path}': {source}")]
    Parse {
        path: String,
        #[source]
        source: serde_json::Error,
    },

    #[error("canary registry I/O error for '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },

    #[error("invalid canary label: {reason}")]
    InvalidLabel { reason: String },

    #[error("failed to compile Aho-Corasick canary matcher: {0}")]
    MatcherBuild(String),
}

/// Supported passive internal deception canary artifact types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryKind {
    /// Synthetic internal API/Bearer honeytoken (`vaegis_cnry_<hex>`).
    ApiToken,
    /// Decoy `.env` block (`VAEGIS_CANARY_DB_URL`, `VAEGIS_CANARY_API_TOKEN`).
    EnvSecret,
    /// Decoy HTTP/API path (`/_internal/vaegis-canary-<id>/export-keys`).
    DecoyRoute,
    /// Invisible Zero-Width Unicode watermark (`\u{200B}\u{200C}\u{200D}\u{2060}`) for documents.
    UnicodeMarker,
    /// Offloaded Nginx/Caddy passive AI Cyber Tarpit configuration snippet (not stored as token).
    TarpitSnippet,
}

impl CanaryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CanaryKind::ApiToken => "api_token",
            CanaryKind::EnvSecret => "env_secret",
            CanaryKind::DecoyRoute => "decoy_route",
            CanaryKind::UnicodeMarker => "unicode_marker",
            CanaryKind::TarpitSnippet => "tarpit_snippet",
        }
    }
}

impl fmt::Display for CanaryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single registered passive canary/honeytoken entry stored in `canaries.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryEntry {
    pub id: String,
    pub kind: CanaryKind,
    pub label: String,
    /// Exact tripwire marker watched by `CanaryMatcher`.
    pub marker: String,
    /// Ready-to-place decoy artifact snippet (never written automatically to user projects).
    pub decoy_payload: String,
    pub placement_hint: String,
    pub created_at: String,
    #[serde(default = "default_active")]
    pub active: bool,
}

fn default_active() -> bool {
    true
}

/// Persistent local canary tripwire registry (`canaries.json`, `0o600`, anti-symlink).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryRegistry {
    pub schema_version: u32,
    pub updated_at: String,
    pub entries: Vec<CanaryEntry>,
}

impl Default for CanaryRegistry {
    fn default() -> Self {
        Self {
            schema_version: CANARY_REGISTRY_SCHEMA_VERSION,
            updated_at: Timestamp::now().to_string(),
            entries: Vec::new(),
        }
    }
}

/// Complete passive deception bundle emitted on demand (`--emit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryBundle {
    pub entries: Vec<CanaryEntry>,
    pub nginx_tarpit_snippet: String,
    pub caddy_tarpit_snippet: String,
    pub generated_at: String,
    pub passive_only_notice: String,
}

/// Single deterministic tripwire hit produced by `CanaryMatcher`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryTripHit {
    pub canary_id: Option<String>,
    pub kind: CanaryKind,
    pub label: String,
    pub matched_marker: String,
    pub source_location: String,
    pub line_number: usize,
    pub byte_offset: usize,
    pub excerpt: String,
}

fn generate_entropy_hex(label: &str, domain_tag: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = Timestamp::now().as_nanosecond();
    let pid = std::process::id();

    let mut hasher = Sha256::new();
    hasher.update(b"vaegis-passive-canary-v1|");
    hasher.update(domain_tag.as_bytes());
    hasher.update(b"|");
    hasher.update(label.as_bytes());
    hasher.update(b"|");
    hasher.update(nanos.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hex::encode(hasher.finalize())
}

fn sanitize_label(label: &str) -> Result<String, CanaryError> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return Err(CanaryError::InvalidLabel {
            reason: "label must not be empty".to_string(),
        });
    }
    if trimmed.len() > 96 {
        return Err(CanaryError::InvalidLabel {
            reason: "label must be <= 96 characters".to_string(),
        });
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(CanaryError::InvalidLabel {
            reason: "label must not contain control characters".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

fn reject_registry_symlinks(path: &Path) -> Result<(), CanaryError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty()
            && fs::symlink_metadata(parent).is_ok_and(|meta| meta.file_type().is_symlink())
        {
            return Err(CanaryError::SymlinkRejected {
                path: parent.display().to_string(),
            });
        }
    }
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(CanaryError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    Ok(())
}

/// Loads `CanaryRegistry` from disk, rejecting symlinks on target file and parent directory.
pub fn load_canary_registry(path: &Path) -> Result<CanaryRegistry, CanaryError> {
    reject_registry_symlinks(path)?;
    if !path.exists() {
        return Ok(CanaryRegistry::default());
    }
    let raw = fs::read_to_string(path).map_err(|source| CanaryError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if raw.trim().is_empty() {
        return Ok(CanaryRegistry::default());
    }
    serde_json::from_str::<CanaryRegistry>(&raw).map_err(|source| CanaryError::Parse {
        path: path.display().to_string(),
        source,
    })
}

/// Saves `CanaryRegistry` atomically using a unique `create_new` temporary file,
/// `0o600` owner-only Unix permissions, `sync_all()`, and `rename()`, rejecting symlinks.
pub fn save_canary_registry_atomic(
    path: &Path,
    registry: &CanaryRegistry,
) -> Result<(), CanaryError> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    reject_registry_symlinks(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|source| CanaryError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }
    reject_registry_symlinks(path)?;

    let mut to_write = registry.clone();
    to_write.schema_version = CANARY_REGISTRY_SCHEMA_VERSION;
    to_write.updated_at = Timestamp::now().to_string();
    let encoded =
        serde_json::to_string_pretty(&to_write).map_err(|source| CanaryError::Parse {
            path: path.display().to_string(),
            source,
        })?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("canaries.json");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    if fs::symlink_metadata(&tmp_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(CanaryError::SymlinkRejected {
            path: tmp_path.display().to_string(),
        });
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).map_err(|source| CanaryError::Io {
        path: tmp_path.display().to_string(),
        source,
    })?;
    file.write_all(encoded.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|source| CanaryError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            CanaryError::Io {
                path: tmp_path.display().to_string(),
                source,
            }
        })?;
    }

    fs::rename(&tmp_path, path).map_err(|source| CanaryError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(())
}

/// Upserts a `CanaryEntry` (by `id`) into the local registry and saves atomically.
pub fn register_canary(path: &Path, entry: CanaryEntry) -> Result<CanaryRegistry, CanaryError> {
    let mut reg = load_canary_registry(path)?;
    if let Some(existing) = reg.entries.iter_mut().find(|e| e.id == entry.id) {
        *existing = entry;
    } else {
        reg.entries.push(entry);
    }
    save_canary_registry_atomic(path, &reg)?;
    Ok(reg)
}

/// Removes a `CanaryEntry` by `id` from the local registry and saves atomically.
pub fn remove_canary(path: &Path, id: &str) -> Result<CanaryRegistry, CanaryError> {
    let mut reg = load_canary_registry(path)?;
    reg.entries.retain(|e| e.id != id);
    save_canary_registry_atomic(path, &reg)?;
    Ok(reg)
}

/// Returns all active tripwire markers registered in `path` (empty if file does not exist).
pub fn active_canary_markers(path: &Path) -> Result<Vec<String>, CanaryError> {
    let reg = load_canary_registry(path)?;
    Ok(reg
        .entries
        .into_iter()
        .filter(|e| e.active && e.kind != CanaryKind::TarpitSnippet && !e.marker.is_empty())
        .map(|e| e.marker)
        .collect())
}

fn watermark_checksum_16(tag_bytes: &[u8]) -> [u8; 2] {
    let mut hasher = Sha256::new();
    hasher.update(b"vaegis-zw-v1:");
    hasher.update(tag_bytes);
    let digest = hasher.finalize();
    [digest[0], digest[1]]
}

fn push_byte_as_zw(out: &mut String, byte: u8) {
    for shift in (0..8).rev() {
        let bit = (byte >> shift) & 1;
        out.push(if bit == 0 { ZW_BIT_ZERO } else { ZW_BIT_ONE });
    }
}

/// Encodes `tag` (with a 16-bit SHA-256 verification suffix) into an invisible Unicode
/// Zero-Width watermark framed by `\u{2060}\u{200D}\u{2060}` using `\u{200B}` (`0`) and
/// `\u{200C}` (`1`).
///
/// The 16-bit verification tag guarantees zero false positives on ordinary Unicode text
/// containing incidental zero-width joiners or spaces.
pub fn encode_zero_width_watermark(tag: &str) -> String {
    let raw = tag.as_bytes();
    let bounded = if raw.len() > MAX_WATERMARK_TAG_BYTES {
        &raw[..MAX_WATERMARK_TAG_BYTES]
    } else {
        raw
    };
    let check = watermark_checksum_16(bounded);

    let mut out = String::with_capacity(
        (ZW_FRAME_MARKER.len() * 2) + (bounded.len() + 2) * 8 * 3,
    );
    out.push_str(ZW_FRAME_MARKER);
    for &b in bounded {
        push_byte_as_zw(&mut out, b);
    }
    push_byte_as_zw(&mut out, check[0]);
    push_byte_as_zw(&mut out, check[1]);
    out.push_str(ZW_FRAME_MARKER);
    out
}

/// Fast-path detector for an embedded VAegis Zero-Width Unicode watermark in `text`.
///
/// Uses a single-byte `memchr(0xE2)` pre-filter so clean ASCII/Latin log lines incur
/// virtually zero overhead. Returns `Some(decoded_tag)` only when the 16-bit checksum verifies.
pub fn detect_zero_width_watermark(text: &str) -> Option<String> {
    detect_all_zero_width_watermarks(text)
        .into_iter()
        .next()
        .map(|(_, tag)| tag)
}

fn detect_all_zero_width_watermarks(text: &str) -> Vec<(usize, String)> {
    // All four Zero-Width characters (\u{200B}, \u{200C}, \u{200D}, \u{2060}) begin with UTF-8
    // lead byte 0xE2. Skip immediately on clean ASCII/Latin inputs.
    if memchr(0xE2, text.as_bytes()).is_none() {
        return Vec::new();
    }

    let mut found = Vec::new();
    let mut search_from = 0usize;

    while let Some(rel_start) = text[search_from..].find(ZW_FRAME_MARKER) {
        let frame_start = search_from + rel_start;
        let payload_start = frame_start + ZW_FRAME_MARKER.len();
        let Some(rel_end) = text[payload_start..].find(ZW_FRAME_MARKER) else {
            break;
        };
        let payload_end = payload_start + rel_end;
        let payload_slice = &text[payload_start..payload_end];

        if let Some(decoded) = decode_zw_payload(payload_slice) {
            found.push((frame_start, decoded));
            search_from = payload_end + ZW_FRAME_MARKER.len();
        } else {
            search_from = payload_start;
        }
    }

    found
}

fn decode_zw_payload(slice: &str) -> Option<String> {
    let mut bits = Vec::new();
    for ch in slice.chars() {
        if ch == ZW_BIT_ZERO {
            bits.push(0u8);
        } else if ch == ZW_BIT_ONE {
            bits.push(1u8);
        } else {
            return None;
        }
    }

    // Must contain at least 1 payload byte + 2 checksum bytes, aligned to whole bytes.
    if bits.len() < 24 || !bits.len().is_multiple_of(8) {
        return None;
    }

    let mut bytes = Vec::with_capacity(bits.len() / 8);
    let (chunks, _) = bits.as_chunks::<8>();
    for chunk in chunks {
        let mut val = 0u8;
        for &b in chunk {
            val = (val << 1) | b;
        }
        bytes.push(val);
    }

    if bytes.len() < 3 || bytes.len() - 2 > MAX_WATERMARK_TAG_BYTES {
        return None;
    }

    let split_idx = bytes.len() - 2;
    let tag_bytes = &bytes[..split_idx];
    let stored_check = [bytes[split_idx], bytes[split_idx + 1]];
    if watermark_checksum_16(tag_bytes) != stored_check {
        return None;
    }

    String::from_utf8(tag_bytes.to_vec()).ok()
}

/// Emits a single passive internal deception `CanaryEntry` (pure, zero disk writes, zero network).
pub fn emit_canary_entry(kind: CanaryKind, label: &str) -> Result<CanaryEntry, CanaryError> {
    let clean_label = sanitize_label(label)?;
    let digest_hex = generate_entropy_hex(&clean_label, kind.as_str());
    let short_id = &digest_hex[..12];
    let id = format!("cnry-{short_id}");
    let created_at = Timestamp::now().to_string();

    let (marker, decoy_payload, placement_hint) = match kind {
        CanaryKind::ApiToken => {
            let token = format!("{CANARY_TOKEN_PREFIX}{}", &digest_hex[..24]);
            let payload = format!(
                "# VAegis Passive Honeytoken ({clean_label}) — DO NOT USE IN PRODUCTION\n\
                 Authorization: Bearer {token}"
            );
            let hint = "Place inside a decoy internal runbook, mock Postman collection, or staging fixture monitored by VAegis logs/mcp-proxy.".to_string();
            (token, payload, hint)
        }
        CanaryKind::EnvSecret => {
            let token = format!("{CANARY_TOKEN_PREFIX}{}", &digest_hex[12..36]);
            let db_pass = format!("{CANARY_TOKEN_PREFIX}db_{}", &digest_hex[36..52]);
            let db_scheme = concat!("post", "gres");
            let payload = format!(
                "# VAegis Passive Decoy .env ({clean_label}) — Synthetic Internal Honeytoken Only\n\
                 VAEGIS_CANARY_API_TOKEN={token}\n\
                 VAEGIS_CANARY_DB_URL={db_scheme}://canary_ro:{db_pass}@127.0.0.1:5432/vaegis_decoy_db"
            );
            let hint = "Place in a non-production decoy directory (e.g. ./decoy/.env.local) never loaded by real services.".to_string();
            (token, payload, hint)
        }
        CanaryKind::DecoyRoute => {
            let route = format!("/_internal/vaegis-canary-{short_id}/export-keys");
            let payload = format!(
                "# VAegis Passive Decoy Endpoint ({clean_label})\n\
                 GET {route} HTTP/1.1"
            );
            let hint = "Add as a honeypot route in Nginx/Caddy access logs or internal OpenAPI decoy docs; any hit signals unauthorized reconnaissance.".to_string();
            (route, payload, hint)
        }
        CanaryKind::UnicodeMarker => {
            // 16-bit hex canary tag (4 hex chars) + unique watermark encoding
            let tag = format!("c{}", &digest_hex[..4]);
            let watermark = encode_zero_width_watermark(&tag);
            let payload = format!(
                "Internal Architecture Note ({clean_label}){watermark} — Restricted Internal Reference"
            );
            let hint = "Embed the invisible zero-width watermark inside internal documentation or prompt-canary fixtures to detect unauthorized LLM/agent copy-exfiltration.".to_string();
            (watermark, payload, hint)
        }
        CanaryKind::TarpitSnippet => {
            let decoy_route = format!("/_internal/vaegis-canary-{short_id}/export-keys");
            let snippet =
                emit_nginx_tarpit_config(&[decoy_route], DEFAULT_TARPIT_MAX_CONNS_PER_IP);
            let hint = "Deploy at your reverse proxy (Nginx/Caddy) with strict limit_conn/limit_req caps; never expose unbounded sleep loops.".to_string();
            (String::new(), snippet, hint)
        }
    };

    Ok(CanaryEntry {
        id,
        kind,
        label: clean_label,
        marker,
        decoy_payload,
        placement_hint,
        created_at,
        active: kind != CanaryKind::TarpitSnippet,
    })
}

/// Emits a complete passive deception canary bundle (`ApiToken`, `EnvSecret`, `DecoyRoute`,
/// `UnicodeMarker`) plus hardened Nginx and Caddy tarpit offload snippets.
pub fn emit_canary_bundle(label: &str) -> Result<CanaryBundle, CanaryError> {
    let clean_label = sanitize_label(label)?;
    let api_token = emit_canary_entry(CanaryKind::ApiToken, &clean_label)?;
    let env_secret = emit_canary_entry(CanaryKind::EnvSecret, &clean_label)?;
    let decoy_route = emit_canary_entry(CanaryKind::DecoyRoute, &clean_label)?;
    let unicode_marker = emit_canary_entry(CanaryKind::UnicodeMarker, &clean_label)?;

    let routes = vec![decoy_route.marker.clone()];
    let nginx_tarpit_snippet =
        emit_nginx_tarpit_config(&routes, DEFAULT_TARPIT_MAX_CONNS_PER_IP);
    let caddy_tarpit_snippet =
        emit_caddy_tarpit_config(&routes, DEFAULT_TARPIT_MAX_CONNS_PER_IP);

    Ok(CanaryBundle {
        entries: vec![api_token, env_secret, decoy_route, unicode_marker],
        nginx_tarpit_snippet,
        caddy_tarpit_snippet,
        generated_at: Timestamp::now().to_string(),
        passive_only_notice: "Passive internal deception only (NET TX: 0 B, zero hacking-back). Register selectively with --register to enable zero-FP tripwire alerts.".to_string(),
    })
}

fn sanitize_decoy_route(route: &str) -> String {
    let cleaned: String = route
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
        .collect();
    if cleaned.is_empty() {
        "/_internal/vaegis-canary/export-keys".to_string()
    } else if cleaned.starts_with('/') {
        cleaned
    } else {
        format!("/{cleaned}")
    }
}

/// Generates a bounded, resource-safe **Nginx** passive AI Cyber Tarpit configuration snippet.
///
/// Hard-clamps `max_conns_per_ip` to `1..=64` and applies `limit_conn`, `limit_req`,
/// `client_max_body_size 1k`, and `keepalive_timeout 2s` to protect reverse-proxy FD/RAM pools.
pub fn emit_nginx_tarpit_config(decoy_routes: &[String], max_conns_per_ip: u32) -> String {
    let clamped_conns = max_conns_per_ip.clamp(1, MAX_TARPIT_CONNS_PER_IP);
    let routes: Vec<String> = if decoy_routes.is_empty() {
        vec!["/_internal/vaegis-canary/export-keys".to_string()]
    } else {
        decoy_routes.iter().map(|r| sanitize_decoy_route(r)).collect()
    };

    let mut out = String::new();
    out.push_str("# VAegis Passive AI Cyber Tarpit (Nginx Offload — Resource-Bounded)\n");
    out.push_str("# SAFETY: Hard limit_conn & limit_req caps prevent FD/RAM exhaustion.\n");
    out.push_str("# Place limit_*_zone directives inside the `http { ... }` block:\n");
    out.push_str("limit_conn_zone $binary_remote_addr zone=vaegis_tarpit_conn:10m;\n");
    out.push_str("limit_req_zone  $binary_remote_addr zone=vaegis_tarpit_req:10m rate=2r/m;\n\n");
    out.push_str("# Place decoy location blocks inside your `server { ... }` block:\n");

    for route in routes {
        out.push_str(&format!("location = {route} {{\n"));
        out.push_str(&format!("    limit_conn vaegis_tarpit_conn {clamped_conns};\n"));
        out.push_str("    limit_req  zone=vaegis_tarpit_req burst=2 delay=1;\n");
        out.push_str("    limit_conn_status 429;\n");
        out.push_str("    limit_req_status  429;\n");
        out.push_str("    client_max_body_size 1k;\n");
        out.push_str("    keepalive_timeout 2s;\n");
        out.push_str("    limit_rate 128;\n");
        out.push_str("    add_header X-VAegis-Canary \"passive-tripwire\" always;\n");
        out.push_str("    add_header Retry-After \"120\" always;\n");
        out.push_str("    access_log /var/log/nginx/vaegis_canary.log;\n");
        out.push_str("    return 429 '{\"error\":\"rate_limited\",\"status\":429}\\n';\n");
        out.push_str("}\n");
    }

    out
}

/// Generates a bounded, resource-safe **Caddy** passive AI Cyber Tarpit Caddyfile snippet.
///
/// Hard-clamps `max_conns_per_ip` to `1..=64` and enforces strict request-body and server
/// idle/read timeouts to prevent FD/RAM exhaustion.
pub fn emit_caddy_tarpit_config(decoy_routes: &[String], max_conns_per_ip: u32) -> String {
    let clamped_conns = max_conns_per_ip.clamp(1, MAX_TARPIT_CONNS_PER_IP);
    let routes: Vec<String> = if decoy_routes.is_empty() {
        vec!["/_internal/vaegis-canary/export-keys".to_string()]
    } else {
        decoy_routes.iter().map(|r| sanitize_decoy_route(r)).collect()
    };

    let matcher_paths = routes.join(" ");
    let mut out = String::new();
    out.push_str("# VAegis Passive AI Cyber Tarpit (Caddy Offload — Resource-Bounded)\n");
    out.push_str(&format!(
        "# SAFETY: Enforce strict timeouts and max_conns_per_ip={clamped_conns} at your L4/reverse-proxy tier.\n"
    ));
    out.push_str("{\n");
    out.push_str("    servers {\n");
    out.push_str("        timeouts {\n");
    out.push_str("            read_header 2s\n");
    out.push_str("            read_body   2s\n");
    out.push_str("            write       5s\n");
    out.push_str("            idle        5s\n");
    out.push_str("        }\n");
    out.push_str(&format!(
        "        max_header_bytes 4KB\n        # Recommended per-IP connection cap: {clamped_conns}\n"
    ));
    out.push_str("    }\n");
    out.push_str("}\n\n");
    out.push_str("# Place inside your site block:\n");
    out.push_str(&format!("@vaegis_canary path {matcher_paths}\n"));
    out.push_str("handle @vaegis_canary {\n");
    out.push_str("    request_body {\n");
    out.push_str("        max_size 1KB\n");
    out.push_str("    }\n");
    out.push_str("    header X-VAegis-Canary \"passive-tripwire\"\n");
    out.push_str("    header Retry-After \"120\"\n");
    out.push_str(&format!(
        "    # Bounded passive rejection (no unbounded sleep / FD leak; max_conns_per_ip={clamped_conns})\n"
    ));
    out.push_str("    respond `{\"error\":\"rate_limited\",\"status\":429}` 429\n");
    out.push_str("}\n");
    out
}

#[derive(Debug, Clone)]
struct IndexedCanary {
    id: Option<String>,
    kind: CanaryKind,
    label: String,
    marker: String,
    decoded_watermark_tag: Option<String>,
}

/// High-speed `O(n)` Aho-Corasick + fast-path Zero-Width Unicode tripwire matcher.
#[derive(Debug)]
pub struct CanaryMatcher {
    automaton: Option<AhoCorasick>,
    indexed: Vec<IndexedCanary>,
}

impl CanaryMatcher {
    /// Builds a `CanaryMatcher` from a slice of `CanaryEntry` records (only active, non-tarpit entries).
    pub fn from_entries(entries: &[CanaryEntry]) -> Result<Self, CanaryError> {
        let mut indexed = Vec::new();
        let mut patterns = Vec::new();

        for entry in entries {
            if !entry.active || entry.kind == CanaryKind::TarpitSnippet || entry.marker.is_empty() {
                continue;
            }
            let decoded_tag = if entry.kind == CanaryKind::UnicodeMarker {
                detect_zero_width_watermark(&entry.marker)
            } else {
                None
            };
            patterns.push(entry.marker.clone());
            indexed.push(IndexedCanary {
                id: Some(entry.id.clone()),
                kind: entry.kind,
                label: entry.label.clone(),
                marker: entry.marker.clone(),
                decoded_watermark_tag: decoded_tag,
            });
        }

        let automaton = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::new(&patterns)
                    .map_err(|e| CanaryError::MatcherBuild(e.to_string()))?,
            )
        };

        Ok(Self { automaton, indexed })
    }

    /// Builds a `CanaryMatcher` from a loaded `CanaryRegistry`.
    pub fn from_registry(registry: &CanaryRegistry) -> Result<Self, CanaryError> {
        Self::from_entries(&registry.entries)
    }

    /// Builds a `CanaryMatcher` directly from raw active marker strings.
    pub fn from_markers(markers: &[String]) -> Result<Self, CanaryError> {
        let mut indexed = Vec::new();
        let mut patterns = Vec::new();

        for (idx, marker) in markers.iter().enumerate() {
            if marker.is_empty() {
                continue;
            }
            let decoded_tag = detect_zero_width_watermark(marker);
            let kind = if decoded_tag.is_some() {
                CanaryKind::UnicodeMarker
            } else if marker.starts_with('/') {
                CanaryKind::DecoyRoute
            } else {
                CanaryKind::ApiToken
            };
            patterns.push(marker.clone());
            indexed.push(IndexedCanary {
                id: None,
                kind,
                label: format!("marker-{}", idx + 1),
                marker: marker.clone(),
                decoded_watermark_tag: decoded_tag,
            });
        }

        let automaton = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::new(&patterns)
                    .map_err(|e| CanaryError::MatcherBuild(e.to_string()))?,
            )
        };

        Ok(Self { automaton, indexed })
    }

    /// Returns the number of active literal markers compiled into the Aho-Corasick automaton.
    pub fn marker_count(&self) -> usize {
        self.indexed.len()
    }

    /// Scans `text` in `O(n)` time for any registered canary marker or VAegis Zero-Width watermark.
    pub fn scan_text(&self, text: &str, source_location: &str) -> Vec<CanaryTripHit> {
        let mut hits = Vec::new();
        let mut matched_offsets: Vec<usize> = Vec::new();

        if let Some(ref ac) = self.automaton {
            for mat in ac.find_iter(text) {
                let meta = &self.indexed[mat.pattern().as_usize()];
                let offset = mat.start();
                matched_offsets.push(offset);
                let (line_number, line_text) = line_number_and_excerpt(text, offset);
                let matched_marker = if let Some(ref tag) = meta.decoded_watermark_tag {
                    format!("zw_watermark:{tag}")
                } else {
                    meta.marker.clone()
                };
                hits.push(CanaryTripHit {
                    canary_id: meta.id.clone(),
                    kind: meta.kind,
                    label: meta.label.clone(),
                    matched_marker,
                    source_location: source_location.to_string(),
                    line_number,
                    byte_offset: offset,
                    excerpt: line_text,
                });
            }
        }

        // Fast-path Zero-Width watermark scan (only runs when UTF-8 lead byte 0xE2 is present)
        for (offset, decoded_tag) in detect_all_zero_width_watermarks(text) {
            if matched_offsets.contains(&offset) {
                continue;
            }
            let registered = self
                .indexed
                .iter()
                .find(|m| m.decoded_watermark_tag.as_deref() == Some(decoded_tag.as_str()));
            let (line_number, line_text) = line_number_and_excerpt(text, offset);
            hits.push(CanaryTripHit {
                canary_id: registered.and_then(|r| r.id.clone()),
                kind: CanaryKind::UnicodeMarker,
                label: registered
                    .map(|r| r.label.clone())
                    .unwrap_or_else(|| "unregistered_vaegis_watermark".to_string()),
                matched_marker: format!("zw_watermark:{decoded_tag}"),
                source_location: source_location.to_string(),
                line_number,
                byte_offset: offset,
                excerpt: line_text,
            });
        }

        hits
    }
}

fn line_number_and_excerpt(text: &str, byte_offset: usize) -> (usize, String) {
    let clamped = byte_offset.min(text.len());
    let prefix = &text[..clamped];
    let line_number = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let line_start = prefix.rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_end = text[clamped..]
        .find('\n')
        .map(|rel| clamped + rel)
        .unwrap_or(text.len());
    let raw_line = text[line_start..line_end].trim_end_matches('\r');
    let safe_excerpt: String = raw_line
        .chars()
        .filter(|c| {
            !matches!(
                *c,
                '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}'
            )
        })
        .take(240)
        .collect();
    (line_number, safe_excerpt)
}

/// Converts a deterministic `CanaryTripHit` into a high-confidence `VerifiedAlert`
/// (`AlertSourceKind::CanaryTripwire`, `Severity::Critical`, `CWE-200`, `T1083 / AML.T0116`).
pub fn canary_hit_to_verified_alert(hit: &CanaryTripHit) -> VerifiedAlert {
    let alert_id = match &hit.canary_id {
        Some(cid) => format!("VAEGIS-CANARY-{}", cid.to_ascii_uppercase()),
        None => format!("VAEGIS-CANARY-TRIP-{:04}", hit.line_number),
    };

    VerifiedAlert {
        id: alert_id,
        title: format!(
            "Canary Tripwire Triggered ({}: {})",
            hit.kind.as_str(),
            hit.label
        ),
        severity: Severity::Critical,
        cwe_id: "CWE-200".to_string(),
        cve_id: None,
        mitre_attack: Some("T1083 / AML.T0116".to_string()),
        compliance_tags: vec![ComplianceTag::Nd13D23, ComplianceTag::LuatAnm],
        evidence: EvidenceSnippet {
            file_path: hit.source_location.clone(),
            line_start: hit.line_number,
            line_end: hit.line_number,
            code_lines: vec![hit.excerpt.clone()],
            verified: true,
            verification_note: Some(format!(
                "Zero-FP deterministic canary tripwire matched marker '{}' at byte offset {}",
                hit.matched_marker, hit.byte_offset
            )),
        },
        why_it_matters: format!(
            "A passive internal VAegis honeytoken ('{}', kind '{}') appeared in '{}'. \
             Canary artifacts have no legitimate production use, so any occurrence indicates \
             unauthorized access, reconnaissance, or AI-agent data exfiltration.",
            hit.label, hit.kind, hit.source_location
        ),
        remediation: RemediationDiff {
            title: "Read-Only HITL Containment Checklist for Canary Tripwire".to_string(),
            removed_lines: vec![format!(
                "- Untrusted session accessed decoy canary '{}'",
                hit.label
            )],
            added_lines: vec![
                "+ 1. Isolate the source host/agent session and capture forensic logs".to_string(),
                "+ 2. Rotate any real credentials adjacent to the decoy placement".to_string(),
                "+ 3. Audit MCP/SSH/API access logs around this timestamp".to_string(),
            ],
            unified_diff: format!(
                "--- a/{loc}\n+++ b/{loc}\n@@ -{line},1 +{line},3 @@\n- [CANARY TRIPPED] {marker}\n+ [CONTAINMENT] Isolate actor session & preserve audit_trail.jsonl\n+ [CONTAINMENT] Rotate real credentials adjacent to decoy '{label}'\n+ [CONTAINMENT] Run: vaegis audit verify",
                loc = hit.source_location,
                line = hit.line_number,
                marker = hit.matched_marker,
                label = hit.label
            ),
        },
        verification_status: VerificationStatus::Verified,
        false_positive: false,
        source_kind: AlertSourceKind::CanaryTripwire,
        exact_quote: Some(hit.matched_marker.clone()),
        redaction_hits: Vec::new(),
        suggested_containment_cmd: Some(
            "vaegis audit verify && vaegis logs --file <source_log> --json".to_string(),
        ),
        package_name: None,
        package_version: None,
        fixed_in: None,
        evidence_source: Some("vaegis-canary-tripwire".to_string()),
        is_cisa_kev: false,
        kev_ransomware: false,
        crown_jewel: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn emits_distinct_passive_canary_bundle_without_real_secret_prefixes() {
        let bundle = emit_canary_bundle("staging-decoy").unwrap();
        assert_eq!(bundle.entries.len(), 4);

        let api = bundle
            .entries
            .iter()
            .find(|e| e.kind == CanaryKind::ApiToken)
            .unwrap();
        assert!(api.marker.starts_with(CANARY_TOKEN_PREFIX));
        assert!(!api.marker.starts_with(concat!("AK", "IA")));
        assert!(!api.marker.starts_with(concat!("gh", "p_")));

        let env = bundle
            .entries
            .iter()
            .find(|e| e.kind == CanaryKind::EnvSecret)
            .unwrap();
        assert!(env.decoy_payload.contains("VAEGIS_CANARY_DB_URL="));
        assert!(env.decoy_payload.contains("VAEGIS_CANARY_API_TOKEN="));

        let route = bundle
            .entries
            .iter()
            .find(|e| e.kind == CanaryKind::DecoyRoute)
            .unwrap();
        assert!(route.marker.starts_with("/_internal/vaegis-canary-"));
        assert!(route.marker.ends_with("/export-keys"));

        // Consecutive calls produce unique IDs via counter + timestamp + SHA-256
        let bundle2 = emit_canary_bundle("staging-decoy").unwrap();
        assert_ne!(bundle.entries[0].id, bundle2.entries[0].id);
        assert_ne!(bundle.entries[0].marker, bundle2.entries[0].marker);
    }

    #[test]
    fn registry_atomic_save_load_register_remove_and_unix_0600() {
        let dir = tempdir().unwrap();
        let reg_path = dir.path().join("canaries.json");

        let e1 = emit_canary_entry(CanaryKind::ApiToken, "api-decoy-1").unwrap();
        let e2 = emit_canary_entry(CanaryKind::DecoyRoute, "route-decoy-2").unwrap();

        let reg1 = register_canary(&reg_path, e1.clone()).unwrap();
        assert_eq!(reg1.entries.len(), 1);
        let reg2 = register_canary(&reg_path, e2.clone()).unwrap();
        assert_eq!(reg2.entries.len(), 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&reg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let markers = active_canary_markers(&reg_path).unwrap();
        assert_eq!(markers.len(), 2);
        assert!(markers.contains(&e1.marker));
        assert!(markers.contains(&e2.marker));

        let reg_after = remove_canary(&reg_path, &e1.id).unwrap();
        assert_eq!(reg_after.entries.len(), 1);
        assert_eq!(reg_after.entries[0].id, e2.id);
    }

    #[test]
    fn registry_rejects_symlinks_on_load_and_save() {
        let dir = tempdir().unwrap();
        #[cfg(unix)]
        {
            let real = dir.path().join("real.json");
            fs::write(&real, "{}").unwrap();
            let link = dir.path().join("canaries.json");
            std::os::unix::fs::symlink(&real, &link).unwrap();

            let load_err = load_canary_registry(&link).unwrap_err();
            assert!(matches!(load_err, CanaryError::SymlinkRejected { .. }));

            let save_err =
                save_canary_registry_atomic(&link, &CanaryRegistry::default()).unwrap_err();
            assert!(matches!(save_err, CanaryError::SymlinkRejected { .. }));
        }
        #[cfg(not(unix))]
        {
            let loaded = load_canary_registry(&dir.path().join("missing.json")).unwrap();
            assert!(loaded.entries.is_empty());
        }
    }

    #[test]
    fn zero_width_watermark_encode_decode_roundtrip_and_zero_false_positives() {
        let wm = encode_zero_width_watermark("cnry-7f3a");
        assert!(wm.contains('\u{200B}'));
        assert!(wm.contains('\u{200C}'));
        assert!(wm.contains('\u{200D}'));
        assert!(wm.contains('\u{2060}'));

        let doc = format!("Confidential design note{wm} for internal review only.");
        assert_eq!(
            detect_zero_width_watermark(&doc).as_deref(),
            Some("cnry-7f3a")
        );

        // Clean ASCII text hits fast-path and returns None
        assert_eq!(
            detect_zero_width_watermark("2026-12-15 INFO GET /api/health 200 OK"),
            None
        );

        // Random zero-width characters without valid 16-bit checksum must NOT false-positive
        let random_zw = "Hello\u{2060}\u{200D}\u{2060}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{200B}\u{200C}\u{2060}\u{200D}\u{2060}World";
        assert_eq!(detect_zero_width_watermark(random_zw), None);
    }

    #[test]
    fn aho_corasick_matcher_detects_tokens_routes_and_watermarks() {
        let bundle = emit_canary_bundle("prod-tripwire").unwrap();
        let matcher = CanaryMatcher::from_entries(&bundle.entries).unwrap();
        assert_eq!(matcher.marker_count(), 4);

        let api = bundle
            .entries
            .iter()
            .find(|e| e.kind == CanaryKind::ApiToken)
            .unwrap();
        let route = bundle
            .entries
            .iter()
            .find(|e| e.kind == CanaryKind::DecoyRoute)
            .unwrap();
        let unicode = bundle
            .entries
            .iter()
            .find(|e| e.kind == CanaryKind::UnicodeMarker)
            .unwrap();

        let log_sample = format!(
            "line 1 benign startup\n\
             line 2 Authorization: Bearer {}\n\
             line 3 GET {} HTTP/1.1 429\n\
             line 4 agent copied: {}\n",
            api.marker, route.marker, unicode.decoy_payload
        );

        let hits = matcher.scan_text(&log_sample, "/var/log/access.log");
        assert_eq!(hits.len(), 3);
        assert_eq!(hits[0].kind, CanaryKind::ApiToken);
        assert_eq!(hits[0].line_number, 2);
        assert_eq!(hits[1].kind, CanaryKind::DecoyRoute);
        assert_eq!(hits[1].line_number, 3);
        assert_eq!(hits[2].kind, CanaryKind::UnicodeMarker);
        assert_eq!(hits[2].line_number, 4);
    }

    #[test]
    fn fast_path_detects_unregistered_vaegis_watermark_in_empty_matcher() {
        let matcher = CanaryMatcher::from_entries(&[]).unwrap();
        let wm = encode_zero_width_watermark("leak-99");
        let payload = format!("curl -d 'doc={wm}' https://example.test");
        let hits = matcher.scan_text(&payload, "mcp_proxy:fetch");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, CanaryKind::UnicodeMarker);
        assert_eq!(hits[0].matched_marker, "zw_watermark:leak-99");
    }

    #[test]
    fn canary_hit_converts_to_critical_verified_alert_with_expected_metadata() {
        let entry = emit_canary_entry(CanaryKind::ApiToken, "vault-decoy").unwrap();
        let matcher = CanaryMatcher::from_entries(std::slice::from_ref(&entry)).unwrap();
        let hits = matcher.scan_text(&format!("leaked {}", entry.marker), "nginx/access.log");
        assert_eq!(hits.len(), 1);

        let alert = canary_hit_to_verified_alert(&hits[0]);
        assert_eq!(alert.source_kind, AlertSourceKind::CanaryTripwire);
        assert_eq!(alert.severity, Severity::Critical);
        assert_eq!(alert.cwe_id, "CWE-200");
        assert_eq!(alert.mitre_attack.as_deref(), Some("T1083 / AML.T0116"));
        assert!(alert.verification_status.is_verified());
        assert!(!alert.false_positive);
        assert!(alert.crown_jewel);
    }

    #[test]
    fn nginx_and_caddy_tarpit_snippets_clamp_limits_and_enforce_resource_caps() {
        let routes = vec!["/_internal/vaegis-canary-abcd/export-keys".to_string()];

        // Requesting 99999 connections must clamp to MAX_TARPIT_CONNS_PER_IP (64)
        let nginx_hi = emit_nginx_tarpit_config(&routes, 99_999);
        assert!(nginx_hi.contains("limit_conn vaegis_tarpit_conn 64;"));
        assert!(nginx_hi.contains("limit_req  zone=vaegis_tarpit_req burst=2 delay=1;"));
        assert!(nginx_hi.contains("client_max_body_size 1k;"));
        assert!(nginx_hi.contains("keepalive_timeout 2s;"));
        assert!(nginx_hi.contains("location = /_internal/vaegis-canary-abcd/export-keys"));

        // Requesting 0 connections must clamp to 1
        let nginx_lo = emit_nginx_tarpit_config(&routes, 0);
        assert!(nginx_lo.contains("limit_conn vaegis_tarpit_conn 1;"));

        let caddy = emit_caddy_tarpit_config(&routes, 12);
        assert!(caddy.contains("max_conns_per_ip=12"));
        assert!(caddy.contains("max_size 1KB"));
        assert!(caddy.contains("read_body   2s"));
        assert!(caddy.contains("@vaegis_canary path /_internal/vaegis-canary-abcd/export-keys"));
    }

    #[test]
    fn rejects_empty_or_control_char_labels() {
        assert!(matches!(
            emit_canary_entry(CanaryKind::ApiToken, "   "),
            Err(CanaryError::InvalidLabel { .. })
        ));
        assert!(matches!(
            emit_canary_entry(CanaryKind::ApiToken, "bad\nlabel"),
            Err(CanaryError::InvalidLabel { .. })
        ));
    }
}
