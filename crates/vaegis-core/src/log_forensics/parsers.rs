//! High-throughput single-pass log format detection, zero-backtracking parsers,
//! pure-Rust civil-date timestamp math, and bounded regex/literal filter compilers
//! for the VAegis Streaming Large Log Forensics engine.

use crate::log_forensics::types::{LogForensicsError, LogFormat};
use crate::models::Severity;
use jiff::Timestamp;
use memchr::{memchr, memchr2};
use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value};
use std::net::IpAddr;

/// Maximum permitted length in bytes for a user-supplied `--filter` pattern.
const MAX_FILTER_PATTERN_BYTES: usize = 1_024;

/// Structured representation extracted from a single log line.
#[derive(Debug, Clone, Default)]
pub struct ParsedLogEvent {
    pub timestamp_raw: Option<String>,
    pub epoch_secs: Option<i64>,
    pub source_ip: Option<String>,
    pub user: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status_code: Option<u16>,
    pub user_agent: Option<String>,
    pub domain: Option<String>,
    pub process: Option<String>,
    pub level: Option<String>,
    pub message: String,
    pub is_error: bool,
    pub is_auth_failure: bool,
    pub is_auth_success: bool,
    pub is_sudo_or_priv_event: bool,
    pub is_stack_continuation: bool,
    pub structured_alert_title: Option<String>,
    pub structured_severity: Option<Severity>,
    pub parsed: bool,
}

/// Auto-detects the log format from up to 32 non-empty probe lines.
///
/// Returns `hint` immediately when `hint != LogFormat::Auto`.
pub fn detect_log_format(probe_lines: &[&str], hint: LogFormat) -> LogFormat {
    if hint != LogFormat::Auto {
        return hint;
    }

    let mut total = 0usize;
    let mut json_count = 0usize;
    let mut suricata_votes = 0usize;
    let mut wazuh_votes = 0usize;
    let mut cloudtrail_votes = 0usize;
    let mut nginx_count = 0usize;
    let mut syslog_count = 0usize;

    for raw in probe_lines {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        total += 1;

        if trimmed.starts_with('{') {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
                json_count += 1;
                match classify_json_object(&map) {
                    LogFormat::JsonlSuricata => suricata_votes += 1,
                    LogFormat::JsonlWazuh => wazuh_votes += 1,
                    LogFormat::JsonlCloudTrail => cloudtrail_votes += 1,
                    _ => {}
                }
            }
        } else if looks_like_nginx_apache(trimmed) {
            nginx_count += 1;
        } else if looks_like_syslog(trimmed) {
            syslog_count += 1;
        }

        if total >= 32 {
            break;
        }
    }

    if total == 0 {
        return LogFormat::GenericText;
    }

    if json_count * 100 >= total * 60 {
        let max_votes = suricata_votes.max(wazuh_votes).max(cloudtrail_votes);
        if max_votes == 0 {
            return LogFormat::JsonlGeneric;
        }
        if suricata_votes == max_votes {
            return LogFormat::JsonlSuricata;
        }
        if wazuh_votes == max_votes {
            return LogFormat::JsonlWazuh;
        }
        return LogFormat::JsonlCloudTrail;
    }

    if nginx_count * 100 >= total * 50 {
        return LogFormat::NginxApacheCombined;
    }

    if syslog_count * 100 >= total * 50 {
        return LogFormat::SyslogAuth;
    }

    LogFormat::GenericText
}

/// Parses a single log line according to `format`.
///
/// `default_year` is used for RFC3164 syslog timestamps that omit the year.
pub fn parse_log_line(line: &str, format: LogFormat, default_year: i32) -> ParsedLogEvent {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    match format {
        LogFormat::NginxApacheCombined => parse_nginx_apache_line(trimmed),
        LogFormat::SyslogAuth => parse_syslog_auth_line(trimmed, default_year),
        LogFormat::JsonlSuricata
        | LogFormat::JsonlWazuh
        | LogFormat::JsonlCloudTrail
        | LogFormat::JsonlGeneric => parse_jsonl_line(trimmed, format),
        LogFormat::GenericText | LogFormat::Auto => {
            let t = trimmed.trim_start();
            if t.starts_with('{') {
                parse_jsonl_line(trimmed, LogFormat::JsonlGeneric)
            } else if looks_like_nginx_apache(t) {
                parse_nginx_apache_line(trimmed)
            } else if looks_like_syslog(t) {
                parse_syslog_auth_line(trimmed, default_year)
            } else {
                parse_generic_text_line(trimmed)
            }
        }
    }
}

/// Returns `(current_utc_year, current_utc_epoch_secs)` using `jiff::Timestamp::now()`.
pub fn current_utc_year_and_epoch() -> (i32, i64) {
    let epoch = Timestamp::now().as_second();
    let (year, _, _) = civil_from_days(epoch.div_euclid(86_400));
    (year, epoch)
}

/// Parses a `--since` / `--until` filter string into UTC epoch seconds.
///
/// Accepts:
/// - Relative offsets against `now_epoch_secs`: `-90s`, `-30m`, `-2h`, `-7d`, `-2w`
/// - Date-only UTC midnight: `YYYY-MM-DD`
/// - ISO-8601 / RFC3339 timestamps: `YYYY-MM-DD[T ]HH:MM:SS[.fff][Z|+HH:MM|-HHMM]`
pub fn parse_timestamp_filter(
    input: &str,
    now_epoch_secs: i64,
) -> Result<i64, LogForensicsError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(LogForensicsError::InvalidTimestampFilter {
            value: input.to_string(),
            reason: "timestamp filter cannot be empty".to_string(),
        });
    }

    // 1. Relative offset (`-30m`, `-2h`, `-7d`, `-90s`, `-1w`)
    if let Some(rest) = trimmed.strip_prefix('-') {
        if rest.len() >= 2 {
            let (digits, unit_str) = rest.split_at(rest.len() - 1);
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                let multiplier: Option<i64> = match unit_str.as_bytes()[0].to_ascii_lowercase() {
                    b's' => Some(1),
                    b'm' => Some(60),
                    b'h' => Some(3_600),
                    b'd' => Some(86_400),
                    b'w' => Some(604_800),
                    _ => None,
                };
                if let Some(mult) = multiplier {
                    let amount = digits.parse::<i64>().map_err(|_| {
                        LogForensicsError::InvalidTimestampFilter {
                            value: input.to_string(),
                            reason: "relative offset magnitude out of range".to_string(),
                        }
                    })?;
                    let delta = amount.checked_mul(mult).ok_or_else(|| {
                        LogForensicsError::InvalidTimestampFilter {
                            value: input.to_string(),
                            reason: "relative offset overflow".to_string(),
                        }
                    })?;
                    return now_epoch_secs.checked_sub(delta).ok_or_else(|| {
                        LogForensicsError::InvalidTimestampFilter {
                            value: input.to_string(),
                            reason: "resulting timestamp underflow".to_string(),
                        }
                    });
                }
            }
        }
    }

    // 2. Date-only (`YYYY-MM-DD`, UTC midnight)
    if trimmed.len() == 10 {
        let b = trimmed.as_bytes();
        if b[4] == b'-' && b[7] == b'-' {
            if let (Some(year), Some(month), Some(day)) = (
                parse_u32_exact(&b[0..4]),
                parse_u32_exact(&b[5..7]),
                parse_u32_exact(&b[8..10]),
            ) {
                let year_i32 = year as i32;
                if is_valid_civil_date(year_i32, month, day) {
                    return Ok(days_from_civil(year_i32, month, day) * 86_400);
                }
            }
        }
    }

    // 3. Fast pure-Rust ISO-8601 parser (`YYYY-MM-DD[T ]HH:MM:SS[.fff][Z|+HH:MM]`)
    if let Some(epoch) = parse_iso_timestamp_fast(trimmed) {
        return Ok(epoch);
    }

    // 4. Fallback to `jiff::Timestamp` for full RFC3339 / RFC9557 variants
    if let Ok(ts) = trimmed.parse::<Timestamp>() {
        return Ok(ts.as_second());
    }

    Err(LogForensicsError::InvalidTimestampFilter {
        value: input.to_string(),
        reason: "expected RFC3339/ISO-8601 timestamp (e.g. 2026-12-15T12:00:00Z, 2026-12-15) or relative offset (-90s, -30m, -2h, -7d)".to_string(),
    })
}

/// Fast, zero-allocation pure-ASCII parser for ISO-8601 timestamps:
/// `YYYY-MM-DD[T|t| ]HH:MM:SS[.fractional][Z|z|+HH:MM|-HH:MM|+HHMM|-HHMM|+HH|-HH]`.
///
/// Timestamps without an explicit timezone suffix are interpreted as UTC.
pub fn parse_iso_timestamp_fast(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    if !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }

    let year = parse_u32_exact(&b[0..4])? as i32;
    let month = parse_u32_exact(&b[5..7])?;
    let day = parse_u32_exact(&b[8..10])?;
    let hour = parse_u32_exact(&b[11..13])?;
    let minute = parse_u32_exact(&b[14..16])?;
    let second = parse_u32_exact(&b[17..19])?;

    if !is_valid_civil_date(year, month, day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let mut pos = 19usize;

    // Optional fractional seconds (`.` or `,` followed by 1..=9 ASCII digits)
    if pos < b.len() && (b[pos] == b'.' || b[pos] == b',') {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac_len = pos - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
    }

    // Optional timezone suffix
    let tz_offset_secs: i64 = if pos == b.len() {
        0
    } else {
        match b[pos] {
            b'Z' | b'z' => {
                if pos + 1 != b.len() {
                    return None;
                }
                0
            }
            b'+' | b'-' => {
                let sign: i64 = if b[pos] == b'+' { 1 } else { -1 };
                let tz = &b[pos + 1..];
                let (off_h, off_m) = match tz.len() {
                    2 => (parse_u32_exact(tz)?, 0u32),
                    4 => (parse_u32_exact(&tz[0..2])?, parse_u32_exact(&tz[2..4])?),
                    5 if tz[2] == b':' => {
                        (parse_u32_exact(&tz[0..2])?, parse_u32_exact(&tz[3..5])?)
                    }
                    _ => return None,
                };
                if off_h > 23 || off_m > 59 {
                    return None;
                }
                sign * (i64::from(off_h) * 3_600 + i64::from(off_m) * 60)
            }
            _ => return None,
        }
    };

    let days = days_from_civil(year, month, day);
    let secs_in_day = i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second.min(59));
    days.checked_mul(86_400)?
        .checked_add(secs_in_day)?
        .checked_sub(tz_offset_secs)
}

/// Compiled case-insensitive line filter supporting a SIMD-accelerated ASCII literal fast path
/// and a size-/nesting-bounded `regex::Regex` fallback.
#[derive(Debug, Clone)]
pub struct CompiledLogFilter {
    matcher: FilterMatcher,
}

#[derive(Debug, Clone)]
enum FilterMatcher {
    MatchAll,
    AsciiLiteralCaseInsensitive {
        needle_lower: Vec<u8>,
        first_lower: u8,
        first_upper: u8,
    },
    Regex(Regex),
}

impl CompiledLogFilter {
    /// Returns `true` if `raw_line` matches the compiled filter.
    #[inline]
    pub fn matches(&self, raw_line: &str) -> bool {
        match &self.matcher {
            FilterMatcher::MatchAll => true,
            FilterMatcher::AsciiLiteralCaseInsensitive {
                needle_lower,
                first_lower,
                first_upper,
            } => contains_ascii_case_insensitive(
                raw_line.as_bytes(),
                needle_lower,
                *first_lower,
                *first_upper,
            ),
            FilterMatcher::Regex(re) => re.is_match(raw_line),
        }
    }
}

/// Compiles a bounded case-insensitive log filter.
///
/// Rejects patterns longer than 1024 bytes with `LogForensicsError::InvalidFilterRegex`.
/// Plain ASCII literals without regex metacharacters use a fast SIMD `memchr` substring path.
pub fn compile_log_filter(pattern: &str) -> Result<CompiledLogFilter, LogForensicsError> {
    if pattern.len() > MAX_FILTER_PATTERN_BYTES {
        return Err(LogForensicsError::InvalidFilterRegex {
            pattern: pattern.chars().take(64).collect(),
            reason: format!(
                "filter pattern exceeds maximum length ({} > {} bytes)",
                pattern.len(),
                MAX_FILTER_PATTERN_BYTES
            ),
        });
    }

    if pattern.is_empty() {
        return Ok(CompiledLogFilter {
            matcher: FilterMatcher::MatchAll,
        });
    }

    if is_plain_ascii_literal(pattern) {
        let needle_lower: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
        let first_lower = needle_lower[0];
        let first_upper = first_lower.to_ascii_uppercase();
        return Ok(CompiledLogFilter {
            matcher: FilterMatcher::AsciiLiteralCaseInsensitive {
                needle_lower,
                first_lower,
                first_upper,
            },
        });
    }

    let regex = RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(2 * 1024 * 1024)
        .dfa_size_limit(4 * 1024 * 1024)
        .nest_limit(64)
        .build()
        .map_err(|err| LogForensicsError::InvalidFilterRegex {
            pattern: pattern.to_string(),
            reason: err.to_string(),
        })?;

    Ok(CompiledLogFilter {
        matcher: FilterMatcher::Regex(regex),
    })
}

/// Opportunistically extracts the first valid dotted-quad IPv4 address from `input`.
pub fn extract_first_ipv4(input: &str) -> Option<String> {
    let b = input.as_bytes();
    let len = b.len();
    let mut i = 0usize;

    while i < len {
        if b[i].is_ascii_digit() {
            let prev_ok = i == 0 || !is_ipv4_neighbor(b[i - 1]);
            if prev_ok {
                if let Some(end) = parse_ipv4_at(b, i) {
                    let next_ok = end == len || !is_ipv4_neighbor(b[end]);
                    if next_ok {
                        return Some(input[i..end].to_string());
                    }
                }
            }
            while i < len && b[i].is_ascii_digit() {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    None
}

// ============================================================================
// Pure-Rust Civil Date & Time Math (Howard Hinnant algorithm)
// ============================================================================

/// Returns days since `1970-01-01` for a proleptic Gregorian date.
#[inline]
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Inverse of `days_from_civil`: converts days since `1970-01-01` into `(year, month, day)`.
#[inline]
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u32, d as u32)
}

#[inline]
fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

#[inline]
fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

#[inline]
fn is_valid_civil_date(year: i32, month: u32, day: u32) -> bool {
    (1..=9_999).contains(&year) && (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month)
}

#[inline]
fn parse_u32_exact(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for &c in bytes {
        if !c.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(c - b'0'))?;
    }
    Some(acc)
}

#[inline]
fn parse_month_abbr(bytes: &[u8]) -> Option<u32> {
    if bytes.len() != 3 {
        return None;
    }
    let m = [
        bytes[0].to_ascii_lowercase(),
        bytes[1].to_ascii_lowercase(),
        bytes[2].to_ascii_lowercase(),
    ];
    match &m {
        b"jan" => Some(1),
        b"feb" => Some(2),
        b"mar" => Some(3),
        b"apr" => Some(4),
        b"may" => Some(5),
        b"jun" => Some(6),
        b"jul" => Some(7),
        b"aug" => Some(8),
        b"sep" => Some(9),
        b"oct" => Some(10),
        b"nov" => Some(11),
        b"dec" => Some(12),
        _ => None,
    }
}

/// Parses Apache/Nginx timestamp `dd/Mon/yyyy:HH:MM:SS +ZZZZ` (without enclosing brackets).
fn parse_clf_timestamp(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    // Minimum: `15/Dec/2026:12:34:56` (20 bytes)
    if b.len() < 20 {
        return None;
    }
    if b[2] != b'/' || b[6] != b'/' || b[11] != b':' || b[14] != b':' || b[17] != b':' {
        return None;
    }

    let day = parse_u32_exact(&b[0..2])?;
    let month = parse_month_abbr(&b[3..6])?;
    let year = parse_u32_exact(&b[7..11])? as i32;
    let hour = parse_u32_exact(&b[12..14])?;
    let minute = parse_u32_exact(&b[15..17])?;
    let second = parse_u32_exact(&b[18..20])?;

    if !is_valid_civil_date(year, month, day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let mut tz_offset_secs: i64 = 0;
    let rest = s[20..].trim();
    if !rest.is_empty() {
        let rb = rest.as_bytes();
        match rb[0] {
            b'Z' | b'z' if rb.len() == 1 => tz_offset_secs = 0,
            b'+' | b'-' => {
                let sign: i64 = if rb[0] == b'+' { 1 } else { -1 };
                let tz = &rb[1..];
                let (off_h, off_m) = match tz.len() {
                    4 => (parse_u32_exact(&tz[0..2])?, parse_u32_exact(&tz[2..4])?),
                    5 if tz[2] == b':' => {
                        (parse_u32_exact(&tz[0..2])?, parse_u32_exact(&tz[3..5])?)
                    }
                    _ => return None,
                };
                if off_h > 23 || off_m > 59 {
                    return None;
                }
                tz_offset_secs = sign * (i64::from(off_h) * 3_600 + i64::from(off_m) * 60);
            }
            _ => return None,
        }
    }

    let days = days_from_civil(year, month, day);
    let secs_in_day = i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second.min(59));
    days.checked_mul(86_400)?
        .checked_add(secs_in_day)?
        .checked_sub(tz_offset_secs)
}

// ============================================================================
// Format Probing Helpers
// ============================================================================

fn classify_json_object(map: &Map<String, Value>) -> LogFormat {
    // Suricata EVE JSON: `event_type` + (`src_ip` | `alert` | `dns` | `http`)
    if map.get("event_type").and_then(Value::as_str).is_some()
        && (map.contains_key("src_ip")
            || map.contains_key("alert")
            || map.contains_key("dns")
            || map.contains_key("http"))
    {
        return LogFormat::JsonlSuricata;
    }

    // Wazuh alerts.json: `rule` object with (`level` | `id`) + `agent`
    if let Some(Value::Object(rule)) = map.get("rule") {
        if (rule.contains_key("level") || rule.contains_key("id")) && map.contains_key("agent") {
            return LogFormat::JsonlWazuh;
        }
    }

    // AWS CloudTrail: `eventSource` + `eventName` + (`sourceIPAddress` | `userIdentity`)
    if map.get("eventSource").and_then(Value::as_str).is_some()
        && map.get("eventName").and_then(Value::as_str).is_some()
        && (map.contains_key("sourceIPAddress") || map.contains_key("userIdentity"))
    {
        return LogFormat::JsonlCloudTrail;
    }

    LogFormat::JsonlGeneric
}

fn looks_like_nginx_apache(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    let Some(first_sp) = memchr(b' ', bytes) else {
        return false;
    };
    let ip_candidate = trimmed[..first_sp].trim_matches(['[', ']']);
    if !is_valid_ip_str(ip_candidate) {
        return false;
    }
    let Some(open_br) = memchr(b'[', &bytes[first_sp..]) else {
        return false;
    };
    let ts_start = first_sp + open_br + 1;
    let Some(close_br_rel) = memchr(b']', &bytes[ts_start..]) else {
        return false;
    };
    let ts_slice = &trimmed[ts_start..ts_start + close_br_rel];
    if parse_clf_timestamp(ts_slice).is_none() {
        return false;
    }
    let after_ts = trimmed[ts_start + close_br_rel + 1..].trim_start();
    if !after_ts.starts_with('"') {
        return false;
    }
    let req_body = &after_ts[1..];
    // Require a closing quote after the request line
    find_closing_quote(req_body.as_bytes()).is_some()
}

fn looks_like_syslog(trimmed: &str) -> bool {
    if parse_rfc5424_prefix(trimmed).is_some() {
        return true;
    }
    let rest = strip_optional_syslog_pri(trimmed).0;
    if parse_rfc3164_prefix(rest).is_some() {
        return true;
    }
    // Modern rsyslog ISO-8601 header: `YYYY-MM-DDTHH:MM:SS... host proc[pid]: msg`
    if let Some((_ts_str, after_ts)) = split_leading_iso_timestamp(rest) {
        if let Some(after_host) = after_ts.strip_prefix(' ') {
            if let Some(sp) = memchr(b' ', after_host.as_bytes()) {
                let proc_and_msg = after_host[sp + 1..].trim_start();
                if let Some(colon) = memchr(b':', proc_and_msg.as_bytes()) {
                    let proc_tok = &proc_and_msg[..colon];
                    return !proc_tok.is_empty()
                        && proc_tok.len() <= 64
                        && !proc_tok.as_bytes().contains(&b' ');
                }
            }
        }
    }
    false
}

// ============================================================================
// 1. Nginx / Apache Combined & Common Parser
// ============================================================================

fn parse_nginx_apache_line(line: &str) -> ParsedLogEvent {
    let mut ev = ParsedLogEvent {
        message: line.to_string(),
        ..Default::default()
    };

    let trimmed = line.trim_start();
    let bytes = trimmed.as_bytes();
    let Some(first_sp) = memchr(b' ', bytes) else {
        return fallback_generic_into(ev, trimmed);
    };

    let ip_tok = trimmed[..first_sp].trim_matches(['[', ']']);
    if !is_valid_ip_str(ip_tok) {
        return fallback_generic_into(ev, trimmed);
    }

    let Some(open_br_rel) = memchr(b'[', &bytes[first_sp..]) else {
        return fallback_generic_into(ev, trimmed);
    };
    let open_br = first_sp + open_br_rel;

    // Between IP and `[` sit `<ident> <auth_user>`
    let between = trimmed[first_sp + 1..open_br].trim();
    if let Some(user_tok) = between.split_ascii_whitespace().nth(1) {
        if !user_tok.is_empty() && user_tok != "-" {
            ev.user = Some(user_tok.to_string());
        }
    }

    let ts_start = open_br + 1;
    let Some(close_br_rel) = memchr(b']', &bytes[ts_start..]) else {
        return fallback_generic_into(ev, trimmed);
    };
    let ts_end = ts_start + close_br_rel;
    let ts_raw = &trimmed[ts_start..ts_end];
    let Some(epoch) = parse_clf_timestamp(ts_raw) else {
        return fallback_generic_into(ev, trimmed);
    };

    ev.source_ip = Some(ip_tok.to_string());
    ev.timestamp_raw = Some(ts_raw.to_string());
    ev.epoch_secs = Some(epoch);

    // Request block: `"METHOD PATH PROTO"`
    let mut rest = trimmed[ts_end + 1..].trim_start();
    if !rest.starts_with('"') {
        return fallback_generic_into(ev, trimmed);
    }
    let req_inner = &rest[1..];
    let Some(req_close) = find_closing_quote(req_inner.as_bytes()) else {
        return fallback_generic_into(ev, trimmed);
    };
    let req_str = &req_inner[..req_close];
    parse_http_request_line(req_str, &mut ev);

    // Status code & bytes sent
    rest = req_inner[req_close + 1..].trim_start();
    let (status_tok, after_status) = split_next_token(rest);
    if let Ok(code) = status_tok.parse::<u16>() {
        ev.status_code = Some(code);
        ev.is_error = code >= 500;
    } else {
        return fallback_generic_into(ev, trimmed);
    }

    // Skip bytes_sent token
    let (_bytes_tok, after_bytes) = split_next_token(after_status);
    let mut tail = after_bytes.trim_start();

    // Optional `"REFERER"`
    if let Some(ref_rest) = tail.strip_prefix('"') {
        if let Some(ref_end) = find_closing_quote(ref_rest.as_bytes()) {
            tail = ref_rest[ref_end + 1..].trim_start();

            // Optional `"USER_AGENT"`
            if let Some(ua_rest) = tail.strip_prefix('"') {
                if let Some(ua_end) = find_closing_quote(ua_rest.as_bytes()) {
                    let ua = &ua_rest[..ua_end];
                    if !ua.is_empty() && ua != "-" {
                        ev.user_agent = Some(ua.to_string());
                    }
                }
            }
        }
    }

    ev.parsed = true;
    ev
}

fn parse_http_request_line(req: &str, ev: &mut ParsedLogEvent) {
    let trimmed = req.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return;
    }

    if let Some(first_sp) = memchr(b' ', trimmed.as_bytes()) {
        let method = &trimmed[..first_sp];
        let is_valid_method = (2..=16).contains(&method.len())
            && method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-');
        if is_valid_method {
            ev.method = Some(method.to_string());
            let mut remainder = trimmed[first_sp + 1..].trim_start();
            // Strip trailing `HTTP/x.y` while keeping any spaces inside hostile query paths
            if let Some(last_sp) = remainder.rfind(' ') {
                let maybe_proto = &remainder[last_sp + 1..];
                if maybe_proto.starts_with("HTTP/") {
                    remainder = remainder[..last_sp].trim_end();
                }
            }
            if !remainder.is_empty() {
                ev.path = Some(remainder.to_string());
            }
            return;
        }
    }

    // Malformed / raw probe request line
    ev.path = Some(trimmed.to_string());
}

/// Finds the index of the closing unescaped `"` inside `bytes` (which starts right after opening `"`).
#[inline]
fn find_closing_quote(bytes: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < bytes.len() {
        let rel = memchr(b'"', &bytes[i..])?;
        let idx = i + rel;
        // Count preceding backslashes to handle `\"` vs `\\"`
        let mut backslashes = 0usize;
        let mut j = idx;
        while j > 0 && bytes[j - 1] == b'\\' {
            backslashes += 1;
            j -= 1;
        }
        if backslashes.is_multiple_of(2) {
            return Some(idx);
        }
        i = idx + 1;
    }
    None
}

// ============================================================================
// 2. Syslog / Auth Parser (RFC3164, RFC5424, and ISO-rsyslog)
// ============================================================================

fn parse_syslog_auth_line(line: &str, default_year: i32) -> ParsedLogEvent {
    let mut ev = ParsedLogEvent::default();

    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return ev;
    }

    // Branch A: RFC5424 `<PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG`
    if let Some((pri, ts_str, app, msg)) = parse_rfc5424_prefix(trimmed) {
        apply_syslog_pri(pri, &mut ev);
        if ts_str != "-" {
            ev.timestamp_raw = Some(ts_str.to_string());
            ev.epoch_secs = parse_iso_timestamp_fast(ts_str)
                .or_else(|| ts_str.parse::<Timestamp>().ok().map(|t| t.as_second()));
        }
        if !app.is_empty() && app != "-" {
            ev.process = Some(app.to_string());
        }
        enrich_syslog_semantics(msg, &mut ev);
        ev.message = msg.to_string();
        ev.parsed = true;
        return ev;
    }

    // Branch B: RFC3164 `[<PRI>]Mon DD HH:MM:SS HOST PROC[PID]: MSG`
    let (without_pri, maybe_pri) = strip_optional_syslog_pri(trimmed);
    if let Some((ts_raw, month, day, hour, minute, second, after_ts)) =
        parse_rfc3164_prefix(without_pri)
    {
        if let Some(pri) = maybe_pri {
            apply_syslog_pri(pri, &mut ev);
        }
        ev.timestamp_raw = Some(ts_raw.to_string());
        if is_valid_civil_date(default_year, month, day) {
            let days = days_from_civil(default_year, month, day);
            let secs =
                i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second.min(59));
            ev.epoch_secs = Some(days * 86_400 + secs);
        }
        let msg = extract_syslog_host_proc_msg(after_ts, &mut ev);
        enrich_syslog_semantics(msg, &mut ev);
        ev.message = msg.to_string();
        ev.parsed = true;
        return ev;
    }

    // Branch C: Modern rsyslog ISO-8601 header `[<PRI>]YYYY-MM-DDTHH:MM:SS... HOST PROC[PID]: MSG`
    if let Some((ts_raw, after_ts)) = split_leading_iso_timestamp(without_pri) {
        if let Some(after_sp) = after_ts.strip_prefix(' ') {
            if let Some(pri) = maybe_pri {
                apply_syslog_pri(pri, &mut ev);
            }
            ev.timestamp_raw = Some(ts_raw.to_string());
            ev.epoch_secs = parse_iso_timestamp_fast(ts_raw)
                .or_else(|| ts_raw.parse::<Timestamp>().ok().map(|t| t.as_second()));
            let msg = extract_syslog_host_proc_msg(after_sp, &mut ev);
            enrich_syslog_semantics(msg, &mut ev);
            ev.message = msg.to_string();
            ev.parsed = true;
            return ev;
        }
    }

    ev.message = line.to_string();
    fallback_generic_into(ev, trimmed)
}

fn strip_optional_syslog_pri(s: &str) -> (&str, Option<u8>) {
    let b = s.as_bytes();
    if b.len() >= 3 && b[0] == b'<' {
        if let Some(close) = memchr(b'>', &b[1..b.len().min(5)]) {
            let pri_bytes = &b[1..1 + close];
            if !pri_bytes.is_empty() && pri_bytes.len() <= 3 {
                if let Some(val) = parse_u32_exact(pri_bytes) {
                    if val <= 191 {
                        return (&s[2 + close..], Some(val as u8));
                    }
                }
            }
        }
    }
    (s, None)
}

fn apply_syslog_pri(pri: u8, ev: &mut ParsedLogEvent) {
    let sev = pri & 0x07;
    let level = match sev {
        0 => "EMERG",
        1 => "ALERT",
        2 => "CRIT",
        3 => "ERR",
        4 => "WARN",
        5 => "NOTICE",
        6 => "INFO",
        _ => "DEBUG",
    };
    ev.level = Some(level.to_string());
    if sev <= 3 {
        ev.is_error = true;
    }
}

/// Parses RFC5424 header `<PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG`.
/// Returns `(pri, timestamp_str, app_name, message)`.
fn parse_rfc5424_prefix(s: &str) -> Option<(u8, &str, &str, &str)> {
    let (after_pri, pri) = strip_optional_syslog_pri(s);
    let pri = pri?;
    let after_ver = after_pri.strip_prefix("1 ")?;

    let (ts_tok, r1) = split_next_token(after_ver);
    if ts_tok.is_empty() {
        return None;
    }
    if ts_tok != "-" && parse_iso_timestamp_fast(ts_tok).is_none() {
        return None;
    }

    let (host_tok, r2) = split_next_token(r1);
    if host_tok.is_empty() {
        return None;
    }
    let (app_tok, r3) = split_next_token(r2);
    let (_procid_tok, r4) = split_next_token(r3);
    let (_msgid_tok, r5) = split_next_token(r4);

    let r5 = r5.trim_start();
    let msg = if let Some(after_dash) = r5.strip_prefix('-') {
        after_dash.strip_prefix(' ').unwrap_or(after_dash)
    } else if r5.starts_with('[') {
        skip_rfc5424_structured_data(r5)
    } else {
        r5
    };

    Some((pri, ts_tok, app_tok, msg))
}

fn skip_rfc5424_structured_data(s: &str) -> &str {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && b[i] == b'[' {
        i += 1;
        let mut in_quotes = false;
        while i < b.len() {
            match b[i] {
                b'\\' if i + 1 < b.len() => i += 2,
                b'"' => {
                    in_quotes = !in_quotes;
                    i += 1;
                }
                b']' if !in_quotes => {
                    i += 1;
                    break;
                }
                _ => i += 1,
            }
        }
    }
    let rest = &s[i..];
    rest.strip_prefix(' ').unwrap_or(rest)
}

/// Parses RFC3164 leading timestamp `Mon DD HH:MM:SS ` (handles single- or double-space day).
fn parse_rfc3164_prefix(s: &str) -> Option<(&str, u32, u32, u32, u32, u32, &str)> {
    let b = s.as_bytes();
    if b.len() < 16 {
        return None;
    }
    let month = parse_month_abbr(&b[0..3])?;
    if b[3] != b' ' {
        return None;
    }
    let mut pos = 4usize;
    while pos < b.len() && b[pos] == b' ' {
        pos += 1;
    }
    let day_start = pos;
    while pos < b.len() && b[pos].is_ascii_digit() && (pos - day_start) < 2 {
        pos += 1;
    }
    let day = parse_u32_exact(&b[day_start..pos])?;
    if !(1..=31).contains(&day) || pos >= b.len() || b[pos] != b' ' {
        return None;
    }
    pos += 1;
    if pos + 8 > b.len() {
        return None;
    }
    if b[pos + 2] != b':' || b[pos + 5] != b':' {
        return None;
    }
    let hour = parse_u32_exact(&b[pos..pos + 2])?;
    let minute = parse_u32_exact(&b[pos + 3..pos + 5])?;
    let second = parse_u32_exact(&b[pos + 6..pos + 8])?;
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let ts_end = pos + 8;
    if ts_end >= b.len() || b[ts_end] != b' ' {
        return None;
    }
    let ts_raw = &s[..ts_end];
    let after_ts = s[ts_end + 1..].trim_start();
    Some((ts_raw, month, day, hour, minute, second, after_ts))
}

fn extract_syslog_host_proc_msg<'a>(after_ts: &'a str, ev: &mut ParsedLogEvent) -> &'a str {
    let (_host, after_host) = split_next_token(after_ts);
    let after_host = after_host.trim_start();
    if after_host.is_empty() {
        return "";
    }

    if let Some(colon) = memchr(b':', after_host.as_bytes()) {
        let tag = &after_host[..colon];
        if !tag.is_empty() && tag.len() <= 64 && !tag.as_bytes().contains(&b' ') {
            let proc_name = match memchr(b'[', tag.as_bytes()) {
                Some(br) => &tag[..br],
                None => tag,
            };
            if !proc_name.is_empty() {
                ev.process = Some(proc_name.to_string());
            }
            return after_host[colon + 1..].trim_start();
        }
    }

    after_host
}

fn enrich_syslog_semantics(msg: &str, ev: &mut ParsedLogEvent) {
    // 1. Auth failure signals
    if msg.contains("Failed password")
        || msg.contains("Failed publickey")
        || msg.contains("Invalid user")
        || msg.contains("authentication failure")
        || msg.contains("Connection closed by authenticating")
        || msg.contains("Disconnected from authenticating")
        || msg.contains("Failed keyboard-interactive")
        || msg.contains("maximum authentication attempts exceeded")
    {
        ev.is_auth_failure = true;
    }

    // 2. Auth success signals
    if msg.contains("Accepted password")
        || msg.contains("Accepted publickey")
        || msg.contains("Accepted keyboard-interactive")
        || msg.contains("session opened for user")
    {
        ev.is_auth_success = true;
    }

    // 3. Sudo / su privilege escalation signals
    let proc_lower = ev
        .process
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    if proc_lower == "sudo" {
        if msg.contains("NOT in sudoers")
            || msg.contains("authentication failure")
            || msg.contains("incorrect password")
            || msg.contains("COMMAND=")
        {
            ev.is_sudo_or_priv_event = true;
        }
        // Extract invoking user in sudo format: `alice : TTY=pts/0 ; ...`
        if ev.user.is_none() {
            if let Some(colon_idx) = msg.find(" : ") {
                let candidate = msg[..colon_idx].trim();
                if is_plausible_username(candidate) {
                    ev.user = Some(candidate.to_string());
                }
            }
        }
    } else if proc_lower == "su" {
        if msg.contains("FAILED")
            || contains_ascii_ci_str(msg, "failed for")
            || msg.contains("authentication failure")
            || msg.contains("incorrect password")
        {
            ev.is_sudo_or_priv_event = true;
            ev.is_auth_failure = true;
        } else if msg.contains("Successful su for root") {
            ev.is_sudo_or_priv_event = true;
        }
    } else if msg.contains("NOT in sudoers") {
        ev.is_sudo_or_priv_event = true;
    }

    // 4. DNS queries (`dnsmasq`, `named`, `unbound`)
    if proc_lower == "dnsmasq" || proc_lower == "named" || proc_lower == "unbound" || msg.contains("query[") {
        extract_syslog_dns_query(msg, &proc_lower, ev);
    }

    // 5. Source IP extraction (` from `, `rhost=`, `SRC=`)
    if ev.source_ip.is_none() {
        ev.source_ip = extract_syslog_source_ip(msg);
    }
    if ev.source_ip.is_none() && (ev.is_auth_failure || ev.is_auth_success || ev.is_error) {
        ev.source_ip = extract_first_ipv4(msg);
    }

    // 6. User extraction
    if ev.user.is_none() {
        ev.user = extract_syslog_user(msg);
    }

    // 7. Error level fallback if not already set from syslog PRI
    if !ev.is_error {
        if let Some((lvl, is_err)) = detect_text_level(msg) {
            if ev.level.is_none() {
                ev.level = Some(lvl.to_string());
            }
            if is_err {
                ev.is_error = true;
            }
        }
    }
}

fn extract_syslog_source_ip(msg: &str) -> Option<String> {
    if let Some(idx) = msg.find(" from ") {
        let after = msg[idx + 6..].trim_start();
        let tok = after
            .split_ascii_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| matches!(c, ',' | ';' | ':' | ')' | ']' | '[' | '\'' | '"'));
        // Handle `ip#port` (BIND) or `ip`
        let ip_part = tok.split('#').next().unwrap_or(tok);
        if is_valid_ip_str(ip_part) {
            return Some(ip_part.to_string());
        }
    }

    for marker in ["rhost=", "SRC=", "src="] {
        if let Some(idx) = msg.find(marker) {
            let after = &msg[idx + marker.len()..];
            let tok = after
                .split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ';' | ')' | ']'))
                .next()
                .unwrap_or("")
                .trim_matches(['\'', '"', '[', ']']);
            if is_valid_ip_str(tok) {
                return Some(tok.to_string());
            }
        }
    }

    None
}

fn extract_syslog_user(msg: &str) -> Option<String> {
    // Check more specific markers first so `"for invalid user "` wins over `"for "`
    for marker in [
        "for invalid user ",
        "Invalid user ",
        "authenticating user ",
        "for user ",
        "user=",
        "USER=",
    ] {
        if let Some(idx) = msg.find(marker) {
            let after = msg[idx + marker.len()..].trim_start();
            let raw_tok = after
                .split(|c: char| {
                    c.is_ascii_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '\'' | '"')
                })
                .next()
                .unwrap_or("");
            if is_plausible_username(raw_tok) {
                return Some(raw_tok.to_string());
            }
        }
    }

    // `" for "` in SSH / su auth lines (e.g. `Failed password for root from ...`, `failed for bob on ...`)
    if let Some(idx) = msg.find(" for ") {
        let after = msg[idx + 5..].trim_start();
        let raw_tok = after
            .split(|c: char| {
                c.is_ascii_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '\'' | '"')
            })
            .next()
            .unwrap_or("");
        if is_plausible_username(raw_tok)
            && !raw_tok.eq_ignore_ascii_case("invalid")
            && !raw_tok.eq_ignore_ascii_case("user")
            && !raw_tok.eq_ignore_ascii_case("authenticating")
        {
            return Some(raw_tok.to_string());
        }
    }

    None
}

fn extract_syslog_dns_query(msg: &str, proc_lower: &str, ev: &mut ParsedLogEvent) {
    // dnsmasq: `query[A] example.com from 10.0.0.5`
    if let Some(q_idx) = msg.find("query[") {
        let after_q = &msg[q_idx + 6..];
        if let Some(close_br) = memchr(b']', after_q.as_bytes()) {
            let rest = after_q[close_br + 1..].trim_start();
            let (domain_tok, after_dom) = split_next_token(rest);
            if let Some(norm) = normalize_domain(domain_tok) {
                ev.domain = Some(norm);
            }
            if ev.source_ip.is_none() {
                if let Some(from_idx) = after_dom.find("from ") {
                    let ip_tok = after_dom[from_idx + 5..]
                        .split_ascii_whitespace()
                        .next()
                        .unwrap_or("")
                        .trim_matches(['[', ']', ',', ';']);
                    if is_valid_ip_str(ip_tok) {
                        ev.source_ip = Some(ip_tok.to_string());
                    }
                }
            }
            return;
        }
    }

    // BIND named: `client @0x... 10.0.0.5#53123 (example.com): query: example.com IN A +`
    if proc_lower == "named" {
        if let Some(q_idx) = msg.find("query: ") {
            let (domain_tok, _) = split_next_token(msg[q_idx + 7..].trim_start());
            if let Some(norm) = normalize_domain(domain_tok) {
                ev.domain = Some(norm);
            }
        }
        if ev.source_ip.is_none() {
            if let Some(ip) = extract_first_ipv4(msg) {
                ev.source_ip = Some(ip);
            }
        }
        return;
    }

    // unbound: `info: 10.0.0.5 example.com. A IN`
    if proc_lower == "unbound" {
        let rest = msg.strip_prefix("info:").unwrap_or(msg).trim_start();
        let (tok1, after1) = split_next_token(rest);
        if is_valid_ip_str(tok1) {
            if ev.source_ip.is_none() {
                ev.source_ip = Some(tok1.to_string());
            }
            let (dom_tok, _) = split_next_token(after1);
            if let Some(norm) = normalize_domain(dom_tok) {
                ev.domain = Some(norm);
            }
        }
    }
}

// ============================================================================
// 3. JSONL Parsers (Suricata, Wazuh, CloudTrail, Generic JSONL)
// ============================================================================

fn parse_jsonl_line(line: &str, format: LogFormat) -> ParsedLogEvent {
    let mut ev = ParsedLogEvent::default();

    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        ev.message = line.to_string();
        return ev;
    }

    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) else {
        ev.message = line.to_string();
        return ev;
    };

    // 1. Timestamp
    for key in ["timestamp", "@timestamp", "eventTime", "ts", "time"] {
        if let Some(val) = map.get(key) {
            match val {
                Value::String(s) if !s.is_empty() => {
                    ev.timestamp_raw = Some(s.clone());
                    ev.epoch_secs = parse_json_timestamp_str(s);
                    break;
                }
                Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        ev.timestamp_raw = Some(n.to_string());
                        ev.epoch_secs = Some(normalize_epoch_unit(i));
                        break;
                    } else if let Some(f) = n.as_f64() {
                        if f.is_finite() && f >= 0.0 {
                            ev.timestamp_raw = Some(n.to_string());
                            ev.epoch_secs = Some(normalize_epoch_unit(f as i64));
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 2. Source IP
    ev.source_ip = first_nonempty_str(
        &map,
        &[
            &["src_ip"],
            &["sourceIPAddress"],
            &["client_ip"],
            &["remote_addr"],
            &["ip"],
            &["data", "srcip"],
            &["source", "ip"],
            &["client", "ip"],
        ],
    );

    // 3. User
    ev.user = first_nonempty_str(
        &map,
        &[
            &["userIdentity", "userName"],
            &["data", "dstuser"],
            &["data", "srcuser"],
            &["username"],
            &["user"],
            &["user", "name"],
            &["userIdentity", "principalId"],
        ],
    );

    // 4. HTTP method, path, status_code, user_agent
    ev.method = first_nonempty_str(
        &map,
        &[
            &["http", "http_method"],
            &["http_method"],
            &["method"],
            &["request", "method"],
        ],
    );
    ev.path = first_nonempty_str(
        &map,
        &[
            &["http", "url"],
            &["url"],
            &["uri"],
            &["path"],
            &["request"],
        ],
    );
    if let Some(code_u64) = first_u64(
        &map,
        &[
            &["http", "status"],
            &["status"],
            &["status_code"],
            &["response", "status"],
        ],
    ) {
        if let Ok(code) = u16::try_from(code_u64) {
            ev.status_code = Some(code);
            if code >= 500 {
                ev.is_error = true;
            }
        }
    }
    ev.user_agent = first_nonempty_str(
        &map,
        &[
            &["http", "http_user_agent"],
            &["user_agent"],
            &["userAgent"],
            &["http_user_agent"],
        ],
    );

    // 5. Domain
    if let Some(dom) = first_nonempty_str(
        &map,
        &[
            &["dns", "rrname"],
            &["dns", "query", "rrname"],
            &["http", "hostname"],
            &["tls", "sni"],
            &["domain"],
            &["host"],
        ],
    ) {
        if let Some(norm) = normalize_domain(&dom) {
            ev.domain = Some(norm);
        }
    }

    // 6. Process / Service
    ev.process = first_nonempty_str(
        &map,
        &[
            &["process"],
            &["app"],
            &["program"],
            &["service"],
            &["eventSource"],
            &["agent", "name"],
        ],
    );

    // 7. Generic level / severity
    if let Some(lvl) = first_nonempty_str(&map, &[&["level"], &["severity"], &["log_level"]]) {
        let up = lvl.to_ascii_uppercase();
        if matches!(
            up.as_str(),
            "ERROR" | "ERR" | "FATAL" | "CRITICAL" | "CRIT" | "ALERT" | "EMERG" | "PANIC"
        ) {
            ev.is_error = true;
        }
        ev.level = Some(up);
    }

    // 8. Structured SIEM / CloudTrail enrichment (works for specific format OR JsonlGeneric)
    let effective_fmt = if format == LogFormat::JsonlGeneric {
        classify_json_object(&map)
    } else {
        format
    };

    match effective_fmt {
        LogFormat::JsonlSuricata => enrich_suricata_json(&map, &mut ev),
        LogFormat::JsonlWazuh => enrich_wazuh_json(&map, &mut ev),
        LogFormat::JsonlCloudTrail => enrich_cloudtrail_json(&map, &mut ev),
        _ => {
            // Opportunistically enrich if a mixed JSONL stream carries alert/rule/eventName
            if map.contains_key("alert") {
                enrich_suricata_json(&map, &mut ev);
            } else if map.contains_key("rule") {
                enrich_wazuh_json(&map, &mut ev);
            } else if map.contains_key("eventName") {
                enrich_cloudtrail_json(&map, &mut ev);
            }
        }
    }

    // 9. Human-readable message preference
    ev.message = first_nonempty_str(
        &map,
        &[
            &["message"],
            &["msg"],
            &["alert", "signature"],
            &["rule", "description"],
            &["full_log"],
        ],
    )
    .unwrap_or_else(|| line.to_string());

    ev.parsed = true;
    ev
}

fn enrich_suricata_json(map: &Map<String, Value>, ev: &mut ParsedLogEvent) {
    if let Some(Value::Object(alert)) = map.get("alert") {
        if let Some(sig) = alert.get("signature").and_then(Value::as_str) {
            if !sig.is_empty() {
                ev.structured_alert_title = Some(sig.to_string());
            }
        }
        if let Some(sev_num) = alert.get("severity").and_then(value_as_u64) {
            let severity = match sev_num {
                0 | 1 => Severity::Critical,
                2 => Severity::High,
                3 => Severity::Medium,
                _ => Severity::Low,
            };
            if sev_num <= 2 {
                ev.is_error = true;
            }
            ev.structured_severity = Some(severity);
            if ev.level.is_none() {
                ev.level = Some(severity.as_str().to_string());
            }
        }
    }
}

fn enrich_wazuh_json(map: &Map<String, Value>, ev: &mut ParsedLogEvent) {
    if let Some(Value::Object(rule)) = map.get("rule") {
        if let Some(desc) = rule.get("description").and_then(Value::as_str) {
            if !desc.is_empty() {
                ev.structured_alert_title = Some(desc.to_string());
            }
        }
        if let Some(level) = rule.get("level").and_then(value_as_u64) {
            let severity = match level {
                12.. => Severity::Critical,
                9..=11 => Severity::High,
                6..=8 => Severity::Medium,
                3..=5 => Severity::Low,
                _ => Severity::Info,
            };
            if level >= 9 {
                ev.is_error = true;
            }
            ev.structured_severity = Some(severity);
            if ev.level.is_none() {
                ev.level = Some(severity.as_str().to_string());
            }
        }
        if let Some(Value::Array(groups)) = rule.get("groups") {
            for g in groups {
                if let Some(s) = g.as_str() {
                    let gl = s.to_ascii_lowercase();
                    if gl.contains("authentication_fail") || gl.contains("invalid_login") {
                        ev.is_auth_failure = true;
                    } else if gl.contains("authentication_success") {
                        ev.is_auth_success = true;
                    } else if gl == "sudo" || gl.contains("privilege_escalation") {
                        ev.is_sudo_or_priv_event = true;
                    }
                }
            }
        }
    }
}

fn enrich_cloudtrail_json(map: &Map<String, Value>, ev: &mut ParsedLogEvent) {
    let event_name = map.get("eventName").and_then(Value::as_str).unwrap_or("");
    let error_code = map
        .get("errorCode")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    if error_code.is_some() {
        ev.is_error = true;
    }

    match event_name {
        "DeleteTrail" | "StopLogging" => {
            ev.structured_alert_title = Some(format!("CloudTrail audit evasion: {event_name}"));
            ev.structured_severity = Some(Severity::Critical);
            ev.is_sudo_or_priv_event = true;
        }
        "CreateAccessKey" | "AttachUserPolicy" | "PutBucketPolicy" => {
            ev.structured_alert_title =
                Some(format!("CloudTrail sensitive IAM/policy action: {event_name}"));
            ev.structured_severity = Some(Severity::High);
            ev.is_sudo_or_priv_event = true;
        }
        "ConsoleLogin" => {
            let login_result = get_path_str(map, &["responseElements", "ConsoleLogin"]);
            let failed = error_code.is_some()
                || map
                    .get("errorMessage")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                || login_result.is_some_and(|r| r.eq_ignore_ascii_case("failure"));
            if failed {
                ev.is_auth_failure = true;
                ev.structured_alert_title = Some("CloudTrail ConsoleLogin failure".to_string());
                ev.structured_severity = Some(Severity::High);
            } else if login_result.is_some_and(|r| r.eq_ignore_ascii_case("success")) {
                ev.is_auth_success = true;
            }
        }
        _ => {}
    }

    if let Some(err) = error_code {
        if ev.structured_alert_title.is_none() && !event_name.is_empty() {
            ev.structured_alert_title = Some(format!("CloudTrail {event_name} ({err})"));
            ev.structured_severity = Some(Severity::Medium);
        }
    }
}

fn get_path<'a>(map: &'a Map<String, Value>, path: &[&str]) -> Option<&'a Value> {
    let mut iter = path.iter();
    let first = *iter.next()?;
    let mut cur = map.get(first)?;
    for &seg in iter {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur)
}

fn get_path_str<'a>(map: &'a Map<String, Value>, path: &[&str]) -> Option<&'a str> {
    get_path(map, path)?.as_str()
}

fn first_nonempty_str(map: &Map<String, Value>, paths: &[&[&str]]) -> Option<String> {
    for path in paths {
        if let Some(s) = get_path_str(map, path) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

fn value_as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn first_u64(map: &Map<String, Value>, paths: &[&[&str]]) -> Option<u64> {
    for path in paths {
        if let Some(v) = get_path(map, path) {
            if let Some(n) = value_as_u64(v) {
                return Some(n);
            }
        }
    }
    None
}

fn parse_json_timestamp_str(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(epoch) = parse_iso_timestamp_fast(t) {
        return Some(epoch);
    }
    if let Ok(ts) = t.parse::<Timestamp>() {
        return Some(ts.as_second());
    }
    if let Ok(n) = t.parse::<i64>() {
        return Some(normalize_epoch_unit(n));
    }
    if let Ok(f) = t.parse::<f64>() {
        if f.is_finite() && f >= 0.0 {
            return Some(normalize_epoch_unit(f as i64));
        }
    }
    None
}

#[inline]
fn normalize_epoch_unit(v: i64) -> i64 {
    if v.abs() >= 1_000_000_000_000_000 {
        v / 1_000_000
    } else if v.abs() >= 1_000_000_000_000 {
        v / 1_000
    } else {
        v
    }
}

// ============================================================================
// 4. Generic Text Parser
// ============================================================================

fn parse_generic_text_line(line: &str) -> ParsedLogEvent {
    let ev = ParsedLogEvent {
        message: line.to_string(),
        ..Default::default()
    };
    fallback_generic_into(ev, line)
}

fn fallback_generic_into(mut ev: ParsedLogEvent, line: &str) -> ParsedLogEvent {
    if line.is_empty() {
        return ev;
    }

    // 1. Stack-trace continuation detection: `^\s+(at |File "|Caused by:|goroutine |#\d+|Traceback)`
    if is_stack_continuation_line(line) {
        ev.is_stack_continuation = true;
        return ev;
    }

    // 2. Leading ISO-8601 timestamp (optionally wrapped in `[...]`)
    let trimmed = line.trim_start();
    let ts_candidate = trimmed.strip_prefix('[').unwrap_or(trimmed);
    if let Some((ts_slice, _rest)) = split_leading_iso_timestamp(ts_candidate) {
        if let Some(epoch) = parse_iso_timestamp_fast(ts_slice) {
            ev.timestamp_raw = Some(ts_slice.to_string());
            ev.epoch_secs = Some(epoch);
            ev.parsed = true;
        }
    }

    // 3. Error / severity keywords
    if let Some((lvl, is_err)) = detect_text_level(trimmed) {
        ev.level = Some(lvl.to_string());
        if is_err {
            ev.is_error = true;
        }
    }

    // 4. Auth-like hints
    let auth_like = trimmed.contains("Failed password")
        || trimmed.contains("Invalid user")
        || trimmed.contains("authentication failure")
        || contains_ascii_ci_str(trimmed, "login failed")
        || contains_ascii_ci_str(trimmed, "unauthorized")
        || contains_ascii_ci_str(trimmed, "access denied");
    if trimmed.contains("Failed password")
        || trimmed.contains("Invalid user")
        || trimmed.contains("authentication failure")
    {
        ev.is_auth_failure = true;
    }

    // 5. Opportunistic IPv4 extraction when error or auth-like
    if ev.source_ip.is_none() && (ev.is_error || auth_like) {
        ev.source_ip = extract_first_ipv4(trimmed);
    }

    ev
}

/// Matches `^\s+(at |File "|Caused by:|goroutine |#\d+|Traceback)` plus column-0 `Caused by:`.
fn is_stack_continuation_line(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let has_leading_ws = matches!(bytes[0], b' ' | b'\t');
    let rest = line.trim_start_matches([' ', '\t']);

    if has_leading_ws {
        if rest.starts_with("at ")
            || rest.starts_with("File \"")
            || rest.starts_with("Caused by:")
            || rest.starts_with("goroutine ")
            || rest.starts_with("Traceback")
        {
            return true;
        }
        if let Some(after_hash) = rest.strip_prefix('#') {
            if after_hash.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                return true;
            }
        }
        return false;
    }

    rest.starts_with("Caused by:")
}

/// Splits a leading ISO-8601 timestamp slice `YYYY-MM-DD[T|t| ]HH:MM:SS[.fff][Z|+HH:MM|-HHMM]`
/// from the remainder of the line without allocations.
fn split_leading_iso_timestamp(s: &str) -> Option<(&str, &str)> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
        || !b[11..13].iter().all(u8::is_ascii_digit)
        || !b[14..16].iter().all(u8::is_ascii_digit)
        || !b[17..19].iter().all(u8::is_ascii_digit)
    {
        return None;
    }

    let mut pos = 19usize;
    // Fractional seconds
    if pos < b.len() && (b[pos] == b'.' || b[pos] == b',') {
        let start = pos + 1;
        let mut end = start;
        while end < b.len() && b[end].is_ascii_digit() && (end - start) < 9 {
            end += 1;
        }
        if end > start {
            pos = end;
        }
    }

    // Timezone suffix
    if pos < b.len() {
        match b[pos] {
            b'Z' | b'z' => {
                let next_ok = pos + 1 == b.len() || !b[pos + 1].is_ascii_alphanumeric();
                if next_ok {
                    pos += 1;
                }
            }
            b'+' | b'-' => {
                if pos + 6 <= b.len()
                    && b[pos + 1].is_ascii_digit()
                    && b[pos + 2].is_ascii_digit()
                    && b[pos + 3] == b':'
                    && b[pos + 4].is_ascii_digit()
                    && b[pos + 5].is_ascii_digit()
                {
                    pos += 6;
                } else if pos + 5 <= b.len()
                    && b[pos + 1..pos + 5].iter().all(u8::is_ascii_digit)
                {
                    pos += 5;
                }
            }
            _ => {}
        }
    }

    // Ensure timestamp is cleanly terminated by whitespace, `]`, `,`, `;`, or end-of-line
    if pos < b.len() && !matches!(b[pos], b' ' | b'\t' | b']' | b',' | b';' | b'|') {
        return None;
    }

    Some((&s[..pos], &s[pos..]))
}

/// Detects severity/error keywords in free-form text.
/// Returns `Some((canonical_level, is_error))`.
fn detect_text_level(line: &str) -> Option<(&'static str, bool)> {
    // High-priority fatal/crash keywords first
    if contains_word_ci(line, b"fatal") {
        return Some(("FATAL", true));
    }
    if contains_word_ci(line, b"critical") {
        return Some(("CRITICAL", true));
    }
    if contains_word_ci(line, b"panic") {
        return Some(("PANIC", true));
    }
    if contains_word_ci(line, b"segfault") {
        return Some(("SEGFAULT", true));
    }
    if contains_exception_keyword(line) {
        return Some(("EXCEPTION", true));
    }
    if contains_error_keyword(line) {
        return Some(("ERROR", true));
    }
    if contains_word_ci(line, b"warn") || contains_word_ci(line, b"warning") {
        return Some(("WARN", false));
    }
    if contains_word_ci(line, b"info") {
        return Some(("INFO", false));
    }
    if contains_word_ci(line, b"debug") {
        return Some(("DEBUG", false));
    }
    None
}

fn contains_exception_keyword(line: &str) -> bool {
    let hay = line.as_bytes();
    let needle = b"exception";
    if hay.len() < needle.len() {
        return false;
    }
    let mut i = 0usize;
    while i + needle.len() <= hay.len() {
        let Some(rel) = memchr2(b'e', b'E', &hay[i..=hay.len() - needle.len()]) else {
            return false;
        };
        let pos = i + rel;
        if hay[pos..pos + needle.len()].eq_ignore_ascii_case(needle) {
            let end = pos + needle.len();
            // Allow both standalone `Exception` and suffixed names like `NullPointerException`
            let end_ok = end == hay.len() || !hay[end].is_ascii_alphanumeric();
            if end_ok {
                return true;
            }
        }
        i = pos + 1;
    }
    false
}

fn contains_error_keyword(line: &str) -> bool {
    let hay = line.as_bytes();
    let needle = b"error";
    if hay.len() < needle.len() {
        return false;
    }
    let mut i = 0usize;
    while i + needle.len() <= hay.len() {
        let Some(rel) = memchr2(b'e', b'E', &hay[i..=hay.len() - needle.len()]) else {
            return false;
        };
        let pos = i + rel;
        if hay[pos..pos + needle.len()].eq_ignore_ascii_case(needle) {
            let start_ok = pos == 0 || !is_word_byte(hay[pos - 1]);
            let end = pos + needle.len();
            let end_ok = end == hay.len() || !is_word_byte(hay[end]);
            if start_ok && end_ok {
                // Avoid obvious benign counters like `error=0` or `error: 0`
                let rest = &hay[end..];
                let benign_zero = rest.starts_with(b"=0")
                    || rest.starts_with(b":0")
                    || rest.starts_with(b": 0")
                    || rest.starts_with(b"=none")
                    || rest.starts_with(b"=null")
                    || rest.starts_with(b"=false");
                if !benign_zero {
                    return true;
                }
            }
        }
        i = pos + 1;
    }
    false
}

fn contains_word_ci(line: &str, needle_lower: &[u8]) -> bool {
    let hay = line.as_bytes();
    if needle_lower.is_empty() || hay.len() < needle_lower.len() {
        return false;
    }
    let first_lo = needle_lower[0];
    let first_hi = first_lo.to_ascii_uppercase();
    let mut i = 0usize;
    let max_start = hay.len() - needle_lower.len();
    while i <= max_start {
        let rel = if first_lo == first_hi {
            memchr(first_lo, &hay[i..=max_start])
        } else {
            memchr2(first_lo, first_hi, &hay[i..=max_start])
        };
        let Some(rel) = rel else {
            return false;
        };
        let pos = i + rel;
        if hay[pos..pos + needle_lower.len()].eq_ignore_ascii_case(needle_lower) {
            let start_ok = pos == 0 || !is_word_byte(hay[pos - 1]);
            let end = pos + needle_lower.len();
            let end_ok = end == hay.len() || !is_word_byte(hay[end]);
            if start_ok && end_ok {
                return true;
            }
        }
        i = pos + 1;
    }
    false
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

// ============================================================================
// Low-Level Utility Helpers (Zero-Allocation Fast Paths)
// ============================================================================

#[inline]
fn split_next_token(s: &str) -> (&str, &str) {
    let trimmed = s.trim_start_matches([' ', '\t']);
    match trimmed.as_bytes().iter().position(|&b| b == b' ' || b == b'\t') {
        Some(idx) => (&trimmed[..idx], &trimmed[idx + 1..]),
        None => (trimmed, ""),
    }
}

#[inline]
fn is_valid_ip_str(s: &str) -> bool {
    if s.is_empty() || s.len() > 45 {
        return false;
    }
    s.parse::<IpAddr>().is_ok()
}

#[inline]
fn is_ipv4_neighbor(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.'
}

/// Attempts to parse a dotted-quad IPv4 starting at `bytes[start]`.
/// Returns `Some(end_index)` if valid.
fn parse_ipv4_at(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    for octet_idx in 0..4 {
        let oct_start = pos;
        let mut val = 0u16;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && (pos - oct_start) < 3 {
            val = val * 10 + u16::from(bytes[pos] - b'0');
            pos += 1;
        }
        let digits = pos - oct_start;
        if digits == 0 || val > 255 {
            return None;
        }
        // Reject leading zeros (e.g. `01.02.03.04`) while allowing `0`
        if digits > 1 && bytes[oct_start] == b'0' {
            return None;
        }
        if octet_idx < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    Some(pos)
}

fn is_plausible_username(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@' | b'$' | b'\\')
    })
}

fn normalize_domain(raw: &str) -> Option<String> {
    let cleaned = raw
        .trim()
        .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']'))
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cleaned.len() < 4 || cleaned.len() > 253 || !cleaned.contains('.') {
        return None;
    }
    if cleaned.starts_with('.') || cleaned.contains("..") {
        return None;
    }
    // Exclude bare IPv4/IPv6 addresses
    if is_valid_ip_str(&cleaned) {
        return None;
    }
    if !cleaned
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
    {
        return None;
    }
    Some(cleaned)
}

#[inline]
fn is_plain_ascii_literal(pattern: &str) -> bool {
    pattern.is_ascii()
        && !pattern.bytes().any(|b| {
            matches!(
                b,
                b'\\' | b'.' | b'+' | b'*' | b'?' | b'(' | b')' | b'|' | b'[' | b']' | b'{' | b'}' | b'^' | b'$'
            )
        })
}

#[inline]
fn contains_ascii_case_insensitive(
    haystack: &[u8],
    needle_lower: &[u8],
    first_lower: u8,
    first_upper: u8,
) -> bool {
    let nlen = needle_lower.len();
    if nlen == 0 {
        return true;
    }
    if haystack.len() < nlen {
        return false;
    }
    let max_start = haystack.len() - nlen;
    let mut pos = 0usize;
    while pos <= max_start {
        let rel = if first_lower == first_upper {
            memchr(first_lower, &haystack[pos..=max_start])
        } else {
            memchr2(first_lower, first_upper, &haystack[pos..=max_start])
        };
        let Some(rel) = rel else {
            return false;
        };
        let idx = pos + rel;
        if haystack[idx..idx + nlen].eq_ignore_ascii_case(needle_lower) {
            return true;
        }
        pos = idx + 1;
    }
    false
}

#[inline]
fn contains_ascii_ci_str(haystack: &str, needle_lower: &str) -> bool {
    let nb = needle_lower.as_bytes();
    if nb.is_empty() {
        return true;
    }
    let first_lo = nb[0].to_ascii_lowercase();
    let first_hi = first_lo.to_ascii_uppercase();
    contains_ascii_case_insensitive(haystack.as_bytes(), nb, first_lo, first_hi)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_roundtrip_and_leap_year() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(
            days_from_civil(2024, 3, 1) - days_from_civil(2024, 2, 29),
            1
        );
        assert_eq!(civil_from_days(days_from_civil(2026, 12, 15)), (2026, 12, 15));
    }

    #[test]
    fn detect_formats_accurately() {
        let nginx_lines = [
            r#"203.0.113.10 - - [15/Dec/2026:12:00:00 +0000] "GET /index.html HTTP/1.1" 200 123 "-" "curl/8.0""#,
            r#"203.0.113.11 - admin [15/Dec/2026:12:00:01 +0000] "POST /login HTTP/1.1" 502 45 "-" "Mozilla/5.0""#,
        ];
        assert_eq!(
            detect_log_format(&nginx_lines, LogFormat::Auto),
            LogFormat::NginxApacheCombined
        );

        let suricata_lines = [
            r#"{"timestamp":"2026-12-15T12:00:00.000000+0000","event_type":"alert","src_ip":"198.51.100.7","alert":{"signature":"ET EXPLOIT Test","severity":1}}"#,
        ];
        assert_eq!(
            detect_log_format(&suricata_lines, LogFormat::Auto),
            LogFormat::JsonlSuricata
        );

        let wazuh_lines = [
            r#"{"timestamp":"2026-12-15T12:00:00Z","rule":{"level":12,"id":"5712","description":"SSH brute"},"agent":{"name":"web-01"}}"#,
        ];
        assert_eq!(
            detect_log_format(&wazuh_lines, LogFormat::Auto),
            LogFormat::JsonlWazuh
        );

        let cloudtrail_lines = [
            r#"{"eventTime":"2026-12-15T12:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey","sourceIPAddress":"198.51.100.9"}"#,
        ];
        assert_eq!(
            detect_log_format(&cloudtrail_lines, LogFormat::Auto),
            LogFormat::JsonlCloudTrail
        );

        let syslog_lines = [
            "Dec 15 12:34:56 web-01 sshd[1234]: Failed password for invalid user admin from 198.51.100.5 port 54321 ssh2",
            "Dec 15 12:34:57 web-01 sshd[1234]: Accepted publickey for deploy from 10.0.0.5 port 51000 ssh2",
        ];
        assert_eq!(
            detect_log_format(&syslog_lines, LogFormat::Auto),
            LogFormat::SyslogAuth
        );

        assert_eq!(
            detect_log_format(&syslog_lines, LogFormat::GenericText),
            LogFormat::GenericText
        );
    }

    #[test]
    fn parse_nginx_combined_and_common() {
        let line = r#"203.0.113.42 - alice [15/Dec/2026:12:34:56 +0200] "GET /api/items?q=1 UNION SELECT 1 HTTP/1.1" 502 4096 "https://ref.test/" "sqlmap/1.7""#;
        let ev = parse_log_line(line, LogFormat::NginxApacheCombined, 2026);
        assert!(ev.parsed);
        assert_eq!(ev.source_ip.as_deref(), Some("203.0.113.42"));
        assert_eq!(ev.user.as_deref(), Some("alice"));
        assert_eq!(ev.method.as_deref(), Some("GET"));
        assert_eq!(ev.path.as_deref(), Some("/api/items?q=1 UNION SELECT 1"));
        assert_eq!(ev.status_code, Some(502));
        assert_eq!(ev.user_agent.as_deref(), Some("sqlmap/1.7"));
        assert!(ev.is_error);
        // 12:34:56 +0200 == 10:34:56 UTC
        assert_eq!(
            ev.epoch_secs,
            parse_iso_timestamp_fast("2026-12-15T10:34:56Z")
        );
    }

    #[test]
    fn parse_syslog_ssh_sudo_and_dnsmasq() {
        let ssh_fail = "Dec 15 12:34:56 web-01 sshd[42]: Failed password for invalid user root from 198.51.100.8 port 2222 ssh2";
        let ev = parse_log_line(ssh_fail, LogFormat::SyslogAuth, 2026);
        assert!(ev.parsed);
        assert!(ev.is_auth_failure);
        assert!(!ev.is_auth_success);
        assert_eq!(ev.process.as_deref(), Some("sshd"));
        assert_eq!(ev.user.as_deref(), Some("root"));
        assert_eq!(ev.source_ip.as_deref(), Some("198.51.100.8"));

        let sudo_line = "Dec  5 08:01:02 web-01 sudo: alice : user NOT in sudoers ; TTY=pts/0 ; USER=root ; COMMAND=/bin/sh";
        let sev = parse_log_line(sudo_line, LogFormat::SyslogAuth, 2026);
        assert!(sev.parsed);
        assert!(sev.is_sudo_or_priv_event);
        assert_eq!(sev.process.as_deref(), Some("sudo"));
        assert_eq!(sev.user.as_deref(), Some("alice"));

        let dns_line = "Dec 15 12:35:00 dns-01 dnsmasq[99]: query[A] beacon.evil.example from 10.1.2.3";
        let dev = parse_log_line(dns_line, LogFormat::SyslogAuth, 2026);
        assert!(dev.parsed);
        assert_eq!(dev.domain.as_deref(), Some("beacon.evil.example"));
        assert_eq!(dev.source_ip.as_deref(), Some("10.1.2.3"));

        let rfc5424 = "<34>1 2026-12-15T12:34:56Z srv01 sshd 123 ID1 - Accepted publickey for ops from 10.2.3.4 port 50000 ssh2";
        let rev = parse_log_line(rfc5424, LogFormat::SyslogAuth, 2026);
        assert!(rev.parsed);
        assert!(rev.is_auth_success);
        assert!(rev.is_error); // PRI 34 -> sev 2 (CRIT)
        assert_eq!(rev.user.as_deref(), Some("ops"));
        assert_eq!(rev.source_ip.as_deref(), Some("10.2.3.4"));
    }

    #[test]
    fn parse_jsonl_siem_formats() {
        let ct = r#"{"eventTime":"2026-12-15T12:34:56Z","eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","sourceIPAddress":"198.51.100.99","userIdentity":{"userName":"ci-bot"}}"#;
        let ev = parse_log_line(ct, LogFormat::JsonlCloudTrail, 2026);
        assert!(ev.parsed);
        assert_eq!(ev.structured_severity, Some(Severity::Critical));
        assert!(ev.is_sudo_or_priv_event);
        assert_eq!(ev.user.as_deref(), Some("ci-bot"));
        assert_eq!(ev.source_ip.as_deref(), Some("198.51.100.99"));
    }

    #[test]
    fn parse_generic_text_and_stack_traces() {
        let trace = "    at com.example.AuthFilter.doFilter(AuthFilter.java:42)";
        let ev = parse_log_line(trace, LogFormat::GenericText, 2026);
        assert!(ev.is_stack_continuation);

        let err_line = "2026-12-15 12:34:56 ERROR database connection refused from 10.9.8.7";
        let ev2 = parse_log_line(err_line, LogFormat::GenericText, 2026);
        assert!(ev2.parsed);
        assert!(ev2.is_error);
        assert_eq!(ev2.source_ip.as_deref(), Some("10.9.8.7"));
        assert!(ev2.epoch_secs.is_some());
    }

    #[test]
    fn timestamp_filters_and_compiled_log_filter() {
        let now = 1_800_000_000i64;
        assert_eq!(parse_timestamp_filter("-30m", now).ok(), Some(now - 1_800));
        assert_eq!(parse_timestamp_filter("-2h", now).ok(), Some(now - 7_200));
        assert_eq!(parse_timestamp_filter("-7d", now).ok(), Some(now - 604_800));
        assert_eq!(parse_timestamp_filter("-90s", now).ok(), Some(now - 90));
        assert!(parse_timestamp_filter("2026-12-15", now).is_ok());
        assert!(parse_timestamp_filter("2026-12-15T12:34:56Z", now).is_ok());
        assert!(parse_timestamp_filter("not-a-timestamp", now).is_err());

        // Fast literal path
        let lit = compile_log_filter("Failed password").unwrap_or_else(|_| unreachable!());
        assert!(lit.matches("Dec 15 12:00:00 h sshd: FAILED PASSWORD for root"));
        assert!(!lit.matches("Dec 15 12:00:00 h sshd: Accepted publickey"));

        // Regex path
        let re = compile_log_filter(r"status=(5\d\d)").unwrap_or_else(|_| unreachable!());
        assert!(re.matches("GET /api STATUS=503"));
        assert!(!re.matches("GET /api STATUS=200"));

        // Reject > 1024 bytes
        let too_long = "a".repeat(1_025);
        assert!(matches!(
            compile_log_filter(&too_long),
            Err(LogForensicsError::InvalidFilterRegex { .. })
        ));
    }
}
