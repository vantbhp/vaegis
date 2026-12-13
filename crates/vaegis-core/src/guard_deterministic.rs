use crate::config::PolicyConfig;
use crate::models::{
    AlertSourceKind, BlindSpot, ComplianceTag, EvidenceSnippet, RedactionHitSummary,
    RemediationDiff, ScanSummary, Severity, Tier, VerificationStatus, VerifiedAlert,
};
use globset::{Glob, GlobSetBuilder};
use ignore::WalkBuilder;
use jiff::Timestamp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Filtering options controlling read-only workspace scanning in `DeterministicScanner`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanOptions {
    pub respect_gitignore: bool,
    pub exclude_globs: Vec<String>,
    pub skip_tests: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            respect_gitignore: true,
            exclude_globs: Vec::new(),
            skip_tests: true,
        }
    }
}

/// Record of a single secret match redacted from text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionHit {
    pub pattern_name: String,
    pub start: usize,
    pub end: usize,
    pub masked_preview: String,
}

struct SecretRule {
    name: &'static str,
    regex: Regex,
    replacement: &'static str,
}

/// Computes Shannon entropy H = -sum(p_i * log2(p_i)) over the byte distribution of `input`.
pub fn shannon_entropy(input: &str) -> f64 {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Deterministic Layer-1 secret redactor masking credentials before prompts, logs, or UI display.
pub struct SecretRedactor {
    rules: Vec<SecretRule>,
    entropy_context_regex: Regex,
    entropy_token_regex: Regex,
    uuid_regex: Regex,
    hash_context_regex: Regex,
    non_secret_context_regex: Regex,
    public_key_context_regex: Regex,
}

impl Default for SecretRedactor {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretRedactor {
    pub fn new() -> Self {
        let rules = vec![
            SecretRule {
                name: "pem_private_key",
                regex: Regex::new(
                    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                )
                .expect("valid pem regex"),
                replacement: "[REDACTED:PEM_PRIVATE_KEY]",
            },
            SecretRule {
                name: "google_api_key",
                regex: Regex::new(r"AIzaSy[0-9A-Za-z_-]{33}").expect("valid google key regex"),
                replacement: "[REDACTED:GOOGLE_API_KEY]",
            },
            SecretRule {
                name: "github_pat_classic",
                regex: Regex::new(r"ghp_[A-Za-z0-9]{20,}").expect("valid ghp regex"),
                replacement: "[REDACTED:GITHUB_PAT]",
            },
            SecretRule {
                name: "github_pat_fine_grained",
                regex: Regex::new(r"github_pat_[A-Za-z0-9_]{20,}")
                    .expect("valid github_pat regex"),
                replacement: "[REDACTED:GITHUB_FINE_PAT]",
            },
            SecretRule {
                name: "aws_access_key_id",
                regex: Regex::new(r"AKIA[0-9A-Z]{16}").expect("valid aws key regex"),
                replacement: "[REDACTED:AWS_ACCESS_KEY]",
            },
            SecretRule {
                name: "aws_secret_access_key",
                regex: Regex::new(
                    r#"(?i)\bAWS_SECRET_ACCESS_KEY\s*[:=]\s*["']?[A-Za-z0-9/+=_-]{16,}["']?"#,
                )
                .expect("valid aws secret key regex"),
                replacement: "[REDACTED:AWS_SECRET_ACCESS_KEY]",
            },
            SecretRule {
                name: "database_credential_uri",
                regex: Regex::new(
                    r#"(?i)(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|rediss?)://[^:\s"'`]+:[^@\s"'`]+@[^\s"'`,;)]+"#,
                )
                .expect("valid db uri regex"),
                replacement: "[REDACTED:DB_CREDENTIAL_URI]",
            },
            SecretRule {
                name: "http_basic_auth_uri",
                regex: Regex::new(
                    r#"(?i)https?://[^:\s"'`/@]+:[^@\s"'`/]+@[^\s"'`,;)]+"#,
                )
                .expect("valid http basic auth uri regex"),
                replacement: "[REDACTED:HTTP_BASIC_AUTH_URI]",
            },
            SecretRule {
                name: "stripe_live_key",
                regex: Regex::new(r"sk_live_[A-Za-z0-9]{16,}").expect("valid stripe live regex"),
                replacement: "[REDACTED:STRIPE_LIVE_KEY]",
            },
            SecretRule {
                name: "stripe_test_key",
                regex: Regex::new(r"sk_test_[A-Za-z0-9]{16,}").expect("valid stripe test regex"),
                replacement: "[REDACTED:STRIPE_TEST_KEY]",
            },
            SecretRule {
                name: "slack_token",
                regex: Regex::new(r"xox[baprs]-[A-Za-z0-9-]{10,}").expect("valid slack regex"),
                replacement: "[REDACTED:SLACK_TOKEN]",
            },
            SecretRule {
                name: "jwt_bearer_token",
                regex: Regex::new(
                    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}",
                )
                .expect("valid jwt regex"),
                replacement: "[REDACTED:JWT_TOKEN]",
            },
        ];

        let entropy_context_regex = Regex::new(
            r"(?i)\b(?:[a-z0-9_-]*(?:secret|token|password|passwd|pwd|bearer|auth(?:orization)?|credential|api_?key|access_?key|private_?key|signing_?key|client_?key|key))\b",
        )
        .expect("valid entropy context regex");
        let entropy_token_regex =
            Regex::new(r"[A-Za-z0-9+/_-]{20,}={0,2}").expect("valid entropy token regex");
        let uuid_regex = Regex::new(
            r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
        )
        .expect("valid uuid regex");
        let hash_context_regex =
            Regex::new(r"(?i)(?:sha-?256\s*[:=]?|\b(?:checksum|hash|digest)\b)")
                .expect("valid hash context regex");
        // Anti-FP allowlist for non-secret pagination/idempotency/accounting tokens (Vigil-inspired)
        let non_secret_context_regex = Regex::new(
            r"(?i)\b(?:next_?token|page_?token|continuation_?token|client_?token|idempotency_?token|token_?count|max_?tokens|token_?type|csrf_?cookie_?name)\b",
        )
        .expect("valid non-secret context regex");
        // Public verification keys (SPKI PEM / SSH public keys) are intentionally public, not secrets
        let public_key_context_regex = Regex::new(
            r"(?i)(?:-----BEGIN [A-Z0-9 ]*PUBLIC KEY-----|\b[a-z0-9_-]*(?:pub_?key|public_?key)[a-z0-9_-]*\b|\bssh-(?:ed25519|rsa|ecdsa)\b)",
        )
        .expect("valid public key context regex");

        Self {
            rules,
            entropy_context_regex,
            entropy_token_regex,
            uuid_regex,
            hash_context_regex,
            non_secret_context_regex,
            public_key_context_regex,
        }
    }

    fn is_pure_hex(token: &str) -> bool {
        !token.is_empty() && token.bytes().all(|b| b.is_ascii_hexdigit())
    }

    /// Scans `text` for high-entropy unknown secret tokens near secret/auth context while
    /// allowlisting UUIDs and SHA-256 checksum/hash digests to avoid false positives.
    fn redact_high_entropy(&self, text: &str, hits: &mut Vec<RedactionHit>) -> String {
        const REPLACEMENT: &str = "[REDACTED_HIGH_ENTROPY]";
        let mut out = String::with_capacity(text.len());
        let mut global_offset = 0usize;

        for line in text.split_inclusive('\n') {
            if !self.entropy_context_regex.is_match(line) {
                out.push_str(line);
                global_offset += line.len();
                continue;
            }

            let mut last_idx = 0usize;
            for m in self.entropy_token_regex.find_iter(line) {
                let tok = m.as_str();
                if tok.len() < 20 {
                    continue;
                }

                // Skip tokens inside already-redacted markers like [REDACTED:...]
                let before_tok = &line[..m.start()];
                if before_tok.ends_with("[REDACTED:")
                    || before_tok.ends_with("[REDACTED_")
                    || tok.starts_with("REDACTED")
                {
                    continue;
                }

                // Skip filesystem paths starting with '/'
                if tok.starts_with('/') {
                    continue;
                }

                // Allowlist 1: UUIDs
                if self.uuid_regex.is_match(tok) {
                    continue;
                }

                // Require secret/key/token/password/bearer/auth context within 64 bytes before token
                let ctx_start = m.start().saturating_sub(64);
                let mut ctx_start_char = ctx_start;
                while ctx_start_char < m.start() && !line.is_char_boundary(ctx_start_char) {
                    ctx_start_char += 1;
                }
                let prefix_window = &line[ctx_start_char..m.start()];
                if !self.entropy_context_regex.is_match(prefix_window) {
                    continue;
                }

                let pure_hex = Self::is_pure_hex(tok);

                // Allowlist 2: SHA-256 hex digests (64 hex chars after sha256:/checksum/hash)
                if pure_hex && tok.len() == 64 && self.hash_context_regex.is_match(prefix_window) {
                    continue;
                }

                // Allowlist 3: Public keys (Ed25519/RSA/SPKI PUBLIC KEY) are not private secrets
                if self.public_key_context_regex.is_match(prefix_window)
                    || self.public_key_context_regex.is_match(line)
                {
                    continue;
                }

                // Allowlist 4: Pagination, idempotency, and token-budget metadata keys
                if self.non_secret_context_regex.is_match(prefix_window) {
                    continue;
                }

                let entropy = shannon_entropy(tok);
                let is_high_entropy = if pure_hex {
                    tok.len() >= 32 && entropy >= 3.5
                } else {
                    entropy >= 4.5
                };

                if is_high_entropy {
                    out.push_str(&line[last_idx..m.start()]);
                    out.push_str(REPLACEMENT);
                    hits.push(RedactionHit {
                        pattern_name: "high_entropy_secret".to_string(),
                        start: global_offset + m.start(),
                        end: global_offset + m.end(),
                        masked_preview: REPLACEMENT.to_string(),
                    });
                    last_idx = m.end();
                }
            }

            out.push_str(&line[last_idx..]);
            global_offset += line.len();
        }

        out
    }

    /// Masks 100% of matching secrets (deterministic rules + context-aware Shannon entropy)
    /// and returns both the redacted output and hit metadata.
    pub fn redact(&self, input: &str) -> (String, Vec<RedactionHit>) {
        let mut current = input.to_string();
        let mut hits = Vec::new();

        for rule in &self.rules {
            let matches: Vec<(usize, usize)> = rule
                .regex
                .find_iter(&current)
                .map(|m| (m.start(), m.end()))
                .collect();

            if !matches.is_empty() {
                for (start, end) in matches {
                    hits.push(RedactionHit {
                        pattern_name: rule.name.to_string(),
                        start,
                        end,
                        masked_preview: rule.replacement.to_string(),
                    });
                }
                current = rule
                    .regex
                    .replace_all(&current, rule.replacement)
                    .into_owned();
            }
        }

        current = self.redact_high_entropy(&current, &mut hits);

        (current, hits)
    }

    /// Masks all secrets across multi-line text while preserving exact line counts so
    /// downstream line-indexed context slicers (`±25L`) never shift line numbers or leak
    /// boundary-straddling credentials (such as multi-line PEM private keys).
    pub fn redact_preserving_lines(&self, input: &str) -> (String, Vec<RedactionHit>) {
        let mut current = input.to_string();
        let mut hits = Vec::new();

        for rule in &self.rules {
            let matches: Vec<(usize, usize)> = rule
                .regex
                .find_iter(&current)
                .map(|m| (m.start(), m.end()))
                .collect();

            if !matches.is_empty() {
                for (start, end) in &matches {
                    hits.push(RedactionHit {
                        pattern_name: rule.name.to_string(),
                        start: *start,
                        end: *end,
                        masked_preview: rule.replacement.to_string(),
                    });
                }
                current = rule
                    .regex
                    .replace_all(&current, |caps: &regex::Captures<'_>| {
                        let matched = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                        let newline_count = matched.bytes().filter(|&b| b == b'\n').count();
                        if newline_count == 0 {
                            rule.replacement.to_string()
                        } else {
                            let mut preserved = Vec::with_capacity(newline_count + 1);
                            for _ in 0..=newline_count {
                                preserved.push(rule.replacement);
                            }
                            preserved.join("\n")
                        }
                    })
                    .into_owned();
            }
        }

        current = self.redact_high_entropy(&current, &mut hits);
        (current, hits)
    }
}

/// Candidate finding (e.g. from static pass or LLM output) awaiting deterministic verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateFinding {
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub code_snippet: Vec<String>,
    pub cwe_id: String,
    pub cve_id: Option<String>,
}

/// Deterministic verifier that anchors findings to real workspace files and rejects hallucinations.
pub struct EvidenceVerifier {
    cwe_regex: Regex,
    cve_regex: Regex,
}

impl Default for EvidenceVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl EvidenceVerifier {
    pub fn new() -> Self {
        Self {
            cwe_regex: Regex::new(r"^CWE-\d{1,5}$").expect("valid cwe regex"),
            cve_regex: Regex::new(r"^CVE-(?:19|20)\d{2}-\d{4,7}$").expect("valid cve regex"),
        }
    }

    /// Verifies that the finding points to an existing file inside `workspace_root`,
    /// valid line bounds, matching source lines, and well-formed CWE/CVE identifiers.
    pub fn verify(&self, workspace_root: &Path, candidate: &CandidateFinding) -> VerificationStatus {
        if !self.cwe_regex.is_match(candidate.cwe_id.trim()) {
            return VerificationStatus::UnverifiedHallucination(format!(
                "invalid CWE format: '{}'",
                candidate.cwe_id
            ));
        }

        if let Some(cve) = &candidate.cve_id {
            if !self.cve_regex.is_match(cve.trim()) {
                return VerificationStatus::UnverifiedHallucination(format!(
                    "invalid CVE format: '{}'",
                    cve
                ));
            }
        }

        if candidate.line_start == 0 || candidate.line_end < candidate.line_start {
            return VerificationStatus::UnverifiedHallucination(format!(
                "invalid line range {}..={}",
                candidate.line_start, candidate.line_end
            ));
        }

        let canonical_root = match fs::canonicalize(workspace_root) {
            Ok(p) => p,
            Err(e) => {
                return VerificationStatus::UnverifiedHallucination(format!(
                    "workspace root cannot be resolved: {}",
                    e
                ))
            }
        };

        let raw_target = Path::new(&candidate.file_path);
        if raw_target
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return VerificationStatus::UnverifiedHallucination(
                "path traversal ('..') detected in candidate file path".to_string(),
            );
        }

        let resolved_candidate = if raw_target.is_absolute() {
            raw_target.to_path_buf()
        } else {
            canonical_root.join(raw_target)
        };

        let canonical_file = match fs::canonicalize(&resolved_candidate) {
            Ok(p) => p,
            Err(_) => {
                return VerificationStatus::UnverifiedHallucination(format!(
                    "referenced file does not exist: '{}'",
                    candidate.file_path
                ))
            }
        };

        if !canonical_file.starts_with(&canonical_root) {
            return VerificationStatus::UnverifiedHallucination(
                "candidate path escapes workspace root".to_string(),
            );
        }

        let content = match fs::read_to_string(&canonical_file) {
            Ok(c) => c,
            Err(e) => {
                return VerificationStatus::UnverifiedHallucination(format!(
                    "unable to read candidate file as UTF-8: {}",
                    e
                ))
            }
        };

        let file_lines: Vec<&str> = content.lines().collect();
        if candidate.line_end > file_lines.len() {
            return VerificationStatus::UnverifiedHallucination(format!(
                "line_end {} exceeds actual file length {}",
                candidate.line_end,
                file_lines.len()
            ));
        }

        let expected_slice = &file_lines[(candidate.line_start - 1)..candidate.line_end];
        if candidate.code_snippet.is_empty() {
            return VerificationStatus::UnverifiedHallucination(
                "candidate snippet is empty".to_string(),
            );
        }

        if candidate.code_snippet.len() != expected_slice.len() {
            return VerificationStatus::UnverifiedHallucination(format!(
                "snippet line count ({}) does not match range length ({})",
                candidate.code_snippet.len(),
                expected_slice.len()
            ));
        }

        for (idx, (claimed, actual)) in candidate
            .code_snippet
            .iter()
            .zip(expected_slice.iter())
            .enumerate()
        {
            if claimed.trim() != actual.trim() {
                return VerificationStatus::UnverifiedHallucination(format!(
                    "line {} snippet mismatch against disk contents",
                    candidate.line_start + idx
                ));
            }
        }

        VerificationStatus::Verified
    }
}

struct PatternDetector {
    rule_id: &'static str,
    title: &'static str,
    severity: Severity,
    cwe_id: &'static str,
    cve_id: Option<&'static str>,
    mitre_attack: Option<&'static str>,
    compliance_tags: Vec<ComplianceTag>,
    regex: Regex,
    why_it_matters: &'static str,
    remediation_title: &'static str,
    remediation_replacement: &'static str,
}

/// Read-only deterministic static security scanner producing verified alerts and diffs.
pub struct DeterministicScanner {
    redactor: SecretRedactor,
    verifier: EvidenceVerifier,
    pem_block_regex: Regex,
    detectors: Vec<PatternDetector>,
}

impl Default for DeterministicScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl DeterministicScanner {
    pub fn new() -> Self {
        let detectors = vec![
            PatternDetector {
                rule_id: "VAEGIS-SQLI-001",
                title: "SQL String Interpolation / Unparameterized Query",
                severity: Severity::Critical,
                cwe_id: "CWE-89",
                cve_id: None,
                mitre_attack: Some("T1190"),
                compliance_tags: vec![ComplianceTag::Tt09Nhnn, ComplianceTag::Nd13D23],
                regex: Regex::new(
                    r#"(?i)(format!\s*\(\s*"\s*(SELECT|INSERT|UPDATE|DELETE)\b[^"]*\{|f"\s*(SELECT|INSERT|UPDATE|DELETE)\b[^"]*\{|f'\s*(SELECT|INSERT|UPDATE|DELETE)\b[^']*\{|`\s*(SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|"\s*(SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*\+\s*[a-zA-Z_]|'\s*(SELECT|INSERT|UPDATE|DELETE)\b[^']*'\s*\+\s*[a-zA-Z_])"#,
                )
                .expect("valid sqli regex"),
                why_it_matters: "Dynamic SQL string interpolation allows attackers to break out of query literals, bypass authentication, or exfiltrate regulated customer/banking data.",
                remediation_title: "Use Parameterized Prepared Statements",
                remediation_replacement: "// Bind parameters safely via prepared statement placeholders (?1, $1)",
            },
            PatternDetector {
                rule_id: "VAEGIS-PICKLE-002",
                title: "Unsafe Pickle / torch.load Weight Deserialization",
                severity: Severity::Critical,
                cwe_id: "CWE-502",
                cve_id: Some("CVE-2026-15976"),
                mitre_attack: Some("T1203"),
                compliance_tags: vec![ComplianceTag::LuatAi2026, ComplianceTag::Tt09Nhnn],
                regex: Regex::new(
                    r#"(?i)(torch\.load\s*\([^)]*(?:\.bin|\.pt|\.pth|\.ckpt|\.pkl)|pickle\.loads?\s*\()"#,
                )
                .expect("valid pickle regex"),
                why_it_matters: "Loading unverified pickle checkpoints (.bin/.pt/.ckpt/.pkl) executes arbitrary Python opcodes during deserialization (CVE-2026-15976).",
                remediation_title: "Migrate to SafeTensors / GGUF with SHA-256 Verification",
                remediation_replacement: "from safetensors.torch import load_file  # Verify SHA-256 before loading",
            },
            PatternDetector {
                rule_id: "VAEGIS-INJ-003",
                title: "Dynamic Code or Shell Execution Sink",
                severity: Severity::High,
                cwe_id: "CWE-94",
                cve_id: None,
                mitre_attack: Some("T1059"),
                compliance_tags: vec![ComplianceTag::LuatAnm, ComplianceTag::Tt09Nhnn],
                regex: Regex::new(
                    r#"(?i)((?:^|[^.\w])(?:eval|exec)\s*\(\s*(?:[^"'\n`)]*[a-zA-Z_][a-zA-Z0-9_]*|[^)\n]*(?:\+|\$\{))|\b(?:child_process|cp|shell)\s*\.\s*exec(?:Sync|File|FileSync)?\s*\(|\bexecSync\s*\(|Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|subprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True|os\.system\s*\()"#,
                )
                .expect("valid exec regex"),
                why_it_matters: "Evaluating dynamic strings or spawning shell subcommands enables remote code execution if untrusted input reaches the sink.",
                remediation_title: "Replace Dynamic Execution with Parameterized Argument Arrays",
                remediation_replacement: "subprocess.run([binary, arg1], shell=False, check=True)",
            },
            PatternDetector {
                rule_id: "VAEGIS-TLS-004",
                title: "Disabled TLS Certificate Verification",
                severity: Severity::High,
                cwe_id: "CWE-295",
                cve_id: None,
                mitre_attack: Some("T1557"),
                compliance_tags: vec![ComplianceTag::Tt09Nhnn, ComplianceTag::LuatAnm],
                regex: Regex::new(
                    r#"(?i)(danger_accept_invalid_certs\s*\(\s*true\s*\)|verify\s*=\s*False\b|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["'])"#,
                )
                .expect("valid tls regex"),
                why_it_matters: "Disabling certificate validation exposes internal banking/enterprise traffic to man-in-the-middle interception and credential theft.",
                remediation_title: "Enforce Strict TLS Certificate & Hostname Verification",
                remediation_replacement: "// Enforce system/pinned CA verification (verify=True / Strict TLS)",
            },
            PatternDetector {
                rule_id: "VAEGIS-IDOR-005",
                title: "Potential Missing Ownership / Authorization Check (IDOR)",
                severity: Severity::Medium,
                cwe_id: "CWE-639",
                cve_id: None,
                mitre_attack: Some("T1078"),
                compliance_tags: vec![ComplianceTag::Nd13D23, ComplianceTag::Tt09Nhnn],
                regex: Regex::new(
                    r#"(?i)(find_by_id\s*\(\s*(?:req\.params\.id|params\.id|id)\s*\).*(?:no[-_ ]?auth|skip[-_ ]?owner|unauthenticated)|missing_owner_check|bypass_ownership_check)"#,
                )
                .expect("valid idor regex"),
                why_it_matters: "Fetching sensitive records by user-controlled object IDs without verifying tenant/owner scope enables horizontal privilege escalation and personal data exposure.",
                remediation_title: "Scope Lookup by Authenticated Principal / Tenant ID",
                remediation_replacement: "repo.find_by_id_and_owner(id, auth_ctx.user_id)?",
            },
        ];

        let pem_block_regex = Regex::new(
            r"(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----.*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
        )
        .expect("valid multiline pem regex");

        Self {
            redactor: SecretRedactor::new(),
            verifier: EvidenceVerifier::new(),
            pem_block_regex,
            detectors,
        }
    }

    fn is_scannable_extension(path: &Path) -> bool {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            let lower = name.to_ascii_lowercase();
            if lower == ".env"
                || lower.starts_with(".env.")
                || lower == "dockerfile"
                || lower.starts_with("dockerfile.")
            {
                return true;
            }
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        matches!(
            ext.as_str(),
            "rs" | "py"
                | "js"
                | "mjs"
                | "cjs"
                | "ts"
                | "tsx"
                | "jsx"
                | "go"
                | "java"
                | "kt"
                | "c"
                | "cpp"
                | "h"
                | "rb"
                | "php"
                | "cs"
                | "swift"
                | "sh"
                | "ps1"
                | "env"
                | "yml"
                | "yaml"
                | "toml"
                | "json"
                | "sql"
                | "tf"
                | "hcl"
                | "tfvars"
                | "conf"
                | "cfg"
                | "ini"
                | "pem"
                | "key"
                | "p8"
                | "pkcs8"
                | "crt"
        )
    }

    fn is_test_dir(entry_name: &str) -> bool {
        matches!(
            entry_name.to_ascii_lowercase().as_str(),
            "tests" | "__tests__" | "testdata" | "fixtures"
        )
    }

    fn is_test_filename(path: &Path) -> bool {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        let lower = name.to_ascii_lowercase();
        lower.ends_with("_test.go")
            || lower.ends_with("_test.rs")
            || lower.contains(".test.")
            || lower.contains(".spec.")
            || (lower.starts_with("test_") && lower.ends_with(".py"))
    }

    /// Computes a per-line boolean mask indicating lines skipped due to `vaegis:ignore`
    /// or Rust `#[cfg(test)]` blocks (when `skip_tests == true` and file ends with `.rs`).
    fn compute_skipped_line_mask(file_label: &str, lines: &[&str], skip_tests: bool) -> Vec<bool> {
        let mut mask = vec![false; lines.len()];
        let is_rust = file_label.to_ascii_lowercase().ends_with(".rs");

        let mut pending_cfg_test = false;
        let mut in_cfg_test_block = false;
        let mut brace_depth: usize = 0;

        for (idx, line) in lines.iter().enumerate() {
            if line.contains("vaegis:ignore") {
                mask[idx] = true;
            }

            if !skip_tests || !is_rust {
                continue;
            }

            let trimmed = line.trim();
            if !in_cfg_test_block && !pending_cfg_test {
                if trimmed.starts_with("#[cfg(test)]")
                    || trimmed.starts_with("#[cfg(all(test,")
                    || trimmed.contains("#[cfg(test)]")
                {
                    pending_cfg_test = true;
                    mask[idx] = true;
                    // Check if the opening `{` or `;` is on the same line as `#[cfg(test)]`
                    Self::advance_rust_brace_state(
                        line,
                        &mut pending_cfg_test,
                        &mut in_cfg_test_block,
                        &mut brace_depth,
                    );
                }
            } else {
                mask[idx] = true;
                Self::advance_rust_brace_state(
                    line,
                    &mut pending_cfg_test,
                    &mut in_cfg_test_block,
                    &mut brace_depth,
                );
            }
        }

        mask
    }

    /// Tracks `{` / `}` depth on a single Rust source line while ignoring `//` comments
    /// and quoted string/char literals so braces inside test fixtures cannot desync depth.
    fn advance_rust_brace_state(
        line: &str,
        pending_cfg_test: &mut bool,
        in_cfg_test_block: &mut bool,
        brace_depth: &mut usize,
    ) {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut in_string = false;
        let mut escaped = false;

        while i < bytes.len() {
            let b = bytes[i];
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }

            // Stop at line comment `//`
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }

            // Handle raw string prefix `r#*"`
            if b == b'r' {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j] == b'#' {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    let hashes = j - (i + 1);
                    i = j + 1;
                    // Scan until closing `"` followed by `hashes` `#` chars on this line
                    while i < bytes.len() {
                        if bytes[i] == b'"' {
                            let mut k = 0usize;
                            while k < hashes && i + 1 + k < bytes.len() && bytes[i + 1 + k] == b'#' {
                                k += 1;
                            }
                            if k == hashes {
                                i = i + 1 + k;
                                break;
                            }
                        }
                        i += 1;
                    }
                    continue;
                }
            }

            if b == b'"' {
                in_string = true;
                i += 1;
                continue;
            }

            // Skip single-character literals like `'{'` or `'}'`
            if b == b'\'' {
                if i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                    i += 3;
                    continue;
                }
                if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                    i += 4;
                    continue;
                }
            }

            if b == b'{' {
                *brace_depth += 1;
                if *pending_cfg_test {
                    *pending_cfg_test = false;
                    *in_cfg_test_block = true;
                }
            } else if b == b'}' {
                if *brace_depth > 0 {
                    *brace_depth -= 1;
                    if *brace_depth == 0 && *in_cfg_test_block {
                        *in_cfg_test_block = false;
                    }
                }
            } else if b == b';' && *pending_cfg_test && *brace_depth == 0 {
                // Single-statement item like `#[cfg(test)] mod tests;` or `#[cfg(test)] use foo;`
                *pending_cfg_test = false;
            }

            i += 1;
        }
    }

    fn remediation_replacement_for_file(det: &PatternDetector, file_label: &str) -> &'static str {
        if det.rule_id == "VAEGIS-INJ-003" {
            let ext = Path::new(file_label)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            return match ext.as_str() {
                "js" | "ts" | "tsx" | "jsx" | "mjs" | "cjs" => {
                    "execFileSync(binary, [arg1], { shell: false }); // Avoid eval() and shell interpolation"
                }
                "java" | "kt" => {
                    "new ProcessBuilder(binary, arg1).start(); // Avoid Runtime.exec(String)"
                }
                _ => det.remediation_replacement,
            };
        }
        det.remediation_replacement
    }

    fn should_skip_dir(entry_name: &str) -> bool {
        matches!(
            entry_name,
            ".git"
                | "target"
                | "node_modules"
                | ".venv"
                | "venv"
                | "__pycache__"
                | "dist"
                | "build"
                | ".next"
        )
    }

    /// Scans an in-memory snippet (used by `/v1/security/triage` and unit tests).
    pub fn scan_snippet(&self, file_label: &str, content: &str) -> (Vec<VerifiedAlert>, usize) {
        self.scan_snippet_with_options(file_label, content, false)
    }

    /// Scans an in-memory snippet with optional Rust `#[cfg(test)]` skipping and `vaegis:ignore` support.
    pub fn scan_snippet_with_options(
        &self,
        file_label: &str,
        content: &str,
        skip_tests: bool,
    ) -> (Vec<VerifiedAlert>, usize) {
        let mut alerts = Vec::new();
        let mut redacted_count = 0usize;
        let lines: Vec<&str> = content.lines().collect();
        let skip_mask = Self::compute_skipped_line_mask(file_label, &lines, skip_tests);
        let mut pem_covered_lines: std::collections::HashSet<usize> =
            std::collections::HashSet::new();

        // 0. Full-snippet multi-line PEM private key block detection (catches RSA/EC/OPENSSH/ENCRYPTED/PKCS#8 PEM blocks)
        for m in self.pem_block_regex.find_iter(content) {
            let line_start = content[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            let line_end = content[..m.end()].bytes().filter(|&b| b == b'\n').count() + 1;
            let start_idx = line_start.saturating_sub(1);
            let end_idx = line_end.min(skip_mask.len());
            if start_idx < end_idx && skip_mask[start_idx..end_idx].iter().all(|&s| s) {
                continue;
            }
            for ln in line_start..=line_end {
                pem_covered_lines.insert(ln);
            }
            redacted_count += 1;

            let masked = "[REDACTED:PEM_PRIVATE_KEY]".to_string();
            let diff = RemediationDiff {
                title: "Remove Hardcoded PEM Private Key & Rotate Credential Immediately"
                    .to_string(),
                removed_lines: vec![masked.clone()],
                added_lines: vec![
                    "// Load private key from HSM / KMS / local encrypted vault and revoke exposed key"
                        .to_string(),
                ],
                unified_diff: format!(
                    "- {}\n+ // Load private key from HSM / KMS / local encrypted vault and revoke exposed key",
                    masked
                ),
            };

            alerts.push(VerifiedAlert {
                id: format!("VAEGIS-SECRET-{:04}", alerts.len() + 1),
                title: "Hardcoded Credential Detected (pem_private_key)".to_string(),
                severity: Severity::Critical,
                cwe_id: "CWE-798".to_string(),
                cve_id: None,
                mitre_attack: Some("T1552.004".to_string()),
                compliance_tags: vec![ComplianceTag::Tt09Nhnn, ComplianceTag::Nd13D23],
                evidence: EvidenceSnippet {
                    file_path: file_label.to_string(),
                    line_start,
                    line_end,
                    code_lines: vec![masked.clone()],
                    verified: true,
                    verification_note: Some(
                        "Verified & redacted multi-line PEM block by Layer-1 Guard".to_string(),
                    ),
                },
                why_it_matters: "Committed or hardcoded PEM private keys allow immediate impersonation and decryption; exposed keys must be revoked and rotated immediately.".to_string(),
                remediation: diff,
                verification_status: VerificationStatus::Verified,
                false_positive: false,
                source_kind: AlertSourceKind::StaticSast,
                exact_quote: Some(masked.clone()),
                redaction_hits: vec![RedactionHitSummary {
                    pattern_name: "pem_private_key".to_string(),
                    count: 1,
                    masked_preview: masked,
                }],
                suggested_containment_cmd: None,
                package_name: None,
                package_version: None,
                fixed_in: None,
                evidence_source: Some("sast:pem_block".to_string()),
                is_cisa_kev: false,
                kev_ransomware: false,
                crown_jewel: false,
            });
        }

        for (idx, raw_line) in lines.iter().enumerate() {
            if skip_mask[idx] {
                continue;
            }
            let line_no = idx + 1;

            // 1. Line-level secret detection (skip lines already captured as a full PEM block)
            if !pem_covered_lines.contains(&line_no) {
                let (redacted_line, hits) = self.redactor.redact(raw_line);
                if !hits.is_empty() {
                    redacted_count += hits.len();
                    let patterns: Vec<String> =
                        hits.iter().map(|h| h.pattern_name.clone()).collect();
                    let diff = RemediationDiff {
                        title: "Remove Hardcoded Secret & Rotate Credential Immediately"
                            .to_string(),
                        removed_lines: vec![redacted_line.clone()],
                        added_lines: vec![
                            "// Load secret from environment / local vault and revoke exposed credential"
                                .to_string(),
                        ],
                        unified_diff: format!(
                            "- {}\n+ // Load secret from environment / local vault and revoke exposed credential",
                            redacted_line
                        ),
                    };

                    alerts.push(VerifiedAlert {
                        id: format!("VAEGIS-SECRET-{:04}", alerts.len() + 1),
                        title: format!("Hardcoded Credential Detected ({})", patterns.join(", ")),
                        severity: Severity::Critical,
                        cwe_id: "CWE-798".to_string(),
                        cve_id: None,
                        mitre_attack: Some("T1552.001".to_string()),
                        compliance_tags: vec![ComplianceTag::Tt09Nhnn, ComplianceTag::Nd13D23],
                        evidence: EvidenceSnippet {
                            file_path: file_label.to_string(),
                            line_start: line_no,
                            line_end: line_no,
                            code_lines: vec![redacted_line.clone()],
                            verified: true,
                            verification_note: Some("Verified & redacted by Layer-1 Guard".to_string()),
                        },
                        why_it_matters: "Committed or hardcoded credentials lead to irreversible compromise; exposed keys must be revoked and rotated immediately.".to_string(),
                        remediation: diff,
                        verification_status: VerificationStatus::Verified,
                        false_positive: false,
                        source_kind: AlertSourceKind::StaticSast,
                        exact_quote: Some(redacted_line.clone()),
                        redaction_hits: hits
                            .iter()
                            .map(|h| RedactionHitSummary {
                                pattern_name: h.pattern_name.clone(),
                                count: 1,
                                masked_preview: h.masked_preview.clone(),
                            })
                            .collect(),
                        suggested_containment_cmd: None,
                        package_name: None,
                        package_version: None,
                        fixed_in: None,
                        evidence_source: Some("sast:secret_redactor".to_string()),
                        is_cisa_kev: false,
                        kev_ransomware: false,
                        crown_jewel: false,
                    });
                }
            }

            // Skip static code-pattern scanning on comments and regex definition strings inside scanners.
            // (Secret detection above still runs on comments.)
            let trimmed = raw_line.trim();
            if trimmed.starts_with("r#\"")
                || trimmed.starts_with("Regex::new(")
                || trimmed.starts_with('#')
                || trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
            {
                continue;
            }

            // 2. High-signal vulnerability pattern detection
            for det in &self.detectors {
                if det.regex.is_match(raw_line) {
                    let safe_line = self.redactor.redact(raw_line).0;
                    let replacement = Self::remediation_replacement_for_file(det, file_label);
                    let diff = RemediationDiff {
                        title: det.remediation_title.to_string(),
                        removed_lines: vec![safe_line.clone()],
                        added_lines: vec![replacement.to_string()],
                        unified_diff: format!("- {}\n+ {}", safe_line, replacement),
                    };

                    alerts.push(VerifiedAlert {
                        id: format!("{}-{:04}", det.rule_id, alerts.len() + 1),
                        title: det.title.to_string(),
                        severity: det.severity,
                        cwe_id: det.cwe_id.to_string(),
                        cve_id: det.cve_id.map(|s| s.to_string()),
                        mitre_attack: det.mitre_attack.map(|s| s.to_string()),
                        compliance_tags: det.compliance_tags.clone(),
                        evidence: EvidenceSnippet {
                            file_path: file_label.to_string(),
                            line_start: line_no,
                            line_end: line_no,
                            code_lines: vec![safe_line.clone()],
                            verified: true,
                            verification_note: Some("Verified against source line".to_string()),
                        },
                        why_it_matters: det.why_it_matters.to_string(),
                        remediation: diff,
                        verification_status: VerificationStatus::Verified,
                        false_positive: false,
                        source_kind: AlertSourceKind::StaticSast,
                        exact_quote: Some(safe_line),
                        redaction_hits: Vec::new(),
                        suggested_containment_cmd: None,
                        package_name: None,
                        package_version: None,
                        fixed_in: None,
                        evidence_source: Some(format!("sast:{}", det.rule_id)),
                        is_cisa_kev: false,
                        kev_ransomware: false,
                        crown_jewel: false,
                    });
                }
            }
        }

        (alerts, redacted_count)
    }

    /// Performs a read-only recursive scan of `root` using default enterprise filtering options.
    pub fn scan_directory(&self, root: &Path, tier: Tier) -> anyhow::Result<ScanSummary> {
        self.scan_directory_with_options(root, tier, &ScanOptions::default())
    }

    /// Performs a read-only recursive scan of `root` honoring `.gitignore`/`.ignore`/`.vaegisignore`,
    /// optional `exclude_globs`, test-file/block filtering, and verifies all findings against disk.
    pub fn scan_directory_with_options(
        &self,
        root: &Path,
        tier: Tier,
        options: &ScanOptions,
    ) -> anyhow::Result<ScanSummary> {
        let canonical_root = fs::canonicalize(root)?;
        let mut scanned_files = 0usize;
        let mut skipped_files = 0usize;
        let mut filtered_benign_count = 0usize;
        let mut hallucination_rejected_count = 0usize;
        let mut redacted_secrets_count = 0usize;
        let mut all_alerts = Vec::new();
        let mut blind_spots = Vec::new();

        let mut glob_builder = GlobSetBuilder::new();
        for pat in &options.exclude_globs {
            let trimmed = pat.trim();
            if !trimmed.is_empty() {
                glob_builder.add(Glob::new(trimmed)?);
            }
        }
        let exclude_set = glob_builder.build()?;

        let mut walk_builder = WalkBuilder::new(&canonical_root);
        // Visit dotfiles like `.env` and `.env.production` while skipping ignored dirs explicitly.
        walk_builder.hidden(false).follow_links(false);
        if options.respect_gitignore {
            walk_builder
                .git_ignore(true)
                .git_global(true)
                .git_exclude(true)
                .ignore(true)
                .require_git(false)
                .add_custom_ignore_filename(".vaegisignore");
        } else {
            walk_builder
                .git_ignore(false)
                .git_global(false)
                .git_exclude(false)
                .ignore(false)
                .parents(false);
        }

        let skip_tests = options.skip_tests;
        walk_builder.filter_entry(move |e| {
            if e.depth() > 0 && e.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                if let Some(name) = e.file_name().to_str() {
                    if Self::should_skip_dir(name) || (skip_tests && Self::is_test_dir(name)) {
                        return false;
                    }
                }
            }
            true
        });

        for entry_res in walk_builder.build() {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    skipped_files += 1;
                    blind_spots.push(BlindSpot {
                        path: canonical_root.display().to_string(),
                        stage: "sast".to_string(),
                        reason: format!("directory_walk_error: {err}"),
                    });
                    continue;
                }
            };
            let path = entry.path();
            if entry.file_type().map(|ft| ft.is_symlink()).unwrap_or(false) {
                if Self::is_scannable_extension(path) {
                    let rel_str = path
                        .strip_prefix(&canonical_root)
                        .unwrap_or(path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    skipped_files += 1;
                    blind_spots.push(BlindSpot {
                        path: rel_str,
                        stage: "sast".to_string(),
                        reason: "symlink_rejected".to_string(),
                    });
                }
                continue;
            }
            if !entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
                continue;
            }
            let rel_str = if canonical_root.is_file() {
                path.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"))
            } else {
                let rel_path: PathBuf = path
                    .strip_prefix(&canonical_root)
                    .unwrap_or(path)
                    .to_path_buf();
                rel_path.to_string_lossy().replace('\\', "/")
            };

            if !exclude_set.is_empty()
                && (exclude_set.is_match(&rel_str) || exclude_set.is_match(path))
            {
                continue;
            }
            if options.skip_tests && Self::is_test_filename(path) {
                continue;
            }
            if !Self::is_scannable_extension(path) {
                continue;
            }

            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(err) => {
                    skipped_files += 1;
                    blind_spots.push(BlindSpot {
                        path: rel_str,
                        stage: "sast".to_string(),
                        reason: format!("metadata_unreadable: {err}"),
                    });
                    continue;
                }
            };
            if meta.len() > 2 * 1024 * 1024 {
                skipped_files += 1;
                blind_spots.push(BlindSpot {
                    path: rel_str,
                    stage: "sast".to_string(),
                    reason: format!("file_too_large ({} bytes > 2 MiB)", meta.len()),
                });
                continue;
            }

            let content = match fs::read_to_string(path) {
                Ok(c) => c,
                Err(err) => {
                    skipped_files += 1;
                    blind_spots.push(BlindSpot {
                        path: rel_str,
                        stage: "sast".to_string(),
                        reason: format!("unreadable_or_non_utf8: {err}"),
                    });
                    continue;
                }
            };

            scanned_files += 1;
            let verify_root: &Path = if canonical_root.is_file() {
                canonical_root.parent().unwrap_or(&canonical_root)
            } else {
                &canonical_root
            };

            let (mut file_alerts, file_redacted) =
                self.scan_snippet_with_options(&rel_str, &content, options.skip_tests);
            redacted_secrets_count += file_redacted;

            if file_alerts.is_empty() {
                filtered_benign_count += 1;
                continue;
            }

            let raw_lines: Vec<&str> = content.lines().collect();
            for alert in &mut file_alerts {
                // Verify non-secret findings strictly against disk via EvidenceVerifier.
                // For secret findings, the stored evidence is intentionally redacted,
                // so we verify the raw lines exist at the exact disk location.
                let start_idx = alert.evidence.line_start.saturating_sub(1);
                let end_idx = alert.evidence.line_end.min(raw_lines.len());
                let disk_lines: Vec<String> = if start_idx < end_idx {
                    raw_lines[start_idx..end_idx]
                        .iter()
                        .map(|l| (*l).to_string())
                        .collect()
                } else {
                    Vec::new()
                };
                let candidate = CandidateFinding {
                    file_path: alert.evidence.file_path.clone(),
                    line_start: alert.evidence.line_start,
                    line_end: alert.evidence.line_end,
                    code_snippet: disk_lines,
                    cwe_id: alert.cwe_id.clone(),
                    cve_id: alert.cve_id.clone(),
                };

                let status = self.verifier.verify(verify_root, &candidate);
                if status.is_verified() {
                    alert.verification_status = VerificationStatus::Verified;
                    alert.evidence.verified = true;
                } else {
                    hallucination_rejected_count += 1;
                    alert.verification_status = status;
                    alert.evidence.verified = false;
                }
            }

            all_alerts.extend(
                file_alerts
                    .into_iter()
                    .filter(|a| a.verification_status.is_verified()),
            );
        }

        // Highest severity first, then deterministic path + line ordering.
        all_alerts.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.evidence.file_path.cmp(&b.evidence.file_path))
                .then_with(|| a.evidence.line_start.cmp(&b.evidence.line_start))
        });

        // Renumber alert IDs sequentially globally so multi-file scans never emit duplicate IDs.
        for (idx, alert) in all_alerts.iter_mut().enumerate() {
            let prefix = alert
                .id
                .rsplit_once('-')
                .map(|(p, _)| p)
                .unwrap_or(alert.id.as_str());
            alert.id = format!("{}-{:04}", prefix, idx + 1);
        }

        Ok(ScanSummary {
            target_path: canonical_root.display().to_string(),
            scanned_files,
            skipped_files,
            alerts: all_alerts,
            filtered_benign_count,
            hallucination_rejected_count,
            redacted_secrets_count,
            scanned_at: Timestamp::now().to_string(),
            tier,
            air_gapped: true,
            read_only: true,
            blind_spots,
        })
    }
}

/// Applies `[policy].crown_jewel_paths` tagging to alerts and returns the number tagged.
pub fn apply_crown_jewel_policy(alerts: &mut [VerifiedAlert], policy: &PolicyConfig) -> usize {
    if policy.crown_jewel_paths.is_empty() {
        return 0;
    }
    let mut tagged = 0usize;
    for alert in alerts.iter_mut() {
        if policy.is_crown_jewel(&alert.evidence.file_path) {
            alert.crown_jewel = true;
            if !alert.title.starts_with("[CROWN JEWEL]") {
                alert.title = format!("[CROWN JEWEL] {}", alert.title);
            }
            tagged += 1;
        }
    }
    tagged
}

/// Deterministic alert priority ordering: KEV-Ransomware -> KEV -> Crown Jewel -> Severity -> Path -> Line.
pub fn sort_alerts_by_priority(alerts: &mut [VerifiedAlert]) {
    alerts.sort_by(|a, b| {
        b.kev_ransomware
            .cmp(&a.kev_ransomware)
            .then_with(|| b.is_cisa_kev.cmp(&a.is_cisa_kev))
            .then_with(|| b.crown_jewel.cmp(&a.crown_jewel))
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.evidence.file_path.cmp(&b.evidence.file_path))
            .then_with(|| a.evidence.line_start.cmp(&b.evidence.line_start))
            .then_with(|| a.id.cmp(&b.id))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn redacts_all_required_secret_patterns() {
        let redactor = SecretRedactor::new();

        // Construct synthetic test tokens dynamically so static source files stay secret-free.
        let google_key = format!("AIzaSy{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q");
        let gh_classic = format!("ghp_{}", "1234567890abcdefghijKLMN");
        let gh_fine = format!("github_pat_{}", "11ABCDEFG_1234567890abcdef");
        let aws_key = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let stripe_live = format!("sk_live_{}", "51H1234567890abcdef");
        let stripe_test = format!("sk_test_{}", "51H1234567890abcdef");
        let slack_tok = format!("xoxb-{}", "1234567890-abcdefghij");
        let pem_block = format!(
            "{} RSA PRIVATE KEY{}\nMIIEowIBAAKCAQEA\n{} RSA PRIVATE KEY{}",
            "-----BEGIN", "-----", "-----END", "-----"
        );

        let sample = format!(
            "g={google_key}\ngh={gh_classic}\nghf={gh_fine}\naws={aws_key}\nsl={stripe_live}\nst={stripe_test}\nslack={slack_tok}\n{pem_block}"
        );

        let (redacted, hits) = redactor.redact(&sample);
        assert!(hits.len() >= 8, "expected >= 8 redaction hits, got {}", hits.len());
        assert!(!redacted.contains(&google_key));
        assert!(!redacted.contains(&gh_classic));
        assert!(!redacted.contains(&gh_fine));
        assert!(!redacted.contains(&aws_key));
        assert!(!redacted.contains(&stripe_live));
        assert!(!redacted.contains(&stripe_test));
        assert!(!redacted.contains(&slack_tok));
        assert!(!redacted.contains("MIIEowIBAAKCAQEA"));
    }

    #[test]
    fn evidence_verifier_accepts_valid_and_rejects_hallucinations() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("app.rs");
        fs::write(&file, "fn main() {\n    let x = 1;\n}\n").unwrap();

        let verifier = EvidenceVerifier::new();

        let valid = CandidateFinding {
            file_path: "app.rs".to_string(),
            line_start: 2,
            line_end: 2,
            code_snippet: vec!["let x = 1;".to_string()],
            cwe_id: "CWE-89".to_string(),
            cve_id: Some("CVE-2026-15976".to_string()),
        };
        assert_eq!(
            verifier.verify(dir.path(), &valid),
            VerificationStatus::Verified
        );

        // Wrong line content -> hallucination
        let wrong_code = CandidateFinding {
            code_snippet: vec!["let y = 999;".to_string()],
            ..valid.clone()
        };
        assert!(!verifier.verify(dir.path(), &wrong_code).is_verified());

        // Path traversal -> hallucination
        let traversal = CandidateFinding {
            file_path: "../etc/passwd".to_string(),
            ..valid.clone()
        };
        assert!(!verifier.verify(dir.path(), &traversal).is_verified());

        // Bad CVE format -> hallucination
        let bad_cve = CandidateFinding {
            cve_id: Some("CVE-999-1".to_string()),
            ..valid
        };
        assert!(!verifier.verify(dir.path(), &bad_cve).is_verified());
    }

    #[test]
    fn deterministic_scanner_detects_sqli_pickle_tls_and_secrets() {
        let dir = tempdir().unwrap();
        let synth_aws = format!("AKIA{}", "1234567890ABCDEF");
        let vulnerable_py = format!(
            concat!(
                "import torch\n",
                "AWS_KEY = \"{}\"\n",
                "q = f\"SELECT * FROM users WHERE id = {{uid}}\"\n",
                "w = torch.load(\"model.ckpt\")\n",
                "requests.get(url, verify=False)\n"
            ),
            synth_aws
        );
        fs::write(dir.path().join("vuln.py"), vulnerable_py).unwrap();
        fs::write(dir.path().join("clean.rs"), "pub fn add(a: i32, b: i32) -> i32 { a + b }\n")
            .unwrap();

        let scanner = DeterministicScanner::new();
        let summary = scanner.scan_directory(dir.path(), Tier::Community).unwrap();

        assert_eq!(summary.scanned_files, 2);
        assert_eq!(summary.filtered_benign_count, 1);
        assert!(summary.alerts.len() >= 4, "expected >=4 alerts, got {}", summary.alerts.len());
        assert!(summary.alerts.iter().all(|a| a.verification_status.is_verified()));
        assert!(summary
            .alerts
            .iter()
            .any(|a| a.cve_id.as_deref() == Some("CVE-2026-15976")));
        // Secret value must NEVER leak in alert evidence
        for alert in &summary.alerts {
            for line in &alert.evidence.code_lines {
                assert!(!line.contains(&synth_aws));
            }
        }
    }

    #[test]
    fn detects_multiline_pem_blocks_and_avoids_regexp_exec_false_positives() {
        let dir = tempdir().unwrap();

        // 1. Multi-line PEM private keys must be detected & redacted in both snippet and directory scan
        let pem_fixture = format!(
            concat!(
                "const header = 'ok';\n",
                "const key = `{} PRIVATE KEY{}\n",
                "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n",
                "aFakeSyntheticBase64BodyLineForUnitTestingOnly12345\n",
                "{} PRIVATE KEY{}`;\n"
            ),
            "-----BEGIN RSA", "-----", "-----END RSA", "-----"
        );
        fs::write(dir.path().join("key_leak.ts"), &pem_fixture).unwrap();

        // 2. JS/TS RegExp.exec() must NOT trigger CWE-94 false positives
        let benign_ts = concat!(
            "const revokeMatch = /^\\/api\\/portal\\/devices\\/([^/]+)\\/revoke$/.exec(path);\n",
            "const bearerMatch = /^Bearer\\s+(.+)$/i.exec(authHeader.trim());\n",
            "const found = MY_REGEX.exec(inputLine);\n",
            "const reHit = re.exec(payload);\n"
        );
        fs::write(dir.path().join("routes.ts"), benign_ts).unwrap();

        // 3. Real dynamic execution sinks MUST still trigger CWE-94
        let real_exec = concat!(
            "const out1 = eval(userCode);\n",
            "child_process.exec(cmd);\n",
            "execSync(cmd);\n",
            "Runtime.getRuntime().exec(cmd);\n",
            "exec(dynamic_python_str)\n"
        );
        fs::write(dir.path().join("sinks.js"), real_exec).unwrap();

        let scanner = DeterministicScanner::new();
        let summary = scanner.scan_directory(dir.path(), Tier::Community).unwrap();

        let pem_alerts: Vec<_> = summary
            .alerts
            .iter()
            .filter(|a| a.evidence.file_path == "key_leak.ts")
            .collect();
        assert_eq!(pem_alerts.len(), 1, "expected 1 multi-line PEM alert");
        assert_eq!(pem_alerts[0].cwe_id, "CWE-798");
        assert_eq!(pem_alerts[0].evidence.line_start, 2);
        assert_eq!(pem_alerts[0].evidence.line_end, 5);
        assert!(pem_alerts[0]
            .evidence
            .code_lines
            .iter()
            .all(|l| !l.contains("MIIEvQIBADAN")));

        let fp_alerts: Vec<_> = summary
            .alerts
            .iter()
            .filter(|a| a.evidence.file_path == "routes.ts")
            .collect();
        assert!(
            fp_alerts.is_empty(),
            "RegExp.exec() must not trigger false positives, got: {fp_alerts:?}"
        );

        let sink_alerts: Vec<_> = summary
            .alerts
            .iter()
            .filter(|a| a.evidence.file_path == "sinks.js" && a.cwe_id == "CWE-94")
            .collect();
        assert_eq!(
            sink_alerts.len(),
            5,
            "all 5 real execution sinks must be detected, got: {sink_alerts:?}"
        );
    }

    #[test]
    fn scans_dotenv_pem_key_files_and_redacts_aws_secret_db_uri_and_short_jwt() {
        let dir = tempdir().unwrap();
        let aws_secret = format!("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/{}", "bPxRfiCYEXAMPLEKEY");
        let db_uri = format!("DATABASE_URL=postgres://{}:{}@db.internal:5432/prod", "svc_app", "S3cr3tPass");
        let short_jwt = format!("JWT_TOKEN=eyJ{}.eyJ{}.{}", "hbGciOiJIUzI1NiJ9", "zdWIiOiIxMjM0NTY3ODkwIn0", "sig12345");
        let pem_body = format!(
            "{} PRIVATE KEY{}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n{} PRIVATE KEY{}\n",
            "-----BEGIN RSA", "-----", "-----END RSA", "-----"
        );

        fs::write(dir.path().join(".env"), format!("{aws_secret}\n{db_uri}\n")).unwrap();
        fs::write(dir.path().join(".env.production"), format!("{short_jwt}\n")).unwrap();
        fs::write(dir.path().join("tls.pem"), &pem_body).unwrap();
        fs::write(dir.path().join("server.key"), &pem_body).unwrap();

        let scanner = DeterministicScanner::new();
        let summary = scanner.scan_directory(dir.path(), Tier::Community).unwrap();

        assert_eq!(summary.scanned_files, 4);
        assert!(summary.alerts.iter().any(|a| a.evidence.file_path == ".env"));
        assert!(summary.alerts.iter().any(|a| a.evidence.file_path == ".env.production"));
        assert!(summary.alerts.iter().any(|a| a.evidence.file_path == "tls.pem"));
        assert!(summary.alerts.iter().any(|a| a.evidence.file_path == "server.key"));
        assert!(summary.redacted_secrets_count >= 5);

        // Alert IDs across files must be globally unique
        let unique_ids: std::collections::HashSet<&str> =
            summary.alerts.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(unique_ids.len(), summary.alerts.len());

        // Single-file scan must populate file_path with file_name (never empty)
        let single = scanner
            .scan_directory(&dir.path().join(".env"), Tier::Community)
            .unwrap();
        assert_eq!(single.scanned_files, 1);
        assert!(!single.alerts.is_empty());
        assert!(single.alerts.iter().all(|a| a.evidence.file_path == ".env"));
    }

    #[test]
    fn detects_fstring_with_quotes_sql_concat_eval_concat_and_skips_comments_for_code_rules() {
        let dir = tempdir().unwrap();
        let py_code = concat!(
            "# eval(user_input) in comment must NOT trigger code rule\n",
            "q1 = f\"SELECT * FROM users WHERE username = '{username}'\"\n",
            "q2 = f'DELETE FROM sessions WHERE token = \"{tok}\"'\n",
            "q3 = \"SELECT * FROM accounts WHERE id = '\" + acct_id\n",
            "exec(\"ls \" + userInput)\n"
        );
        let js_code = concat!(
            "// exec(userInput) in comment must NOT trigger code rule\n",
            "/* eval(bad) */\n",
            " * eval(bad_jsdoc)\n",
            "const r = eval(\"return \" + x);\n",
            "const q = 'UPDATE users SET role = admin WHERE id = ' + uid;\n"
        );
        let comment_secret = format!("// secret: AKIA{}\n", "IOSFODNN7EXAMPLE");

        fs::write(dir.path().join("vuln.py"), py_code).unwrap();
        fs::write(dir.path().join("vuln.js"), js_code).unwrap();
        fs::write(dir.path().join("comment_secret.js"), &comment_secret).unwrap();

        let scanner = DeterministicScanner::new();
        let summary = scanner.scan_directory(dir.path(), Tier::Community).unwrap();

        let py_sqli: Vec<_> = summary
            .alerts
            .iter()
            .filter(|a| a.evidence.file_path == "vuln.py" && a.cwe_id == "CWE-89")
            .collect();
        assert_eq!(py_sqli.len(), 3, "expected 3 SQLi alerts in vuln.py, got {py_sqli:?}");

        let py_inj: Vec<_> = summary
            .alerts
            .iter()
            .filter(|a| a.evidence.file_path == "vuln.py" && a.cwe_id == "CWE-94")
            .collect();
        assert_eq!(py_inj.len(), 1, "expected 1 CWE-94 alert in vuln.py (comment skipped)");
        assert!(py_inj[0].remediation.unified_diff.contains("subprocess.run"));

        let js_inj: Vec<_> = summary
            .alerts
            .iter()
            .filter(|a| a.evidence.file_path == "vuln.js" && a.cwe_id == "CWE-94")
            .collect();
        assert_eq!(js_inj.len(), 1, "expected 1 CWE-94 alert in vuln.js (comments skipped)");
        assert!(
            js_inj[0].remediation.unified_diff.contains("execFileSync"),
            "JS/TS remediation should be JS-aware, got: {}",
            js_inj[0].remediation.unified_diff
        );

        let js_sqli: Vec<_> = summary
            .alerts
            .iter()
            .filter(|a| a.evidence.file_path == "vuln.js" && a.cwe_id == "CWE-89")
            .collect();
        assert_eq!(js_sqli.len(), 1);

        // Secrets inside comments MUST still be detected
        let secret_in_comment: Vec<_> = summary
            .alerts
            .iter()
            .filter(|a| a.evidence.file_path == "comment_secret.js" && a.cwe_id == "CWE-798")
            .collect();
        assert_eq!(secret_in_comment.len(), 1);
    }

    #[test]
    fn shannon_entropy_redacts_unknown_high_entropy_secrets_without_flagging_uuids_or_sha256() {
        let redactor = SecretRedactor::new();

        // Sanity check Shannon entropy calculation
        assert!(shannon_entropy("aaaaaaaaaaaaaaaaaaaa") < 0.01);
        let unknown_b64_token = format!("{}{}", "xK9mP2vQ7rL4nW8z", "B5cT1yF6hJ3dG0sA");
        assert!(shannon_entropy(&unknown_b64_token) >= 4.5);

        let unknown_hex_secret = format!("{}{}", "9f86d081884c7d65", "9a2feaa0c55ad015a3bf4f1b2b0b822c");
        assert!(shannon_entropy(&unknown_hex_secret) >= 3.5);

        // 1. Unknown high-entropy base64/alnum token near secret/bearer context MUST be redacted
        let line_b64 = format!("Authorization: Bearer {}", unknown_b64_token);
        let (redacted_b64, hits_b64) = redactor.redact(&line_b64);
        assert!(
            redacted_b64.contains("[REDACTED_HIGH_ENTROPY]"),
            "expected high-entropy redaction, got: {redacted_b64}"
        );
        assert!(!redacted_b64.contains(&unknown_b64_token));
        assert!(hits_b64.iter().any(|h| h.pattern_name == "high_entropy_secret"));

        // 2. High-entropy hex >= 32 chars near secret context MUST be redacted
        let line_hex = format!("webhook_secret = \"{}\"", unknown_hex_secret);
        let (redacted_hex, hits_hex) = redactor.redact(&line_hex);
        assert!(redacted_hex.contains("[REDACTED_HIGH_ENTROPY]"));
        assert!(!redacted_hex.contains(&unknown_hex_secret));
        assert!(hits_hex.iter().any(|h| h.pattern_name == "high_entropy_secret"));

        // 3. UUIDs near key/token/auth context MUST NOT be falsely redacted
        let uuid_val = "550e8400-e29b-41d4-a716-446655440000";
        let uuid_line = format!("api_key_id = \"{}\"", uuid_val);
        let (redacted_uuid, hits_uuid) = redactor.redact(&uuid_line);
        assert_eq!(redacted_uuid, uuid_line);
        assert!(hits_uuid.is_empty());

        // 4. SHA-256 digests (64 hex chars after sha256:/checksum/hash) MUST NOT be falsely redacted
        let sha256_val = "69ace3c54e93f9ecd886e063091f7c1d46133212c31a29cea1327629e4016ecf";
        for benign in [
            format!("sha256: {}", sha256_val),
            format!("key_checksum = \"{}\"", sha256_val),
            format!("token_hash = \"{}\"", sha256_val),
        ] {
            let (out, hits) = redactor.redact(&benign);
            assert_eq!(out, benign, "SHA-256 digest must not be redacted: {benign}");
            assert!(hits.is_empty(), "expected 0 hits for SHA-256 digest: {hits:?}");
        }
    }

    #[test]
    fn self_scan_vaegis_core_src_produces_zero_false_positives_and_honors_ignore_and_skip_rules() {
        let scanner = DeterministicScanner::new();
        let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let self_summary = scanner
            .scan_directory_with_options(&src_dir, Tier::Community, &ScanOptions::default())
            .expect("self-scan of vaegis-core/src should succeed");
        assert!(
            self_summary.scanned_files >= 8,
            "expected >= 8 source files scanned in vaegis-core/src, got {}",
            self_summary.scanned_files
        );
        assert!(
            self_summary.alerts.is_empty(),
            "self-scan of vaegis-core/src must produce 0 false-positive alerts, got: {:?}",
            self_summary.alerts
        );

        // Verify enterprise filtering (.vaegisignore, exclude_globs, test files, vaegis:ignore, skipped_files, Dockerfile)
        let dir = tempdir().unwrap();
        let synth_aws = format!("AKIA{}", "9988776655443322");
        fs::write(dir.path().join(".vaegisignore"), "ignored_by_vaegis.py\n").unwrap();
        fs::write(
            dir.path().join("ignored_by_vaegis.py"),
            format!("k = \"{}\"\n", synth_aws),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("tests")).unwrap();
        fs::write(
            dir.path().join("tests/sample_fixture.py"),
            "w = torch.load(\"fixture.ckpt\")\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("helper_test.go"),
            "c := tls.Config{InsecureSkipVerify: true}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("ignored_line.py"),
            "q = f\"SELECT * FROM users WHERE id = {uid}\"  # vaegis:ignore\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("Dockerfile"),
            format!("ENV AWS_KEY={}\n", synth_aws),
        )
        .unwrap();
        // Non-UTF8 binary with .py extension must be counted in skipped_files
        fs::write(dir.path().join("bad_utf8.py"), [0xff_u8, 0xfe_u8, 0x00_u8]).unwrap();
        // Real vulnerable production file MUST still detect SQLi, hardcoded secret, pickle, and TLS skip
        let prod_vuln = format!(
            concat!(
                "import torch\n",
                "AWS_KEY = \"{}\"\n",
                "q = f\"SELECT * FROM ledger WHERE id = {{uid}}\"\n",
                "w = torch.load(\"model.ckpt\")\n",
                "requests.get(url, verify=False)\n"
            ),
            synth_aws
        );
        fs::write(dir.path().join("prod.py"), prod_vuln).unwrap();
        fs::write(
            dir.path().join("excluded_glob.ts"),
            "const out = eval(userCode);\n",
        )
        .unwrap();

        let opts = ScanOptions {
            respect_gitignore: true,
            exclude_globs: vec!["excluded_glob.ts".to_string()],
            skip_tests: true,
        };
        let summary = scanner
            .scan_directory_with_options(dir.path(), Tier::Community, &opts)
            .unwrap();

        assert_eq!(summary.skipped_files, 1, "expected 1 non-UTF8 skipped file");
        assert!(
            summary
                .alerts
                .iter()
                .all(|a| a.evidence.file_path == "prod.py" || a.evidence.file_path == "Dockerfile"),
            "unexpected alert paths: {:?}",
            summary
                .alerts
                .iter()
                .map(|a| &a.evidence.file_path)
                .collect::<Vec<_>>()
        );
        assert!(summary.alerts.iter().any(|a| a.cwe_id == "CWE-89"));
        assert!(summary.alerts.iter().any(|a| a.cwe_id == "CWE-798"));
        assert!(summary.alerts.iter().any(|a| a.cwe_id == "CWE-502"));
        assert!(summary.alerts.iter().any(|a| a.cwe_id == "CWE-295"));
        assert!(summary
            .alerts
            .iter()
            .any(|a| a.evidence.file_path == "Dockerfile"));
        assert!(
            summary
                .blind_spots
                .iter()
                .any(|bs| bs.path == "bad_utf8.py" && bs.stage == "sast"),
            "expected explicit blind spot for unreadable non-UTF8 file, got {:?}",
            summary.blind_spots
        );
    }

    #[test]
    fn anti_fp_allowlist_ignores_pagination_tokens_and_public_keys_while_masking_http_basic_auth() {
        let redactor = SecretRedactor::new();
        let safe_input = concat!(
            "next_token = \"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\"\n",
            "page_token = \"PqRsTuVwXyZ0123456789AbCdEfGhIjKlMnOp\"\n",
            "continuation_token = \"ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210\"\n",
            "idempotency_token = \"QwErTyUiOpAsDfGhJkLzXcVbNm1234567890\"\n",
            "DEFAULT_RELEASE_PUBKEY_PEM=\"-----BEGIN PUBLIC KEY-----\\nMCowBQYDK2VwAyEAQqweXXN0KAA9QCT9uf8HnCM5t8UY9ccySdzDTTwT8Sg=\\n-----END PUBLIC KEY-----\"\n"
        );
        let (out, hits) = redactor.redact(safe_input);
        assert!(hits.is_empty(), "expected 0 false positive secret hits, got {:?}", hits);
        assert_eq!(out, safe_input);

        let uri_input = "UPSTREAM=https://deploy_user:SuperSecretPass99!@internal.example.local/api";
        let (redacted_uri, uri_hits) = redactor.redact(uri_input);
        assert!(!uri_hits.is_empty());
        assert!(!redacted_uri.contains("SuperSecretPass99"));
        assert!(redacted_uri.contains("[REDACTED:HTTP_BASIC_AUTH_URI]"));
    }
}
