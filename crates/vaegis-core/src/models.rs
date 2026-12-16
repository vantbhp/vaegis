use serde::{Deserialize, Serialize};
use std::fmt;

/// Product tier controlling displayed engine identity and runtime capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    #[default]
    Community,
    Pro,
    Enterprise,
}

impl Tier {
    /// Returns the official VAegis engine banner for UI headers and API metadata.
    ///
    /// Invariant: Never outputs third-party model identifiers (e.g. "Qwen"),
    /// especially on `Tier::Enterprise` where strict Non-Chinese AIBOM branding applies.
    pub fn display_engine_banner(&self, loop_k: u8) -> String {
        let k = loop_k.max(1);
        match self {
            Tier::Community => format!("VAegis-4B-Looped (k={})", k),
            Tier::Pro => format!("VAegis-9B-Looped (k={})", k),
            Tier::Enterprise => format!("VAegis-Enterprise-30B-Looped (k={})", k),
        }
    }

    pub fn base_model_brand(&self) -> &'static str {
        match self {
            Tier::Community => "VAegis-4B-Looped",
            Tier::Pro => "VAegis-9B-Looped",
            Tier::Enterprise => "VAegis-Enterprise-30B-Looped",
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::Community => "community",
            Tier::Pro => "pro",
            Tier::Enterprise => "enterprise",
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Alert severity ordered from lowest (`Info`) to highest (`Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Vietnam cybersecurity and regulatory compliance mappings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ComplianceTag {
    #[serde(rename = "TT09-NHNN")]
    Tt09Nhnn,
    #[serde(rename = "ND13-D23")]
    Nd13D23,
    #[serde(rename = "LUAT-ANM")]
    LuatAnm,
    #[serde(rename = "LUAT-AI-2026")]
    LuatAi2026,
}

impl ComplianceTag {
    pub fn code(&self) -> &'static str {
        match self {
            ComplianceTag::Tt09Nhnn => "TT09-NHNN",
            ComplianceTag::Nd13D23 => "ND13-D23",
            ComplianceTag::LuatAnm => "LUAT-ANM",
            ComplianceTag::LuatAi2026 => "LUAT-AI-2026",
        }
    }

    pub fn description_vi(&self) -> &'static str {
        match self {
            ComplianceTag::Tt09Nhnn => {
                "Thong tu 09/2020/TT-NHNN: An toan he thong thong tin trong hoat dong ngan hang"
            }
            ComplianceTag::Nd13D23 => {
                "Nghi dinh 13/2023/ND-CP: Bao ve du lieu ca nhan (Dieu 23 - Bien phap ky thuat)"
            }
            ComplianceTag::LuatAnm => "Luat An ninh mang 24/2018/QH14",
            ComplianceTag::LuatAi2026 => {
                "Luat Cong nghiep cong nghe so / Khung quan tri AI VN (hieu luc 2026)"
            }
        }
    }
}

impl fmt::Display for ComplianceTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Verified source code excerpt anchored to concrete lines on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSnippet {
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub code_lines: Vec<String>,
    pub verified: bool,
    pub verification_note: Option<String>,
}

/// Read-only remediation diff suggested to operators (never auto-applied).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationDiff {
    pub title: String,
    pub removed_lines: Vec<String>,
    pub added_lines: Vec<String>,
    pub unified_diff: String,
}

/// Outcome of deterministic evidence verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "reason")]
pub enum VerificationStatus {
    Verified,
    UnverifiedHallucination(String),
}

impl VerificationStatus {
    pub fn is_verified(&self) -> bool {
        matches!(self, VerificationStatus::Verified)
    }
}

/// Origin engine that produced a `VerifiedAlert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSourceKind {
    #[default]
    StaticSast,
    DependencyCve,
    IacConfig,
    McpAgent,
    LiveHarness,
    LogForensics,
    CanaryTripwire,
    ExposureGraph,
}

impl AlertSourceKind {
    pub fn badge(&self) -> &'static str {
        match self {
            AlertSourceKind::StaticSast => "SAST",
            AlertSourceKind::DependencyCve => "DEPS",
            AlertSourceKind::IacConfig => "IAC",
            AlertSourceKind::McpAgent => "MCP",
            AlertSourceKind::LiveHarness => "LIVE",
            AlertSourceKind::LogForensics => "LOGS",
            AlertSourceKind::CanaryTripwire => "CANARY",
            AlertSourceKind::ExposureGraph => "GRAPH",
        }
    }
}

/// Compact redaction summary attached to findings/events for the Redaction Inspector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionHitSummary {
    pub pattern_name: String,
    pub count: usize,
    pub masked_preview: String,
}

/// Quarantine details recorded when Prompt Guard isolates a payload without dropping the alert.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineDetail {
    pub engine_mode: String,
    pub risk_score: f32,
    pub threshold: f32,
    pub category: String,
    pub matched_signals: Vec<String>,
    pub quarantined_payload: String,
    pub alert_preserved: bool,
}

/// Explicit blind spot encountered during a read-only scan or audit
/// (e.g., unreadable file, malformed lockfile/MCP JSON, rejected symlink, or oversized file).
/// Never silently dropped so operators always know what was not inspected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindSpot {
    pub path: String,
    pub stage: String,
    pub reason: String,
}

/// Security finding verified against real source evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedAlert {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub cwe_id: String,
    pub cve_id: Option<String>,
    pub mitre_attack: Option<String>,
    pub compliance_tags: Vec<ComplianceTag>,
    pub evidence: EvidenceSnippet,
    pub why_it_matters: String,
    pub remediation: RemediationDiff,
    pub verification_status: VerificationStatus,
    pub false_positive: bool,
    #[serde(default)]
    pub source_kind: AlertSourceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_quote: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redaction_hits: Vec<RedactionHitSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_containment_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_source: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_cisa_kev: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kev_ransomware: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub crown_jewel: bool,
}

/// Aggregate result of a deterministic read-only workspace scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub target_path: String,
    pub scanned_files: usize,
    #[serde(default)]
    pub skipped_files: usize,
    pub alerts: Vec<VerifiedAlert>,
    pub filtered_benign_count: usize,
    pub hallucination_rejected_count: usize,
    pub redacted_secrets_count: usize,
    pub scanned_at: String,
    pub tier: Tier,
    pub air_gapped: bool,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blind_spots: Vec<BlindSpot>,
}

impl ScanSummary {
    pub fn active_verified_count(&self) -> usize {
        self.alerts
            .iter()
            .filter(|a| a.verification_status.is_verified() && !a.false_positive)
            .count()
    }
}

/// Point-in-time hardware and appliance telemetry snapshot for TUI & health endpoints.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub cpu_pct: f32,
    pub ram_used_gb: f32,
    pub ram_total_gb: f32,
    pub vram_used_gb: f32,
    pub vram_total_gb: f32,
    pub loop_k: u8,
    pub net_tx_bytes: u64,
    pub local_db_version: String,
    pub filtered_benign_count: usize,
    pub uptime_secs: u64,
}

impl Default for TelemetrySnapshot {
    fn default() -> Self {
        Self {
            cpu_pct: 0.0,
            ram_used_gb: 0.0,
            ram_total_gb: 0.0,
            vram_used_gb: 0.0,
            vram_total_gb: 0.0,
            loop_k: 1,
            net_tx_bytes: 0,
            local_db_version: "offline-2026.12".to_string(),
            filtered_benign_count: 0,
            uptime_secs: 0,
        }
    }
}

/// All 4 required UI states for TUI and status views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiState {
    Loading(String),
    Empty,
    Error(String),
    Populated,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enterprise_banner_never_mentions_qwen() {
        let banner = Tier::Enterprise.display_engine_banner(2);
        assert_eq!(banner, "VAegis-Enterprise-30B-Looped (k=2)");
        assert!(!banner.to_lowercase().contains("qwen"));
    }

    #[test]
    fn community_and_pro_banners_format_loop_k() {
        assert_eq!(
            Tier::Community.display_engine_banner(3),
            "VAegis-4B-Looped (k=3)"
        );
        assert_eq!(Tier::Pro.display_engine_banner(4), "VAegis-9B-Looped (k=4)");
        assert_eq!(
            Tier::Community.display_engine_banner(0),
            "VAegis-4B-Looped (k=1)"
        );
    }

    #[test]
    fn severity_ordering_and_sarif_levels() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
        assert_eq!(Severity::Critical.sarif_level(), "error");
        assert_eq!(Severity::Medium.sarif_level(), "warning");
        assert_eq!(Severity::Info.sarif_level(), "note");
    }

    #[test]
    fn compliance_tags_serialize_to_vn_codes() {
        let json = serde_json::to_string(&ComplianceTag::Tt09Nhnn).unwrap();
        assert_eq!(json, "\"TT09-NHNN\"");
        let json2 = serde_json::to_string(&ComplianceTag::Nd13D23).unwrap();
        assert_eq!(json2, "\"ND13-D23\"");
    }
}
