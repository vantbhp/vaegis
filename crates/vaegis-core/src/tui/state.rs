//! Application state, unified `TuiItem` model, structured filter engine, key/mouse handlers,
//! baseline muting, context expansion, and multi-format export logic for the VAegis 3-Pane TUI.

use crate::audit_log::{
    append_audit_entry, verify_audit_chain, AuditChainVerification, AuditEventInput,
};
use crate::baseline::{
    canonical_rule_id, compute_alert_fingerprint, upsert_baseline_entry, BaselineEntry, BaselineTtl,
};
use crate::config::{save_config, VaegisConfig, VALID_PERF_PROFILES};
use crate::exposure_graph::{ExposureGraphBuilder, ExposureGraphReport};
use crate::fleet::{
    discover_ssh_config_hosts, load_fleet_inventory, save_fleet_inventory_atomic,
    upsert_fleet_host, FleetHostEntry, FleetReport, DEFAULT_FLEET_CONCURRENCY,
};
use crate::guard_deterministic::{DeterministicScanner, ScanOptions, SecretRedactor};
use crate::guard_onnx::{AiGuardConfig, AiGuardEngine, GuardEngineMode};
use crate::hw_probe::{compute_fit_plan, HardwareFitPlan};
use crate::local_chat::{
    AttachedSecurityContext, ChatGuardSummary, ChatRagCitation, ChatRole, ChatTurnMetrics,
    EphemeralChatSession, DEFAULT_LOCAL_LLM_ENDPOINT,
};
use crate::log_forensics::{
    compile_log_filter, current_utc_year_and_epoch, format_bytes_human,
    log_report_to_verified_alerts, parse_timestamp_filter, render_log_report_markdown,
    truncate_utf8_clean, LogAnalyzeOptions, LogForensicReport, LogProgress, LogSliceWindow,
    SshLogStreamConfig, DEFAULT_FORENSIC_BRIEF_MAX_BYTES, DEFAULT_REMOTE_SSH_MAX_BYTES,
    LOW_RAM_FORENSIC_BRIEF_MAX_BYTES,
};
use crate::models::{
    AlertSourceKind, ComplianceTag, EvidenceSnippet, QuarantineDetail, RedactionHitSummary,
    RemediationDiff, ScanSummary, Severity, TelemetrySnapshot, Tier, UiState, VerificationStatus,
    VerifiedAlert,
};
use crate::network_harness::{
    HarnessConfig, HarnessFinding, HarnessReport, HarnessSeverity, HarnessVerificationStatus,
    SlicedLogLine, ToolTraceStep,
};
use crate::paths::{
    default_platform_paths, discover_local_models, read_file_context, FileContextWindow,
};
use crate::proxy::export_report_html;
use crate::runtime::{doctor_check, DoctorReport, InferencePerfProfile};
use crate::tui::clipboard::copy_to_clipboard;
use crate::tui::worker::{LiveWatchConfig, WorkerEvent};
use crossterm::event::{
    KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use jiff::Timestamp;
use ratatui::layout::Rect;
use ratatui::widgets::ListState;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

pub(crate) const GUARD_THRESHOLD_PRESETS: [f32; 4] = [0.50, 0.65, 0.85, 0.95];
pub(crate) const SETTINGS_ROW_COUNT: usize = 10;
pub(crate) const CONTEXT_EXPAND_RADIUS: usize = 25;
pub(crate) const BASELINE_TTL_PRESETS: [BaselineTtl; 4] = [
    BaselineTtl::Days7,
    BaselineTtl::Days30,
    BaselineTtl::Days90,
    BaselineTtl::Permanent,
];

/// Top-level workbench operating mode (`1` = Live Watch/Inspect, `2` = Static Audit, `3` = 4B Chat).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiMode {
    Live,
    Static,
    Chat,
}

impl TuiMode {
    pub fn label(&self) -> &'static str {
        match self {
            TuiMode::Live => "LIVE",
            TuiMode::Static => "STATIC",
            TuiMode::Chat => "CHAT",
        }
    }
}

fn wipe_ram_string(s: &mut String) {
    // SAFETY: Overwriting UTF-8 bytes with ASCII NUL ('\0') maintains valid UTF-8 invariant.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
}

/// Single rendered turn in the strictly RAM-only `3:CHAT` transcript.
#[derive(Debug, Clone)]
pub struct TuiChatDisplayEntry {
    pub role: ChatRole,
    pub content: String,
    pub guard_warning: Option<String>,
    pub guard_blocked: bool,
    pub citations: Vec<ChatRagCitation>,
    pub metrics_line: Option<String>,
}

impl TuiChatDisplayEntry {
    fn wipe_ram(&mut self) {
        wipe_ram_string(&mut self.content);
        if let Some(ref mut w) = self.guard_warning {
            wipe_ram_string(w);
        }
        self.guard_warning = None;
        for c in &mut self.citations {
            wipe_ram_string(&mut c.id);
            wipe_ram_string(&mut c.title);
            wipe_ram_string(&mut c.source);
            wipe_ram_string(&mut c.snippet);
            if let Some(ref mut hp) = c.hop_path {
                wipe_ram_string(hp);
            }
            c.hop_path = None;
            if let Some(ref mut rel) = c.relation {
                wipe_ram_string(rel);
            }
            c.relation = None;
        }
        self.citations.clear();
        if let Some(ref mut m) = self.metrics_line {
            wipe_ram_string(m);
        }
        self.metrics_line = None;
    }
}

/// Strictly ephemeral (RAM-only) state for the `3:CHAT` air-gapped VAegis-4B workbench.
pub struct TuiChatState {
    pub session: EphemeralChatSession,
    pub display_entries: Vec<TuiChatDisplayEntry>,
    pub input_buffer: String,
    pub input_focused: bool,
    pub is_streaming: bool,
    pub streaming_buffer: String,
    pub streaming_ttft_ms: Option<f64>,
    pub streaming_tps: Option<f64>,
    pub scroll_offset: u16,
    pub last_max_scroll: u16,
    pub follow_tail: bool,
    pub use_rag: bool,
    pub rag_doc_count: usize,
    pub rag_graph_edges: usize,
    pub rag_mode_label: String,
    pub redact_secrets: bool,
    pub strict_guard: bool,
    pub last_guard: Option<ChatGuardSummary>,
    pub last_citations: Vec<ChatRagCitation>,
    pub last_metrics: Option<ChatTurnMetrics>,
    pub llm_online: Option<bool>,
    pub llm_status_note: String,
    pub model_provenance_badge: String,
    pub model_is_official: Option<bool>,
    pub cancel_flag: Arc<AtomicBool>,
    pub chat_send_requested: Option<String>,
    pub llm_health_check_requested: bool,
    pub(crate) wiped_while_streaming: bool,
}

impl TuiChatState {
    pub fn new_for_profile(profile: InferencePerfProfile) -> Self {
        Self {
            session: EphemeralChatSession::new_for_profile(profile),
            display_entries: Vec::new(),
            input_buffer: String::new(),
            input_focused: true,
            is_streaming: false,
            streaming_buffer: String::new(),
            streaming_ttft_ms: None,
            streaming_tps: None,
            scroll_offset: 0,
            last_max_scroll: 0,
            follow_tail: true,
            use_rag: true,
            rag_doc_count: 0,
            rag_graph_edges: 0,
            rag_mode_label: "AUTO".to_string(),
            redact_secrets: true,
            strict_guard: false,
            last_guard: None,
            last_citations: Vec::new(),
            last_metrics: None,
            llm_online: None,
            llm_status_note: "Not checked yet (loopback 127.0.0.1:8080)".to_string(),
            model_provenance_badge: "VERIFYING...".to_string(),
            model_is_official: None,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            chat_send_requested: None,
            llm_health_check_requested: false,
            wiped_while_streaming: false,
        }
    }

    /// Wipes all ephemeral chat history, attached context, buffers, and display entries in RAM.
    pub fn wipe_ram(&mut self) {
        if self.is_streaming {
            self.cancel_flag.store(true, Ordering::Relaxed);
            self.is_streaming = false;
            self.wiped_while_streaming = true;
        }
        self.session.clear();
        for entry in &mut self.display_entries {
            entry.wipe_ram();
        }
        self.display_entries.clear();
        wipe_ram_string(&mut self.input_buffer);
        wipe_ram_string(&mut self.streaming_buffer);
        self.streaming_ttft_ms = None;
        self.streaming_tps = None;
        self.scroll_offset = 0;
        self.last_max_scroll = 0;
        self.follow_tail = true;
        self.last_guard = None;
        self.last_citations.clear();
        self.last_metrics = None;
        if let Some(ref mut pending) = self.chat_send_requested {
            wipe_ram_string(pending);
        }
        self.chat_send_requested = None;
    }
}

impl Default for TuiChatState {
    fn default() -> Self {
        Self::new_for_profile(InferencePerfProfile::Balanced)
    }
}

impl Drop for TuiChatState {
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        self.wipe_ram();
    }
}

/// Right-pane inspection sub-view inside `[1:LIVE]` (`v` cycles views even when alerts exist).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveSubView {
    /// Shows selected alert detail (or Host Snapshot when 0 alerts).
    Alerts,
    /// Multi-host SSH Fleet Health Matrix (`F` shortcut, `Enter` drills into selected host).
    FleetMatrix,
    /// Dedicated Host Telemetry (CPU/RAM/Disk/Net RX-TX) + Directional Network Flows (`[+NEW]`).
    FlowsTelemetry,
    /// Access IP Intelligence (live peers + SSH auth) + OS Security Patches.
    AccessAndPatches,
    /// Top Processes (`%CPU / %MEM / RSS`) + Sanitized Live Log Stream.
    ProcessesAndLogs,
}

impl LiveSubView {
    pub fn next(self) -> Self {
        match self {
            LiveSubView::Alerts => LiveSubView::FleetMatrix,
            LiveSubView::FleetMatrix => LiveSubView::FlowsTelemetry,
            LiveSubView::FlowsTelemetry => LiveSubView::AccessAndPatches,
            LiveSubView::AccessAndPatches => LiveSubView::ProcessesAndLogs,
            LiveSubView::ProcessesAndLogs => LiveSubView::Alerts,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            LiveSubView::Alerts => "Alerts",
            LiveSubView::FleetMatrix => "Fleet Matrix",
            LiveSubView::FlowsTelemetry => "Flows & Telemetry",
            LiveSubView::AccessAndPatches => "Access IPs & Patches",
            LiveSubView::ProcessesAndLogs => "Processes & Live Logs",
        }
    }
}

/// Active focus pane across the 3-pane `k9s`/`lazygit` layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivePane {
    AlertFeed,
    ReasoningPane,
    EvidencePane,
}

impl ActivePane {
    pub fn next(self) -> Self {
        match self {
            ActivePane::AlertFeed => ActivePane::ReasoningPane,
            ActivePane::ReasoningPane => ActivePane::EvidencePane,
            ActivePane::EvidencePane => ActivePane::AlertFeed,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            ActivePane::AlertFeed => ActivePane::EvidencePane,
            ActivePane::ReasoningPane => ActivePane::AlertFeed,
            ActivePane::EvidencePane => ActivePane::ReasoningPane,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ActivePane::AlertFeed => "Feed",
            ActivePane::ReasoningPane => "Reasoning",
            ActivePane::EvidencePane => "Evidence",
        }
    }
}

/// Preset quick filter state (exposed for backwards compatibility and Filter Picker modal `f`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickFilter {
    All,
    CritHigh,
    Verified,
    Unverified,
}

impl QuickFilter {
    pub fn label(&self) -> &'static str {
        match self {
            QuickFilter::All => "All",
            QuickFilter::CritHigh => "Crit+High",
            QuickFilter::Verified => "Verified",
            QuickFilter::Unverified => "Unverified",
        }
    }
}

/// Supported 1-key export formats in the `[x]` Export modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    IncidentMarkdown,
    SarifJson,
    ComplianceHtml,
}

impl ExportFormat {
    pub const ALL: [ExportFormat; 3] = [
        ExportFormat::IncidentMarkdown,
        ExportFormat::SarifJson,
        ExportFormat::ComplianceHtml,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            ExportFormat::IncidentMarkdown => "Incident Markdown (.md)",
            ExportFormat::SarifJson => "SARIF 2.1.0 (.sarif.json)",
            ExportFormat::ComplianceHtml => "Compliance HTML (.html)",
        }
    }

    pub fn default_filename(&self) -> &'static str {
        match self {
            ExportFormat::IncidentMarkdown => "vaegis-incident.md",
            ExportFormat::SarifJson => "vaegis-report.sarif.json",
            ExportFormat::ComplianceHtml => "vaegis-compliance.html",
        }
    }
}

/// Presets surfaced in the `[f]` Filter Picker modal.
pub(crate) const FILTER_PRESETS: [(&str, &str); 9] = [
    ("All items (clear filters)", ""),
    ("Critical + High severity", "sev:crit,high"),
    ("Quarantined prompt-injection payloads", "guard:quarantined"),
    ("Dependency CVEs (DEPS)", "src:deps"),
    ("IaC & Container configs (IAC)", "src:iac"),
    ("MCP / AI Agent configs (MCP)", "src:mcp"),
    ("Live host / network events (LIVE)", "src:live"),
    ("Static SAST findings (SAST)", "src:sast"),
    ("Unverified findings only", "ver:unv"),
];

/// Poll interval presets (seconds) surfaced in the `[h]` Host/SSH & Live Watch modal.
pub const LIVE_WATCH_INTERVAL_PRESETS: [u64; 4] = [15, 30, 60, 120];

/// Active inspector tab inside the `[L]` Log Forensics Workbench modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogForensicsTab {
    Alerts,
    Templates,
    Entities,
    Spikes,
}

impl LogForensicsTab {
    pub fn next(self) -> Self {
        match self {
            LogForensicsTab::Alerts => LogForensicsTab::Templates,
            LogForensicsTab::Templates => LogForensicsTab::Entities,
            LogForensicsTab::Entities => LogForensicsTab::Spikes,
            LogForensicsTab::Spikes => LogForensicsTab::Alerts,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            LogForensicsTab::Alerts => LogForensicsTab::Spikes,
            LogForensicsTab::Templates => LogForensicsTab::Alerts,
            LogForensicsTab::Entities => LogForensicsTab::Templates,
            LogForensicsTab::Spikes => LogForensicsTab::Entities,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            LogForensicsTab::Alerts => "Alerts",
            LogForensicsTab::Templates => "Templates",
            LogForensicsTab::Entities => "IPs & Paths",
            LogForensicsTab::Spikes => "Spikes & Summary",
        }
    }
}

/// Pending streaming log analysis request queued for `TuiWorker`.
#[derive(Debug, Clone)]
pub struct LogForensicsScanRequest {
    pub sources: Vec<String>,
    pub options: LogAnalyzeOptions,
    pub cancel: Arc<AtomicBool>,
}

/// Pending `±25L` exact log slice request queued for `TuiWorker`.
#[derive(Debug, Clone)]
pub struct LogForensicsSliceRequest {
    pub source: String,
    pub line_number: u64,
    pub byte_offset: Option<u64>,
    pub radius: usize,
    pub ssh: Option<SshLogStreamConfig>,
}

/// Strictly RAM-only state for the `[L]` Log Forensics Modal Workbench (cleared on exit).
pub struct LogForensicsUiState {
    pub paths_input: String,
    pub ssh_target_input: String,
    pub filter_input: String,
    pub since_input: String,
    pub remote_max_bytes_input: String,
    pub focused_field: usize,
    pub editing_launcher: bool,
    pub auto_start_requested: bool,
    pub scanning: bool,
    pub backgrounded: bool,
    pub progress: Option<LogProgress>,
    pub cancel_flag: Option<Arc<AtomicBool>>,
    pub error: Option<String>,
    pub status_note: Option<String>,
    pub report: Option<Box<LogForensicReport>>,
    pub active_tab: LogForensicsTab,
    pub selected_idx: usize,
    pub scroll_offset: u16,
    pub slice_window: Option<Box<LogSliceWindow>>,
    pub slice_loading: bool,
    pub slice_scroll: u16,
    pub last_ssh_config: Option<SshLogStreamConfig>,
    pub pending_scan_request: Option<LogForensicsScanRequest>,
    pub pending_slice_request: Option<LogForensicsSliceRequest>,
}

impl Default for LogForensicsUiState {
    fn default() -> Self {
        Self {
            paths_input: String::new(),
            ssh_target_input: String::new(),
            filter_input: String::new(),
            since_input: String::new(),
            remote_max_bytes_input: "512M".to_string(),
            focused_field: 0,
            editing_launcher: true,
            auto_start_requested: false,
            scanning: false,
            backgrounded: false,
            progress: None,
            cancel_flag: None,
            error: None,
            status_note: None,
            report: None,
            active_tab: LogForensicsTab::Alerts,
            selected_idx: 0,
            scroll_offset: 0,
            slice_window: None,
            slice_loading: false,
            slice_scroll: 0,
            last_ssh_config: None,
            pending_scan_request: None,
            pending_slice_request: None,
        }
    }
}

impl Drop for LogForensicsUiState {
    fn drop(&mut self) {
        if let Some(ref flag) = self.cancel_flag {
            flag.store(true, Ordering::Relaxed);
        }
        wipe_ram_string(&mut self.paths_input);
        wipe_ram_string(&mut self.ssh_target_input);
        wipe_ram_string(&mut self.filter_input);
        wipe_ram_string(&mut self.since_input);
        wipe_ram_string(&mut self.remote_max_bytes_input);
        if let Some(ref mut err) = self.error {
            wipe_ram_string(err);
        }
        if let Some(ref mut note) = self.status_note {
            wipe_ram_string(note);
        }
        self.report = None;
        self.slice_window = None;
        self.progress = None;
        self.pending_scan_request = None;
        self.pending_slice_request = None;
    }
}

/// Parses human byte-size specs (`"0"`, `"512M"`, `"100G"`, `"1T"`, `"64K"`, or plain bytes).
pub fn parse_byte_size_spec(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_REMOTE_SSH_MAX_BYTES);
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper == "0" || upper == "0B" || upper == "FULL" || upper == "UNLIMITED" {
        return Ok(0);
    }
    let (num_part, mult): (&str, u64) = if let Some(s) = upper
        .strip_suffix("TIB")
        .or_else(|| upper.strip_suffix("TB"))
        .or_else(|| upper.strip_suffix('T'))
    {
        (s, 1024_u64.pow(4))
    } else if let Some(s) = upper
        .strip_suffix("GIB")
        .or_else(|| upper.strip_suffix("GB"))
        .or_else(|| upper.strip_suffix('G'))
    {
        (s, 1024_u64.pow(3))
    } else if let Some(s) = upper
        .strip_suffix("MIB")
        .or_else(|| upper.strip_suffix("MB"))
        .or_else(|| upper.strip_suffix('M'))
    {
        (s, 1024_u64.pow(2))
    } else if let Some(s) = upper
        .strip_suffix("KIB")
        .or_else(|| upper.strip_suffix("KB"))
        .or_else(|| upper.strip_suffix('K'))
    {
        (s, 1024)
    } else if let Some(s) = upper.strip_suffix('B') {
        (s, 1)
    } else {
        (upper.as_str(), 1)
    };
    let value: u64 = num_part
        .trim()
        .parse()
        .map_err(|_| format!("Invalid Remote Max Bytes '{trimmed}' (use e.g. 512M, 100G, or 0 for full stream)"))?;
    value
        .checked_mul(mult)
        .ok_or_else(|| format!("Remote Max Bytes '{trimmed}' overflows u64"))
}

/// Active modal popup overlay in the TUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveModal {
    None,
    Help,
    Settings,
    LogForensics,
    ExposureGraph,
    HostWatchControl {
        ssh_target: String,
        watch_enabled: bool,
        interval_index: usize,
        focus_field: usize,
        error: Option<String>,
    },
    QuarantineInspector {
        selected_idx: usize,
        scroll: u16,
    },
    RedactionSummary {
        scroll: u16,
    },
    ToolTraceReplay {
        scroll: u16,
    },
    DoctorOverlay {
        scroll: u16,
    },
    MuteBaseline {
        ttl_index: usize,
        reason: String,
        focus_reason: bool,
    },
    ExportPicker {
        selected: usize,
    },
    FilterPicker {
        selected: usize,
    },
}

/// Snapshot of system diagnostics rendered inside the `[d]` Doctor Overlay.
#[derive(Debug, Clone)]
pub struct DoctorOverlayData {
    pub doctor: DoctorReport,
    pub fit_plan: HardwareFitPlan,
    pub guard_mode: GuardEngineMode,
    pub guard_latency_ms: Option<f32>,
    pub guard_sha256_verified: bool,
    pub audit_chain: Option<AuditChainVerification>,
    pub audit_chain_error: Option<String>,
    pub audit_log_path: Option<PathBuf>,
}

/// Cached `±25`-line expanded file context for the selected item (`e`).
#[derive(Debug, Clone)]
pub struct ExpandedContextState {
    pub item_id: String,
    pub result: Result<FileContextWindow, String>,
}

/// Unified TUI item wrapping both Static `VerifiedAlert` and Live `HarnessFinding` / quarantined events.
#[derive(Debug, Clone)]
pub struct TuiItem {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub source_kind: AlertSourceKind,
    pub verified: bool,
    pub verification_status: VerificationStatus,
    pub cwe_id: String,
    pub cve_id: Option<String>,
    pub mitre_attack: Option<String>,
    pub compliance_tags: Vec<ComplianceTag>,
    pub why_it_matters: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub code_lines: Vec<String>,
    pub exact_quote: Option<String>,
    pub remediation_title: String,
    pub removed_lines: Vec<String>,
    pub added_lines: Vec<String>,
    pub unified_diff: String,
    pub suggested_containment_cmd: Option<String>,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub fixed_in: Option<String>,
    pub quarantine: Option<QuarantineDetail>,
    pub redaction_hits: Vec<RedactionHitSummary>,
    pub tool_trace: Vec<ToolTraceStep>,
    pub ip_or_socket: Option<String>,
    pub domain: Option<String>,
    pub pid: Option<u32>,
    pub false_positive: bool,
    pub muted_in_baseline: bool,
    pub is_live: bool,
    pub raw_alert: Option<VerifiedAlert>,
    pub raw_finding: Option<HarnessFinding>,
}

impl TuiItem {
    /// Wraps a static `VerifiedAlert` (SAST / Deps / IaC / MCP) into a unified `TuiItem`.
    pub fn from_verified_alert(alert: VerifiedAlert) -> Self {
        let verified = alert.verification_status.is_verified();
        let exact_quote = alert
            .exact_quote
            .clone()
            .or_else(|| alert.evidence.code_lines.first().cloned());
        Self {
            id: alert.id.clone(),
            title: alert.title.clone(),
            severity: alert.severity,
            source_kind: alert.source_kind,
            verified,
            verification_status: alert.verification_status.clone(),
            cwe_id: alert.cwe_id.clone(),
            cve_id: alert.cve_id.clone(),
            mitre_attack: alert.mitre_attack.clone(),
            compliance_tags: alert.compliance_tags.clone(),
            why_it_matters: alert.why_it_matters.clone(),
            file_path: alert.evidence.file_path.clone(),
            line_start: alert.evidence.line_start,
            line_end: alert.evidence.line_end,
            code_lines: alert.evidence.code_lines.clone(),
            exact_quote,
            remediation_title: alert.remediation.title.clone(),
            removed_lines: alert.remediation.removed_lines.clone(),
            added_lines: alert.remediation.added_lines.clone(),
            unified_diff: alert.remediation.unified_diff.clone(),
            suggested_containment_cmd: alert.suggested_containment_cmd.clone(),
            package_name: alert.package_name.clone(),
            package_version: alert.package_version.clone(),
            fixed_in: alert.fixed_in.clone(),
            quarantine: None,
            redaction_hits: alert.redaction_hits.clone(),
            tool_trace: Vec::new(),
            ip_or_socket: None,
            domain: None,
            pid: None,
            false_positive: alert.false_positive,
            muted_in_baseline: false,
            is_live: alert.source_kind == AlertSourceKind::LiveHarness,
            raw_alert: Some(alert),
            raw_finding: None,
        }
    }

    /// Wraps a live `HarnessFinding` (Host / Socket / DNS / Log) into a unified `TuiItem`.
    pub fn from_harness_finding(
        finding: HarnessFinding,
        tool_trace: Vec<ToolTraceStep>,
        quarantine: Option<QuarantineDetail>,
        redaction_hits: Vec<RedactionHitSummary>,
    ) -> Self {
        let severity = match finding.severity {
            HarnessSeverity::Critical => Severity::Critical,
            HarnessSeverity::High => Severity::High,
            HarnessSeverity::Medium => Severity::Medium,
            HarnessSeverity::Info => Severity::Info,
        };
        let verified = matches!(
            finding.verification_status,
            HarnessVerificationStatus::Verified
        );
        let verification_status = if verified {
            VerificationStatus::Verified
        } else {
            VerificationStatus::UnverifiedHallucination(
                "live anchor not corroborated by secondary signal".to_string(),
            )
        };
        let target_location = finding
            .anchor
            .ip_or_socket
            .clone()
            .or_else(|| finding.anchor.domain.clone())
            .or_else(|| finding.anchor.pid.map(|p| format!("pid:{p}")))
            .unwrap_or_else(|| format!("live:{}", finding.category));
        let quote_lines: Vec<String> = finding
            .evidence_quote
            .lines()
            .map(|l| l.to_string())
            .collect();
        let why_it_matters = format!(
            "Live host/network telemetry detected {} ({}, tier={}). Verify anchor before executing read-only containment playbook.",
            finding.category,
            finding.severity.as_str(),
            finding.tier.as_str()
        );
        let containment = if finding.suggested_containment_cmd.trim().is_empty() {
            None
        } else {
            Some(finding.suggested_containment_cmd.clone())
        };

        Self {
            id: finding.id.clone(),
            title: finding.title.clone(),
            severity,
            source_kind: AlertSourceKind::LiveHarness,
            verified,
            verification_status,
            cwe_id: format!("LIVE-{}", finding.category.to_ascii_uppercase()),
            cve_id: None,
            mitre_attack: finding.mitre_attack.clone(),
            compliance_tags: vec![ComplianceTag::LuatAnm, ComplianceTag::Tt09Nhnn],
            why_it_matters,
            file_path: target_location,
            line_start: 1,
            line_end: quote_lines.len().max(1),
            code_lines: if quote_lines.is_empty() {
                vec![finding.evidence_quote.clone()]
            } else {
                quote_lines
            },
            exact_quote: Some(finding.evidence_quote.clone()),
            remediation_title: format!("HITL Containment ({})", finding.category),
            removed_lines: Vec::new(),
            added_lines: Vec::new(),
            unified_diff: String::new(),
            suggested_containment_cmd: containment,
            package_name: None,
            package_version: None,
            fixed_in: None,
            quarantine,
            redaction_hits,
            tool_trace,
            ip_or_socket: finding.anchor.ip_or_socket.clone(),
            domain: finding.anchor.domain.clone(),
            pid: finding.anchor.pid,
            false_positive: false,
            muted_in_baseline: false,
            is_live: true,
            raw_alert: None,
            raw_finding: Some(finding),
        }
    }

    /// Creates a Live `TuiItem` from a quarantined `SlicedLogLine` (preserving the alert).
    pub fn from_quarantined_log_line(
        idx: usize,
        source: &str,
        line: &SlicedLogLine,
        quarantine: QuarantineDetail,
        tool_trace: Vec<ToolTraceStep>,
    ) -> Self {
        let mut redactions = extract_redaction_summaries_from_text(&line.content);
        if redactions.is_empty() && line.redaction_count > 0 {
            redactions.push(RedactionHitSummary {
                pattern_name: "LOG_SECRET".to_string(),
                count: line.redaction_count,
                masked_preview: "[REDACTED]".to_string(),
            });
        }
        Self {
            id: format!("LIVE-QUARANTINE-{:04}", idx + 1),
            title: format!(
                "Prompt Injection Quarantined in Log ({})",
                quarantine.category
            ),
            severity: Severity::High,
            source_kind: AlertSourceKind::LiveHarness,
            verified: true,
            verification_status: VerificationStatus::Verified,
            cwe_id: "CWE-74".to_string(),
            cve_id: None,
            mitre_attack: Some("AML.T0051".to_string()),
            compliance_tags: vec![ComplianceTag::LuatAi2026, ComplianceTag::LuatAnm],
            why_it_matters: "Untrusted log line contained an indirect prompt-injection payload attempting to hijack AI triage. VAegis isolated the payload inside <quarantined_payload> while preserving the security alert.".to_string(),
            file_path: source.to_string(),
            line_start: line.line_number.max(1),
            line_end: line.line_number.max(1),
            code_lines: vec![line.content.clone()],
            exact_quote: Some(line.content.clone()),
            remediation_title: "HITL Log Forensics (Read-Only)".to_string(),
            removed_lines: Vec::new(),
            added_lines: Vec::new(),
            unified_diff: String::new(),
            suggested_containment_cmd: Some(format!(
                "# Inspect source log line (read-only)\nsed -n '{}p' '{}'",
                line.line_number.max(1),
                source.replace('\'', "'\\''")
            )),
            package_name: None,
            package_version: None,
            fixed_in: None,
            quarantine: Some(quarantine),
            redaction_hits: redactions,
            tool_trace,
            ip_or_socket: None,
            domain: None,
            pid: None,
            false_positive: false,
            muted_in_baseline: false,
            is_live: true,
            raw_alert: None,
            raw_finding: None,
        }
    }

    /// Converts this item into a `VerifiedAlert` for SARIF 2.1.0 and HTML compliance export.
    pub fn to_verified_alert(&self) -> VerifiedAlert {
        if let Some(ref raw) = self.raw_alert {
            let mut cloned = raw.clone();
            cloned.false_positive = self.false_positive || self.muted_in_baseline;
            return cloned;
        }
        let unified_diff = if !self.unified_diff.trim().is_empty() {
            self.unified_diff.clone()
        } else if let Some(ref cmd) = self.suggested_containment_cmd {
            format!("# HITL Containment Playbook (Read-Only)\n{}", cmd)
        } else {
            String::new()
        };
        VerifiedAlert {
            id: self.id.clone(),
            title: self.title.clone(),
            severity: self.severity,
            cwe_id: self.cwe_id.clone(),
            cve_id: self.cve_id.clone(),
            mitre_attack: self.mitre_attack.clone(),
            compliance_tags: self.compliance_tags.clone(),
            evidence: EvidenceSnippet {
                file_path: self.file_path.clone(),
                line_start: self.line_start,
                line_end: self.line_end,
                code_lines: self.code_lines.clone(),
                verified: self.verified,
                verification_note: None,
            },
            why_it_matters: self.why_it_matters.clone(),
            remediation: RemediationDiff {
                title: self.remediation_title.clone(),
                removed_lines: self.removed_lines.clone(),
                added_lines: self.added_lines.clone(),
                unified_diff,
            },
            verification_status: self.verification_status.clone(),
            false_positive: self.false_positive || self.muted_in_baseline,
            source_kind: self.source_kind,
            exact_quote: self.exact_quote.clone(),
            redaction_hits: self.redaction_hits.clone(),
            suggested_containment_cmd: self.suggested_containment_cmd.clone(),
            package_name: self.package_name.clone(),
            package_version: self.package_version.clone(),
            fixed_in: self.fixed_in.clone(),
            evidence_source: None,
            is_cisa_kev: false,
            kev_ransomware: false,
            crown_jewel: false,
        }
    }

    /// Returns the copyable payload for `[c]` (HITL containment command or unified diff).
    pub fn copyable_payload(&self) -> Option<String> {
        if self.is_live {
            if let Some(ref cmd) = self.suggested_containment_cmd {
                if !cmd.trim().is_empty() {
                    return Some(cmd.clone());
                }
            }
            if !self.unified_diff.trim().is_empty() {
                return Some(self.unified_diff.clone());
            }
        } else {
            if !self.unified_diff.trim().is_empty() {
                return Some(self.unified_diff.clone());
            }
            if let Some(ref cmd) = self.suggested_containment_cmd {
                if !cmd.trim().is_empty() {
                    return Some(cmd.clone());
                }
            }
        }
        None
    }

    pub fn severity_short_badge(&self) -> &'static str {
        match self.severity {
            Severity::Critical => "CRIT",
            Severity::High => "HIGH",
            Severity::Medium => "MED",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
}

/// Scans text for `[REDACTED:<NAME>]` markers to populate `RedactionHitSummary` on live items.
fn extract_redaction_summaries_from_text(text: &str) -> Vec<RedactionHitSummary> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut rest = text;
    while let Some(start) = rest.find("[REDACTED:") {
        let after = &rest[start + 10..];
        if let Some(end) = after.find(']') {
            let pat = after[..end].trim();
            if !pat.is_empty() {
                *counts.entry(pat.to_string()).or_insert(0) += 1;
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    counts
        .into_iter()
        .map(|(pattern_name, count)| RedactionHitSummary {
            masked_preview: format!("[REDACTED:{pattern_name}]"),
            pattern_name,
            count,
        })
        .collect()
}

fn build_quarantine_detail(
    raw_text: &str,
    signals: &[String],
    guard_mode: GuardEngineMode,
    threshold: f32,
) -> QuarantineDetail {
    let unwrapped = raw_text
        .replace("<quarantined_payload>", "")
        .replace("</quarantined_payload>", "");
    let engine = AiGuardEngine::new(AiGuardConfig {
        threshold,
        ..Default::default()
    })
    .ok();
    let verdict = engine.as_ref().map(|e| e.evaluate(&unwrapped));

    let (risk_score, category, matched_signals) = match verdict {
        Some(v) if v.is_threat || !v.matched_signals.is_empty() => {
            let mut merged = v.matched_signals;
            for sig in signals {
                if !merged.contains(sig) {
                    merged.push(sig.clone());
                }
            }
            (
                v.confidence.max(threshold.max(0.85)),
                format!("{:?}", v.category),
                merged,
            )
        }
        _ => (
            threshold.max(0.88),
            "PromptInjection".to_string(),
            if signals.is_empty() {
                vec!["indirect_prompt_injection".to_string()]
            } else {
                signals.to_vec()
            },
        ),
    };

    let wrapped_payload = if raw_text.contains("<quarantined_payload>") {
        raw_text.to_string()
    } else {
        format!("<quarantined_payload>{}</quarantined_payload>", raw_text.trim())
    };

    QuarantineDetail {
        engine_mode: guard_mode.short_label().to_string(),
        risk_score,
        threshold,
        category,
        matched_signals,
        quarantined_payload: wrapped_payload,
        alert_preserved: true,
    }
}

/// Evaluates structured `/` filter query tokens against a `TuiItem` (AND semantics across tokens).
///
/// Supported tokens:
/// - `sev:crit`, `sev:high`, `sev:med`, `sev:low`, `sev:info`, or comma-separated `sev:crit,high`
/// - `guard:quarantined`, `guard:pass`
/// - `src:deps`, `src:iac`, `src:mcp`, `src:live`, `src:sast`
/// - `ip:<val>`, `rule:<val>`, `ver:exact` / `ver:verified` / `ver:unv`
/// - Bare substring across title, id, CWE, CVE, file path, quote, package, IP/domain
pub fn matches_structured_filter(item: &TuiItem, query: &str) -> bool {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return true;
    }

    for raw_token in trimmed.split_whitespace() {
        let token = raw_token.to_ascii_lowercase();
        if let Some(val) = token.strip_prefix("sev:") {
            let matched = val.split(',').any(|part| match part {
                "crit" | "critical" => item.severity == Severity::Critical,
                "high" => item.severity == Severity::High,
                "med" | "medium" => item.severity == Severity::Medium,
                "low" => item.severity == Severity::Low,
                "info" => item.severity == Severity::Info,
                _ => false,
            });
            if !matched {
                return false;
            }
        } else if let Some(val) = token.strip_prefix("guard:") {
            let matched = match val {
                "quarantined" | "quarantine" | "blocked" => item.quarantine.is_some(),
                "pass" | "clean" | "ok" => item.quarantine.is_none(),
                _ => false,
            };
            if !matched {
                return false;
            }
        } else if let Some(val) = token.strip_prefix("src:") {
            let matched = val.split(',').any(|part| match part {
                "deps" | "dep" | "cve" => item.source_kind == AlertSourceKind::DependencyCve,
                "iac" | "config" => item.source_kind == AlertSourceKind::IacConfig,
                "mcp" | "agent" => item.source_kind == AlertSourceKind::McpAgent,
                "live" | "net" | "host" => item.source_kind == AlertSourceKind::LiveHarness,
                "sast" | "static" => item.source_kind == AlertSourceKind::StaticSast,
                _ => false,
            });
            if !matched {
                return false;
            }
        } else if let Some(val) = token.strip_prefix("ip:") {
            let matched = item
                .ip_or_socket
                .as_deref()
                .map(|s| s.to_ascii_lowercase().contains(val))
                .unwrap_or(false)
                || item.file_path.to_ascii_lowercase().contains(val)
                || item
                    .exact_quote
                    .as_deref()
                    .map(|q| q.to_ascii_lowercase().contains(val))
                    .unwrap_or(false)
                || item
                    .code_lines
                    .iter()
                    .any(|l| l.to_ascii_lowercase().contains(val));
            if !matched {
                return false;
            }
        } else if let Some(val) = token.strip_prefix("rule:") {
            let matched = item.id.to_ascii_lowercase().contains(val)
                || item.cwe_id.to_ascii_lowercase().contains(val)
                || item
                    .cve_id
                    .as_deref()
                    .map(|c| c.to_ascii_lowercase().contains(val))
                    .unwrap_or(false)
                || item
                    .mitre_attack
                    .as_deref()
                    .map(|m| m.to_ascii_lowercase().contains(val))
                    .unwrap_or(false);
            if !matched {
                return false;
            }
        } else if let Some(val) = token.strip_prefix("ver:") {
            let matched = match val {
                "exact" | "ver" | "verified" => item.verified,
                "unv" | "unverified" => !item.verified,
                _ => false,
            };
            if !matched {
                return false;
            }
        } else {
            let matched = item.title.to_ascii_lowercase().contains(&token)
                || item.id.to_ascii_lowercase().contains(&token)
                || item.cwe_id.to_ascii_lowercase().contains(&token)
                || item.file_path.to_ascii_lowercase().contains(&token)
                || item.why_it_matters.to_ascii_lowercase().contains(&token)
                || item.source_kind.badge().to_ascii_lowercase().contains(&token)
                || item
                    .cve_id
                    .as_deref()
                    .map(|c| c.to_ascii_lowercase().contains(&token))
                    .unwrap_or(false)
                || item
                    .exact_quote
                    .as_deref()
                    .map(|q| q.to_ascii_lowercase().contains(&token))
                    .unwrap_or(false)
                || item
                    .package_name
                    .as_deref()
                    .map(|p| p.to_ascii_lowercase().contains(&token))
                    .unwrap_or(false)
                || item
                    .ip_or_socket
                    .as_deref()
                    .map(|ip| ip.to_ascii_lowercase().contains(&token))
                    .unwrap_or(false)
                || item
                    .domain
                    .as_deref()
                    .map(|d| d.to_ascii_lowercase().contains(&token))
                    .unwrap_or(false);
            if !matched {
                return false;
            }
        }
    }

    true
}

/// Interactive and headless-testable Ratatui 3-Pane Combat Workbench state for VAegis.
pub struct TuiApp {
    pub tier: Tier,
    pub ui_state: UiState,
    pub mode: TuiMode,
    /// Legacy-compatible mirror of Static `VerifiedAlert` entries.
    pub alerts: Vec<VerifiedAlert>,
    pub static_items: Vec<TuiItem>,
    pub live_items: Vec<TuiItem>,
    pub feed_frozen: bool,
    pub frozen_queue: Vec<TuiItem>,
    pub selected_index: usize,
    pub list_state: ListState,
    pub reasoning_scroll: u16,
    pub detail_scroll: u16,
    pub active_pane: ActivePane,
    pub active_modal: ActiveModal,
    pub telemetry: TelemetrySnapshot,
    pub guard_mode: GuardEngineMode,
    pub guard_fallback_reason: Option<String>,
    pub guard_latency_ms: Option<f32>,
    pub guard_sha256_verified: bool,
    pub no_color: bool,
    pub quick_filter: QuickFilter,
    pub filter_query: String,
    pub filter_input_active: bool,
    pub show_help_overlay: bool,
    pub show_settings: bool,
    pub settings_index: usize,
    pub settings_text_editing: bool,
    pub settings_text_buffer: String,
    pub discovered_guard_candidates: Vec<PathBuf>,
    pub discovered_llm_candidates: Vec<PathBuf>,
    pub guard_reload_requested: bool,
    pub config: VaegisConfig,
    pub config_path: Option<PathBuf>,
    pub audit_log_path: Option<PathBuf>,
    pub baseline_path: Option<PathBuf>,
    pub default_models_dir: Option<PathBuf>,
    pub settings_dirty: bool,
    pub status_message: Option<String>,
    pub should_quit: bool,
    pub last_copied_patch: Option<String>,
    pub last_exported_path: Option<PathBuf>,
    pub last_muted_fingerprint: Option<String>,
    pub export_requested: bool,
    pub pending_export_format: ExportFormat,
    pub rescan_requested: bool,
    pub scan_path: Option<PathBuf>,
    pub export_path: Option<PathBuf>,
    pub quarantine_details: Vec<QuarantineDetail>,
    pub tool_trace: Vec<ToolTraceStep>,
    pub blind_spots: Vec<crate::models::BlindSpot>,
    pub expanded_context: Option<ExpandedContextState>,
    pub doctor_overlay: Option<DoctorOverlayData>,
    pub latest_harness_report: Option<HarnessReport>,
    pub fleet_hosts: Vec<FleetHostEntry>,
    pub latest_fleet_report: Option<FleetReport>,
    pub fleet_selected_idx: usize,
    pub fleet_poll_requested: bool,
    pub live_sub_view: LiveSubView,
    pub prev_flow_target: Option<String>,
    pub prev_flow_keys: HashSet<String>,
    pub new_flow_keys: HashSet<String>,
    pub prev_net_sample: Option<(String, u64, u64, Instant)>,
    pub live_net_rx_kbps: Option<f64>,
    pub live_net_tx_kbps: Option<f64>,
    pub live_harness_config: HarnessConfig,
    pub live_watch_config: Option<LiveWatchConfig>,
    pub live_watch_update_pending: bool,
    pub live_poll_requested: bool,
    pub native_clipboard_enabled: bool,
    pub chat: TuiChatState,
    pub log_forensics: LogForensicsUiState,
    pub exposure_graph: Option<ExposureGraphReport>,
    pub exposure_graph_scroll: usize,
    pub exposure_graph_tab: usize,
    pub(crate) preloaded_doctor_report: Option<DoctorReport>,
    pub(crate) scan_options_dirty: bool,
    pub(crate) pending_osc52: Option<String>,
    pub(crate) last_feed_area: Rect,
    pub(crate) last_reasoning_area: Rect,
    pub(crate) last_evidence_area: Rect,
    pub(crate) last_reasoning_max_scroll: u16,
    pub(crate) last_detail_max_scroll: u16,
}

impl TuiApp {
    pub fn new(tier: Tier, alerts: Vec<VerifiedAlert>, telemetry: TelemetrySnapshot) -> Self {
        let ui_state = if alerts.is_empty() {
            UiState::Empty
        } else {
            UiState::Populated
        };
        let static_items: Vec<TuiItem> = alerts
            .iter()
            .cloned()
            .map(TuiItem::from_verified_alert)
            .collect();
        let mut list_state = ListState::default();
        if !static_items.is_empty() {
            list_state.select(Some(0));
        }
        Self {
            tier,
            ui_state,
            mode: TuiMode::Static,
            alerts,
            static_items,
            live_items: Vec::new(),
            feed_frozen: false,
            frozen_queue: Vec::new(),
            selected_index: 0,
            list_state,
            reasoning_scroll: 0,
            detail_scroll: 0,
            active_pane: ActivePane::AlertFeed,
            active_modal: ActiveModal::None,
            telemetry,
            guard_mode: GuardEngineMode::DeterministicRegex,
            guard_fallback_reason: None,
            guard_latency_ms: None,
            guard_sha256_verified: false,
            no_color: std::env::var_os("NO_COLOR").is_some(),
            quick_filter: QuickFilter::All,
            filter_query: String::new(),
            filter_input_active: false,
            show_help_overlay: false,
            show_settings: false,
            settings_index: 0,
            settings_text_editing: false,
            settings_text_buffer: String::new(),
            discovered_guard_candidates: Vec::new(),
            discovered_llm_candidates: Vec::new(),
            guard_reload_requested: false,
            config: VaegisConfig::default(),
            config_path: None,
            audit_log_path: None,
            baseline_path: None,
            default_models_dir: None,
            settings_dirty: false,
            status_message: None,
            should_quit: false,
            last_copied_patch: None,
            last_exported_path: None,
            last_muted_fingerprint: None,
            export_requested: false,
            pending_export_format: ExportFormat::SarifJson,
            rescan_requested: false,
            scan_path: None,
            export_path: None,
            quarantine_details: Vec::new(),
            tool_trace: Vec::new(),
            blind_spots: Vec::new(),
            expanded_context: None,
            doctor_overlay: None,
            latest_harness_report: None,
            fleet_hosts: Vec::new(),
            latest_fleet_report: None,
            fleet_selected_idx: 0,
            fleet_poll_requested: false,
            live_sub_view: LiveSubView::Alerts,
            prev_flow_target: None,
            prev_flow_keys: HashSet::new(),
            new_flow_keys: HashSet::new(),
            prev_net_sample: None,
            live_net_rx_kbps: None,
            live_net_tx_kbps: None,
            live_harness_config: HarnessConfig::default(),
            live_watch_config: None,
            live_watch_update_pending: false,
            live_poll_requested: false,
            native_clipboard_enabled: false,
            chat: TuiChatState::default(),
            log_forensics: LogForensicsUiState::default(),
            exposure_graph: None,
            exposure_graph_scroll: 0,
            exposure_graph_tab: 0,
            preloaded_doctor_report: None,
            scan_options_dirty: false,
            pending_osc52: None,
            last_feed_area: Rect::default(),
            last_reasoning_area: Rect::default(),
            last_evidence_area: Rect::default(),
            last_reasoning_max_scroll: 0,
            last_detail_max_scroll: 0,
        }
    }

    pub fn with_state(mut self, state: UiState) -> Self {
        self.ui_state = state;
        self
    }

    pub fn with_blind_spots(mut self, blind_spots: Vec<crate::models::BlindSpot>) -> Self {
        self.blind_spots = blind_spots;
        self
    }

    pub fn with_mode(mut self, mode: TuiMode) -> Self {
        self.mode = mode;
        self.selected_index = 0;
        self.reasoning_scroll = 0;
        self.detail_scroll = 0;
        self.sync_list_state();
        self
    }

    pub fn with_initial_mode(self, mode: TuiMode) -> Self {
        self.with_mode(mode)
    }

    /// Pre-populates the `[L]` Log Forensics modal launcher, opens `ActiveModal::LogForensics`,
    /// and marks `auto_start_requested = true` so the event loop starts non-blocking streaming
    /// immediately after the first frame (keeping TUI startup instant).
    pub fn with_initial_log_forensics(
        mut self,
        path: String,
        ssh_target: Option<String>,
    ) -> Self {
        self.log_forensics.paths_input = path;
        self.log_forensics.ssh_target_input = ssh_target.unwrap_or_default();
        self.log_forensics.focused_field = 0;
        self.log_forensics.editing_launcher = true;
        self.log_forensics.auto_start_requested = true;
        self.set_modal(ActiveModal::LogForensics);
        self
    }

    pub fn with_guard_mode(mut self, mode: GuardEngineMode) -> Self {
        self.guard_mode = mode;
        if mode == GuardEngineMode::OnnxCpu {
            self.guard_sha256_verified = true;
        }
        self
    }

    pub fn with_guard_fallback_reason(mut self, reason: Option<String>) -> Self {
        self.guard_fallback_reason = reason;
        self
    }

    pub fn with_guard_status(
        mut self,
        mode: GuardEngineMode,
        fallback_reason: Option<String>,
    ) -> Self {
        self.guard_mode = mode;
        if mode == GuardEngineMode::OnnxCpu {
            self.guard_sha256_verified = true;
        }
        self.guard_fallback_reason = fallback_reason;
        self
    }

    pub fn with_guard_latency_ms(mut self, latency_ms: f32) -> Self {
        self.guard_latency_ms = Some(latency_ms);
        self
    }

    pub fn with_guard_sha256_verified(mut self, verified: bool) -> Self {
        self.guard_sha256_verified = verified;
        self
    }

    pub fn with_no_color(mut self, no_color: bool) -> Self {
        self.no_color = no_color;
        self.config.no_color = no_color;
        self
    }

    pub fn with_config(
        mut self,
        config: VaegisConfig,
        config_path: Option<PathBuf>,
        audit_log_path: Option<PathBuf>,
    ) -> Self {
        self.no_color = config.no_color;
        self.sync_chat_profile_limit(&config.perf_profile);
        self.config = config;
        self.config_path = config_path;
        self.audit_log_path = audit_log_path;
        self
    }

    pub fn with_settings(mut self, config: VaegisConfig, config_path: Option<PathBuf>) -> Self {
        self.no_color = config.no_color;
        self.sync_chat_profile_limit(&config.perf_profile);
        self.config = config;
        self.config_path = config_path;
        self
    }

    fn sync_chat_profile_limit(&mut self, perf_profile: &str) {
        let limit = match InferencePerfProfile::parse_str(perf_profile) {
            InferencePerfProfile::LowRam => 4096,
            InferencePerfProfile::Balanced | InferencePerfProfile::MaxSpeed => 8192,
        };
        self.chat.session.set_context_limit_tokens(limit);
    }

    /// Resolves the effective loopback LLM endpoint (`config.llm_upstream` or `127.0.0.1:8080`).
    pub fn effective_llm_endpoint(&self) -> String {
        self.config
            .llm_upstream
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_LOCAL_LLM_ENDPOINT)
            .to_string()
    }

    pub fn with_models_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.default_models_dir = Some(path.into());
        self
    }

    pub fn with_scan_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.scan_path = Some(path.into());
        self
    }

    pub fn with_export_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.export_path = Some(path.into());
        self
    }

    pub fn with_baseline_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.baseline_path = Some(path.into());
        self
    }

    pub fn with_audit_log_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.audit_log_path = Some(path.into());
        self
    }

    pub fn with_doctor_report(mut self, report: DoctorReport) -> Self {
        self.preloaded_doctor_report = Some(report);
        self
    }

    pub fn with_live_watch_config(
        mut self,
        harness_config: HarnessConfig,
        poll_interval_secs: u64,
    ) -> Self {
        self.live_harness_config = harness_config.clone();
        self.live_watch_config = Some(LiveWatchConfig::new(harness_config, poll_interval_secs));
        self
    }

    pub fn with_live_harness_config(mut self, harness_config: HarnessConfig) -> Self {
        self.live_harness_config = harness_config;
        self
    }

    /// Attaches session quarantine details and links matching details onto items.
    pub fn with_quarantine_details(mut self, details: Vec<QuarantineDetail>) -> Self {
        for detail in &details {
            let needle = detail
                .quarantined_payload
                .replace("<quarantined_payload>", "")
                .replace("</quarantined_payload>", "");
            let short_needle: String = needle.trim().chars().take(24).collect();
            for item in self
                .live_items
                .iter_mut()
                .chain(self.static_items.iter_mut())
            {
                if item.quarantine.is_none()
                    && !short_needle.is_empty()
                    && (item
                        .exact_quote
                        .as_deref()
                        .map(|q| q.contains(&short_needle))
                        .unwrap_or(false)
                        || item.code_lines.iter().any(|l| l.contains(&short_needle)))
                {
                    item.quarantine = Some(detail.clone());
                }
            }
        }
        self.quarantine_details.extend(details);
        self
    }

    /// Attaches a pre-polled multi-host `FleetReport` and switches into `[1:LIVE]` Fleet Matrix view.
    pub fn with_fleet_report(mut self, hosts: Vec<FleetHostEntry>, report: FleetReport) -> Self {
        self.fleet_hosts = hosts;
        self.ingest_fleet_report(report);
        self.mode = TuiMode::Live;
        self.live_sub_view = LiveSubView::FleetMatrix;
        self.ui_state = UiState::Populated;
        self.sync_list_state();
        self
    }

    /// Ingests a multi-host `FleetReport`, surfacing findings prefixed with `[<host>]` into `live_items`.
    pub fn ingest_fleet_report(&mut self, report: FleetReport) {
        let mut combined_items: Vec<TuiItem> = Vec::new();
        for node in &report.nodes {
            if let Some(ref hr) = node.report {
                for finding in &hr.findings {
                    let mut f_clone = finding.clone();
                    f_clone.title = format!("[{}] {}", node.host.label, f_clone.title);
                    combined_items.push(TuiItem::from_harness_finding(
                        f_clone,
                        hr.tool_trace.clone(),
                        None,
                        Vec::new(),
                    ));
                }
            }
        }
        if !combined_items.is_empty() || self.live_sub_view == LiveSubView::FleetMatrix {
            self.live_items = combined_items;
            self.clamp_selection();
        }
        if self.latest_harness_report.is_none() {
            if let Some(first_ok) = report.nodes.iter().find_map(|n| n.report.clone()) {
                self.latest_harness_report = Some(first_ok);
            }
        }
        if self.fleet_selected_idx >= report.nodes.len() && !report.nodes.is_empty() {
            self.fleet_selected_idx = report.nodes.len() - 1;
        }
        self.latest_fleet_report = Some(report);
        if self.ui_state == UiState::Empty {
            self.ui_state = UiState::Populated;
        }
    }

    /// Drills down from the selected Fleet Matrix host into that node's full single-host workbench.
    pub fn drill_into_selected_fleet_node(&mut self) {
        let Some(ref fleet) = self.latest_fleet_report else {
            self.status_message =
                Some("No fleet report yet — press [R] to poll or [I] to import ~/.ssh/config".to_string());
            return;
        };
        let Some(node) = fleet.nodes.get(self.fleet_selected_idx).cloned() else {
            return;
        };
        if let Some(rep) = node.report {
            self.live_harness_config.ssh_target = Some(node.host.ssh_target.clone());
            self.live_harness_config.ssh_strict_host_key = node.host.strict_host_key;
            self.ingest_harness_report(rep, false);
            self.live_sub_view = LiveSubView::FlowsTelemetry;
            self.reasoning_scroll = 0;
            self.detail_scroll = 0;
            self.status_message = Some(format!(
                "Drilled into {} ({}) — press [v] to cycle views or [F] to return to Fleet Matrix",
                node.host.label, node.host.ssh_target
            ));
        } else {
            self.status_message = Some(format!(
                "Host {} is OFFLINE: {}",
                node.host.label,
                node.error.unwrap_or_else(|| "unreachable".to_string())
            ));
        }
    }

    /// Loads `fleet.toml` (if empty in memory) and switches to the Fleet Matrix view.
    pub fn open_fleet_matrix(&mut self) {
        if self.fleet_hosts.is_empty() {
            let path = default_platform_paths().fleet_file_path();
            if let Ok(inv) = load_fleet_inventory(&path) {
                self.fleet_hosts = inv.hosts;
            }
        }
        self.mode = TuiMode::Live;
        self.live_sub_view = LiveSubView::FleetMatrix;
        self.reasoning_scroll = 0;
        self.detail_scroll = 0;
        if self.ui_state == UiState::Empty {
            self.ui_state = UiState::Populated;
        }
        if !self.fleet_hosts.is_empty() && self.latest_fleet_report.is_none() {
            self.fleet_poll_requested = true;
            self.status_message = Some(format!(
                "Polling {} fleet host(s) in parallel (concurrency={}, read-only)...",
                self.fleet_hosts.iter().filter(|h| h.enabled).count(),
                DEFAULT_FLEET_CONCURRENCY
            ));
        } else if self.fleet_hosts.is_empty() {
            self.status_message = Some(
                "Fleet inventory empty — press [I] to import ~/.ssh/config or run `vaegis fleet import-ssh`"
                    .to_string(),
            );
        } else {
            self.status_message = Some(
                "Fleet Matrix — [j/k] select host, [Enter] drill down, [R] poll fleet, [I] import ~/.ssh/config"
                    .to_string(),
            );
        }
    }

    /// Imports `~/.ssh/config` aliases into `fleet.toml` and immediately polls the fleet.
    pub fn import_ssh_config_into_fleet(&mut self) {
        let discovered = discover_ssh_config_hosts(None);
        if discovered.is_empty() {
            self.status_message = Some("No non-wildcard hosts found in ~/.ssh/config".to_string());
            return;
        }
        let path = default_platform_paths().fleet_file_path();
        let mut inv = load_fleet_inventory(&path).unwrap_or_default();
        let mut added = 0usize;
        for entry in discovered {
            if !inv.hosts.iter().any(|h| h.ssh_target == entry.ssh_target)
                && upsert_fleet_host(&mut inv, entry).is_ok()
            {
                added += 1;
            }
        }
        if let Err(err) = save_fleet_inventory_atomic(&path, &inv) {
            self.status_message = Some(format!("Failed to save fleet.toml: {err}"));
            return;
        }
        self.fleet_hosts = inv.hosts;
        self.fleet_poll_requested = true;
        self.status_message = Some(format!(
            "Imported {added} new host(s) from ~/.ssh/config (total {}) — polling fleet...",
            self.fleet_hosts.len()
        ));
    }

    /// Converts a `HarnessReport` (`findings`, `tool_trace`, quarantined log lines) into Live items.
    pub fn with_harness_report(mut self, report: HarnessReport) -> Self {
        self.ingest_harness_report(report, false);
        if self.static_items.is_empty()
            && (!self.live_items.is_empty() || self.latest_harness_report.is_some())
        {
            self.mode = TuiMode::Live;
        }
        if !self.live_items.is_empty()
            || !self.static_items.is_empty()
            || self.latest_harness_report.is_some()
        {
            self.ui_state = UiState::Populated;
        }
        self.sync_list_state();
        self
    }

    /// Converts and ingests a `HarnessReport` into live items (respecting `feed_frozen` when `respect_freeze` is true).
    pub fn ingest_harness_report(&mut self, report: HarnessReport, respect_freeze: bool) {
        // Compute Watch-cycle diff for Network Flows (`[+NEW]`) and Net RX/TX throughput (KB/s)
        let current_target = report.target.clone();
        if let Some(ref flows_res) = report.network_flows {
            let current_keys: HashSet<String> = flows_res
                .flows
                .iter()
                .map(|f| f.flow_key.clone())
                .collect();
            if self.prev_flow_target.as_deref() == Some(current_target.as_str())
                && !self.prev_flow_keys.is_empty()
            {
                self.new_flow_keys = current_keys
                    .difference(&self.prev_flow_keys)
                    .cloned()
                    .collect();
            } else {
                self.new_flow_keys.clear();
            }
            self.prev_flow_keys = current_keys;
            self.prev_flow_target = Some(current_target.clone());
        } else if self.prev_flow_target.as_deref() != Some(current_target.as_str()) {
            self.prev_flow_keys.clear();
            self.new_flow_keys.clear();
            self.prev_flow_target = Some(current_target.clone());
        }

        if let Some(ref tel) = report.host_telemetry {
            let now = Instant::now();
            if let Some((ref prev_t, prev_rx, prev_tx, prev_at)) = self.prev_net_sample {
                let dt = now.duration_since(prev_at).as_secs_f64();
                if prev_t == &current_target && dt >= 0.5 {
                    let drx = tel.net_rx_bytes_total.saturating_sub(prev_rx) as f64;
                    let dtx = tel.net_tx_bytes_total.saturating_sub(prev_tx) as f64;
                    self.live_net_rx_kbps = Some((drx / dt) / 1024.0);
                    self.live_net_tx_kbps = Some((dtx / dt) / 1024.0);
                } else if prev_t != &current_target {
                    self.live_net_rx_kbps = None;
                    self.live_net_tx_kbps = None;
                }
            }
            self.prev_net_sample = Some((
                current_target,
                tel.net_rx_bytes_total,
                tel.net_tx_bytes_total,
                now,
            ));
        }

        self.latest_harness_report = Some(report.clone());
        if !report.tool_trace.is_empty() {
            self.tool_trace = report.tool_trace.clone();
        }
        let guard_mode = self.guard_mode;
        let threshold = self.config.guard_threshold;
        let mut extracted_quarantines: Vec<QuarantineDetail> = Vec::new();
        let mut quarantined_log_items: Vec<TuiItem> = Vec::new();

        if let Some(ref log_slice) = report.log_slice {
            for (idx, line) in log_slice
                .lines
                .iter()
                .filter(|l| l.prompt_injection_detected)
                .enumerate()
            {
                let q = build_quarantine_detail(
                    &line.content,
                    &line.matched_signals,
                    guard_mode,
                    threshold,
                );
                extracted_quarantines.push(q.clone());
                quarantined_log_items.push(TuiItem::from_quarantined_log_line(
                    idx,
                    &log_slice.source,
                    line,
                    q,
                    report.tool_trace.clone(),
                ));
            }
        }

        let mut new_items: Vec<TuiItem> = Vec::new();
        let mut has_finding_with_injection = false;

        for finding in report.findings {
            let quarantine = if finding.prompt_injection_detected {
                has_finding_with_injection = true;
                let q = extracted_quarantines.first().cloned().unwrap_or_else(|| {
                    build_quarantine_detail(&finding.evidence_quote, &[], guard_mode, threshold)
                });
                if extracted_quarantines.is_empty() {
                    extracted_quarantines.push(q.clone());
                }
                Some(q)
            } else {
                None
            };
            let mut redaction_hits =
                extract_redaction_summaries_from_text(&finding.evidence_quote);
            if redaction_hits.is_empty() && report.secrets_redacted_count > 0 {
                redaction_hits.push(RedactionHitSummary {
                    pattern_name: "HARNESS_SECRET".to_string(),
                    count: report.secrets_redacted_count,
                    masked_preview: "[REDACTED]".to_string(),
                });
            }
            new_items.push(TuiItem::from_harness_finding(
                finding,
                report.tool_trace.clone(),
                quarantine,
                redaction_hits,
            ));
        }

        if !has_finding_with_injection {
            new_items.extend(quarantined_log_items);
        }

        for q in extracted_quarantines {
            if !self
                .quarantine_details
                .iter()
                .any(|existing| existing.quarantined_payload == q.quarantined_payload)
            {
                self.quarantine_details.push(q);
            }
        }

        if respect_freeze && self.feed_frozen {
            self.frozen_queue.extend(new_items);
        } else {
            // Replace previous live poll findings so transient ephemeral alerts don't accumulate
            // across 30s Watch cycles, while preserving muted/FP flags on matching items.
            let prev_flags: Vec<(String, Option<String>, bool, bool)> = self
                .live_items
                .iter()
                .map(|e| {
                    (
                        e.title.clone(),
                        e.ip_or_socket.clone(),
                        e.muted_in_baseline,
                        e.false_positive,
                    )
                })
                .collect();
            for item in &mut new_items {
                if let Some((_, _, muted, fp)) = prev_flags
                    .iter()
                    .find(|(t, sock, _, _)| t == &item.title && sock == &item.ip_or_socket)
                {
                    item.muted_in_baseline = *muted;
                    item.false_positive = *fp;
                }
            }
            self.live_items = new_items;
            self.clamp_selection();
        }
    }

    /// Pushes a single live event, queuing it when `feed_frozen` is active.
    pub fn push_live_item(&mut self, item: TuiItem) {
        if let Some(ref q) = item.quarantine {
            if !self
                .quarantine_details
                .iter()
                .any(|e| e.quarantined_payload == q.quarantined_payload)
            {
                self.quarantine_details.push(q.clone());
            }
        }
        if self.feed_frozen {
            self.frozen_queue.push(item);
        } else {
            self.merge_live_items(vec![item]);
            if self.ui_state == UiState::Empty {
                self.ui_state = UiState::Populated;
            }
            self.sync_list_state();
        }
    }

    fn merge_live_items(&mut self, incoming: Vec<TuiItem>) {
        for item in incoming {
            if let Some(existing) = self.live_items.iter_mut().find(|e| e.id == item.id) {
                let muted = existing.muted_in_baseline;
                let fp = existing.false_positive;
                *existing = item;
                existing.muted_in_baseline = muted;
                existing.false_positive = fp;
            } else {
                self.live_items.push(item);
            }
        }
    }

    /// Toggles `[Space]` Feed Freeze; unfreezing flushes all queued live items cleanly.
    pub fn toggle_freeze(&mut self) {
        if !self.feed_frozen {
            self.feed_frozen = true;
            self.status_message = Some(
                "Feed FROZEN — live events queuing in background (press [Space] to resume)"
                    .to_string(),
            );
        } else {
            self.feed_frozen = false;
            let queued = std::mem::take(&mut self.frozen_queue);
            let flushed_count = queued.len();
            self.merge_live_items(queued);
            if !self.live_items.is_empty() && self.ui_state == UiState::Empty {
                self.ui_state = UiState::Populated;
            }
            self.sync_list_state();
            self.status_message = Some(format!(
                "Feed RESUMED — flushed {} queued live event(s)",
                flushed_count
            ));
        }
    }

    /// Applies an asynchronous `WorkerEvent` received from `TuiWorker`.
    pub fn apply_worker_event(&mut self, event: WorkerEvent) {
        match event {
            WorkerEvent::TelemetryUpdate {
                cpu_pct,
                ram_used_gb,
                ram_total_gb,
            } => {
                self.telemetry.cpu_pct = cpu_pct;
                self.telemetry.ram_used_gb = ram_used_gb;
                if ram_total_gb > 0.0 {
                    self.telemetry.ram_total_gb = ram_total_gb;
                }
            }
            WorkerEvent::RescanComplete { summary } => {
                self.apply_scan_summary(*summary);
            }
            WorkerEvent::RescanFailed { error } => {
                self.status_message = Some(format!("Rescan failed: {}", error));
            }
            WorkerEvent::LivePollComplete { report } => {
                let count = report.findings.len();
                self.ingest_harness_report(*report, true);
                if self.feed_frozen {
                    self.status_message = Some(format!(
                        "Live poll queued ({} queued while FROZEN — press [Space] to flush)",
                        self.frozen_queue.len()
                    ));
                } else {
                    if (!self.live_items.is_empty() || self.latest_harness_report.is_some())
                        && self.ui_state == UiState::Empty
                    {
                        self.ui_state = UiState::Populated;
                    }
                    self.sync_list_state();
                    let target_label = self
                        .latest_harness_report
                        .as_ref()
                        .map(|r| r.target.as_str())
                        .unwrap_or("local");
                    let sock_count = self
                        .latest_harness_report
                        .as_ref()
                        .and_then(|r| r.sockets.as_ref())
                        .map(|s| s.total_observed)
                        .unwrap_or(0);
                    let proc_count = self
                        .latest_harness_report
                        .as_ref()
                        .and_then(|r| r.processes.as_ref())
                        .map(|p| p.total_observed)
                        .unwrap_or(0);
                    self.status_message = Some(format!(
                        "Live poll ({target_label}): {count} finding(s) | {sock_count} sockets | {proc_count} procs (read-only)"
                    ));
                }
            }
            WorkerEvent::LivePollFailed { error } => {
                self.status_message = Some(format!("Live poll failed: {}", error));
            }
            WorkerEvent::FleetPollComplete { report } => {
                let online = report.online_count;
                let degraded = report.degraded_count;
                let offline = report.offline_count;
                let findings = report.total_findings;
                let ms = report.elapsed_ms;
                self.ingest_fleet_report(*report);
                self.status_message = Some(format!(
                    "Fleet poll done in {:.1}s: {online} online | {degraded} alert | {offline} offline | {findings} finding(s) (read-only)",
                    ms / 1000.0
                ));
            }
            WorkerEvent::GuardEngineReloaded {
                mode,
                sha256_verified,
                latency_ms,
                fallback_reason,
                status_note,
            } => {
                self.guard_mode = mode;
                self.guard_sha256_verified = sha256_verified;
                self.guard_latency_ms = latency_ms;
                self.guard_fallback_reason = fallback_reason;
                self.status_message = Some(status_note);
            }
            WorkerEvent::LlmHealthChecked {
                online,
                detail,
                model_provenance_badge,
                model_is_official,
            } => {
                self.chat.llm_online = Some(online);
                self.chat.llm_status_note = detail;
                self.chat.model_provenance_badge = model_provenance_badge;
                self.chat.model_is_official = model_is_official;
            }
            WorkerEvent::ChatRagStatus {
                doc_count,
                graph_edges,
                mode_label,
            } => {
                self.chat.rag_doc_count = doc_count;
                self.chat.rag_graph_edges = graph_edges;
                if !mode_label.trim().is_empty() {
                    self.chat.rag_mode_label = mode_label;
                }
            }
            WorkerEvent::ChatChunk {
                delta,
                ttft_ms,
                decode_tok_per_sec,
            } => {
                if self.chat.is_streaming {
                    self.chat.streaming_buffer.push_str(&delta);
                    if ttft_ms.is_some() {
                        self.chat.streaming_ttft_ms = ttft_ms;
                    }
                    if decode_tok_per_sec.is_some() {
                        self.chat.streaming_tps = decode_tok_per_sec;
                    }
                    self.chat.llm_online = Some(true);
                }
            }
            WorkerEvent::ChatComplete {
                result,
                updated_session,
            } => {
                if self.chat.wiped_while_streaming {
                    self.chat.wiped_while_streaming = false;
                    return;
                }
                self.chat.is_streaming = false;
                wipe_ram_string(&mut self.chat.streaming_buffer);
                self.chat.streaming_ttft_ms = None;
                self.chat.streaming_tps = None;
                self.chat.session = *updated_session;
                self.chat.llm_online = Some(result.available);
                if !result.available {
                    self.chat.llm_status_note =
                        "Offline — start local server with `vaegis llm start`".to_string();
                } else {
                    self.chat.llm_status_note = format!(
                        "Online ({})",
                        result.metrics.model.as_deref().unwrap_or("VAegis-4B")
                    );
                }

                let guard_warning = if result.guard.flagged {
                    Some(result.guard.note.clone())
                } else {
                    None
                };
                let ttft_str = result
                    .metrics
                    .ttft_ms
                    .map(|v| format!("TTFT {:.0}ms", v))
                    .unwrap_or_else(|| "TTFT n/a".to_string());
                let tps_str = result
                    .metrics
                    .decode_tok_per_sec
                    .map(|v| format!("{:.1} tok/s", v))
                    .unwrap_or_else(|| "0.0 tok/s".to_string());
                let cancel_suffix = if result.metrics.cancelled {
                    " · CANCELLED"
                } else if result.metrics.finish_reason.as_deref() == Some("length") {
                    " · TRUNCATED (max_tokens — gửi \"tiếp tục\" để viết tiếp)"
                } else {
                    ""
                };
                let trimmed_suffix = if result.metrics.context_usage.trimmed_messages > 0 {
                    format!(
                        " · trimmed {} old msgs",
                        result.metrics.context_usage.trimmed_messages
                    )
                } else {
                    String::new()
                };
                let metrics_line = format!(
                    "[{} | {} | Redactions: {}]{}{}",
                    ttft_str,
                    tps_str,
                    result.metrics.redactions_applied,
                    cancel_suffix,
                    trimmed_suffix
                );

                let content = if result.assistant_reply.trim().is_empty() && result.metrics.cancelled
                {
                    "(generation cancelled by operator)".to_string()
                } else {
                    result.assistant_reply.clone()
                };

                self.chat.display_entries.push(TuiChatDisplayEntry {
                    role: ChatRole::Assistant,
                    content,
                    guard_warning,
                    guard_blocked: result.guard.blocked,
                    citations: result.rag_citations.clone(),
                    metrics_line: Some(metrics_line),
                });
                self.chat.follow_tail = true;

                let blocked = result.guard.blocked;
                let available = result.available;
                let cancelled = result.metrics.cancelled;
                self.chat.last_guard = Some(result.guard);
                if let Some(ref mode) = result.rag_mode {
                    if !mode.trim().is_empty() {
                        self.chat.rag_mode_label = mode.clone();
                    }
                }
                self.chat.last_citations = result.rag_citations;
                self.chat.last_metrics = Some(result.metrics);

                self.status_message = Some(if blocked {
                    "Blocked by AI Guard (Strict Mode) — press [Ctrl+G] to allow isolated analysis"
                        .to_string()
                } else if !available {
                    "Local 4B LLM offline — run `vaegis llm start` (loopback only, NET TX: 0 B)"
                        .to_string()
                } else if cancelled {
                    "VAegis-4B stream cancelled cleanly (RAM-only, NET TX: 0 B)".to_string()
                } else {
                    "VAegis-4B reply complete (RAM-only, NET TX: 0 B)".to_string()
                });
            }
            WorkerEvent::ChatError { error } => {
                if self.chat.wiped_while_streaming {
                    self.chat.wiped_while_streaming = false;
                    return;
                }
                self.chat.is_streaming = false;
                wipe_ram_string(&mut self.chat.streaming_buffer);
                self.chat.streaming_ttft_ms = None;
                self.chat.streaming_tps = None;
                self.chat.display_entries.push(TuiChatDisplayEntry {
                    role: ChatRole::Assistant,
                    content: format!("[CHAT ERROR] {error}"),
                    guard_warning: None,
                    guard_blocked: false,
                    citations: Vec::new(),
                    metrics_line: None,
                });
                self.chat.follow_tail = true;
                self.status_message = Some(format!("Chat error: {error}"));
            }
            WorkerEvent::LogAnalysisProgress { progress } => {
                if self.log_forensics.scanning {
                    self.log_forensics.progress = Some(progress);
                }
            }
            WorkerEvent::LogAnalysisComplete { report } => {
                let total_lines = report.total_lines;
                let uncomp = format_bytes_human(report.uncompressed_bytes_read);
                let alerts_len = report.alerts.len();
                let mbps = report.throughput_mb_per_sec;
                let was_bg = self.log_forensics.backgrounded;
                self.log_forensics.scanning = false;
                self.log_forensics.backgrounded = false;
                self.log_forensics.cancel_flag = None;
                self.log_forensics.error = None;
                self.log_forensics.editing_launcher = false;
                self.log_forensics.active_tab = LogForensicsTab::Alerts;
                self.log_forensics.selected_idx = 0;
                self.log_forensics.scroll_offset = 0;
                self.log_forensics.slice_window = None;
                self.log_forensics.slice_loading = false;
                self.log_forensics.slice_scroll = 0;
                self.log_forensics.report = Some(report);
                let summary_note = format!(
                    "Log forensics complete: {total_lines} lines ({uncomp}) · {alerts_len} alert(s) · {mbps:.1} MB/s"
                );
                self.log_forensics.status_note = Some(summary_note.clone());
                self.status_message = Some(if was_bg && self.active_modal != ActiveModal::LogForensics {
                    format!("{summary_note} — press [L] to inspect")
                } else {
                    summary_note
                });
            }
            WorkerEvent::LogAnalysisFailed { error, cancelled } => {
                self.log_forensics.scanning = false;
                self.log_forensics.backgrounded = false;
                self.log_forensics.cancel_flag = None;
                if cancelled {
                    self.log_forensics.status_note = Some(format!("Scan cancelled: {error}"));
                    self.status_message = Some(format!("Log forensics scan cancelled ({error})"));
                    if self.log_forensics.report.is_none() {
                        self.log_forensics.editing_launcher = true;
                    }
                } else {
                    self.log_forensics.error = Some(error.clone());
                    self.log_forensics.editing_launcher = true;
                    self.status_message = Some(format!("Log forensics failed: {error}"));
                }
            }
            WorkerEvent::LogSliceLoaded { window } => {
                let note = format!(
                    "Loaded ±{}L slice around L{} ({} lines, {} redacted, {})",
                    window.radius,
                    window.target_line,
                    window.lines.len(),
                    window.total_redactions,
                    if window.used_fast_seek {
                        "O(1) seek"
                    } else {
                        "stream"
                    }
                );
                self.log_forensics.slice_loading = false;
                self.log_forensics.slice_scroll = 0;
                self.log_forensics.status_note = Some(note);
                self.log_forensics.slice_window = Some(window);
            }
            WorkerEvent::LogSliceFailed { error } => {
                self.log_forensics.slice_loading = false;
                self.log_forensics.status_note = Some(format!("Slice failed: {error}"));
                self.status_message = Some(format!("Log slice failed: {error}"));
            }
        }
    }

    fn apply_scan_summary(&mut self, summary: ScanSummary) {
        let alert_count = summary.active_verified_count();
        let files = summary.scanned_files;
        self.alerts = summary.alerts;
        self.static_items = self
            .alerts
            .iter()
            .cloned()
            .map(TuiItem::from_verified_alert)
            .collect();
        self.telemetry.filtered_benign_count = summary.filtered_benign_count;
        self.selected_index = 0;
        self.reasoning_scroll = 0;
        self.detail_scroll = 0;
        self.expanded_context = None;
        self.sync_list_state();
        self.ui_state = if self.static_items.is_empty() && self.live_items.is_empty() {
            UiState::Empty
        } else {
            UiState::Populated
        };
        self.status_message = Some(format!(
            "Rescan complete: {} verified alerts across {} files (read-only)",
            alert_count, files
        ));
    }

    pub fn take_pending_osc52(&mut self) -> Option<String> {
        self.pending_osc52.take()
    }

    pub fn active_items(&self) -> &[TuiItem] {
        match self.mode {
            TuiMode::Live => &self.live_items,
            TuiMode::Static => &self.static_items,
            TuiMode::Chat => &[],
        }
    }

    fn active_items_mut(&mut self) -> Option<&mut Vec<TuiItem>> {
        match self.mode {
            TuiMode::Live => Some(&mut self.live_items),
            TuiMode::Static => Some(&mut self.static_items),
            TuiMode::Chat => None,
        }
    }

    pub(crate) fn set_modal(&mut self, modal: ActiveModal) {
        let opening_settings = matches!(modal, ActiveModal::Settings)
            && !matches!(self.active_modal, ActiveModal::Settings);
        if !matches!(modal, ActiveModal::Settings) {
            self.settings_text_editing = false;
            self.settings_text_buffer.clear();
        }
        self.show_help_overlay = matches!(modal, ActiveModal::Help);
        self.show_settings = matches!(modal, ActiveModal::Settings);
        self.active_modal = modal;
        if opening_settings {
            self.refresh_discovered_models();
        }
    }

    pub(crate) fn sync_list_state(&mut self) {
        let len = self.filtered_item_indices().len();
        if len == 0 {
            self.selected_index = 0;
            self.list_state.select(None);
        } else {
            if self.selected_index >= len {
                self.selected_index = len - 1;
            }
            self.list_state.select(Some(self.selected_index));
        }
    }

    fn select_item_index(&mut self, idx: usize) {
        let len = self.filtered_item_indices().len();
        if len == 0 {
            self.selected_index = 0;
            self.reasoning_scroll = 0;
            self.detail_scroll = 0;
            self.expanded_context = None;
            self.list_state.select(None);
            return;
        }
        let clamped = idx.min(len - 1);
        if clamped != self.selected_index {
            self.reasoning_scroll = 0;
            self.detail_scroll = 0;
            self.expanded_context = None;
        }
        self.selected_index = clamped;
        self.list_state.select(Some(clamped));
    }

    /// Executes a pending read-only rescan synchronously (used by tests & non-worker paths).
    pub fn execute_pending_rescan(&mut self) {
        if !self.rescan_requested {
            return;
        }
        self.rescan_requested = false;
        let Some(ref target) = self.scan_path else {
            self.status_message = Some(
                "No scan target configured (launch with --scan <PATH> to enable rescan)"
                    .to_string(),
            );
            return;
        };

        let scanner = DeterministicScanner::new();
        let options = ScanOptions {
            respect_gitignore: self.config.respect_gitignore,
            exclude_globs: self.config.exclude_globs.clone(),
            skip_tests: self.config.skip_tests,
        };
        match scanner.scan_directory_with_options(target, self.tier, &options) {
            Ok(summary) => self.apply_scan_summary(summary),
            Err(err) => {
                self.status_message = Some(format!("Rescan failed: {}", err));
            }
        }
    }

    fn resolve_export_destination(&self, format: ExportFormat) -> PathBuf {
        let default_name = format.default_filename();
        let Some(ref base) = self.export_path else {
            return PathBuf::from(default_name);
        };
        if base.is_dir() {
            return base.join(default_name);
        }
        let ext_matches = match format {
            ExportFormat::IncidentMarkdown => base
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("md"))
                .unwrap_or(false),
            ExportFormat::SarifJson => base
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("json") || e.eq_ignore_ascii_case("sarif"))
                .unwrap_or(false),
            ExportFormat::ComplianceHtml => base
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"))
                .unwrap_or(false),
        };
        if ext_matches {
            base.clone()
        } else if let Some(parent) = base.parent() {
            if parent.as_os_str().is_empty() {
                PathBuf::from(default_name)
            } else {
                parent.join(default_name)
            }
        } else {
            PathBuf::from(default_name)
        }
    }

    fn all_items_as_verified_alerts(&self) -> Vec<VerifiedAlert> {
        let mut out: Vec<VerifiedAlert> = self
            .static_items
            .iter()
            .map(TuiItem::to_verified_alert)
            .collect();
        out.extend(self.live_items.iter().map(TuiItem::to_verified_alert));
        out
    }

    /// Generates an executive + technical Incident Markdown (`.md`) report.
    pub fn build_incident_markdown(&self) -> String {
        let now = Timestamp::now().to_string();
        let target = self
            .scan_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "local-session".to_string());
        let mut md = String::new();
        md.push_str("# VAegis Air-Gapped Incident & Audit Report\n\n");
        md.push_str(&format!("- **Generated At:** `{now}`\n"));
        md.push_str(&format!("- **Target:** `{target}`\n"));
        md.push_str(&format!(
            "- **Engine:** `{}`\n",
            self.tier.display_engine_banner(self.telemetry.loop_k)
        ));
        md.push_str(&format!(
            "- **Guard Mode:** `{}` (0 GB VRAM)\n",
            self.guard_mode.short_label()
        ));
        md.push_str(&format!(
            "- **Air-Gap Telemetry:** `{} B` external egress (Read-Only)\n",
            self.telemetry.net_tx_bytes
        ));
        md.push_str(&format!(
            "- **Summary:** {} Live items | {} Static items | {} Quarantined payloads\n\n",
            self.live_items.len(),
            self.static_items.len(),
            self.quarantine_details.len()
        ));

        let mut sections: Vec<(&str, &[TuiItem])> = Vec::new();
        if !self.live_items.is_empty() {
            sections.push(("Live Host / Network Findings", &self.live_items));
        }
        if !self.static_items.is_empty() {
            sections.push(("Static Audit Findings", &self.static_items));
        }

        if sections.is_empty() {
            md.push_str("## Findings\n\nNo findings recorded in this session.\n");
            return md;
        }

        for (heading, items) in sections {
            md.push_str(&format!("## {heading}\n\n"));
            for item in items {
                let ver = if item.verified {
                    "EXACT MATCH"
                } else {
                    "UNVERIFIED"
                };
                md.push_str(&format!(
                    "### [{}] [{}] {} (`{}`)\n\n",
                    item.severity.as_str(),
                    item.source_kind.badge(),
                    item.title,
                    item.id
                ));
                md.push_str(&format!(
                    "- **Verifier:** `{ver}` | **CWE:** `{}` | **CVE:** `{}` | **MITRE:** `{}`\n",
                    item.cwe_id,
                    item.cve_id.as_deref().unwrap_or("-"),
                    item.mitre_attack.as_deref().unwrap_or("N/A")
                ));
                md.push_str(&format!(
                    "- **Location:** `{}:{}-{}`\n",
                    item.file_path, item.line_start, item.line_end
                ));
                if let Some(ref pkg) = item.package_name {
                    md.push_str(&format!(
                        "- **Dependency:** `{}@{}` (Fixed in: `{}`)\n",
                        pkg,
                        item.package_version.as_deref().unwrap_or("unknown"),
                        item.fixed_in.as_deref().unwrap_or("N/A")
                    ));
                }
                if let Some(ref q) = item.quarantine {
                    md.push_str(&format!(
                        "- **Prompt Guard:** `QUARANTINED` (score `{:.2}` >= `{:.2}`, category `{}`, Alert Preserved: `{}`)\n",
                        q.risk_score,
                        q.threshold,
                        q.category,
                        if q.alert_preserved { "YES" } else { "NO" }
                    ));
                }
                md.push_str(&format!("\n**Why it matters:** {}\n\n", item.why_it_matters));
                if !item.code_lines.is_empty() {
                    md.push_str("```text\n");
                    for (off, line) in item.code_lines.iter().enumerate() {
                        md.push_str(&format!("{:>4} | {}\n", item.line_start + off, line));
                    }
                    md.push_str("```\n\n");
                }
                if let Some(ref cmd) = item.suggested_containment_cmd {
                    md.push_str("**HITL Containment Playbook (Read-Only):**\n```sh\n");
                    md.push_str(cmd);
                    md.push_str("\n```\n\n");
                }
                if !item.unified_diff.trim().is_empty() {
                    md.push_str("**Read-Only Remediation Diff:**\n```diff\n");
                    md.push_str(&item.unified_diff);
                    md.push_str("\n```\n\n");
                }
            }
        }

        md
    }

    /// Exports the selected format (`IncidentMarkdown`, `SarifJson`, or `ComplianceHtml`) to disk.
    pub fn execute_export_format(&mut self, format: ExportFormat) -> Result<PathBuf, String> {
        let dest = self.resolve_export_destination(format);
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let all_alerts = self.all_items_as_verified_alerts();
        let active_count = all_alerts
            .iter()
            .filter(|a| a.verification_status.is_verified() && !a.false_positive)
            .count();

        let (payload, label) = match format {
            ExportFormat::IncidentMarkdown => (self.build_incident_markdown(), "Incident Markdown"),
            ExportFormat::SarifJson => {
                let sarif = crate::proxy::export_sarif_with_blind_spots(&all_alerts, &self.blind_spots);
                let json = serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string())?;
                (format!("{json}\n"), "SARIF 2.1.0")
            }
            ExportFormat::ComplianceHtml => {
                let summary = ScanSummary {
                    target_path: self
                        .scan_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "local-session".to_string()),
                    scanned_files: self.static_items.len().max(1),
                    skipped_files: 0,
                    alerts: all_alerts,
                    filtered_benign_count: self.telemetry.filtered_benign_count,
                    hallucination_rejected_count: self.unverified_count(),
                    redacted_secrets_count: self.total_session_redaction_count(),
                    scanned_at: Timestamp::now().to_string(),
                    tier: self.tier,
                    air_gapped: self.telemetry.net_tx_bytes == 0,
                    read_only: true,
                    blind_spots: self.blind_spots.clone(),
                };
                (export_report_html(&summary), "Compliance HTML")
            }
        };

        fs::write(&dest, payload).map_err(|e| e.to_string())?;
        self.last_exported_path = Some(dest.clone());
        self.status_message = Some(format!(
            "Exported {} report ({} verified findings) -> {}",
            label,
            active_count,
            dest.display()
        ));
        Ok(dest)
    }

    /// Writes pending export (defaults to SARIF 2.1.0 for backwards compatibility).
    pub fn execute_pending_export(&mut self) {
        if !self.export_requested {
            return;
        }
        self.export_requested = false;
        let fmt = self.pending_export_format;
        if let Err(err) = self.execute_export_format(fmt) {
            self.status_message = Some(format!("Export failed: {}", err));
        }
    }

    pub fn active_verified_count(&self) -> usize {
        self.active_items()
            .iter()
            .filter(|a| a.verified && !a.false_positive && !a.muted_in_baseline)
            .count()
    }

    pub fn unverified_count(&self) -> usize {
        self.active_items()
            .iter()
            .filter(|a| !a.verified && !a.false_positive && !a.muted_in_baseline)
            .count()
    }

    pub fn quarantined_count(&self) -> usize {
        let item_q = self
            .live_items
            .iter()
            .chain(self.static_items.iter())
            .filter(|i| i.quarantine.is_some())
            .count();
        item_q.max(self.quarantine_details.len())
    }

    pub fn total_session_redaction_count(&self) -> usize {
        self.live_items
            .iter()
            .chain(self.static_items.iter())
            .flat_map(|i| i.redaction_hits.iter())
            .map(|h| h.count)
            .sum()
    }

    /// Aggregates `RedactionHitSummary` across all items in the current session.
    pub fn aggregated_session_redactions(&self) -> Vec<RedactionHitSummary> {
        let mut map: BTreeMap<String, (usize, String)> = BTreeMap::new();
        for item in self.live_items.iter().chain(self.static_items.iter()) {
            for hit in &item.redaction_hits {
                let entry = map
                    .entry(hit.pattern_name.clone())
                    .or_insert_with(|| (0, hit.masked_preview.clone()));
                entry.0 += hit.count;
            }
        }
        map.into_iter()
            .map(|(pattern_name, (count, masked_preview))| RedactionHitSummary {
                pattern_name,
                count,
                masked_preview,
            })
            .collect()
    }

    /// Indices into `self.active_items()` matching `quick_filter` and structured `/` `filter_query`.
    pub fn filtered_item_indices(&self) -> Vec<usize> {
        self.active_items()
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                let quick_ok = match self.quick_filter {
                    QuickFilter::All => true,
                    QuickFilter::CritHigh => {
                        matches!(item.severity, Severity::Critical | Severity::High)
                    }
                    QuickFilter::Verified => item.verified,
                    QuickFilter::Unverified => !item.verified,
                };
                if !quick_ok {
                    return false;
                }
                matches_structured_filter(item, &self.filter_query)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Backwards-compatible alias for `filtered_item_indices`.
    pub fn filtered_alert_indices(&self) -> Vec<usize> {
        self.filtered_item_indices()
    }

    fn clamp_selection(&mut self) {
        let prev = self.selected_index;
        self.sync_list_state();
        if self.selected_index != prev {
            self.reasoning_scroll = 0;
            self.detail_scroll = 0;
            self.expanded_context = None;
        }
    }

    pub fn selected_item(&self) -> Option<&TuiItem> {
        let indices = self.filtered_item_indices();
        let real_idx = *indices.get(self.selected_index)?;
        self.active_items().get(real_idx)
    }

    pub fn selected_alert(&self) -> Option<&VerifiedAlert> {
        self.selected_item().and_then(|item| item.raw_alert.as_ref())
    }

    fn resolved_baseline_path(&self) -> PathBuf {
        self.baseline_path
            .clone()
            .unwrap_or_else(|| default_platform_paths().baseline_file_path())
    }

    fn resolved_audit_log_path(&self) -> PathBuf {
        self.audit_log_path
            .clone()
            .unwrap_or_else(|| default_platform_paths().audit_log_path())
    }

    fn resolve_item_file_path(&self, item_path: &str) -> PathBuf {
        let direct = PathBuf::from(item_path);
        if direct.is_absolute() || direct.exists() {
            return direct;
        }
        if let Some(ref scan_root) = self.scan_path {
            let joined = scan_root.join(item_path);
            if joined.exists() {
                return joined;
            }
            return joined;
        }
        direct
    }

    /// Toggles `±25`-line redacted file context expansion (`e`) using `crate::paths::read_file_context`.
    pub fn toggle_expand_context(&mut self) {
        let Some(item) = self.selected_item().cloned() else {
            self.status_message = Some("No item selected to expand context".to_string());
            return;
        };

        if let Some(ref existing) = self.expanded_context {
            if existing.item_id == item.id {
                self.expanded_context = None;
                self.detail_scroll = 0;
                self.status_message = Some("Collapsed file context to snippet".to_string());
                return;
            }
        }

        let resolved = self.resolve_item_file_path(&item.file_path);
        let result = read_file_context(
            &resolved,
            item.line_start,
            item.line_end,
            CONTEXT_EXPAND_RADIUS,
        )
        .map_err(|e| e.to_string());

        match &result {
            Ok(win) => {
                self.status_message = Some(format!(
                    "Expanded ±{}L context: L{}-L{} ({} redacted, read-only)",
                    CONTEXT_EXPAND_RADIUS,
                    win.window_start,
                    win.window_end,
                    win.total_redactions
                ));
            }
            Err(err) => {
                self.status_message = Some(format!("Context expand unavailable: {}", err));
            }
        }
        self.detail_scroll = 0;
        self.expanded_context = Some(ExpandedContextState {
            item_id: item.id,
            result,
        });
    }

    /// Refreshes and opens the `[d]` Doctor Overlay (`doctor_check` + `compute_fit_plan` + `verify_audit_chain`).
    pub fn open_doctor_overlay(&mut self) {
        let doctor = self
            .preloaded_doctor_report
            .clone()
            .unwrap_or_else(doctor_check);
        let fit_plan = compute_fit_plan(&doctor.hardware, &doctor.allocation_plan);
        let audit_path = self.audit_log_path.clone();
        let (audit_chain, audit_chain_error) = match audit_path.as_ref() {
            Some(p) if p.exists() => match verify_audit_chain(p) {
                Ok(v) => (Some(v), None),
                Err(e) => (None, Some(e.to_string())),
            },
            Some(_) => (None, Some("Audit ledger not yet created".to_string())),
            None => {
                let default_p = default_platform_paths().audit_log_path();
                if default_p.exists() {
                    match verify_audit_chain(&default_p) {
                        Ok(v) => (Some(v), None),
                        Err(e) => (None, Some(e.to_string())),
                    }
                } else {
                    (None, Some("No audit ledger initialized yet".to_string()))
                }
            }
        };
        self.doctor_overlay = Some(DoctorOverlayData {
            doctor,
            fit_plan,
            guard_mode: self.guard_mode,
            guard_latency_ms: self.guard_latency_ms,
            guard_sha256_verified: self.guard_sha256_verified,
            audit_chain,
            audit_chain_error,
            audit_log_path: audit_path,
        });
        self.set_modal(ActiveModal::DoctorOverlay { scroll: 0 });
    }

    /// Synthesizes an offline (`NET TX: 0 B`) `ExposureGraphReport` from all findings currently
    /// loaded in the TUI session (static alerts, live host harness, multi-host fleet, and log
    /// forensics) and opens `ActiveModal::ExposureGraph`.
    pub fn open_exposure_graph_modal(&mut self) {
        let scope = self
            .scan_path
            .as_ref()
            .map(|p| p.display().to_string())
            .or_else(|| self.latest_harness_report.as_ref().map(|r| r.target.clone()))
            .or_else(|| {
                self.log_forensics
                    .report
                    .as_ref()
                    .map(|r| r.primary_source.clone())
            })
            .unwrap_or_else(|| "tui-session".to_string());

        let mut builder = ExposureGraphBuilder::new(scope.clone());

        if !self.alerts.is_empty() {
            let summary = ScanSummary {
                target_path: scope,
                scanned_files: self.alerts.len(),
                skipped_files: 0,
                alerts: self.alerts.clone(),
                filtered_benign_count: self.telemetry.filtered_benign_count,
                hallucination_rejected_count: self.unverified_count(),
                redacted_secrets_count: self.total_session_redaction_count(),
                scanned_at: Timestamp::now().to_string(),
                tier: self.tier,
                air_gapped: self.telemetry.net_tx_bytes == 0,
                read_only: true,
                blind_spots: self.blind_spots.clone(),
            };
            builder.ingest_scan_summary(&summary);
        }
        if let Some(ref harness) = self.latest_harness_report {
            builder.ingest_harness_report(harness);
        }
        if let Some(ref fleet) = self.latest_fleet_report {
            builder.ingest_fleet_report(fleet);
        }
        if let Some(ref log_report) = self.log_forensics.report {
            builder.ingest_log_report(log_report);
        }

        let report = builder.build(8);
        self.status_message = Some(format!(
            "Exposure Graph: {} nodes | {} edges | {} attack paths | {} choke points (NET TX: 0 B)",
            report.nodes.len(),
            report.edges.len(),
            report.attack_paths.len(),
            report.choke_points.len()
        ));
        self.exposure_graph = Some(report);
        self.exposure_graph_scroll = 0;
        self.exposure_graph_tab = 0;
        self.set_modal(ActiveModal::ExposureGraph);
    }

    /// Persists the Mute-to-Baseline entry with TTL to `baseline.json` and appends an audit record (`actor_mode = "tui"`).
    fn confirm_mute_baseline(&mut self, ttl_index: usize, raw_reason: String) {
        let Some(indices_idx) = self.filtered_item_indices().get(self.selected_index).copied()
        else {
            self.status_message = Some("No item selected to mute".to_string());
            self.set_modal(ActiveModal::None);
            return;
        };
        let Some(item) = self.active_items().get(indices_idx).cloned() else {
            self.set_modal(ActiveModal::None);
            return;
        };

        let ttl = BASELINE_TTL_PRESETS
            .get(ttl_index)
            .copied()
            .unwrap_or(BaselineTtl::Days30);
        let reason = if raw_reason.trim().is_empty() {
            "Operator muted in TUI".to_string()
        } else {
            raw_reason.trim().to_string()
        };

        let snippet = item.code_lines.join("\n");
        let fingerprint = compute_alert_fingerprint(&item.id, &item.file_path, &snippet);
        let now = Timestamp::now();
        let entry = BaselineEntry {
            fingerprint: fingerprint.clone(),
            rule_id: canonical_rule_id(&item.id),
            file: item.file_path.clone(),
            reason: reason.clone(),
            created_at: now.to_string(),
            expires_at: ttl.expires_at_from(now),
            actor_mode: "tui".to_string(),
        };

        let baseline_path = self.resolved_baseline_path();
        if let Err(err) = upsert_baseline_entry(&baseline_path, entry) {
            self.status_message = Some(format!(
                "Failed to save baseline mute to {}: {}",
                baseline_path.display(),
                err
            ));
            self.set_modal(ActiveModal::None);
            return;
        }

        let audit_path = self.resolved_audit_log_path();
        let redaction_count: usize = item.redaction_hits.iter().map(|h| h.count).sum();
        let audit_input = AuditEventInput {
            actor_mode: "tui".to_string(),
            action: "baseline_mute".to_string(),
            target_sha256: fingerprint.clone(),
            verdict_summary: format!(
                "Muted {} ({}) TTL={}: {}",
                item.id,
                item.file_path,
                ttl.label(),
                reason
            ),
            redaction_count,
            net_tx_bytes: 0,
        };
        let audit_note = match append_audit_entry(&audit_path, &audit_input) {
            Ok(rec) => format!("audit seq #{}", rec.seq),
            Err(err) => format!("audit warning: {}", err),
        };

        if let Some(target_item) = self
            .active_items_mut()
            .and_then(|items| items.get_mut(indices_idx))
        {
            target_item.muted_in_baseline = true;
            target_item.false_positive = true;
            if let Some(ref mut raw) = target_item.raw_alert {
                raw.false_positive = true;
            }
        }
        if self.mode == TuiMode::Static {
            if let Some(alert) = self.alerts.get_mut(indices_idx) {
                alert.false_positive = true;
            }
        }

        self.last_muted_fingerprint = Some(fingerprint);
        self.status_message = Some(format!(
            "Muted {} (TTL: {}) -> {} ({})",
            item.id,
            ttl.label(),
            baseline_path.display(),
            audit_note
        ));
        self.set_modal(ActiveModal::None);
    }

    /// Switches to `[3:CHAT]` mode, focuses the input box, and triggers an async 4B `/health` check.
    pub fn enter_chat_mode(&mut self) {
        self.mode = TuiMode::Chat;
        self.chat.input_focused = true;
        self.chat.llm_health_check_requested = true;
        self.status_message = Some(
            "Switched to [3:CHAT] Air-Gapped VAegis-4B (RAM-only, NET TX: 0 B) — [Enter] Send | [Esc] Scroll/Unfocus"
                .to_string(),
        );
    }

    /// Builds a compact, bounded live host & active alerts summary for automatic transient
    /// injection into `[3:CHAT]` so VAegis-4B always sees current `1:LIVE` alerts even without `[A]`.
    pub fn build_chat_live_session_summary(&self) -> Option<String> {
        if let Some(ref report) = self.latest_harness_report {
            return Some(crate::local_chat::format_harness_report_live_summary(report));
        }
        if self.live_items.is_empty() {
            return None;
        }
        let mut out = format!(
            "Host: localhost (1:LIVE)\nActive live alerts: {} (showing top {}):\n",
            self.live_items.len(),
            self.live_items.len().min(5)
        );
        for item in self.live_items.iter().take(5) {
            let ev = item
                .exact_quote
                .as_deref()
                .or_else(|| item.code_lines.first().map(String::as_str))
                .unwrap_or(item.why_it_matters.as_str());
            let line = format!(
                "- [{}] {} | {} | {}\n",
                item.severity,
                item.id,
                item.title.trim(),
                ev.trim()
            );
            if out.len() + line.len() <= crate::local_chat::MAX_CHAT_LIVE_SUMMARY_BYTES {
                out.push_str(&line);
            } else {
                break;
            }
        }
        Some(out.trim_end().to_string())
    }

    /// Attaches the currently selected `1:LIVE` or `2:STATIC` item as redacted security context,
    /// switches to `[3:CHAT]`, focuses the input bar, and pre-fills a concise starter prompt (`A`).
    pub fn ask_4b_about_selected_item(&mut self) {
        let Some(item) = self.selected_item().cloned() else {
            self.status_message = Some("No finding selected to ask VAegis-4B".to_string());
            return;
        };

        let mut ref_parts: Vec<String> = Vec::new();
        if !item.id.trim().is_empty() {
            ref_parts.push(item.id.clone());
        }
        if !item.cwe_id.trim().is_empty() {
            ref_parts.push(item.cwe_id.clone());
        }
        if let Some(ref cve) = item.cve_id {
            if !cve.trim().is_empty() {
                ref_parts.push(cve.clone());
            }
        }
        if let Some(ref mitre) = item.mitre_attack {
            if !mitre.trim().is_empty() {
                ref_parts.push(mitre.clone());
            }
        }
        let reference_id = if ref_parts.is_empty() {
            None
        } else {
            Some(ref_parts.join(" | "))
        };

        let file_or_anchor = if item.is_live {
            let mut anchor_parts = Vec::new();
            if let Some(ref sock) = item.ip_or_socket {
                anchor_parts.push(sock.clone());
            }
            if let Some(ref dom) = item.domain {
                anchor_parts.push(dom.clone());
            }
            if let Some(pid) = item.pid {
                anchor_parts.push(format!("pid:{pid}"));
            }
            if anchor_parts.is_empty() {
                Some(item.file_path.clone())
            } else {
                Some(anchor_parts.join(" · "))
            }
        } else {
            Some(format!("{}:{}-{}", item.file_path, item.line_start, item.line_end))
        };

        let mut snippet_parts: Vec<String> = Vec::new();
        if !item.code_lines.is_empty() {
            snippet_parts.push(item.code_lines.join("\n"));
        } else if let Some(ref q) = item.exact_quote {
            if !q.trim().is_empty() {
                snippet_parts.push(q.clone());
            }
        }
        if !item.why_it_matters.trim().is_empty() {
            snippet_parts.push(format!("Context: {}", item.why_it_matters.trim()));
        }
        if !item.unified_diff.trim().is_empty() {
            snippet_parts.push(format!("Proposed Diff:\n{}", item.unified_diff.trim()));
        } else if let Some(ref cmd) = item.suggested_containment_cmd {
            if !cmd.trim().is_empty() {
                snippet_parts.push(format!("Suggested Containment:\n{}", cmd.trim()));
            }
        }

        let ctx = AttachedSecurityContext {
            source_kind: item.source_kind.badge().to_string(),
            title: item.title.clone(),
            reference_id,
            file_or_anchor,
            snippet: snippet_parts.join("\n\n"),
        };

        let redactions = self
            .chat
            .session
            .set_attached_context(ctx, self.chat.redact_secrets);
        self.mode = TuiMode::Chat;
        self.chat.input_focused = true;
        self.chat.input_buffer =
            "Explain root cause, exploit risk, and minimal safe fix for this finding.".to_string();
        self.chat.llm_health_check_requested = true;
        self.status_message = Some(format!(
            "Attached {} to [3:CHAT] ({} secret(s) redacted) — press [Enter] to ask VAegis-4B",
            item.id, redactions
        ));
    }

    /// Submits the current `input_buffer` as a guarded local 4B chat turn.
    pub fn submit_chat_input(&mut self) {
        if self.chat.is_streaming {
            self.status_message =
                Some("VAegis-4B is streaming — press [Esc] to cancel first".to_string());
            return;
        }
        let raw = self.chat.input_buffer.trim().to_string();
        if raw.is_empty() {
            return;
        }
        let display_user = if self.chat.redact_secrets {
            SecretRedactor::new().redact(&raw).0
        } else {
            raw.clone()
        };

        self.chat.display_entries.push(TuiChatDisplayEntry {
            role: ChatRole::User,
            content: display_user,
            guard_warning: None,
            guard_blocked: false,
            citations: Vec::new(),
            metrics_line: None,
        });
        wipe_ram_string(&mut self.chat.input_buffer);
        self.chat.cancel_flag = Arc::new(AtomicBool::new(false));
        self.chat.is_streaming = true;
        self.chat.wiped_while_streaming = false;
        wipe_ram_string(&mut self.chat.streaming_buffer);
        self.chat.streaming_ttft_ms = None;
        self.chat.streaming_tps = None;
        self.chat.follow_tail = true;
        self.chat.chat_send_requested = Some(raw);
        self.status_message = Some(
            "Streaming guarded turn from local loopback VAegis-4B (RAM-only, NET TX: 0 B)..."
                .to_string(),
        );
    }

    /// Cancels an active 4B generation stream via its `AtomicBool` cancel flag.
    pub fn cancel_chat_stream(&mut self) {
        self.chat.cancel_flag.store(true, Ordering::Relaxed);
        self.chat.is_streaming = false;
        self.status_message = Some("Cancelled active VAegis-4B stream".to_string());
    }

    /// Wipes all ephemeral RAM chat turns, display transcript, and attached context (`Ctrl+L`).
    pub fn wipe_chat_ram(&mut self) {
        self.chat.wipe_ram();
        self.status_message = Some(
            "Wiped 3:CHAT RAM session, transcript, and attached context (0 bytes persisted)"
                .to_string(),
        );
    }

    /// Toggles Offline Tantivy BM25 RAG grounding (`Ctrl+R`).
    pub fn toggle_chat_rag(&mut self) {
        self.chat.use_rag = !self.chat.use_rag;
        self.status_message = Some(format!(
            "3:CHAT Offline RAG (MITRE + VN 2026): {}",
            if self.chat.use_rag { "ON" } else { "OFF" }
        ));
    }

    /// Toggles deterministic Secret Redaction for chat turns (`Ctrl+P`).
    pub fn toggle_chat_redaction(&mut self) {
        self.chat.redact_secrets = !self.chat.redact_secrets;
        self.status_message = Some(format!(
            "3:CHAT Secret Redaction: {}",
            if self.chat.redact_secrets { "ON" } else { "OFF" }
        ));
    }

    /// Toggles Strict Guard mode (`STRICT BLOCK` vs `ISOLATE <untrusted_artifact>`, `Ctrl+G`).
    pub fn toggle_chat_strict_guard(&mut self) {
        self.chat.strict_guard = !self.chat.strict_guard;
        self.status_message = Some(format!(
            "3:CHAT Prompt Guard policy: {}",
            if self.chat.strict_guard {
                "STRICT BLOCK"
            } else {
                "ISOLATE <untrusted_artifact>"
            }
        ));
    }

    /// Detaches any attached finding context from the ephemeral RAM chat session (`Ctrl+X`).
    pub fn detach_chat_context(&mut self) {
        if self.chat.session.attached_context().is_some() {
            self.chat.session.clear_attached_context();
            self.status_message =
                Some("Detached finding context from 3:CHAT RAM session".to_string());
        } else {
            self.status_message = Some("No attached finding context to detach".to_string());
        }
    }

    fn switch_to_live_mode(&mut self) {
        self.mode = TuiMode::Live;
        self.selected_index = 0;
        self.reasoning_scroll = 0;
        self.detail_scroll = 0;
        self.expanded_context = None;
        if !self.live_items.is_empty()
            || !self.static_items.is_empty()
            || self.latest_harness_report.is_some()
        {
            self.ui_state = UiState::Populated;
        }
        self.sync_list_state();
        let sock_n = self
            .latest_harness_report
            .as_ref()
            .and_then(|r| r.sockets.as_ref())
            .map(|s| s.total_observed)
            .unwrap_or(0);
        let proc_n = self
            .latest_harness_report
            .as_ref()
            .and_then(|r| r.processes.as_ref())
            .map(|p| p.total_observed)
            .unwrap_or(0);
        self.status_message = Some(format!(
            "Switched to [1:LIVE] Host/Network ({} events | {} sockets | {} procs — [h] Host/SSH & Watch)",
            self.live_items.len(),
            sock_n,
            proc_n
        ));
    }

    fn switch_to_static_mode(&mut self) {
        self.mode = TuiMode::Static;
        self.selected_index = 0;
        self.reasoning_scroll = 0;
        self.detail_scroll = 0;
        self.expanded_context = None;
        if !self.live_items.is_empty() || !self.static_items.is_empty() {
            self.ui_state = UiState::Populated;
        }
        self.sync_list_state();
        self.status_message = Some(format!(
            "Switched to [2:STATIC] Audit mode ({} findings)",
            self.static_items.len()
        ));
    }

    fn handle_chat_key(&mut self, code: KeyCode) {
        if self.chat.input_focused {
            match code {
                KeyCode::Esc => {
                    if self.chat.is_streaming {
                        self.cancel_chat_stream();
                    } else {
                        self.chat.input_focused = false;
                        self.status_message = Some(
                            "Chat input unfocused — [j/k] scroll, [i/Enter] type, [1/2] Live/Static, [q] quit"
                                .to_string(),
                        );
                    }
                }
                KeyCode::Enter => {
                    self.submit_chat_input();
                }
                KeyCode::Backspace => {
                    self.chat.input_buffer.pop();
                }
                KeyCode::Up => {
                    self.chat.follow_tail = false;
                    self.chat.scroll_offset = self.chat.scroll_offset.saturating_sub(1);
                }
                KeyCode::Down => {
                    self.chat.scroll_offset = self
                        .chat
                        .scroll_offset
                        .saturating_add(1)
                        .min(self.chat.last_max_scroll);
                    if self.chat.scroll_offset >= self.chat.last_max_scroll {
                        self.chat.follow_tail = true;
                    }
                }
                KeyCode::PageUp => {
                    self.chat.follow_tail = false;
                    self.chat.scroll_offset = self.chat.scroll_offset.saturating_sub(8);
                }
                KeyCode::PageDown => {
                    self.chat.scroll_offset = self
                        .chat
                        .scroll_offset
                        .saturating_add(8)
                        .min(self.chat.last_max_scroll);
                    if self.chat.scroll_offset >= self.chat.last_max_scroll {
                        self.chat.follow_tail = true;
                    }
                }
                KeyCode::Char(c)
                    if !c.is_control() && self.chat.input_buffer.chars().count() < 4000 =>
                {
                    self.chat.input_buffer.push(c);
                }
                _ => {}
            }
            return;
        }

        // Unfocused 3:CHAT navigation & shortcuts
        match code {
            KeyCode::Char('q') => {
                self.chat.cancel_flag.store(true, Ordering::Relaxed);
                if let Some(ref flag) = self.log_forensics.cancel_flag {
                    flag.store(true, Ordering::Relaxed);
                }
                self.should_quit = true;
            }
            KeyCode::Char('i') | KeyCode::Enter => {
                self.chat.input_focused = true;
                self.status_message = Some(
                    "Chat input focused — type message and press [Enter] to send, [Esc] to scroll"
                        .to_string(),
                );
            }
            KeyCode::Esc => {
                if self.chat.is_streaming {
                    self.cancel_chat_stream();
                } else {
                    self.status_message = Some(
                        "Press [i] to type, [1/2] Live/Static, [Ctrl+L] wipe RAM, or [q] to quit"
                            .to_string(),
                    );
                }
            }
            KeyCode::Char('1') => self.switch_to_live_mode(),
            KeyCode::Char('2') => self.switch_to_static_mode(),
            KeyCode::Char('3') => {
                self.chat.input_focused = true;
                self.chat.llm_health_check_requested = true;
            }
            KeyCode::Char('F') => self.open_fleet_matrix(),
            KeyCode::Char('L') => self.open_log_forensics_modal(),
            KeyCode::Char('G') => self.open_exposure_graph_modal(),
            KeyCode::Char('h') => self.open_host_watch_modal(),
            KeyCode::Char('g') => {
                self.set_modal(ActiveModal::QuarantineInspector {
                    selected_idx: 0,
                    scroll: 0,
                });
            }
            KeyCode::Char('r') => {
                self.set_modal(ActiveModal::RedactionSummary { scroll: 0 });
            }
            KeyCode::Char('d') => self.open_doctor_overlay(),
            KeyCode::Char('s') => self.set_modal(ActiveModal::Settings),
            KeyCode::Char('?') => self.set_modal(ActiveModal::Help),
            KeyCode::Char('R') => {
                self.chat.llm_health_check_requested = true;
                self.status_message = Some(format!(
                    "Probing local loopback 4B LLM health at {}...",
                    self.effective_llm_endpoint()
                ));
            }
            KeyCode::Char('c') => {
                if let Some(last_assistant) = self
                    .chat
                    .display_entries
                    .iter()
                    .rev()
                    .find(|e| e.role == ChatRole::Assistant && !e.content.trim().is_empty())
                {
                    let payload = last_assistant.content.clone();
                    let outcome = copy_to_clipboard(&payload, self.native_clipboard_enabled);
                    self.pending_osc52 = Some(outcome.osc52_sequence);
                    self.last_copied_patch = Some(payload);
                    self.status_message = Some(format!(
                        "Copied latest VAegis-4B reply via {} (read-only)",
                        outcome.backend_label
                    ));
                } else {
                    self.status_message = Some("No VAegis-4B reply yet to copy".to_string());
                }
            }
            KeyCode::Char('j') | KeyCode::Down => {
                self.chat.scroll_offset = self
                    .chat
                    .scroll_offset
                    .saturating_add(1)
                    .min(self.chat.last_max_scroll);
                if self.chat.scroll_offset >= self.chat.last_max_scroll {
                    self.chat.follow_tail = true;
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.chat.follow_tail = false;
                self.chat.scroll_offset = self.chat.scroll_offset.saturating_sub(1);
            }
            KeyCode::PageDown => {
                self.chat.scroll_offset = self
                    .chat
                    .scroll_offset
                    .saturating_add(10)
                    .min(self.chat.last_max_scroll);
                if self.chat.scroll_offset >= self.chat.last_max_scroll {
                    self.chat.follow_tail = true;
                }
            }
            KeyCode::PageUp => {
                self.chat.follow_tail = false;
                self.chat.scroll_offset = self.chat.scroll_offset.saturating_sub(10);
            }
            KeyCode::Home => {
                self.chat.follow_tail = false;
                self.chat.scroll_offset = 0;
            }
            KeyCode::End => {
                self.chat.scroll_offset = self.chat.last_max_scroll;
                self.chat.follow_tail = true;
            }
            _ => {}
        }
    }

    /// Processes a full `KeyEvent` including `Ctrl+C` quit, `3:CHAT` Ctrl shortcuts, and `Shift+Tab`.
    pub fn handle_key_event(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('c') | KeyCode::Char('C') => {
                    if self.active_modal == ActiveModal::LogForensics
                        && self.log_forensics.scanning
                    {
                        self.cancel_log_forensics_scan();
                    } else if self.mode == TuiMode::Chat && self.chat.is_streaming {
                        self.cancel_chat_stream();
                    } else {
                        self.chat.cancel_flag.store(true, Ordering::Relaxed);
                        if let Some(ref flag) = self.log_forensics.cancel_flag {
                            flag.store(true, Ordering::Relaxed);
                        }
                        self.should_quit = true;
                    }
                    return;
                }
                KeyCode::Char('l') | KeyCode::Char('L')
                    if self.mode == TuiMode::Chat
                        && self.active_modal == ActiveModal::None
                        && !self.filter_input_active =>
                {
                    self.wipe_chat_ram();
                    return;
                }
                KeyCode::Char('r') | KeyCode::Char('R')
                    if self.mode == TuiMode::Chat
                        && self.active_modal == ActiveModal::None
                        && !self.filter_input_active =>
                {
                    self.toggle_chat_rag();
                    return;
                }
                KeyCode::Char('p') | KeyCode::Char('P')
                    if self.mode == TuiMode::Chat
                        && self.active_modal == ActiveModal::None
                        && !self.filter_input_active =>
                {
                    self.toggle_chat_redaction();
                    return;
                }
                KeyCode::Char('g') | KeyCode::Char('G')
                    if self.mode == TuiMode::Chat
                        && self.active_modal == ActiveModal::None
                        && !self.filter_input_active =>
                {
                    self.toggle_chat_strict_guard();
                    return;
                }
                KeyCode::Char('x') | KeyCode::Char('X')
                    if self.mode == TuiMode::Chat
                        && self.active_modal == ActiveModal::None
                        && !self.filter_input_active =>
                {
                    self.detach_chat_context();
                    return;
                }
                _ => {}
            }
        }
        if key.code == KeyCode::Tab && key.modifiers.contains(KeyModifiers::SHIFT) {
            self.handle_key(KeyCode::BackTab);
            return;
        }
        self.handle_key(key.code);
    }

    /// Processes mouse wheel scrolling and 3-pane left-click focus/selection.
    pub fn handle_mouse(&mut self, mouse: MouseEvent) {
        if self.active_modal != ActiveModal::None {
            return;
        }
        if self.mode == TuiMode::Chat {
            match mouse.kind {
                MouseEventKind::ScrollDown => {
                    self.chat.scroll_offset = self
                        .chat
                        .scroll_offset
                        .saturating_add(3)
                        .min(self.chat.last_max_scroll);
                    if self.chat.scroll_offset >= self.chat.last_max_scroll {
                        self.chat.follow_tail = true;
                    }
                }
                MouseEventKind::ScrollUp => {
                    self.chat.follow_tail = false;
                    self.chat.scroll_offset = self.chat.scroll_offset.saturating_sub(3);
                }
                _ => {}
            }
            return;
        }
        if self.ui_state != UiState::Populated {
            return;
        }
        let col = mouse.column;
        let row = mouse.row;
        let in_rect = |r: Rect| {
            r.width > 0
                && r.height > 0
                && col >= r.x
                && col < r.x.saturating_add(r.width)
                && row >= r.y
                && row < r.y.saturating_add(r.height)
        };

        match mouse.kind {
            MouseEventKind::ScrollDown => {
                if in_rect(self.last_evidence_area)
                    || (!in_rect(self.last_feed_area)
                        && !in_rect(self.last_reasoning_area)
                        && self.active_pane == ActivePane::EvidencePane)
                {
                    self.detail_scroll = self
                        .detail_scroll
                        .saturating_add(3)
                        .min(self.last_detail_max_scroll.max(self.detail_scroll.saturating_add(3)));
                } else if in_rect(self.last_reasoning_area)
                    || (!in_rect(self.last_feed_area)
                        && self.active_pane == ActivePane::ReasoningPane)
                {
                    self.reasoning_scroll = self.reasoning_scroll.saturating_add(3).min(
                        self.last_reasoning_max_scroll
                            .max(self.reasoning_scroll.saturating_add(3)),
                    );
                } else {
                    let len = self.filtered_item_indices().len();
                    if len > 0 {
                        let next = (self.selected_index + 1).min(len - 1);
                        self.select_item_index(next);
                    }
                }
            }
            MouseEventKind::ScrollUp => {
                if in_rect(self.last_evidence_area)
                    || (!in_rect(self.last_feed_area)
                        && !in_rect(self.last_reasoning_area)
                        && self.active_pane == ActivePane::EvidencePane)
                {
                    self.detail_scroll = self.detail_scroll.saturating_sub(3);
                } else if in_rect(self.last_reasoning_area)
                    || (!in_rect(self.last_feed_area)
                        && self.active_pane == ActivePane::ReasoningPane)
                {
                    self.reasoning_scroll = self.reasoning_scroll.saturating_sub(3);
                } else {
                    let prev = self.selected_index.saturating_sub(1);
                    self.select_item_index(prev);
                }
            }
            MouseEventKind::Down(MouseButton::Left) => {
                if in_rect(self.last_feed_area) {
                    self.active_pane = ActivePane::AlertFeed;
                    let inner_top = self.last_feed_area.y.saturating_add(1);
                    let inner_bottom = self
                        .last_feed_area
                        .y
                        .saturating_add(self.last_feed_area.height.saturating_sub(1));
                    if row >= inner_top && row < inner_bottom {
                        let clicked_row =
                            self.list_state.offset() + (row - inner_top) as usize;
                        let len = self.filtered_item_indices().len();
                        if clicked_row < len {
                            self.select_item_index(clicked_row);
                        }
                    }
                } else if in_rect(self.last_reasoning_area) {
                    self.active_pane = ActivePane::ReasoningPane;
                } else if in_rect(self.last_evidence_area) {
                    self.active_pane = ActivePane::EvidencePane;
                }
            }
            _ => {}
        }
    }

    /// Processes locked Founder Decision #2 keybindings with zero collisions.
    pub fn handle_key(&mut self, code: KeyCode) {
        // 1. Live `/` structured search input mode
        if self.filter_input_active {
            match code {
                KeyCode::Esc => {
                    self.filter_query.clear();
                    self.filter_input_active = false;
                    self.selected_index = 0;
                    self.reasoning_scroll = 0;
                    self.detail_scroll = 0;
                    self.expanded_context = None;
                    self.sync_list_state();
                    self.status_message = Some("Filter cleared".to_string());
                }
                KeyCode::Enter => {
                    self.filter_input_active = false;
                    self.clamp_selection();
                    let count = self.filtered_item_indices().len();
                    self.status_message = Some(format!(
                        "Filter '{}' active ({} matching items)",
                        self.filter_query, count
                    ));
                }
                KeyCode::Backspace => {
                    self.filter_query.pop();
                    self.clamp_selection();
                }
                KeyCode::Char(c) => {
                    self.filter_query.push(c);
                    self.clamp_selection();
                }
                _ => {}
            }
            return;
        }

        // 2. Active modal dispatch
        if self.active_modal != ActiveModal::None {
            self.handle_modal_key(code);
            return;
        }

        // 2b. Air-gapped 3:CHAT workbench input/navigation
        if self.mode == TuiMode::Chat {
            self.handle_chat_key(code);
            return;
        }

        // 3. Standard workbench keybindings (Founder Decision #2 — zero collisions)
        match code {
            KeyCode::Char('q') => {
                self.chat.cancel_flag.store(true, Ordering::Relaxed);
                if let Some(ref flag) = self.log_forensics.cancel_flag {
                    flag.store(true, Ordering::Relaxed);
                }
                self.should_quit = true;
            }
            KeyCode::Esc => {
                if self.expanded_context.is_some() {
                    self.expanded_context = None;
                    self.detail_scroll = 0;
                    self.status_message = Some("Collapsed expanded ±25L context".to_string());
                } else if !self.filter_query.is_empty() {
                    self.filter_query.clear();
                    self.selected_index = 0;
                    self.reasoning_scroll = 0;
                    self.detail_scroll = 0;
                    self.sync_list_state();
                    self.status_message = Some("Filter cleared".to_string());
                } else if self.quick_filter != QuickFilter::All {
                    self.quick_filter = QuickFilter::All;
                    self.selected_index = 0;
                    self.reasoning_scroll = 0;
                    self.detail_scroll = 0;
                    self.sync_list_state();
                    self.status_message = Some("Quick filter reset: All items".to_string());
                } else {
                    self.status_message =
                        Some("Press [q] or Ctrl+C to quit VAegis TUI".to_string());
                }
            }
            KeyCode::Char('1') => {
                self.switch_to_live_mode();
            }
            KeyCode::Char('2') => {
                self.switch_to_static_mode();
            }
            KeyCode::Char('3') => {
                self.enter_chat_mode();
            }
            KeyCode::Char('A') => {
                self.ask_4b_about_selected_item();
            }
            KeyCode::Tab => {
                self.active_pane = self.active_pane.next();
            }
            KeyCode::BackTab => {
                self.active_pane = self.active_pane.prev();
            }
            KeyCode::Char(' ') => {
                self.toggle_freeze();
            }
            KeyCode::Char('/') => {
                self.filter_input_active = true;
                self.status_message = Some(
                    "Structured filter: sev:crit guard:quarantined src:deps ip:... rule:... [Enter] apply [Esc] clear"
                        .to_string(),
                );
            }
            KeyCode::Char('f') => {
                self.set_modal(ActiveModal::FilterPicker { selected: 0 });
            }
            KeyCode::Char('g') => {
                self.set_modal(ActiveModal::QuarantineInspector {
                    selected_idx: 0,
                    scroll: 0,
                });
            }
            KeyCode::Char('e') => {
                self.toggle_expand_context();
            }
            KeyCode::Char('r') => {
                self.set_modal(ActiveModal::RedactionSummary { scroll: 0 });
            }
            KeyCode::Char('R') => {
                self.rescan_requested = true;
                if self.mode == TuiMode::Live && self.live_sub_view == LiveSubView::FleetMatrix {
                    if self.fleet_hosts.is_empty() {
                        let path = default_platform_paths().fleet_file_path();
                        if let Ok(inv) = load_fleet_inventory(&path) {
                            self.fleet_hosts = inv.hosts;
                        }
                    }
                    self.fleet_poll_requested = true;
                    self.status_message = Some(format!(
                        "Polling {} fleet host(s) in parallel (read-only)...",
                        self.fleet_hosts.iter().filter(|h| h.enabled).count()
                    ));
                } else if self.mode == TuiMode::Live {
                    self.live_poll_requested = true;
                    let target = self
                        .live_harness_config
                        .ssh_target
                        .as_deref()
                        .unwrap_or("local host");
                    self.status_message = Some(format!(
                        "Live host/network poll requested on {target} (read-only)..."
                    ));
                } else if self.scan_path.is_some() || self.live_watch_config.is_some() {
                    self.status_message =
                        Some("Background rescan requested (read-only)...".to_string());
                } else {
                    self.status_message = Some(
                        "No scan target configured (launch with --scan <PATH> or press [h] for Live Host/SSH)"
                            .to_string(),
                    );
                }
            }
            KeyCode::Char('F') => {
                self.open_fleet_matrix();
            }
            KeyCode::Char('L') => {
                self.open_log_forensics_modal();
            }
            KeyCode::Char('G') => {
                self.open_exposure_graph_modal();
            }
            KeyCode::Char('I') => {
                if self.mode == TuiMode::Live && self.live_sub_view == LiveSubView::FleetMatrix {
                    self.import_ssh_config_into_fleet();
                }
            }
            KeyCode::Enter => {
                if self.mode == TuiMode::Live && self.live_sub_view == LiveSubView::FleetMatrix {
                    self.drill_into_selected_fleet_node();
                }
            }
            KeyCode::Char('h') => {
                self.open_host_watch_modal();
            }
            KeyCode::Char('v') => {
                if self.mode == TuiMode::Live {
                    self.live_sub_view = self.live_sub_view.next();
                    self.reasoning_scroll = 0;
                    self.detail_scroll = 0;
                    self.status_message = Some(format!(
                        "[1:LIVE] View -> {} (press [v] to cycle: Alerts / Flows & Telemetry / Access IPs & Patches / Processes & Logs)",
                        self.live_sub_view.label()
                    ));
                } else {
                    self.status_message = Some(
                        "Switch to [1:LIVE] first to cycle Host Telemetry & Flows views ([v])"
                            .to_string(),
                    );
                }
            }
            KeyCode::Char('t') => {
                self.set_modal(ActiveModal::ToolTraceReplay { scroll: 0 });
            }
            KeyCode::Char('c') => {
                if let Some(item) = self.selected_item().cloned() {
                    if let Some(payload) = item.copyable_payload() {
                        let outcome = copy_to_clipboard(&payload, self.native_clipboard_enabled);
                        self.pending_osc52 = Some(outcome.osc52_sequence);
                        self.last_copied_patch = Some(payload);
                        self.status_message = Some(format!(
                            "Copied Read-Only playbook/diff for {} via {} (never auto-executed)",
                            item.id, outcome.backend_label
                        ));
                    } else {
                        self.status_message =
                            Some(format!("No diff or HITL playbook available for {}", item.id));
                    }
                } else {
                    self.status_message = Some("No item selected to copy".to_string());
                }
            }
            KeyCode::Char('m') => {
                if self.selected_item().is_some() {
                    self.set_modal(ActiveModal::MuteBaseline {
                        ttl_index: 0,
                        reason: String::new(),
                        focus_reason: false,
                    });
                } else {
                    self.status_message = Some("No item selected to mute".to_string());
                }
            }
            KeyCode::Char('x') => {
                self.set_modal(ActiveModal::ExportPicker { selected: 0 });
            }
            KeyCode::Char('d') => {
                self.open_doctor_overlay();
            }
            KeyCode::Char('s') => {
                self.set_modal(ActiveModal::Settings);
            }
            KeyCode::Char('?') => {
                self.set_modal(ActiveModal::Help);
            }
            KeyCode::Char('j') | KeyCode::Down => {
                if self.mode == TuiMode::Live && self.live_sub_view == LiveSubView::FleetMatrix {
                    let len = self
                        .latest_fleet_report
                        .as_ref()
                        .map(|r| r.nodes.len())
                        .unwrap_or(self.fleet_hosts.len());
                    if len > 0 {
                        self.fleet_selected_idx = (self.fleet_selected_idx + 1) % len;
                        self.detail_scroll = 0;
                    }
                    return;
                }
                match self.active_pane {
                    ActivePane::AlertFeed => {
                        let len = self.filtered_item_indices().len();
                        if len > 0 {
                            let next = (self.selected_index + 1) % len;
                            self.select_item_index(next);
                        }
                    }
                    ActivePane::ReasoningPane => {
                        self.reasoning_scroll = self.reasoning_scroll.saturating_add(1);
                    }
                    ActivePane::EvidencePane => {
                        self.detail_scroll = self.detail_scroll.saturating_add(1);
                    }
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                if self.mode == TuiMode::Live && self.live_sub_view == LiveSubView::FleetMatrix {
                    let len = self
                        .latest_fleet_report
                        .as_ref()
                        .map(|r| r.nodes.len())
                        .unwrap_or(self.fleet_hosts.len());
                    if len > 0 {
                        self.fleet_selected_idx = if self.fleet_selected_idx == 0 {
                            len - 1
                        } else {
                            self.fleet_selected_idx - 1
                        };
                        self.detail_scroll = 0;
                    }
                    return;
                }
                match self.active_pane {
                ActivePane::AlertFeed => {
                    let len = self.filtered_item_indices().len();
                    if len > 0 {
                        let prev = if self.selected_index == 0 {
                            len - 1
                        } else {
                            self.selected_index - 1
                        };
                        self.select_item_index(prev);
                    }
                }
                ActivePane::ReasoningPane => {
                    self.reasoning_scroll = self.reasoning_scroll.saturating_sub(1);
                }
                ActivePane::EvidencePane => {
                    self.detail_scroll = self.detail_scroll.saturating_sub(1);
                }
                }
            }
            KeyCode::PageDown => match self.active_pane {
                ActivePane::AlertFeed => {
                    let len = self.filtered_item_indices().len();
                    if len > 0 {
                        let next = (self.selected_index + 10).min(len - 1);
                        self.select_item_index(next);
                    }
                }
                ActivePane::ReasoningPane => {
                    self.reasoning_scroll = self.reasoning_scroll.saturating_add(10);
                }
                ActivePane::EvidencePane => {
                    self.detail_scroll = self.detail_scroll.saturating_add(10);
                }
            },
            KeyCode::PageUp => match self.active_pane {
                ActivePane::AlertFeed => {
                    let prev = self.selected_index.saturating_sub(10);
                    self.select_item_index(prev);
                }
                ActivePane::ReasoningPane => {
                    self.reasoning_scroll = self.reasoning_scroll.saturating_sub(10);
                }
                ActivePane::EvidencePane => {
                    self.detail_scroll = self.detail_scroll.saturating_sub(10);
                }
            },
            KeyCode::Home => match self.active_pane {
                ActivePane::AlertFeed => {
                    self.select_item_index(0);
                }
                ActivePane::ReasoningPane => {
                    self.reasoning_scroll = 0;
                }
                ActivePane::EvidencePane => {
                    self.detail_scroll = 0;
                }
            },
            KeyCode::End => match self.active_pane {
                ActivePane::AlertFeed => {
                    let len = self.filtered_item_indices().len();
                    if len > 0 {
                        self.select_item_index(len - 1);
                    }
                }
                ActivePane::ReasoningPane => {
                    self.reasoning_scroll = self.last_reasoning_max_scroll;
                }
                ActivePane::EvidencePane => {
                    self.detail_scroll = self.last_detail_max_scroll;
                }
            },
            _ => {}
        }
    }

    fn handle_modal_key(&mut self, code: KeyCode) {
        let modal = self.active_modal.clone();
        match modal {
            ActiveModal::None => {}
            ActiveModal::LogForensics => {
                self.handle_log_forensics_modal_key(code);
            }
            ActiveModal::ExposureGraph => match code {
                KeyCode::Esc | KeyCode::Char('G') => {
                    self.set_modal(ActiveModal::None);
                }
                KeyCode::Char('q') => {
                    self.should_quit = true;
                }
                KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                    self.exposure_graph_tab = (self.exposure_graph_tab + 1) % 3;
                    self.exposure_graph_scroll = 0;
                }
                KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                    self.exposure_graph_tab = (self.exposure_graph_tab + 2) % 3;
                    self.exposure_graph_scroll = 0;
                }
                KeyCode::Char('1') => {
                    self.exposure_graph_tab = 0;
                    self.exposure_graph_scroll = 0;
                }
                KeyCode::Char('2') => {
                    self.exposure_graph_tab = 1;
                    self.exposure_graph_scroll = 0;
                }
                KeyCode::Char('3') => {
                    self.exposure_graph_tab = 2;
                    self.exposure_graph_scroll = 0;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.exposure_graph_scroll = self.exposure_graph_scroll.saturating_add(1);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.exposure_graph_scroll = self.exposure_graph_scroll.saturating_sub(1);
                }
                KeyCode::PageDown => {
                    self.exposure_graph_scroll = self.exposure_graph_scroll.saturating_add(8);
                }
                KeyCode::PageUp => {
                    self.exposure_graph_scroll = self.exposure_graph_scroll.saturating_sub(8);
                }
                KeyCode::Home => {
                    self.exposure_graph_scroll = 0;
                }
                _ => {}
            },
            ActiveModal::Help => match code {
                KeyCode::Char('?') | KeyCode::Esc | KeyCode::Enter => {
                    self.set_modal(ActiveModal::None);
                }
                KeyCode::Char('s') => {
                    self.set_modal(ActiveModal::Settings);
                }
                KeyCode::Char('q') => {
                    self.should_quit = true;
                }
                _ => {}
            },
            ActiveModal::Settings => {
                if self.settings_text_editing {
                    match code {
                        KeyCode::Esc => {
                            self.settings_text_editing = false;
                            self.settings_text_buffer.clear();
                            self.status_message = Some(if self.config.locale == "vi" {
                                "Đã hủy chỉnh sửa đường dẫn".to_string()
                            } else {
                                "Cancelled path edit".to_string()
                            });
                        }
                        KeyCode::Enter => {
                            self.commit_settings_text_edit();
                        }
                        KeyCode::Backspace => {
                            self.settings_text_buffer.pop();
                        }
                        KeyCode::Char(c)
                            if !c.is_control()
                                && self.settings_text_buffer.chars().count() < 512 =>
                        {
                            self.settings_text_buffer.push(c);
                        }
                        _ => {}
                    }
                    return;
                }
                match code {
                    KeyCode::Esc | KeyCode::Char('s') => {
                        self.set_modal(ActiveModal::None);
                    }
                    KeyCode::Char('q') => {
                        self.should_quit = true;
                    }
                    KeyCode::Char('j') | KeyCode::Down => {
                        self.settings_index = (self.settings_index + 1) % SETTINGS_ROW_COUNT;
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        self.settings_index = if self.settings_index == 0 {
                            SETTINGS_ROW_COUNT - 1
                        } else {
                            self.settings_index - 1
                        };
                    }
                    KeyCode::Char('a') => {
                        self.auto_discover_local_models();
                    }
                    KeyCode::Enter => {
                        if matches!(self.settings_index, 7..=9) {
                            self.begin_settings_text_edit();
                        } else if self.settings_index == 0 {
                            self.cycle_guard_threshold_presets(true);
                        } else {
                            self.cycle_selected_setting(true);
                        }
                    }
                    KeyCode::Char(' ') => {
                        if self.settings_index == 0 {
                            self.cycle_guard_threshold_presets(true);
                        } else if self.settings_index == 7 {
                            self.begin_settings_text_edit();
                        } else {
                            self.cycle_selected_setting(true);
                        }
                    }
                    KeyCode::Right | KeyCode::Char('l') => {
                        self.cycle_selected_setting(true);
                    }
                    KeyCode::Left | KeyCode::Char('h') => {
                        self.cycle_selected_setting(false);
                    }
                    KeyCode::Char('w') => {
                        self.save_settings_to_disk();
                    }
                    _ => {}
                }
            }
            ActiveModal::QuarantineInspector {
                mut selected_idx,
                mut scroll,
            } => match code {
                KeyCode::Esc | KeyCode::Char('g') | KeyCode::Enter => {
                    self.set_modal(ActiveModal::None);
                }
                KeyCode::Char('q') => {
                    self.should_quit = true;
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    scroll = scroll.saturating_add(1);
                    self.set_modal(ActiveModal::QuarantineInspector {
                        selected_idx,
                        scroll,
                    });
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    scroll = scroll.saturating_sub(1);
                    self.set_modal(ActiveModal::QuarantineInspector {
                        selected_idx,
                        scroll,
                    });
                }
                KeyCode::Right | KeyCode::Char(']') => {
                    if !self.quarantine_details.is_empty() {
                        selected_idx = (selected_idx + 1) % self.quarantine_details.len();
                        scroll = 0;
                    }
                    self.set_modal(ActiveModal::QuarantineInspector {
                        selected_idx,
                        scroll,
                    });
                }
                KeyCode::Left | KeyCode::Char('[') => {
                    if !self.quarantine_details.is_empty() {
                        selected_idx = if selected_idx == 0 {
                            self.quarantine_details.len() - 1
                        } else {
                            selected_idx - 1
                        };
                        scroll = 0;
                    }
                    self.set_modal(ActiveModal::QuarantineInspector {
                        selected_idx,
                        scroll,
                    });
                }
                _ => {}
            },
            ActiveModal::RedactionSummary { mut scroll } => match code {
                KeyCode::Esc | KeyCode::Char('r') | KeyCode::Enter => {
                    self.set_modal(ActiveModal::None);
                }
                KeyCode::Char('q') => {
                    self.should_quit = true;
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    scroll = scroll.saturating_add(1);
                    self.set_modal(ActiveModal::RedactionSummary { scroll });
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    scroll = scroll.saturating_sub(1);
                    self.set_modal(ActiveModal::RedactionSummary { scroll });
                }
                _ => {}
            },
            ActiveModal::ToolTraceReplay { mut scroll } => match code {
                KeyCode::Esc | KeyCode::Char('t') | KeyCode::Enter => {
                    self.set_modal(ActiveModal::None);
                }
                KeyCode::Char('q') => {
                    self.should_quit = true;
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    scroll = scroll.saturating_add(1);
                    self.set_modal(ActiveModal::ToolTraceReplay { scroll });
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    scroll = scroll.saturating_sub(1);
                    self.set_modal(ActiveModal::ToolTraceReplay { scroll });
                }
                _ => {}
            },
            ActiveModal::DoctorOverlay { mut scroll } => match code {
                KeyCode::Esc | KeyCode::Char('d') | KeyCode::Enter => {
                    self.set_modal(ActiveModal::None);
                }
                KeyCode::Char('q') => {
                    self.should_quit = true;
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    scroll = scroll.saturating_add(1);
                    self.set_modal(ActiveModal::DoctorOverlay { scroll });
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    scroll = scroll.saturating_sub(1);
                    self.set_modal(ActiveModal::DoctorOverlay { scroll });
                }
                _ => {}
            },
            ActiveModal::MuteBaseline {
                mut ttl_index,
                mut reason,
                mut focus_reason,
            } => match code {
                KeyCode::Esc => {
                    self.set_modal(ActiveModal::None);
                    self.status_message = Some("Mute cancelled".to_string());
                }
                KeyCode::Enter => {
                    self.confirm_mute_baseline(ttl_index, reason);
                }
                KeyCode::Tab => {
                    focus_reason = !focus_reason;
                    self.set_modal(ActiveModal::MuteBaseline {
                        ttl_index,
                        reason,
                        focus_reason,
                    });
                }
                KeyCode::Down => {
                    focus_reason = true;
                    self.set_modal(ActiveModal::MuteBaseline {
                        ttl_index,
                        reason,
                        focus_reason,
                    });
                }
                KeyCode::Up => {
                    focus_reason = false;
                    self.set_modal(ActiveModal::MuteBaseline {
                        ttl_index,
                        reason,
                        focus_reason,
                    });
                }
                KeyCode::Right if !focus_reason => {
                    ttl_index = (ttl_index + 1) % BASELINE_TTL_PRESETS.len();
                    self.set_modal(ActiveModal::MuteBaseline {
                        ttl_index,
                        reason,
                        focus_reason,
                    });
                }
                KeyCode::Left if !focus_reason => {
                    ttl_index = if ttl_index == 0 {
                        BASELINE_TTL_PRESETS.len() - 1
                    } else {
                        ttl_index - 1
                    };
                    self.set_modal(ActiveModal::MuteBaseline {
                        ttl_index,
                        reason,
                        focus_reason,
                    });
                }
                KeyCode::Char('1') if !focus_reason => {
                    self.set_modal(ActiveModal::MuteBaseline {
                        ttl_index: 0,
                        reason,
                        focus_reason,
                    });
                }
                KeyCode::Char('2') if !focus_reason => {
                    self.set_modal(ActiveModal::MuteBaseline {
                        ttl_index: 1,
                        reason,
                        focus_reason,
                    });
                }
                KeyCode::Char('3') if !focus_reason => {
                    self.set_modal(ActiveModal::MuteBaseline {
                        ttl_index: 2,
                        reason,
                        focus_reason,
                    });
                }
                KeyCode::Char('4') if !focus_reason => {
                    self.set_modal(ActiveModal::MuteBaseline {
                        ttl_index: 3,
                        reason,
                        focus_reason,
                    });
                }
                KeyCode::Backspace => {
                    focus_reason = true;
                    reason.pop();
                    self.set_modal(ActiveModal::MuteBaseline {
                        ttl_index,
                        reason,
                        focus_reason,
                    });
                }
                KeyCode::Char(c) => {
                    focus_reason = true;
                    if reason.chars().count() < 120 {
                        reason.push(c);
                    }
                    self.set_modal(ActiveModal::MuteBaseline {
                        ttl_index,
                        reason,
                        focus_reason,
                    });
                }
                _ => {}
            },
            ActiveModal::ExportPicker { mut selected } => match code {
                KeyCode::Esc | KeyCode::Char('x') => {
                    self.set_modal(ActiveModal::None);
                }
                KeyCode::Char('q') => {
                    self.should_quit = true;
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    selected = (selected + 1) % ExportFormat::ALL.len();
                    self.set_modal(ActiveModal::ExportPicker { selected });
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    selected = if selected == 0 {
                        ExportFormat::ALL.len() - 1
                    } else {
                        selected - 1
                    };
                    self.set_modal(ActiveModal::ExportPicker { selected });
                }
                KeyCode::Char('1') => {
                    self.pending_export_format = ExportFormat::IncidentMarkdown;
                    self.export_requested = true;
                    self.set_modal(ActiveModal::None);
                    self.execute_pending_export();
                }
                KeyCode::Char('2') => {
                    self.pending_export_format = ExportFormat::SarifJson;
                    self.export_requested = true;
                    self.set_modal(ActiveModal::None);
                    self.execute_pending_export();
                }
                KeyCode::Char('3') => {
                    self.pending_export_format = ExportFormat::ComplianceHtml;
                    self.export_requested = true;
                    self.set_modal(ActiveModal::None);
                    self.execute_pending_export();
                }
                KeyCode::Enter => {
                    self.pending_export_format =
                        ExportFormat::ALL[selected % ExportFormat::ALL.len()];
                    self.export_requested = true;
                    self.set_modal(ActiveModal::None);
                    self.execute_pending_export();
                }
                _ => {}
            },
            ActiveModal::FilterPicker { mut selected } => match code {
                KeyCode::Esc | KeyCode::Char('f') => {
                    self.set_modal(ActiveModal::None);
                }
                KeyCode::Char('q') => {
                    self.should_quit = true;
                }
                KeyCode::Char('/') => {
                    self.set_modal(ActiveModal::None);
                    self.filter_input_active = true;
                    self.status_message = Some(
                        "Structured filter: sev:crit guard:quarantined src:deps ip:... rule:..."
                            .to_string(),
                    );
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    selected = (selected + 1) % FILTER_PRESETS.len();
                    self.set_modal(ActiveModal::FilterPicker { selected });
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    selected = if selected == 0 {
                        FILTER_PRESETS.len() - 1
                    } else {
                        selected - 1
                    };
                    self.set_modal(ActiveModal::FilterPicker { selected });
                }
                KeyCode::Char(c) if ('1'..='9').contains(&c) => {
                    let idx = (c as usize) - ('1' as usize);
                    self.apply_filter_preset(idx);
                    self.set_modal(ActiveModal::None);
                }
                KeyCode::Enter => {
                    self.apply_filter_preset(selected);
                    self.set_modal(ActiveModal::None);
                }
                _ => {}
            },
            ActiveModal::HostWatchControl {
                mut ssh_target,
                mut watch_enabled,
                mut interval_index,
                mut focus_field,
                mut error,
            } => match code {
                KeyCode::Esc => {
                    self.set_modal(ActiveModal::None);
                    self.status_message = Some("Host/Watch settings unchanged".to_string());
                }
                KeyCode::Tab | KeyCode::Down => {
                    focus_field = (focus_field + 1) % 3;
                    self.set_modal(ActiveModal::HostWatchControl {
                        ssh_target,
                        watch_enabled,
                        interval_index,
                        focus_field,
                        error,
                    });
                }
                KeyCode::BackTab | KeyCode::Up => {
                    focus_field = if focus_field == 0 { 2 } else { focus_field - 1 };
                    self.set_modal(ActiveModal::HostWatchControl {
                        ssh_target,
                        watch_enabled,
                        interval_index,
                        focus_field,
                        error,
                    });
                }
                KeyCode::Left if focus_field == 1 => {
                    watch_enabled = !watch_enabled;
                    self.set_modal(ActiveModal::HostWatchControl {
                        ssh_target,
                        watch_enabled,
                        interval_index,
                        focus_field,
                        error: None,
                    });
                }
                KeyCode::Right | KeyCode::Char(' ') if focus_field == 1 => {
                    watch_enabled = !watch_enabled;
                    self.set_modal(ActiveModal::HostWatchControl {
                        ssh_target,
                        watch_enabled,
                        interval_index,
                        focus_field,
                        error: None,
                    });
                }
                KeyCode::Left if focus_field == 2 => {
                    interval_index = if interval_index == 0 {
                        LIVE_WATCH_INTERVAL_PRESETS.len() - 1
                    } else {
                        interval_index - 1
                    };
                    self.set_modal(ActiveModal::HostWatchControl {
                        ssh_target,
                        watch_enabled,
                        interval_index,
                        focus_field,
                        error: None,
                    });
                }
                KeyCode::Right | KeyCode::Char(' ') if focus_field == 2 => {
                    interval_index = (interval_index + 1) % LIVE_WATCH_INTERVAL_PRESETS.len();
                    self.set_modal(ActiveModal::HostWatchControl {
                        ssh_target,
                        watch_enabled,
                        interval_index,
                        focus_field,
                        error: None,
                    });
                }
                KeyCode::Backspace if focus_field == 0 => {
                    ssh_target.pop();
                    error = None;
                    self.set_modal(ActiveModal::HostWatchControl {
                        ssh_target,
                        watch_enabled,
                        interval_index,
                        focus_field,
                        error,
                    });
                }
                KeyCode::Char(c) if focus_field == 0 && !c.is_control() => {
                    if ssh_target.chars().count() < 120 {
                        ssh_target.push(c);
                    }
                    error = None;
                    self.set_modal(ActiveModal::HostWatchControl {
                        ssh_target,
                        watch_enabled,
                        interval_index,
                        focus_field,
                        error,
                    });
                }
                KeyCode::Enter => {
                    let trimmed = ssh_target.trim().to_string();
                    if !trimmed.is_empty() {
                        if let Err(err) = crate::network_harness::validate_ssh_target(&trimmed) {
                            self.set_modal(ActiveModal::HostWatchControl {
                                ssh_target,
                                watch_enabled,
                                interval_index,
                                focus_field: 0,
                                error: Some(err.to_string()),
                            });
                            return;
                        }
                    }
                    let interval = LIVE_WATCH_INTERVAL_PRESETS
                        .get(interval_index)
                        .copied()
                        .unwrap_or(30);
                    let mut cfg = self.live_harness_config.clone();
                    cfg.ssh_target = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.clone())
                    };
                    cfg.ssh_strict_host_key = self.config.ssh_strict_host_key;
                    cfg.ssh_known_hosts_path = self
                        .config
                        .ssh_known_hosts
                        .as_deref()
                        .map(PathBuf::from);
                    self.live_harness_config = cfg.clone();
                    self.live_watch_config = if watch_enabled {
                        Some(LiveWatchConfig::new(cfg, interval))
                    } else {
                        None
                    };
                    self.live_watch_update_pending = true;
                    self.live_poll_requested = true;
                    self.mode = TuiMode::Live;
                    self.ui_state = UiState::Populated;
                    self.set_modal(ActiveModal::None);
                    let target_label = if trimmed.is_empty() {
                        "local host".to_string()
                    } else {
                        format!("SSH {}", trimmed)
                    };
                    let watch_label = if watch_enabled {
                        format!("Watch ON ({}s)", interval)
                    } else {
                        "Watch OFF (one-shot)".to_string()
                    };
                    self.status_message = Some(format!(
                        "Polling {target_label} | {watch_label} (read-only)..."
                    ));
                }
                _ => {}
            },
        }
    }

    /// Opens `[L]` Log Forensics Modal Workbench (resumes scanning or cached Inspector if present).
    pub fn open_log_forensics_modal(&mut self) {
        if self.log_forensics.scanning {
            self.log_forensics.backgrounded = false;
            self.log_forensics.editing_launcher = false;
        } else {
            self.log_forensics.editing_launcher = self.log_forensics.report.is_none();
        }
        self.set_modal(ActiveModal::LogForensics);
    }

    /// Validates launcher fields and queues a non-blocking streaming log analysis on `TuiWorker`.
    pub fn start_log_forensics_scan(&mut self) {
        let raw_paths = self.log_forensics.paths_input.trim();
        let ssh_trimmed = self.log_forensics.ssh_target_input.trim().to_string();

        let sources: Vec<String> = if raw_paths.is_empty() {
            Vec::new()
        } else if raw_paths.contains(',') {
            raw_paths
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        } else if ssh_trimmed.is_empty() && std::path::Path::new(raw_paths).exists() {
            vec![raw_paths.to_string()]
        } else {
            raw_paths
                .split_whitespace()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        };

        if sources.is_empty() {
            self.log_forensics.focused_field = 0;
            self.log_forensics.editing_launcher = true;
            self.log_forensics.error = Some(
                "Enter at least one local log path (.log, .gz) or remote path (/var/log/..., journalctl)."
                    .to_string(),
            );
            return;
        }

        let ssh_config = if !ssh_trimmed.is_empty() {
            if let Err(err) = crate::network_harness::validate_ssh_target(&ssh_trimmed) {
                self.log_forensics.focused_field = 1;
                self.log_forensics.editing_launcher = true;
                self.log_forensics.error = Some(err.to_string());
                return;
            }
            let max_bytes = match parse_byte_size_spec(&self.log_forensics.remote_max_bytes_input) {
                Ok(b) => b,
                Err(err) => {
                    self.log_forensics.focused_field = 4;
                    self.log_forensics.editing_launcher = true;
                    self.log_forensics.error = Some(err);
                    return;
                }
            };
            let mut cfg = SshLogStreamConfig::new(ssh_trimmed.clone());
            cfg.remote_max_bytes = max_bytes;
            cfg.strict_host_key = self.config.ssh_strict_host_key;
            cfg.known_hosts = self
                .config
                .ssh_known_hosts
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            Some(cfg)
        } else {
            None
        };

        let filter = {
            let trimmed = self.log_forensics.filter_input.trim();
            if trimmed.is_empty() {
                None
            } else {
                if let Err(err) = compile_log_filter(trimmed) {
                    self.log_forensics.focused_field = 2;
                    self.log_forensics.editing_launcher = true;
                    self.log_forensics.error = Some(err.to_string());
                    return;
                }
                Some(trimmed.to_string())
            }
        };

        let since = {
            let trimmed = self.log_forensics.since_input.trim();
            if trimmed.is_empty() {
                None
            } else {
                let (_, now_epoch) = current_utc_year_and_epoch();
                if let Err(err) = parse_timestamp_filter(trimmed, now_epoch) {
                    self.log_forensics.focused_field = 3;
                    self.log_forensics.editing_launcher = true;
                    self.log_forensics.error = Some(err.to_string());
                    return;
                }
                Some(trimmed.to_string())
            }
        };

        let brief_max_bytes = match InferencePerfProfile::parse_str(&self.config.perf_profile) {
            InferencePerfProfile::LowRam => LOW_RAM_FORENSIC_BRIEF_MAX_BYTES,
            InferencePerfProfile::Balanced | InferencePerfProfile::MaxSpeed => {
                DEFAULT_FORENSIC_BRIEF_MAX_BYTES
            }
        };

        let options = LogAnalyzeOptions {
            filter,
            since,
            brief_max_bytes,
            ssh: ssh_config.clone(),
            ..LogAnalyzeOptions::default()
        };

        if let Some(ref prev) = self.log_forensics.cancel_flag {
            prev.store(true, Ordering::Relaxed);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.log_forensics.editing_launcher = false;
        self.log_forensics.scanning = true;
        self.log_forensics.backgrounded = false;
        self.log_forensics.progress = None;
        self.log_forensics.error = None;
        self.log_forensics.status_note = Some(if let Some(ref ssh) = ssh_config {
            let cap_label = if ssh.remote_max_bytes == 0 {
                "full stream".to_string()
            } else {
                format!("tail {}", format_bytes_human(ssh.remote_max_bytes))
            };
            format!(
                "Streaming {} source(s) over read-only SSH ({}, {cap_label})...",
                sources.len(),
                ssh.target
            )
        } else {
            format!(
                "Streaming {} local log source(s) (O(1) RAM, read-only, NET TX: 0 B)...",
                sources.len()
            )
        });
        self.log_forensics.slice_window = None;
        self.log_forensics.slice_loading = false;
        self.log_forensics.slice_scroll = 0;
        self.log_forensics.last_ssh_config = ssh_config;
        self.log_forensics.cancel_flag = Some(Arc::clone(&cancel));
        self.log_forensics.pending_scan_request = Some(LogForensicsScanRequest {
            sources,
            options,
            cancel,
        });
        self.status_message = Some(
            "Streaming log forensics scan started ([b] Background, [Esc] Cancel)...".to_string(),
        );
    }

    /// Signals `<50ms` abort on any running streaming log forensics scan.
    pub fn cancel_log_forensics_scan(&mut self) {
        if let Some(ref flag) = self.log_forensics.cancel_flag {
            flag.store(true, Ordering::Relaxed);
        }
        self.log_forensics.status_note =
            Some("Cancelling streaming log analysis (<50ms abort)...".to_string());
        self.status_message = Some("Cancelling log forensics scan...".to_string());
    }

    /// Requests an exact `±25L` redacted slice for the selected alert or template anchor.
    pub fn request_log_forensics_slice(&mut self) {
        let Some(ref report) = self.log_forensics.report else {
            return;
        };
        let anchor = match self.log_forensics.active_tab {
            LogForensicsTab::Alerts => report
                .alerts
                .get(self.log_forensics.selected_idx)
                .and_then(|a| a.anchors.first()),
            LogForensicsTab::Templates => report
                .templates
                .get(self.log_forensics.selected_idx)
                .map(|t| &t.sample_anchor),
            LogForensicsTab::Entities | LogForensicsTab::Spikes => {
                self.log_forensics.status_note = Some(
                    "Switch to [1] Alerts or [2] Templates to open a ±25L exact evidence slice."
                        .to_string(),
                );
                return;
            }
        };

        let Some(anc) = anchor else {
            self.log_forensics.status_note =
                Some("Selected item has no line anchor to slice.".to_string());
            return;
        };

        let ssh_cfg = self.log_forensics.last_ssh_config.clone().or_else(|| {
            report
                .remote_ssh_target
                .as_ref()
                .map(|t| SshLogStreamConfig::new(t.clone()))
        });
        let raw_source = if let Some(ref ssh) = ssh_cfg {
            let prefix = format!("{}:", ssh.target);
            anc.file_path
                .strip_prefix(&prefix)
                .unwrap_or(&anc.file_path)
                .to_string()
        } else {
            anc.file_path.clone()
        };
        let byte_offset = if ssh_cfg.is_some() {
            None
        } else {
            Some(anc.byte_offset)
        };

        self.log_forensics.slice_loading = true;
        self.log_forensics.slice_window = None;
        self.log_forensics.slice_scroll = 0;
        self.log_forensics.status_note = Some(format!(
            "Loading ±{}L evidence slice at {} L{}...",
            CONTEXT_EXPAND_RADIUS, raw_source, anc.line_number
        ));
        self.log_forensics.pending_slice_request = Some(LogForensicsSliceRequest {
            source: raw_source,
            line_number: anc.line_number.max(1),
            byte_offset,
            radius: CONTEXT_EXPAND_RADIUS,
            ssh: ssh_cfg,
        });
    }

    /// Attaches compressed `ForensicBrief` (and optionally selected alert / `±25L` slice) as
    /// `LOG_FORENSICS` context into `[3:CHAT]`, closes modal, and pre-fills the triage prompt.
    pub fn attach_log_forensics_to_chat(&mut self, include_slice: bool) {
        let Some(ref report) = self.log_forensics.report else {
            self.log_forensics.status_note =
                Some("No log forensic report loaded to attach.".to_string());
            return;
        };

        let selected_alert = if self.log_forensics.active_tab == LogForensicsTab::Alerts {
            report.alerts.get(self.log_forensics.selected_idx)
        } else {
            report.alerts.first()
        };

        let title = if let Some(alert) = selected_alert {
            format!("{} ({} hits)", alert.title, alert.count)
        } else {
            format!(
                "Log Forensics: {} ({} lines)",
                report.primary_source, report.total_lines
            )
        };

        let reference_id = selected_alert.map(|a| {
            let mut parts = vec![a.rule_id.clone(), a.cwe_id.clone()];
            if let Some(ref mitre) = a.mitre_attack {
                parts.push(mitre.clone());
            }
            parts.join(" | ")
        });

        let file_or_anchor = if let Some(ref win) = self.log_forensics.slice_window {
            if include_slice {
                Some(format!("{} L{} (±{}L)", win.source, win.target_line, win.radius))
            } else {
                selected_alert
                    .and_then(|a| a.anchors.first())
                    .map(|anc| format!("{} L{} @{}", anc.file_path, anc.line_number, anc.byte_offset))
                    .or_else(|| Some(report.primary_source.clone()))
            }
        } else {
            selected_alert
                .and_then(|a| a.anchors.first())
                .map(|anc| format!("{} L{} @{}", anc.file_path, anc.line_number, anc.byte_offset))
                .or_else(|| Some(report.primary_source.clone()))
        };

        let mut snippet = String::new();
        if let Some(alert) = selected_alert {
            snippet.push_str(&format!(
                "Selected Alert: [{}] {} ({} · count={})\nSummary: {}\n\n",
                alert.severity.as_str(),
                alert.title,
                alert.rule_id,
                alert.count,
                alert.summary
            ));
        }
        if include_slice {
            if let Some(ref win) = self.log_forensics.slice_window {
                snippet.push_str(&format!(
                    "Exact ±{}L Evidence Slice ({} L{}):\n",
                    win.radius, win.source, win.target_line
                ));
                for line in &win.lines {
                    let marker = if line.is_target { ">>" } else { "  " };
                    let q_tag = if line.prompt_injection_detected {
                        "[QUARANTINED] "
                    } else {
                        ""
                    };
                    snippet.push_str(&format!(
                        "{marker}L{}: {q_tag}{}\n",
                        line.line_number,
                        truncate_utf8_clean(&line.content, 200)
                    ));
                }
                snippet.push('\n');
            }
        }
        snippet.push_str(&report.forensic_brief.markdown);

        let ctx = AttachedSecurityContext {
            source_kind: "LOG_FORENSICS".to_string(),
            title,
            reference_id,
            file_or_anchor,
            snippet,
        };

        let redactions = self
            .chat
            .session
            .set_attached_context(ctx, self.chat.redact_secrets);
        self.set_modal(ActiveModal::None);
        self.mode = TuiMode::Chat;
        self.chat.input_focused = true;
        self.chat.input_buffer =
            "Summarize root cause, attack timeline, and read-only containment steps from this log forensic brief."
                .to_string();
        self.chat.llm_health_check_requested = true;
        self.status_message = Some(format!(
            "Attached LOG_FORENSICS brief to [3:CHAT] ({redactions} extra redaction(s)) — press [Enter] to ask VAegis-4B"
        ));
    }

    /// Exports the cached `LogForensicReport` to `.md`, `.json`, and `.sarif.json`.
    pub fn export_log_forensics_report(&mut self) {
        let Some(ref report) = self.log_forensics.report else {
            self.log_forensics.status_note = Some("No log forensic report loaded to export.".to_string());
            return;
        };

        let out_dir = match self.export_path.as_ref() {
            Some(base) if base.is_dir() => base.clone(),
            Some(base) => base
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".")),
            None => PathBuf::from("."),
        };

        if let Err(err) = fs::create_dir_all(&out_dir) {
            let msg = format!("Export failed (mkdir {}): {err}", out_dir.display());
            self.log_forensics.status_note = Some(msg.clone());
            self.status_message = Some(msg);
            return;
        }

        let md_path = out_dir.join("vaegis-log-forensics.md");
        let json_path = out_dir.join("vaegis-log-forensics.json");
        let sarif_path = out_dir.join("vaegis-log-forensics.sarif.json");

        let md_body = render_log_report_markdown(report);
        let json_body = match serde_json::to_string_pretty(report.as_ref()) {
            Ok(s) => format!("{s}\n"),
            Err(err) => {
                let msg = format!("JSON serialization failed: {err}");
                self.log_forensics.status_note = Some(msg.clone());
                self.status_message = Some(msg);
                return;
            }
        };
        let verified_alerts = log_report_to_verified_alerts(report);
        let sarif_val =
            crate::proxy::export_sarif_with_blind_spots(&verified_alerts, &report.blind_spots);
        let sarif_body = match serde_json::to_string_pretty(&sarif_val) {
            Ok(s) => format!("{s}\n"),
            Err(err) => {
                let msg = format!("SARIF serialization failed: {err}");
                self.log_forensics.status_note = Some(msg.clone());
                self.status_message = Some(msg);
                return;
            }
        };

        if let Err(err) = fs::write(&md_path, md_body)
            .and_then(|_| fs::write(&json_path, json_body))
            .and_then(|_| fs::write(&sarif_path, sarif_body))
        {
            let msg = format!("Export failed: {err}");
            self.log_forensics.status_note = Some(msg.clone());
            self.status_message = Some(msg);
            return;
        }

        self.last_exported_path = Some(md_path.clone());
        let msg = format!(
            "Exported log forensics -> {}, {}, {}",
            md_path.display(),
            json_path.display(),
            sarif_path.display()
        );
        self.log_forensics.status_note = Some(msg.clone());
        self.status_message = Some(msg);
    }

    fn log_forensics_active_list_len(&self) -> usize {
        let Some(ref report) = self.log_forensics.report else {
            return 0;
        };
        match self.log_forensics.active_tab {
            LogForensicsTab::Alerts => report.alerts.len(),
            LogForensicsTab::Templates => report.templates.len(),
            LogForensicsTab::Entities => {
                report.top_source_ips.len()
                    + report.top_paths.len()
                    + report.top_users.len()
                    + report.top_domains.len()
                    + report.status_code_counts.len()
            }
            LogForensicsTab::Spikes => report.time_series.len(),
        }
    }

    fn handle_log_forensics_modal_key(&mut self, code: KeyCode) {
        // 1. Active streaming scan view
        if self.log_forensics.scanning {
            match code {
                KeyCode::Esc => self.cancel_log_forensics_scan(),
                KeyCode::Char('b') => {
                    self.log_forensics.backgrounded = true;
                    self.set_modal(ActiveModal::None);
                    self.status_message = Some(
                        "Log forensics scan running in background — press [L] to reopen progress"
                            .to_string(),
                    );
                }
                _ => {}
            }
            return;
        }

        // 2. Launcher form input mode
        if self.log_forensics.editing_launcher || self.log_forensics.report.is_none() {
            match code {
                KeyCode::Esc => {
                    self.log_forensics.error = None;
                    if self.log_forensics.report.is_some() {
                        self.log_forensics.editing_launcher = false;
                    } else {
                        self.set_modal(ActiveModal::None);
                    }
                }
                KeyCode::Tab | KeyCode::Down => {
                    self.log_forensics.focused_field = (self.log_forensics.focused_field + 1) % 5;
                }
                KeyCode::BackTab | KeyCode::Up => {
                    self.log_forensics.focused_field = if self.log_forensics.focused_field == 0 {
                        4
                    } else {
                        self.log_forensics.focused_field - 1
                    };
                }
                KeyCode::Backspace => {
                    let field = match self.log_forensics.focused_field {
                        0 => &mut self.log_forensics.paths_input,
                        1 => &mut self.log_forensics.ssh_target_input,
                        2 => &mut self.log_forensics.filter_input,
                        3 => &mut self.log_forensics.since_input,
                        _ => &mut self.log_forensics.remote_max_bytes_input,
                    };
                    field.pop();
                    self.log_forensics.error = None;
                }
                KeyCode::Char(c) if !c.is_control() => {
                    let max_len = if self.log_forensics.focused_field == 0 {
                        512
                    } else {
                        128
                    };
                    let field = match self.log_forensics.focused_field {
                        0 => &mut self.log_forensics.paths_input,
                        1 => &mut self.log_forensics.ssh_target_input,
                        2 => &mut self.log_forensics.filter_input,
                        3 => &mut self.log_forensics.since_input,
                        _ => &mut self.log_forensics.remote_max_bytes_input,
                    };
                    if field.chars().count() < max_len {
                        field.push(c);
                    }
                    self.log_forensics.error = None;
                }
                KeyCode::Enter => {
                    self.start_log_forensics_scan();
                }
                _ => {}
            }
            return;
        }

        // 3. ±25L Exact Evidence Slice overlay
        if self.log_forensics.slice_window.is_some() || self.log_forensics.slice_loading {
            match code {
                KeyCode::Esc | KeyCode::Char('e') => {
                    self.log_forensics.slice_window = None;
                    self.log_forensics.slice_loading = false;
                    self.log_forensics.slice_scroll = 0;
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    self.log_forensics.slice_scroll =
                        self.log_forensics.slice_scroll.saturating_add(1);
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.log_forensics.slice_scroll =
                        self.log_forensics.slice_scroll.saturating_sub(1);
                }
                KeyCode::PageDown => {
                    self.log_forensics.slice_scroll =
                        self.log_forensics.slice_scroll.saturating_add(10);
                }
                KeyCode::PageUp => {
                    self.log_forensics.slice_scroll =
                        self.log_forensics.slice_scroll.saturating_sub(10);
                }
                KeyCode::Home => {
                    self.log_forensics.slice_scroll = 0;
                }
                KeyCode::Char('A') => {
                    self.attach_log_forensics_to_chat(true);
                }
                _ => {}
            }
            return;
        }

        // 4. 4-Tab Inspector mode
        match code {
            KeyCode::Char('L') | KeyCode::Esc => {
                self.set_modal(ActiveModal::None);
            }
            KeyCode::Char('1') => {
                self.log_forensics.active_tab = LogForensicsTab::Alerts;
                self.log_forensics.selected_idx = 0;
                self.log_forensics.scroll_offset = 0;
            }
            KeyCode::Char('2') => {
                self.log_forensics.active_tab = LogForensicsTab::Templates;
                self.log_forensics.selected_idx = 0;
                self.log_forensics.scroll_offset = 0;
            }
            KeyCode::Char('3') => {
                self.log_forensics.active_tab = LogForensicsTab::Entities;
                self.log_forensics.selected_idx = 0;
                self.log_forensics.scroll_offset = 0;
            }
            KeyCode::Char('4') => {
                self.log_forensics.active_tab = LogForensicsTab::Spikes;
                self.log_forensics.selected_idx = 0;
                self.log_forensics.scroll_offset = 0;
            }
            KeyCode::Tab => {
                self.log_forensics.active_tab = self.log_forensics.active_tab.next();
                self.log_forensics.selected_idx = 0;
                self.log_forensics.scroll_offset = 0;
            }
            KeyCode::BackTab => {
                self.log_forensics.active_tab = self.log_forensics.active_tab.prev();
                self.log_forensics.selected_idx = 0;
                self.log_forensics.scroll_offset = 0;
            }
            KeyCode::Char('j') | KeyCode::Down => match self.log_forensics.active_tab {
                LogForensicsTab::Alerts | LogForensicsTab::Templates => {
                    let len = self.log_forensics_active_list_len();
                    if len > 0 {
                        self.log_forensics.selected_idx =
                            (self.log_forensics.selected_idx + 1).min(len - 1);
                    }
                }
                LogForensicsTab::Entities | LogForensicsTab::Spikes => {
                    self.log_forensics.scroll_offset =
                        self.log_forensics.scroll_offset.saturating_add(1);
                }
            },
            KeyCode::Char('k') | KeyCode::Up => match self.log_forensics.active_tab {
                LogForensicsTab::Alerts | LogForensicsTab::Templates => {
                    self.log_forensics.selected_idx =
                        self.log_forensics.selected_idx.saturating_sub(1);
                }
                LogForensicsTab::Entities | LogForensicsTab::Spikes => {
                    self.log_forensics.scroll_offset =
                        self.log_forensics.scroll_offset.saturating_sub(1);
                }
            },
            KeyCode::PageDown => match self.log_forensics.active_tab {
                LogForensicsTab::Alerts | LogForensicsTab::Templates => {
                    let len = self.log_forensics_active_list_len();
                    if len > 0 {
                        self.log_forensics.selected_idx =
                            (self.log_forensics.selected_idx + 10).min(len - 1);
                    }
                }
                LogForensicsTab::Entities | LogForensicsTab::Spikes => {
                    self.log_forensics.scroll_offset =
                        self.log_forensics.scroll_offset.saturating_add(10);
                }
            },
            KeyCode::PageUp => match self.log_forensics.active_tab {
                LogForensicsTab::Alerts | LogForensicsTab::Templates => {
                    self.log_forensics.selected_idx =
                        self.log_forensics.selected_idx.saturating_sub(10);
                }
                LogForensicsTab::Entities | LogForensicsTab::Spikes => {
                    self.log_forensics.scroll_offset =
                        self.log_forensics.scroll_offset.saturating_sub(10);
                }
            },
            KeyCode::Home => {
                self.log_forensics.selected_idx = 0;
                self.log_forensics.scroll_offset = 0;
            }
            KeyCode::Char('e') | KeyCode::Enter => {
                self.request_log_forensics_slice();
            }
            KeyCode::Char('A') => {
                self.attach_log_forensics_to_chat(false);
            }
            KeyCode::Char('x') => {
                self.export_log_forensics_report();
            }
            KeyCode::Char('o') => {
                self.log_forensics.editing_launcher = true;
                self.log_forensics.error = None;
                self.log_forensics.slice_window = None;
                self.log_forensics.slice_loading = false;
            }
            _ => {}
        }
    }

    /// Opens `[h]` Host / SSH Target & Live Watch control modal.
    pub fn open_host_watch_modal(&mut self) {
        let current_ssh = self
            .live_watch_config
            .as_ref()
            .and_then(|w| w.harness_config.ssh_target.clone())
            .or_else(|| self.live_harness_config.ssh_target.clone())
            .unwrap_or_default();
        let watch_enabled = self.live_watch_config.is_some();
        let current_interval = self
            .live_watch_config
            .as_ref()
            .map(|w| w.poll_interval_secs)
            .unwrap_or(30);
        let interval_index = LIVE_WATCH_INTERVAL_PRESETS
            .iter()
            .position(|&s| s == current_interval)
            .unwrap_or(1);
        self.set_modal(ActiveModal::HostWatchControl {
            ssh_target: current_ssh,
            watch_enabled,
            interval_index,
            focus_field: 0,
            error: None,
        });
    }

    fn apply_filter_preset(&mut self, idx: usize) {
        let Some((label, token)) = FILTER_PRESETS.get(idx) else {
            return;
        };
        self.quick_filter = QuickFilter::All;
        self.filter_query = (*token).to_string();
        self.selected_index = 0;
        self.reasoning_scroll = 0;
        self.detail_scroll = 0;
        self.expanded_context = None;
        self.sync_list_state();
        let count = self.filtered_item_indices().len();
        self.status_message = Some(format!("Filter applied: {} ({} items)", label, count));
    }

    /// Resolves the effective models/vault directory (`config.models_dir` -> `default_models_dir` -> platform default).
    pub fn effective_models_dir(&self) -> Option<PathBuf> {
        self.config
            .models_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| self.default_models_dir.clone())
            .or_else(|| Some(default_platform_paths().models_dir))
    }

    /// Read-only fast scan populating `discovered_guard_candidates` and `discovered_llm_candidates`.
    pub fn refresh_discovered_models(&mut self) {
        let Some(dir) = self.effective_models_dir() else {
            self.discovered_guard_candidates.clear();
            self.discovered_llm_candidates.clear();
            return;
        };
        let found = discover_local_models(&dir);
        self.discovered_guard_candidates = found.guard_onnx_candidates;
        self.discovered_llm_candidates = found.llm_gguf_candidates;
    }

    /// Scans the active/default models vault via `discover_local_models`, updates candidate lists,
    /// and auto-selects `preferred_guard_onnx` / `preferred_llm_gguf` when available.
    pub fn auto_discover_local_models(&mut self) {
        let Some(dir) = self.effective_models_dir() else {
            self.status_message = Some(if self.config.locale == "vi" {
                "Chưa có thư mục Models / Vault để quét".to_string()
            } else {
                "No Models / Vault directory configured to scan".to_string()
            });
            return;
        };

        let found = discover_local_models(&dir);
        let onnx_n = found.guard_onnx_candidates.len();
        let gguf_n = found.llm_gguf_candidates.len();
        let rejected_n = found.rejected_pickle_count;

        self.discovered_guard_candidates = found.guard_onnx_candidates;
        self.discovered_llm_candidates = found.llm_gguf_candidates;

        if let Some(guard_p) = found.preferred_guard_onnx {
            self.config.guard_model = Some(guard_p.display().to_string());
            self.settings_dirty = true;
        }
        if let Some(llm_p) = found.preferred_llm_gguf {
            self.config.llm_model = Some(llm_p.display().to_string());
            self.settings_dirty = true;
        }

        let pickle_note = if rejected_n > 0 {
            format!(" ({rejected_n} pickle blocked)")
        } else {
            String::new()
        };
        self.status_message = Some(format!(
            "Auto-discovered {onnx_n} ONNX, {gguf_n} GGUF{pickle_note} — press [w] to save & hot-reload Guard"
        ));
    }

    fn begin_settings_text_edit(&mut self) {
        let initial = match self.settings_index {
            7 => self.config.models_dir.clone().unwrap_or_default(),
            8 => self.config.guard_model.clone().unwrap_or_default(),
            9 => self.config.llm_model.clone().unwrap_or_default(),
            _ => return,
        };
        self.settings_text_buffer = initial;
        self.settings_text_editing = true;
        self.status_message = Some(if self.config.locale == "vi" {
            "Đang nhập đường dẫn — [Enter] áp dụng, [Esc] hủy (phím chữ không đóng cài đặt)".to_string()
        } else {
            "Editing path — [Enter] apply, [Esc] cancel (keys type into buffer)".to_string()
        });
    }

    fn commit_settings_text_edit(&mut self) {
        let trimmed = self.settings_text_buffer.trim().to_string();
        let value = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        match self.settings_index {
            7 => {
                self.config.models_dir = value;
                self.refresh_discovered_models();
                let onnx_n = self.discovered_guard_candidates.len();
                let gguf_n = self.discovered_llm_candidates.len();
                self.status_message = Some(format!(
                    "Models / Vault Dir updated ({onnx_n} ONNX, {gguf_n} GGUF found — [a] auto-pick, [w] save)"
                ));
            }
            8 => {
                self.config.guard_model = value;
                self.status_message = Some(
                    "Guard ONNX Model path updated — press [w] to save & hot-reload".to_string(),
                );
            }
            9 => {
                self.config.llm_model = value;
                self.status_message =
                    Some("Local 4B LLM (GGUF) path updated — press [w] to save".to_string());
            }
            _ => {}
        }
        self.settings_text_editing = false;
        self.settings_text_buffer.clear();
        self.settings_dirty = true;
    }

    fn cycle_guard_threshold_presets(&mut self, forward: bool) {
        let current_idx = GUARD_THRESHOLD_PRESETS
            .iter()
            .position(|&v| (v - self.config.guard_threshold).abs() < 0.01);
        let next_idx = match (current_idx, forward) {
            (Some(i), true) => (i + 1) % GUARD_THRESHOLD_PRESETS.len(),
            (Some(i), false) => {
                if i == 0 {
                    GUARD_THRESHOLD_PRESETS.len() - 1
                } else {
                    i - 1
                }
            }
            (None, true) => GUARD_THRESHOLD_PRESETS
                .iter()
                .position(|&v| v > self.config.guard_threshold)
                .unwrap_or(0),
            (None, false) => GUARD_THRESHOLD_PRESETS
                .iter()
                .rposition(|&v| v < self.config.guard_threshold)
                .unwrap_or(GUARD_THRESHOLD_PRESETS.len() - 1),
        };
        self.config.guard_threshold = GUARD_THRESHOLD_PRESETS[next_idx];
        self.settings_dirty = true;
        self.status_message = Some(if self.config.locale == "vi" {
            format!(
                "Ngưỡng Guard: {:.2} (nhấn [w] để lưu config.toml)",
                self.config.guard_threshold
            )
        } else {
            format!(
                "Guard threshold set to {:.2} (press [w] to save config.toml)",
                self.config.guard_threshold
            )
        });
    }

    fn cycle_model_candidate(
        current: &mut Option<String>,
        candidates: &[PathBuf],
        forward: bool,
    ) -> bool {
        if candidates.is_empty() {
            if current.is_some() {
                *current = None;
                return true;
            }
            return false;
        }
        let current_idx = current.as_deref().and_then(|cur| {
            let cur_path = PathBuf::from(cur);
            candidates
                .iter()
                .position(|c| c == &cur_path || c.to_string_lossy() == cur)
        });
        let next: Option<PathBuf> = match (current_idx, forward) {
            (None, true) => candidates.first().cloned(),
            (None, false) => {
                if current.is_some() {
                    None
                } else {
                    candidates.last().cloned()
                }
            }
            (Some(i), true) => {
                if i + 1 < candidates.len() {
                    Some(candidates[i + 1].clone())
                } else {
                    None
                }
            }
            (Some(0), false) => None,
            (Some(i), false) => Some(candidates[i - 1].clone()),
        };
        *current = next.map(|p| p.display().to_string());
        true
    }

    fn cycle_selected_setting(&mut self, forward: bool) {
        match self.settings_index {
            0 => {
                let delta = if forward { 0.05_f32 } else { -0.05_f32 };
                let stepped = ((self.config.guard_threshold + delta) * 100.0).round() / 100.0;
                self.config.guard_threshold = stepped.clamp(0.05, 0.99);
                self.settings_dirty = true;
                self.status_message = Some(if self.config.locale == "vi" {
                    format!(
                        "Ngưỡng Guard: {:.2} (nhấn [w] để lưu & nạp lại Guard)",
                        self.config.guard_threshold
                    )
                } else {
                    format!(
                        "Guard threshold set to {:.2} (press [w] to save & hot-reload Guard)",
                        self.config.guard_threshold
                    )
                });
            }
            1 => {
                self.config.skip_tests = !self.config.skip_tests;
                self.settings_dirty = true;
                self.scan_options_dirty = true;
                let state = if self.config.skip_tests { "ON" } else { "OFF" };
                self.status_message = Some(if self.config.locale == "vi" {
                    format!("Bỏ qua file test (#[cfg(test)]): {state} (nhấn [w] để lưu & quét lại)")
                } else {
                    format!("Skip tests (#[cfg(test)]): {state} (press [w] to save & rescan)")
                });
            }
            2 => {
                self.config.respect_gitignore = !self.config.respect_gitignore;
                self.settings_dirty = true;
                self.scan_options_dirty = true;
                let state = if self.config.respect_gitignore {
                    "ON"
                } else {
                    "OFF"
                };
                self.status_message = Some(if self.config.locale == "vi" {
                    format!("Tuân thủ .gitignore / .vaegisignore: {state}")
                } else {
                    format!("Respect .gitignore / .vaegisignore: {state}")
                });
            }
            3 => {
                self.config.ssh_strict_host_key = !self.config.ssh_strict_host_key;
                self.settings_dirty = true;
                let state = if self.config.ssh_strict_host_key {
                    "ON"
                } else {
                    "OFF"
                };
                self.status_message = Some(if self.config.locale == "vi" {
                    format!("Khóa máy chủ SSH nghiêm ngặt: {state}")
                } else {
                    format!("SSH Strict Host Key: {state}")
                });
            }
            4 => {
                self.config.no_color = !self.config.no_color;
                self.no_color = self.config.no_color;
                self.settings_dirty = true;
                let mode = if self.no_color {
                    "Monochrome (NO_COLOR)"
                } else {
                    "Auto"
                };
                self.status_message = Some(if self.config.locale == "vi" {
                    format!("Chế độ màu: {mode}")
                } else {
                    format!("Color mode: {mode}")
                });
            }
            5 => {
                self.config.locale = if self.config.locale == "vi" {
                    "en".to_string()
                } else {
                    "vi".to_string()
                };
                self.settings_dirty = true;
                self.status_message = Some(if self.config.locale == "vi" {
                    "Đã chuyển ngôn ngữ sang Tiếng Việt (vi) — nhấn [w] để lưu".to_string()
                } else {
                    "Switched language to English (en) — press [w] to save".to_string()
                });
            }
            6 => {
                let current_norm =
                    InferencePerfProfile::parse_str(&self.config.perf_profile).as_str();
                let current_idx = VALID_PERF_PROFILES
                    .iter()
                    .position(|&p| p == current_norm)
                    .unwrap_or(0);
                let next_idx = if forward {
                    (current_idx + 1) % VALID_PERF_PROFILES.len()
                } else if current_idx == 0 {
                    VALID_PERF_PROFILES.len() - 1
                } else {
                    current_idx - 1
                };
                self.config.perf_profile = VALID_PERF_PROFILES[next_idx].to_string();
                let profile_str = self.config.perf_profile.clone();
                self.sync_chat_profile_limit(&profile_str);
                self.settings_dirty = true;
                let label = match InferencePerfProfile::parse_str(&self.config.perf_profile) {
                    InferencePerfProfile::Balanced => "Balanced (FA+Q8 KV)",
                    InferencePerfProfile::MaxSpeed => "Max Speed (+Ngram Spec)",
                    InferencePerfProfile::LowRam => "Low RAM (Q4 KV)",
                };
                self.status_message = Some(if self.config.locale == "vi" {
                    format!("Hồ sơ tốc độ: {label} (nhấn [w] để lưu)")
                } else {
                    format!("Perf profile: {label} (press [w] to save)")
                });
            }
            7 => {
                self.status_message = Some(if self.config.locale == "vi" {
                    "Nhấn [Enter] để nhập thư mục Models / Vault hoặc [a] để tự động tìm"
                        .to_string()
                } else {
                    "Press [Enter] to edit Models / Vault Dir or [a] to auto-discover".to_string()
                });
            }
            8 => {
                if Self::cycle_model_candidate(
                    &mut self.config.guard_model,
                    &self.discovered_guard_candidates,
                    forward,
                ) {
                    self.settings_dirty = true;
                    let selected = self
                        .config
                        .guard_model
                        .as_deref()
                        .unwrap_or("(auto/none)");
                    self.status_message = Some(format!(
                        "Guard ONNX Model: {selected} (press [w] to save & hot-reload)"
                    ));
                } else {
                    self.status_message = Some(
                        "No .onnx candidates discovered — press [a] to scan or [Enter] to type path"
                            .to_string(),
                    );
                }
            }
            9 => {
                if Self::cycle_model_candidate(
                    &mut self.config.llm_model,
                    &self.discovered_llm_candidates,
                    forward,
                ) {
                    self.settings_dirty = true;
                    let selected = self
                        .config
                        .llm_model
                        .as_deref()
                        .unwrap_or("(auto/none)");
                    self.status_message = Some(format!(
                        "Local 4B LLM (GGUF): {selected} (press [w] to save)"
                    ));
                } else {
                    self.status_message = Some(
                        "No .gguf candidates discovered — press [a] to scan or [Enter] to type path"
                            .to_string(),
                    );
                }
            }
            _ => {}
        }
    }

    fn save_settings_to_disk(&mut self) {
        let Some(ref path) = self.config_path else {
            self.status_message = Some(if self.config.locale == "vi" {
                "Chưa có đường dẫn config.toml để lưu".to_string()
            } else {
                "No config path configured; cannot save config.toml".to_string()
            });
            return;
        };

        match save_config(path, &self.config) {
            Ok(()) => {
                self.settings_dirty = false;
                if self.scan_options_dirty && self.scan_path.is_some() {
                    self.rescan_requested = true;
                }
                self.scan_options_dirty = false;
                self.guard_reload_requested = true;
                self.status_message = Some(format!(
                    "Saved settings to {} (hot-reloading AI Guard...)",
                    path.display()
                ));
            }
            Err(err) => {
                self.status_message = Some(format!(
                    "Failed to save settings to {}: {}",
                    path.display(),
                    err
                ));
            }
        }
    }
}
