//! `vaegis-core` — Air-gapped, read-only security triage, deterministic guardrails,
//! offline RAG, hardware profiler, SARIF/HTML exporters, and responsive TUI for VAegis.

pub mod audit_log;
pub mod config;
pub mod guard_deterministic;
pub mod guard_onnx;
pub mod hw_probe;
pub mod models;
pub mod network_harness;
pub mod proxy;
pub mod rag_offline;
pub mod runtime;
pub mod tui;

pub use audit_log::{
    append_audit_entry, compute_audit_entry_hash, sha256_hex, verify_audit_chain,
    AuditChainVerification, AuditEventInput, AuditLogEntry, AuditLogError, AUDIT_SCHEMA_VERSION,
    GENESIS_PREV_HASH, VALID_ACTOR_MODES,
};
pub use config::{
    get_config_value, load_effective_config, load_effective_config_with_env, save_config,
    set_config_value, validate_config, ConfigError, LoadedConfig, VaegisConfig, VALID_CONFIG_KEYS,
};
pub use guard_deterministic::{
    shannon_entropy, CandidateFinding, DeterministicScanner, EvidenceVerifier, RedactionHit,
    ScanOptions, SecretRedactor,
};
pub use guard_onnx::{
    AiGuardConfig, AiGuardEngine, GuardBackendMode, GuardEngineMode, GuardError, GuardVerdict,
    ThreatCategory, PINNED_GUARD_INT8_SHA256, PINNED_GUARD_ONNX_SHA256,
    PINNED_GUARD_TOKENIZER_SHA256,
};
pub use hw_probe::{
    compute_fit_plan, probe_hardware, select_profile, AcceleratorKind, FitPill, HardwareFitPlan,
    HardwareProfile, HardwareSnapshot, PrecisionBranch, RuntimeAllocationPlan,
};
pub use models::{
    ComplianceTag, EvidenceSnippet, RemediationDiff, ScanSummary, Severity, TelemetrySnapshot,
    Tier, UiState, VerificationStatus, VerifiedAlert,
};
pub use network_harness::{
    baseline_lookup, build_ssh_args, dns_beacon_check, generate_vps_ro_setup_script,
    generate_watch_cli_command, generate_watch_systemd_unit, log_slice, net_inspect, proc_lineage,
    resolve_ssh_binary, run_harness, sanitize_log_lines, sanitize_log_lines_with_guard,
    test_ssh_connection, validate_known_hosts_path, validate_remote_log_path, validate_ssh_target,
    validate_webhook_url, verify_harness_findings, AlertTier, BatchSummary, DnsBeaconResult,
    DnsDomainAnalysis, FindingAnchor, HarnessConfig, HarnessError, HarnessFinding, HarnessReport,
    HarnessSeverity, HarnessVerificationStatus, LogSliceResult, NetInspectResult,
    ProcLineageResult, ProcessEntry, PromptGuardEngine, SlicedLogLine, SocketEntry,
    SshConnectivityResult, DEFAULT_MAX_TOOL_STEPS, DEFAULT_TIMEOUT_SECS, HIGH_RISK_PORTS,
    MAX_RAW_EVENTS_BEFORE_BATCH,
};
pub use proxy::{
    build_router, export_report_html, export_sarif, is_strict_loopback_http_url,
    is_valid_loopback_host_header, serve_proxy, validate_loopback_addr, ProxyConfig, ProxyState,
    TriageRequest, TriageResponse,
};
pub use rag_offline::{
    default_vn_compliance_docs, int8_cosine_similarity, rrf_score, OfflineRagIndex, RagDocument,
    RagHit,
};
pub use runtime::{
    build_launcher_plan, compute_file_sha256, doctor_check, validate_weight_extension,
    verify_weight_artifact, DoctorReport, LauncherBackend, LauncherPlan, ToolAvailability,
    VerifiedWeightArtifact, WeightFormat, WeightSecurityError, FORBIDDEN_PICKLE_EXTENSIONS,
};
pub use tui::{run_interactive_tui, ActivePane, QuickFilter, TuiApp};
