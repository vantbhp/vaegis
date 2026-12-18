//! `vaegis-core` — Air-gapped, read-only security triage, deterministic guardrails,
//! offline RAG, hardware profiler, SARIF/HTML exporters, and responsive TUI for VAegis.

pub mod audit_log;
pub mod baseline;
pub mod canary;
pub mod config;
pub mod deps_audit;
pub mod embed_onnx;
pub mod exposure_graph;
pub mod fleet;
pub mod graph_rag;
pub mod guard_deterministic;
pub mod guard_onnx;
pub mod hw_probe;
pub mod iac_audit;
pub mod local_chat;
pub mod log_forensics;
pub mod mcp_audit;
pub mod mcp_proxy;
pub mod models;
pub mod network_harness;
pub mod paths;
pub mod proxy;
pub mod rag_offline;
pub mod rerank_onnx;
pub mod runtime;
pub mod tui;

pub use audit_log::{
    append_audit_entry, compute_audit_entry_hash, read_audit_entries, sha256_hex,
    verify_audit_chain, AuditChainVerification, AuditEventInput, AuditLogEntry, AuditLogError,
    AUDIT_SCHEMA_VERSION, GENESIS_PREV_HASH, VALID_ACTOR_MODES,
};
pub use baseline::{
    active_baseline_fingerprints, alert_fingerprint, apply_baseline_store, canonical_rule_id,
    compute_alert_fingerprint, is_entry_active, load_baseline, remove_baseline_entry,
    save_baseline_atomic, upsert_baseline_entry, BaselineEntry, BaselineError, BaselineStore,
    BaselineTtl, BASELINE_SCHEMA_VERSION,
};
pub use canary::{
    active_canary_markers, canary_hit_to_verified_alert, detect_zero_width_watermark,
    emit_canary_bundle, emit_canary_entry, emit_caddy_tarpit_config, emit_nginx_tarpit_config,
    encode_zero_width_watermark, load_canary_registry, register_canary, remove_canary,
    save_canary_registry_atomic, CanaryBundle, CanaryEntry, CanaryError, CanaryKind, CanaryMatcher,
    CanaryRegistry, CanaryTripHit, CANARY_REGISTRY_SCHEMA_VERSION, CANARY_TOKEN_PREFIX,
    DEFAULT_TARPIT_MAX_CONNS_PER_IP, MAX_TARPIT_CONNS_PER_IP,
};
pub use config::{
    get_config_value, load_effective_config, load_effective_config_with_env, save_config,
    set_config_value, validate_config, wildcard_matches, ConfigError, LoadedConfig,
    McpPolicyVerdict, PolicyConfig, VaegisConfig, VALID_CONFIG_KEYS, VALID_PERF_PROFILES,
};
pub use deps_audit::{
    audit_dependencies, check_kev_catalog_freshness, check_outdated_online, embedded_advisories,
    export_cyclonedx_sbom, lookup_kev_and_attack_metadata, parse_cargo_lock, parse_go_mod,
    parse_package_lock_json, parse_pnpm_lock_yaml, parse_pom_xml, parse_requirements_txt,
    update_advisory_snapshot_online, version_lt, AdvisoryUpdateSummary, DependencyEcosystem,
    DepsAuditError, DepsAuditReport, KevAttackMetadata, KevFreshnessStatus, LockedDependency,
    OfflineAdvisory, OutdatedFinding, EMBEDDED_KEV_CATALOG_DATE, KEV_STALE_DAYS,
};
pub use embed_onnx::{
    deterministic_hash_embed_f32, deterministic_hash_embed_int8, l2_normalize_truncate,
    pool_hidden_states, quantize_symmetric_int8, EmbedEngineMode, EmbedError, EmbeddingModelSpec,
    OnnxEmbedder, OnnxEmbedderConfig, PoolingStrategy, ARCTIC_EMBED_M_V2_DIM,
    ARCTIC_EMBED_M_V2_MODEL_ID, DETERMINISTIC_HASH_DEFAULT_DIM, EMBED_CACHE_CAPACITY,
    MULTILINGUAL_E5_SMALL_DIM, MULTILINGUAL_E5_SMALL_MODEL_ID, QWEN3_EMBED_0_6B_DIM,
    QWEN3_EMBED_0_6B_MODEL_ID, QWEN3_EMBED_DEFAULT_QUERY_PREFIX,
};
pub use rerank_onnx::{
    format_qwen3_reranker_prompt, yes_no_logits_to_probability, OnnxReranker, OnnxRerankerConfig,
    RerankEngineMode, RerankError, RerankScore, DEFAULT_RERANK_MAX_CANDIDATES,
    DEFAULT_RERANK_MAX_SEQ_LEN, QWEN3_RERANKER_0_6B_MODEL_ID, QWEN3_RERANKER_DEFAULT_INSTRUCTION,
};
pub use exposure_graph::{
    exposure_graph_to_scan_summary, exposure_graph_to_verified_alerts,
    render_exposure_graph_ascii, render_exposure_graph_markdown, AttackPath, CausalEdge,
    CausalEdgeKind, ChokePoint, EntityNode, EntityNodeKind, ExposureGraphBuilder,
    ExposureGraphReport, IncidentCase, DEFAULT_MAX_PATH_DEPTH, DEFAULT_TOP_K_CHOKE_POINTS,
    MAX_ATTACK_PATHS,
};
pub use fleet::{
    correlate_fleet_nodes, discover_ssh_config_hosts, load_fleet_inventory, parse_ssh_config_hosts,
    remove_fleet_host, run_fleet_harness, save_fleet_inventory_atomic, upsert_fleet_host,
    validate_fleet_host, FleetCorrelationFinding, FleetCorrelationKind, FleetError, FleetHostEntry,
    FleetHostStatus, FleetInventory, FleetNodeReport, FleetReport, DEFAULT_FLEET_CONCURRENCY,
    MAX_FLEET_HOSTS,
};
pub use graph_rag::{
    extract_security_entity_ids, GraphExpandedNode, GraphRagError, KnowledgeEdgeKind,
    KnowledgeGraphStats, KnowledgeNodeKind, SecurityKnowledgeGraph, CANONICAL_VN_2026_LAW_IDS,
    GRAPH_CSR_MAGIC, GRAPH_CSR_VERSION, MAX_GRAPH_FILE_BYTES, MAX_NEIGHBORS_PER_HOP,
    NODE_FLAG_DOC_BACKED, NODE_FLAG_KEV, NODE_FLAG_RANSOMWARE, NODE_FLAG_VN_2026_CANONICAL,
};
pub use guard_deterministic::{
    apply_crown_jewel_policy, shannon_entropy, sort_alerts_by_priority, CandidateFinding,
    DeterministicScanner, EvidenceVerifier, RedactionHit, ScanOptions, SecretRedactor,
};
pub use guard_onnx::{
    AiGuardConfig, AiGuardEngine, GuardBackendMode, GuardEngineMode, GuardError, GuardVerdict,
    ThreatCategory, PINNED_GUARD_INT8_SHA256, PINNED_GUARD_ONNX_SHA256,
    PINNED_GUARD_TOKENIZER_SHA256,
};
pub use hw_probe::{
    compute_fit_plan, detect_performance_cores, probe_hardware, select_profile, AcceleratorKind,
    FitPill, HardwareFitPlan, HardwareProfile, HardwareSnapshot, PrecisionBranch,
    RuntimeAllocationPlan,
};
pub use iac_audit::{
    audit_iac_directory, audit_iac_file, IacAuditError, IacAuditReport, IAC_RULE_COUNT,
};
pub use local_chat::{
    estimate_tokens, format_harness_report_live_summary, format_rag_grounding_block,
    sanitize_untrusted_delimiters, stream_guarded_chat_turn,
    stream_guarded_chat_turn_with_embedder, stream_guarded_chat_turn_with_models,
    AttachedSecurityContext, ChatGuardSummary, ChatMessage, ChatRagCitation, ChatRole,
    ChatStreamChunk, ChatTurnMetrics, ChatTurnOptions, ChatTurnResult, ContextUsage,
    EphemeralChatSession, WireChatMessage, DEFAULT_CHAT_MAX_TOKENS, DEFAULT_LOCAL_LLM_ENDPOINT,
    MAX_CHAT_ATTACHMENT_BYTES, MAX_CHAT_LIVE_SUMMARY_BYTES, MAX_CHAT_RAG_CONTEXT_BYTES,
    SECURITY_CHAT_SYSTEM_PROMPT,
};
pub use log_forensics::{
    analyze_log_file, analyze_log_files, analyze_log_reader, build_forensic_brief,
    format_bytes_human, has_zero_width_deception_marker, log_report_to_scan_summary,
    log_report_to_verified_alerts, read_bounded_line, render_log_report_markdown, slice_log_window,
    BoundedLineMeta, EvidenceAnchor, ForensicBrief, LogAlert, LogAlertCategory, LogAnalyzeOptions,
    LogForensicReport, LogForensicsError, LogFormat, LogProgress, LogSliceLine, LogSliceWindow,
    LogTemplateCluster, SshLogStreamConfig, TimeBucketMetric, TopEntityStat,
    DEFAULT_FORENSIC_BRIEF_MAX_BYTES, DEFAULT_MAX_DECOMPRESSED_BYTES, DEFAULT_MAX_LINE_BYTES,
    DEFAULT_REMOTE_SSH_MAX_BYTES, LOW_RAM_FORENSIC_BRIEF_MAX_BYTES,
};
pub use mcp_audit::{
    apply_install_vaegis_mcp, audit_mcp_and_agent_configs,
    audit_mcp_and_agent_configs_with_policy, discover_ide_mcp_configs_for,
    discover_local_ide_mcp_configs, preview_install_vaegis_mcp, DiscoveredIdeMcp, McpAuditError,
    McpAuditReport, McpInstallPreview, McpInstallResult,
};
pub use mcp_proxy::{
    compute_tool_schema_sha256, detect_deceptive_unicode, generate_mcp_proxy_wrapper_snippet,
    load_mcp_schema_pins, read_mcp_frame, run_mcp_proxy_streams, run_stdio_mcp_proxy,
    save_mcp_schema_pins_atomic, write_mcp_frame, McpFirewallEngine, McpFrameMode,
    McpInspectionOutcome, McpProxyDecision, McpProxyDecisionKind, McpProxyError, McpProxyEvent,
    McpProxyMode, McpProxyPolicy, McpProxyStats, McpSchemaPinStore, McpToolPin,
    DEFAULT_MAX_MCP_MESSAGE_BYTES, JSONRPC_ERR_POLICY_DENIED, JSONRPC_ERR_PROMPT_INJECTION,
    JSONRPC_ERR_SCHEMA_RUG_PULL, JSONRPC_ERR_SECRET_EGRESS, MCP_SCHEMA_PIN_STORE_VERSION,
};
pub use models::{
    AlertSourceKind, BlindSpot, ComplianceTag, EvidenceSnippet, QuarantineDetail,
    RedactionHitSummary, RemediationDiff, ScanSummary, Severity, TelemetrySnapshot, Tier, UiState,
    VerificationStatus, VerifiedAlert,
};
pub use network_harness::{
    aggregate_ip_access, aggregate_network_flows, baseline_lookup, build_ssh_args,
    classify_ip_scope, dns_beacon_check, generate_vps_ro_setup_script, generate_watch_cli_command,
    generate_watch_systemd_unit, log_slice, net_inspect, parse_apt_simulate_upgrade,
    parse_os_packages_output, parse_remote_host_telemetry, proc_lineage, resolve_ssh_binary,
    run_harness, sanitize_log_lines, sanitize_log_lines_with_guard, test_ssh_connection,
    validate_known_hosts_path, validate_remote_log_path, validate_ssh_target, validate_webhook_url,
    verify_harness_findings, verify_harness_findings_with_posture, AlertTier, BatchSummary,
    DiskUsageEntry, DnsBeaconResult, DnsDomainAnalysis, FindingAnchor, HarnessConfig, HarnessError,
    HarnessFinding, HarnessReport, HarnessSeverity, HarnessVerificationStatus, HostTelemetryResult,
    IpAccessEntry, IpAccessResult, LogSliceResult, NetIfaceCounter, NetInspectResult,
    NetworkFlowEntry, NetworkFlowsResult, OsPackageUpdate, OsPackagesResult, ProcLineageResult,
    ProcessEntry, PromptGuardEngine, SlicedLogLine, SocketEntry, SshConnectivityResult,
    ToolTraceStep, DEFAULT_MAX_TOOL_STEPS, DEFAULT_TIMEOUT_SECS, HIGH_RISK_PORTS,
    MAX_RAW_EVENTS_BEFORE_BATCH,
};
pub use paths::{
    default_platform_paths, discover_best_rag_snapshot, discover_local_models,
    is_valid_rag_snapshot_dir, migrate_legacy_desktop_audit_if_needed, read_file_context,
    resolve_platform_paths_for, ContextLine, DiscoveredLocalModels, FileContextWindow,
    PathContextError, PlatformPaths, MAX_CONTEXT_FILE_BYTES, MAX_CONTEXT_RADIUS,
    MAX_MODEL_DISCOVERY_DEPTH, PINNED_GUARD_ONNX_FILENAME,
};
pub use proxy::{
    build_router, export_report_html, export_sarif, export_sarif_with_blind_spots,
    is_strict_loopback_http_url, is_valid_loopback_host_header, serve_proxy,
    validate_loopback_addr, ProxyConfig, ProxyState, TriageRequest, TriageResponse,
};
pub use rag_offline::{
    default_vn_compliance_docs, expand_bilingual_security_query, int8_cosine_similarity, rrf_score,
    GraphRagHit, HybridGraphRagResult, OfflineRagIndex, RagDocument, RagHit, RagRetrievalMode,
    MAX_VECTORS_INT8_BYTES, VECTORS_INT8_MAGIC,
};
pub use runtime::{
    build_launcher_plan, build_launcher_plan_with_profile, classify_llm_gguf_provenance,
    compute_file_sha256, doctor_check, probe_local_llm_health, validate_weight_extension,
    verify_weight_artifact, DoctorReport, InferencePerfProfile, LauncherBackend, LauncherPlan,
    LlmModelProvenance, LocalLlmHealth, ModelProvenanceStatus, ToolAvailability,
    VerifiedWeightArtifact, WeightFormat, WeightSecurityError, FORBIDDEN_PICKLE_EXTENSIONS,
    PINNED_VAEGIS_4B_Q4_K_M_SHA256, PINNED_VAEGIS_4B_Q8_0_SHA256,
};
pub use tui::{run_interactive_tui, ActivePane, QuickFilter, TuiApp};
