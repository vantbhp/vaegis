/**
 * VAegis Desktop Shared TypeScript DTOs (Community Edition — 6-Tab Appliance)
 * Aligned with src-tauri/src/commands.rs
 */

export type NavTab =
  | "appliance"
  | "scanner"
  | "guard"
  | "mcp"
  | "harness"
  | "knowledge"
  | "system"
  | "chat"
  | "logs";

export type ViewStatus = "loading" | "empty" | "error" | "populated";

export type AlertSeverity = "Critical" | "High" | "Medium" | "Low" | "Info";

export type AlertSourceKind =
  | "sast"
  | "deps"
  | "iac"
  | "mcp"
  | "live"
  | "log"
  | "canary"
  | "exposure";

export type VaultModelCategory = "gguf" | "onnx" | "safetensors";

export type ExportReportFormat = "sarif" | "html" | "md" | "sbom";

export type HarnessExportFormat = "json" | "html";

export type LogExportFormat = "md" | "json" | "sarif" | "html";

export interface HardwareInfo {
  os: string;
  arch: string;
  cpuCores: number;
  totalRamMb: number;
  accelerator: string;
  gpuName: string | null;
  vramMb: number;
}

export interface AllocationPlan {
  profile: string;
  precision: string;
  maxBatch: number;
  maxK: number;
  maxCtx: number;
  chunkPrefillTokens: number;
  embedderDevice: string;
  targetPeakVramPct: number;
}

export interface FitPlanInfo {
  fitPill: "fits_4b" | "tight" | "wont_fit" | string;
  fitLabel: string;
  recommendedQuant: string;
  guardCpuRamGb: number;
  guardVramGb: number;
  llmEstimatedMemGb: number;
  effectivePoolGb: number;
  summary: string;
}

export interface DoctorToolStatus {
  name: string;
  available: boolean;
  path: string | null;
}

export interface DoctorReport {
  platform: string;
  recommendedBackend: string;
  tools: DoctorToolStatus[];
  notes: string[];
}

export interface VaultModelEntry {
  name: string;
  relPath: string;
  category: VaultModelCategory;
  sizeBytes: number;
  formatSafe: boolean;
}

export interface SystemTelemetryResponse {
  edition: string;
  hardware: HardwareInfo;
  allocationPlan: AllocationPlan;
  fitPlan: FitPlanInfo;
  doctor: DoctorReport;
  vaultRoot: string;
  vaultExists: boolean;
  vaultOverrideActive: boolean;
  vaultModels: VaultModelEntry[];
  guardOnnxReady: boolean;
  guardBackendMode: string;
  llm4bReady: boolean;
  netTxBytes: number;
  forbiddenPickleCount: number;
}

export interface RedactionHitSummaryDto {
  patternName: string;
  count: number;
  maskedPreview: string;
}

export interface VerifiedAlertDto {
  id: string;
  title: string;
  severity: AlertSeverity;
  ruleId: string;
  cwe: string | null;
  cve: string | null;
  filePath: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  verificationStatus: string;
  confidence: number;
  complianceTags: string[];
  remediationSummary: string | null;
  unifiedDiff: string | null;
  fingerprint: string;
  falsePositive: boolean;
  sourceKind: AlertSourceKind;
  packageName: string | null;
  packageVersion: string | null;
  fixedIn: string | null;
  exactQuote: string | null;
  redactionHits: RedactionHitSummaryDto[];
  suggestedContainmentCmd: string | null;
  evidenceSource?: string | null;
  isCisaKev?: boolean;
  kevRansomware?: boolean;
  crownJewel?: boolean;
}

export interface BlindSpotDto {
  path: string;
  stage: string;
  reason: string;
}

export interface ScanDirectoryResponse {
  targetPath: string;
  filesScanned: number;
  skippedFiles: number;
  redactionsDetected: number;
  alerts: VerifiedAlertDto[];
  elapsedMs: number;
  readOnlyVerified: boolean;
  demoMode: boolean;
  lockfilesScanned: number;
  totalDependencies: number;
  cveCount: number;
  iacFilesScanned: number;
  mcpFilesScanned: number;
  blindSpots?: BlindSpotDto[];
}

export interface ContextLineDto {
  line_number: number;
  content: string;
  is_highlighted: boolean;
  redactions_applied: number;
}

export interface FileContextWindowDto {
  file_path: string;
  window_start: number;
  window_end: number;
  highlight_start: number;
  highlight_end: number;
  total_lines: number;
  total_redactions: number;
  lines: ContextLineDto[];
}

export interface BaselineEntryDto {
  fingerprint: string;
  ruleId: string;
  file: string;
  reason: string;
  createdAt: string;
  expiresAt: string | null;
  actorMode: string;
  active: boolean;
}

export interface AuditLogEntryDto {
  seq: number;
  timestamp_utc: string;
  schema_version: string;
  actor_mode: string;
  action: string;
  target_sha256: string;
  verdict_summary: string;
  redaction_count: number;
  net_tx_bytes: number;
  prev_hash: string;
  entry_hash: string;
}

export interface DiscoveredIdeMcpDto {
  ide: string;
  label: string;
  configPath: string;
  exists: boolean;
  vaegisInstalled: boolean;
  serverCount: number;
}

export interface IdeMcpAuditResponse {
  ideConfigs: DiscoveredIdeMcpDto[];
  alerts: VerifiedAlertDto[];
  filesScanned: number;
  redactedSecretsCount: number;
  scannedAt: string;
  workspacePath: string | null;
}

export interface McpInstallPreviewDto {
  ide: string;
  configPath: string;
  currentJson: string;
  proposedJson: string;
  unifiedDiff: string;
  alreadyInstalled: boolean;
}

export interface McpInstallResultDto {
  ide: string;
  configPath: string;
  backupPath: string | null;
  installed: boolean;
  unifiedDiff: string;
}

export interface McpToolPinDto {
  serverId: string;
  toolName: string;
  schemaSha256: string;
  firstSeenUtc: string;
  lastVerifiedUtc: string;
}

export interface McpProxyShieldInfoDto {
  pinStorePath: string;
  pinnedTools: McpToolPinDto[];
  wrapperSnippetJson: string;
  netTxBytes: number;
}

export type CanaryKind =
  | "bundle"
  | "api_token"
  | "env_secret"
  | "decoy_route"
  | "unicode_marker"
  | "nginx_tarpit"
  | "caddy_tarpit"
  | "tarpit_snippet";

export interface CanaryEntryDto {
  id: string;
  kind: string;
  label: string;
  marker: string;
  decoyPayload: string;
  placementHint: string;
  createdAt: string;
  active: boolean;
}

export interface CanaryRegistryDto {
  registryPath: string;
  entries: CanaryEntryDto[];
  activeMarkerCount: number;
}

export interface EmitCanaryPackResponse {
  kind: string;
  label: string;
  registered: boolean;
  entries: CanaryEntryDto[];
  nginxTarpitSnippet: string | null;
  caddyTarpitSnippet: string | null;
  passiveOnlyNotice: string;
  registry: CanaryRegistryDto;
  netTxBytes: number;
}

export interface ExposureEntityNodeDto {
  id: string;
  kind: string;
  badge: string;
  label: string;
  severity: AlertSeverity | string;
  crownJewel: boolean;
  isCisaKev: boolean;
  sourceAnchors: string[];
}

export interface ExposureCausalEdgeDto {
  from: string;
  to: string;
  kind: string;
  stageLabel: string;
  weight: number;
  evidenceRuleId: string;
  rationale: string;
  mitreAttack: string | null;
  remediationHint: string;
}

export interface ExposureAttackPathDto {
  id: string;
  entryNodeId: string;
  targetNodeId: string;
  nodeIds: string[];
  edgeRules: string[];
  riskScore: number;
  severity: AlertSeverity | string;
  summary: string;
  mitreChain: string[];
}

export interface ExposureChokePointDto {
  rank: number;
  nodeId: string;
  label: string;
  kind: string;
  pathsBroken: number;
  totalRiskReduced: number;
  coveragePct: number;
  primaryRuleId: string;
  recommendedFix: string;
}

export interface ExposureIncidentCaseDto {
  caseId: string;
  title: string;
  severity: AlertSeverity | string;
  stagesObserved: string[];
  affectedNodes: string[];
  attackPathIds: string[];
  topChokePoint: string | null;
}

export interface ExposureGraphReportDto {
  generatedAt: string;
  workspaceOrScope: string;
  nodes: ExposureEntityNodeDto[];
  edges: ExposureCausalEdgeDto[];
  attackPaths: ExposureAttackPathDto[];
  chokePoints: ExposureChokePointDto[];
  incidentCases: ExposureIncidentCaseDto[];
  externalEntrypoints: number;
  crownJewels: number;
  activeAttackerSignals: number;
  netTxBytes: number;
  markdown: string;
}

export interface ImportModelResponse {
  name: string;
  destPath: string;
  category: string;
  sizeBytes: number;
  sha256: string;
  status: "verified_pin" | "sha256_computed" | "mismatch" | string;
  pinnedLabel: string | null;
  detail: string | null;
}

export interface LocalLlmExplainResponse {
  available: boolean;
  endpoint: string;
  model: string | null;
  explanation: string;
  redactionsApplied: number;
  latencyMs: number;
  ttftMs?: number | null;
  tokensPerSec?: number | null;
}

export interface LlmExplainChunkEvent {
  requestId: string;
  delta: string;
  done: boolean;
  ttftMs: number | null;
  tokensPerSec: number | null;
}

export type PerfProfile = "balanced" | "max_speed" | "low_ram";

export interface LocalLlmStatusResponse {
  running: boolean;
  ready: boolean;
  managedByApp: boolean;
  engineKind: string;
  endpoint: string;
  activeModel: string | null;
  modelProvenance: "official_verified" | "custom_unverified" | "missing" | string;
  modelProvenanceLabel: string;
  modelSha256: string | null;
  requireVerifiedModels: boolean;
  perfProfile: PerfProfile | string;
  perfCores: number;
  llamaServerAvailable: boolean;
  discoveredGgufs: string[];
  discoveredGuardOnnx: string | null;
  guardMode: string;
  detail: string;
}

export interface GuardBenchmarkDto {
  warmP50Ms: number;
  warmP95Ms: number;
  multiWindowMs: number;
  lruHitMs: number;
  mode: string;
  sha256Verified: boolean;
  samples: number;
}

export interface LlmBenchmarkDto {
  reachable: boolean;
  engineKind: string;
  endpoint: string;
  model: string | null;
  ttftMs: number | null;
  decodeTokPerSec: number | null;
  prefillTokPerSec: number | null;
  totalMs: number | null;
  tokensGenerated: number;
  detail: string;
}

export interface LocalBenchmarkResponse {
  guard: GuardBenchmarkDto;
  llm: LlmBenchmarkDto | null;
  perfCores: number;
  perfProfile: PerfProfile | string;
  elapsedMs: number;
}

export interface TrayWatchStatusDto {
  enabled: boolean;
  intervalSecs: number;
  targetHostId: string | null;
  targetLabel: string;
  minimizeToTray: boolean;
  cycleCount: number;
  lastRunUtc: string | null;
  lastAlertCount: number;
  lastUrgentCount: number;
  lastStatusNote: string;
}

export interface GuardRedactionEntry {
  rule: string;
  maskedPreview: string;
  count: number;
}

export interface GuardCheckResponse {
  label: "benign" | "malicious";
  isMalicious: boolean;
  score: number;
  threshold: number;
  category: string;
  backendMode: string;
  windowsEvaluated: number;
  redactedText: string;
  redactions: GuardRedactionEntry[];
  latencyMs: number;
  fallbackReason: string | null;
  matchedSignals: string[];
}

export interface RagStatusResponse {
  source: "builtin_2026_seed" | "disk_snapshot" | string;
  docCount: number;
  snapshotPath: string;
}

export interface SavedHostProfile {
  id: string;
  label: string;
  sshTarget: string;
  logFile: string | null;
  strictHostKey: boolean;
}

export interface VaultArtifactVerificationDto {
  name: string;
  relPath: string;
  category: string;
  sizeBytes: number;
  actualSha256: string | null;
  expectedSha256: string | null;
  pinnedLabel: string | null;
  status:
    | "verified_pin"
    | "sha256_computed"
    | "mismatch"
    | "pickle_blocked"
    | string;
  detail: string | null;
}

export interface VaultVerificationResponse {
  vaultRoot: string;
  exists: boolean;
  verifiedPinCount: number;
  computedCount: number;
  mismatchCount: number;
  pickleBlockedCount: number;
  artifacts: VaultArtifactVerificationDto[];
}

export interface AuditLogStatusResponse {
  exists: boolean;
  path: string;
  valid: boolean;
  totalEntries: number;
  brokenAtSeq: number | null;
  headHash: string;
  errorDetail: string | null;
}

export interface SshConnectivityResult {
  target: string;
  reachable: boolean;
  remote_user: string | null;
  remote_uname: string | null;
  strict_host_key: boolean;
  known_hosts_path: string | null;
  latency_ms: number;
  ssh_tx_bytes: number;
  detail: string;
}

export interface RagHit {
  docId: string;
  title: string;
  source: string;
  score: number;
  snippet: string;
  tags: string[];
}

export interface RagSearchResponse {
  query: string;
  indexDocCount: number;
  snapshotPath: string;
  elapsedMs: number;
  hits: RagHit[];
}

export interface AibomSecurityInvariantsDto {
  allowedWeightFormats: string[];
  forbiddenWeightFormats: string[];
  sha256VerificationRequired: boolean;
  networkEgressRuntimeBytes: number;
  applianceFilesystemMode: string;
}

export interface AibomComponentDto {
  role: string;
  brandName: string;
  upstreamBase: string;
  originCountry: string;
  license: string;
  notes: string;
}

export interface PinnedArtifactDto {
  name: string;
  huggingfaceRepo: string;
  format: string;
  sha256: string;
  license: string;
}

export interface PrimusVaultAuditDto {
  auditDate: string;
  tier4bPrimusRowsDetected: number;
  tier9bPrimusRowsDetected: number;
  tier30bPrimusRowsDetected: number;
  guardEnviQwenRowsDetected: number;
}

export interface AibomTierDto {
  id: string;
  wave: number;
  license: string;
  nonChineseOnly: boolean;
  retrainStatus: string;
  primusRowsPendingScrub: number;
  scheduleNote: string | null;
  components: AibomComponentDto[];
}

export interface Mpl2CrateNoticeDto {
  crateName: string;
  version: string;
  license: string;
  modificationStatus: string;
  repository: string;
}

export interface KnowledgeFeedDto {
  name: string;
  license: string;
  attribution: string;
}

export interface OssSummaryDto {
  rustCratesCount: number;
  jsPackagesCount: number;
  strongCopyleftCount: number;
  mpl2UnmodifiedCount: number;
  unicode3CratesCount: number;
  ccBy4PackagesCount: number;
  auditedDate: string;
}

export interface AibomAndLicensesResponse {
  edition: string;
  schemaVersion: string;
  lastVerified: string;
  source: string;
  primusScrubEnforced: boolean;
  primusScrubBasis: string;
  primusAudit: PrimusVaultAuditDto;
  enterpriseGuardSchedule: string | null;
  configuredVaultPath: string;
  vaultExists: boolean;
  securityInvariants: AibomSecurityInvariantsDto;
  pinnedArtifacts: PinnedArtifactDto[];
  vnComplianceCorpus: string[];
  tiers: AibomTierDto[];
  mpl2TauriCrates: Mpl2CrateNoticeDto[];
  ossSummary: OssSummaryDto;
  knowledgeFeeds: KnowledgeFeedDto[];
  aiAdvisoryDisclaimerEn: string;
  aiAdvisoryDisclaimerVi: string;
}

export interface ExportScanMeta {
  targetPath?: string;
  filesScanned?: number;
  redactionsDetected?: number;
}

export interface ExportReportResponse {
  format: string;
  outputPath: string;
  bytesWritten: number;
  sha256: string;
}

export interface VnSecBenchAxisScore {
  passed: number;
  total: number;
}

export interface VnSecBenchEntry {
  file: string;
  model: string;
  passed: number;
  total: number;
  passRate: number;
  axes: Record<string, VnSecBenchAxisScore>;
}

export interface ExternalBenchmarkEntry {
  file: string;
  model: string;
  weightClass: string;
  composite: number;
  ctiMcq: number | null;
  cyberMetric: number | null;
  ctiRcm: number | null;
  ctiAteF1: number | null;
}

export interface GuardReportEntry {
  file: string;
  evalRows: number;
  recall: number;
  hardNegFpRate: number;
  cpuLatencyP50Ms: number;
}

export interface VramStressReportEntry {
  file: string;
  tier: string;
  cudaVerified: boolean;
  oomEvents: number;
  peakVramRatio: number;
  meetsGate: boolean;
  gpuDeviceName: string | null;
  totalVramGb: number | null;
  poolAllocatedMb: number | null;
}

export interface ArenaBenchmarksResponse {
  evalReportsDir: string;
  vnSecbench: VnSecBenchEntry[];
  externalBenchmarks: ExternalBenchmarkEntry[];
  guardReports: GuardReportEntry[];
  vramStressReports: VramStressReportEntry[];
}

export type HarnessMode = "local" | "ssh_ro" | "fleet" | "watch_server";

export type HarnessSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "INFO";

export type HarnessAlertTier = "L1_NOISE" | "L2_SUSPECT" | "L3_URGENT";

export type HarnessVerificationStatus = "VERIFIED" | "UNVERIFIED";

export interface HarnessProcessEntry {
  pid: number;
  ppid: number | null;
  user: string;
  name: string;
  exe_path: string | null;
  cmdline: string;
  exe_sha256: string | null;
  lineage: string[];
  suspicious_reasons: string[];
  cpu_pct?: number;
  mem_pct?: number;
  rss_kb?: number;
  codesign_status?: string | null;
}

export interface HarnessProcLineageResult {
  target: string;
  total_observed: number;
  suspicious_count: number;
  secrets_redacted: number;
  processes: HarnessProcessEntry[];
  notes: string[];
}

export interface HarnessSocketEntry {
  proto: string;
  local_addr: string;
  remote_addr: string;
  remote_port: number | null;
  state: string;
  pid: number | null;
  proc_name: string;
  suspicious_reasons: string[];
}

export interface HarnessNetInspectResult {
  target: string;
  total_observed: number;
  suspicious_count: number;
  sockets: HarnessSocketEntry[];
  notes: string[];
}

export interface HarnessDnsDomainAnalysis {
  domain: string;
  query_count: number;
  max_label: string;
  max_label_len: number;
  shannon_entropy: number;
  dga_suspect: boolean;
  mean_interval_secs: number | null;
  interval_stddev_secs: number | null;
  interval_cv: number | null;
  beaconing_suspect: boolean;
}

export interface HarnessDnsBeaconResult {
  window_secs: number;
  total_queries: number;
  unique_domains: number;
  dga_suspects: number;
  beaconing_suspects: number;
  elapsed_ms: number;
  analyses: HarnessDnsDomainAnalysis[];
}

export interface HarnessSlicedLogLine {
  line_number: number;
  content: string;
  prompt_injection_detected: boolean;
  redaction_count: number;
  matched_signals: string[];
}

export interface HarnessLogSliceResult {
  source: string;
  total_lines_read: number;
  returned_lines: number;
  secrets_redacted: number;
  prompt_injection_detected: boolean;
  quarantined_count: number;
  lines: HarnessSlicedLogLine[];
  notes: string[];
}

export interface HarnessFindingAnchor {
  pid: number | null;
  ip_or_socket: string | null;
  sha256: string | null;
  domain: string | null;
  log_quote: string | null;
}

export interface HarnessFinding {
  id: string;
  title: string;
  category: string;
  severity: HarnessSeverity;
  tier: HarnessAlertTier;
  verification_status: HarnessVerificationStatus;
  evidence_quote: string;
  suggested_containment_cmd: string;
  mitre_attack: string | null;
  prompt_injection_detected: boolean;
  anchor: HarnessFindingAnchor;
}

export interface HarnessBatchSummary {
  total_raw_events: number;
  threshold: number;
  aggregated: boolean;
  process_events: number;
  socket_events: number;
  dns_events: number;
  log_events: number;
  by_tier: Record<string, number>;
  summary_note: string;
}

export interface HarnessBaselineHit {
  id: string;
  title: string;
  source: string;
  category: string;
  tags: string[];
  snippet: string;
  bm25_score: number;
  vector_score: number;
  rrf_score: number;
}

export interface HarnessToolTraceStep {
  tool: string;
  args_summary: string;
  latency_ms: number;
  status: string;
  redacted_output: string;
}

export interface HarnessOsPackageUpdate {
  package: string;
  installed_version: string;
  candidate_version: string;
  repository: string;
  is_security_update: boolean;
  is_critical_exposed: boolean;
}

export interface HarnessOsPackagesResult {
  target: string;
  os_pretty_name: string;
  kernel_release: string;
  package_manager: string;
  reboot_required: boolean;
  total_upgradable: number;
  security_updates_count: number;
  critical_exposed_count: number;
  updates: HarnessOsPackageUpdate[];
  notes: string[];
}

export interface HarnessIpAccessEntry {
  ip: string;
  scope: string;
  active_sockets: number;
  local_ports: number[];
  processes: string[];
  accepted_logins: number;
  failed_auth_count: number;
  users_targeted: string[];
  last_seen: string | null;
  risk_signals: string[];
}

export interface HarnessIpAccessResult {
  target: string;
  total_unique_ips: number;
  public_ips_count: number;
  active_peer_ips_count: number;
  failed_auth_total: number;
  accepted_auth_total: number;
  prompt_injections_quarantined: number;
  secrets_redacted: number;
  entries: HarnessIpAccessEntry[];
  notes: string[];
}

export interface HarnessDiskUsageEntry {
  mount_point: string;
  filesystem: string;
  total_gb: number;
  used_gb: number;
  used_pct: number;
}

export interface HarnessNetIfaceCounter {
  interface: string;
  rx_bytes: number;
  tx_bytes: number;
}

export interface HarnessHostTelemetryResult {
  target: string;
  hostname: string;
  os_label: string;
  kernel_release: string;
  arch: string;
  cpu_cores: number;
  cpu_pct: number;
  load_1m: number;
  load_5m: number;
  load_15m: number;
  mem_total_gb: number;
  mem_used_gb: number;
  mem_used_pct: number;
  swap_total_gb: number;
  swap_used_gb: number;
  uptime_secs: number;
  net_rx_bytes_total: number;
  net_tx_bytes_total: number;
  net_interfaces: HarnessNetIfaceCounter[];
  disks: HarnessDiskUsageEntry[];
  collected_at: string;
  notes: string[];
}

export interface HarnessNetworkFlowEntry {
  flow_key: string;
  direction: string;
  proto: string;
  service_port: number | null;
  local_endpoint: string;
  remote_ip: string;
  remote_port: number | null;
  remote_scope: string;
  state: string;
  conn_count: number;
  pid: number | null;
  proc_name: string;
  suspicious_reasons: string[];
}

export interface HarnessNetworkFlowsResult {
  target: string;
  total_flows: number;
  outbound_public_count: number;
  inbound_public_count: number;
  listening_count: number;
  suspicious_count: number;
  flows: HarnessNetworkFlowEntry[];
}

export interface HarnessReport {
  mode: string;
  target: string;
  read_only: boolean;
  net_tx_bytes: number;
  ssh_tx_bytes: number;
  telemetry_egress_bytes: number;
  tool_steps_executed: number;
  max_tool_steps: number;
  timeout_secs: number;
  elapsed_ms: number;
  inspected_at: string;
  processes: HarnessProcLineageResult | null;
  sockets: HarnessNetInspectResult | null;
  dns_analysis: HarnessDnsBeaconResult | null;
  log_slice: HarnessLogSliceResult | null;
  os_packages?: HarnessOsPackagesResult | null;
  ip_access?: HarnessIpAccessResult | null;
  host_telemetry?: HarnessHostTelemetryResult | null;
  network_flows?: HarnessNetworkFlowsResult | null;
  baseline_hits: HarnessBaselineHit[];
  findings: HarnessFinding[];
  batch_summary: HarnessBatchSummary | null;
  prompt_injection_quarantined_count: number;
  secrets_redacted_count: number;
  verified_findings_count: number;
  unverified_findings_count: number;
  notes: string[];
  tool_trace?: HarnessToolTraceStep[];
}

export interface FleetHostEntry {
  id: string;
  label: string;
  ssh_target: string;
  group: string;
  strict_host_key: boolean;
  enabled: boolean;
  log_file?: string | null;
}

export type FleetHostStatus = "ONLINE" | "DEGRADED" | "OFFLINE";

export interface FleetNodeReport {
  host: FleetHostEntry;
  status: FleetHostStatus;
  error: string | null;
  elapsed_ms: number;
  report: HarnessReport | null;
}

export type FleetCorrelationKind =
  | "coordinated_multi_host_ip"
  | "shared_suspicious_binary_hash"
  | "shared_c2_or_dga_domain"
  | "lateral_ssh_pivot";

export interface FleetCorrelationDto {
  id: string;
  kind: FleetCorrelationKind | string;
  severity: AlertSeverity | string;
  indicator: string;
  affected_hosts: string[];
  summary: string;
  mitre_attack: string;
  suggested_containment_cmd: string;
}

export interface FleetReport {
  inspected_at: string;
  total_hosts: number;
  online_count: number;
  degraded_count: number;
  offline_count: number;
  total_findings: number;
  urgent_findings: number;
  total_security_updates: number;
  total_ssh_tx_bytes: number;
  telemetry_egress_bytes: number;
  elapsed_ms: number;
  nodes: FleetNodeReport[];
  correlations: FleetCorrelationDto[];
}

export interface HarnessTemplatesResponse {
  vps_ro_setup_script: string;
  watch_systemd_unit: string;
  watch_cli_command: string;
}

export interface LocalChatAttachedContextDto {
  sourceKind: string;
  title: string;
  referenceId?: string | null;
  fileOrAnchor?: string | null;
  snippet: string;
}

export interface LocalChatSendRequest {
  message: string;
  requestId?: string | null;
  endpoint?: string | null;
  useRag?: boolean;
  redactSecrets?: boolean;
  strictGuard?: boolean;
  maxTokens?: number;
  attachedContext?: LocalChatAttachedContextDto | null;
  clearAttachedContext?: boolean;
}

export interface LocalChatChunkEvent {
  requestId: string;
  delta: string;
  done: boolean;
  ttftMs: number | null;
  tokensPerSec: number | null;
  cancelled: boolean;
}

export interface LocalChatGuardDto {
  mode: string;
  flagged: boolean;
  blocked: boolean;
  wrappedUntrusted: boolean;
  category: string;
  score: number;
  latencyMs: number;
  note: string;
}

export interface LocalChatCitationDto {
  id: string;
  title: string;
  source: string;
  score: number;
  snippet: string;
  hop?: number;
  hopPath?: string | null;
  relation?: string | null;
  isKev?: boolean;
}

export interface LocalChatContextUsageDto {
  usedTokens: number;
  limitTokens: number;
  percentUsed: number;
  trimmedMessages: number;
}

export interface LocalChatTurnResponse {
  available: boolean;
  requestId: string;
  assistantReply: string;
  endpoint: string;
  model: string | null;
  ttftMs: number | null;
  prefillTokPerSec: number | null;
  decodeTokPerSec: number | null;
  tokensGenerated: number;
  latencyMs: number;
  redactionsApplied: number;
  cancelled: boolean;
  guard: LocalChatGuardDto;
  ragCitations: LocalChatCitationDto[];
  ragMode?: string | null;
  contextUsage: LocalChatContextUsageDto;
  turnCount: number;
  attachedContextTitle: string | null;
}

export interface LocalChatSessionStatusDto {
  turnCount: number;
  contextUsedTokens: number;
  contextLimitTokens: number;
  contextPercentUsed: number;
  attachedContextTitle: string | null;
  llmStatus: LocalLlmStatusResponse;
}

export interface LogAnalyzeRequestDto {
  sources: string[];
  requestId?: string | null;
  formatHint?: string | null;
  since?: string | null;
  until?: string | null;
  filter?: string | null;
  topN?: number;
  maxRawBytes?: number;
  maxDecompressedBytes?: number;
  allowHighCompressionRatio?: boolean;
  forceText?: boolean;
  truncateAtLimit?: boolean;
  sshTarget?: string | null;
  sshPort?: number | null;
  sshKey?: string | null;
  knownHosts?: string | null;
  strictHostKey?: boolean;
  remoteMaxBytes?: number;
}

export interface LogProgressEventDto {
  requestId: string;
  currentSource: string;
  fileIndex: number;
  fileCount: number;
  bytesReadDisk: number;
  totalBytesDisk: number | null;
  bytesReadUncompressed: number;
  linesProcessed: number;
  alertsFound: number;
  redactionsApplied: number;
  quarantinedCount: number;
  throughputMbPerSec: number;
  elapsedMs: number;
  percent: number | null;
}

export interface EvidenceAnchorDto {
  filePath: string;
  lineNumber: number;
  byteOffset: number;
  timestamp: string | null;
  excerpt: string;
  quarantined: boolean;
}

export type LogAlertCategory =
  | "ssh_brute_force"
  | "password_spray"
  | "privilege_escalation"
  | "web_sqli"
  | "web_path_traversal"
  | "web_xss"
  | "web_ssrf"
  | "web_cmd_injection"
  | "web_scanner_flood"
  | "error_spike_5xx"
  | "secret_leak"
  | "log_poisoning"
  | "dga_domain"
  | "dns_beaconing"
  | "machine_cadence_burst"
  | "iterative_payload_mutation"
  | "kill_chain_progression"
  | "canary_tripwire";

export interface LogAlertDto {
  id: string;
  ruleId: string;
  category: LogAlertCategory | string;
  severity: AlertSeverity;
  title: string;
  summary: string;
  count: number;
  sourceEntity: string | null;
  entityScope: string | null;
  cweId: string;
  mitreAttack: string | null;
  complianceTags: string[];
  firstSeen: string | null;
  lastSeen: string | null;
  anchors: EvidenceAnchorDto[];
  suggestedContainmentCmd: string | null;
}

export interface LogTemplateClusterDto {
  templateId: number;
  pattern: string;
  count: number;
  isErrorLike: boolean;
  sampleAnchor: EvidenceAnchorDto;
}

export interface TimeBucketMetricDto {
  bucketLabel: string;
  startEpochSecs: number | null;
  bucketWidthSecs: number | null;
  totalLines: number;
  errorLines: number;
  http4xx: number;
  http5xx: number;
  authFailures: number;
  securityHits: number;
  zScore: number;
  isSpike: boolean;
  heightStep: number;
}

export interface TopEntityStatDto {
  value: string;
  count: number;
  scope: string | null;
  extra: string | null;
}

export interface ForensicBriefDto {
  markdown: string;
  byteLen: number;
  estimatedTokens: number;
  maxBytesBudget: number;
  includedAlerts: number;
  totalAlerts: number;
  quarantinedExcerpts: number;
  onnxChecksRun: number;
  truncated: boolean;
}

export interface LogForensicsReportDto {
  sources: string[];
  primarySource: string;
  streamSha256: string;
  diskBytesRead: number;
  uncompressedBytesRead: number;
  compressedGzipSources: number;
  remoteSshTarget: string | null;
  sshTxBytes: number;
  sshRxBytes: number;
  netTxBytes: number;
  detectedFormat: string;
  totalLines: number;
  matchedLines: number;
  parsedLines: number;
  oversizedLinesTruncated: number;
  invalidUtf8Lines: number;
  nulEvasionLines: number;
  cardinalityOverflowDetected: boolean;
  truncatedByBudget: boolean;
  secretsRedactedCount: number;
  promptInjectionsDetected: number;
  firstTimestamp: string | null;
  lastTimestamp: string | null;
  elapsedMs: number;
  throughputMbPerSec: number;
  linesPerSec: number;
  alerts: LogAlertDto[];
  topSourceIps: TopEntityStatDto[];
  topPaths: TopEntityStatDto[];
  topUsers: TopEntityStatDto[];
  topDomains: TopEntityStatDto[];
  statusCodeCounts: Record<string, number>;
  templates: LogTemplateClusterDto[];
  timeSeries: TimeBucketMetricDto[];
  blindSpots: BlindSpotDto[];
  notes: string[];
  forensicBrief: ForensicBriefDto;
}

export interface LogSliceRequestDto {
  source: string;
  targetLine: number;
  byteOffsetHint?: number | null;
  radius?: number;
  redact?: boolean;
  sshTarget?: string | null;
  sshPort?: number | null;
  sshKey?: string | null;
  knownHosts?: string | null;
  strictHostKey?: boolean;
}

export interface LogSliceLineDto {
  lineNumber: number;
  byteOffset: number;
  content: string;
  isTarget: boolean;
  truncatedLine: boolean;
  redactionsApplied: number;
  promptInjectionDetected: boolean;
  matchedSignals: string[];
}

export interface LogSliceWindowDto {
  source: string;
  compressedGzip: boolean;
  remoteSshTarget: string | null;
  targetLine: number;
  targetByteOffset: number | null;
  radius: number;
  usedFastSeek: boolean;
  totalRedactions: number;
  promptInjectionsFlagged: number;
  lines: LogSliceLineDto[];
}
