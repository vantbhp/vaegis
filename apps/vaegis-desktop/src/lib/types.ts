/**
 * VAegis Desktop Shared TypeScript DTOs (Community Edition — 6-Tab Appliance)
 * Aligned with src-tauri/src/commands.rs
 */

export type NavTab =
  | "appliance"
  | "scanner"
  | "guard"
  | "harness"
  | "knowledge"
  | "system";

export type ViewStatus = "loading" | "empty" | "error" | "populated";

export type AlertSeverity = "Critical" | "High" | "Medium" | "Low" | "Info";

export type VaultModelCategory = "gguf" | "onnx" | "safetensors";

export type ExportReportFormat = "sarif" | "html";

export type HarnessExportFormat = "json" | "html";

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

export type HarnessMode = "local" | "ssh_ro" | "watch_server";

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
  baseline_hits: HarnessBaselineHit[];
  findings: HarnessFinding[];
  batch_summary: HarnessBatchSummary | null;
  prompt_injection_quarantined_count: number;
  secrets_redacted_count: number;
  verified_findings_count: number;
  unverified_findings_count: number;
  notes: string[];
}

export interface HarnessTemplatesResponse {
  vps_ro_setup_script: string;
  watch_systemd_unit: string;
  watch_cli_command: string;
}
