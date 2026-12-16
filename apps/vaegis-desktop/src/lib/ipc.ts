import { invoke } from "@tauri-apps/api/core";
import type {
  AibomAndLicensesResponse,
  ArenaBenchmarksResponse,
  AuditLogEntryDto,
  AuditLogStatusResponse,
  BaselineEntryDto,
  CanaryKind,
  CanaryRegistryDto,
  EmitCanaryPackResponse,
  ExportReportFormat,
  ExportReportResponse,
  ExportScanMeta,
  ExposureGraphReportDto,
  FileContextWindowDto,
  FleetHostEntry,
  FleetReport,
  GuardCheckResponse,
  HarnessExportFormat,
  HarnessReport,
  HarnessTemplatesResponse,
  IdeMcpAuditResponse,
  ImportModelResponse,
  LocalBenchmarkResponse,
  LocalChatSendRequest,
  LocalChatSessionStatusDto,
  LocalChatTurnResponse,
  LocalLlmExplainResponse,
  LocalLlmStatusResponse,
  LogAnalyzeRequestDto,
  LogExportFormat,
  LogForensicsReportDto,
  LogSliceRequestDto,
  LogSliceWindowDto,
  McpInstallPreviewDto,
  McpInstallResultDto,
  McpProxyShieldInfoDto,
  PerfProfile,
  RagSearchResponse,
  RagStatusResponse,
  SavedHostProfile,
  ScanDirectoryResponse,
  SshConnectivityResult,
  SystemTelemetryResponse,
  TrayWatchStatusDto,
  VaultVerificationResponse,
  VerifiedAlertDto,
} from "./types";

const BRIDGE_UNAVAILABLE_ERROR =
  "VAegis Desktop IPC bridge unavailable. Launch via the native Tauri app to access local Rust security engines.";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function invokeTauri<T>(command: string, args: object): Promise<T> {
  if (!isTauriRuntime()) {
    throw new Error(BRIDGE_UNAVAILABLE_ERROR);
  }
  const cleanArgs: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(args)) {
    if (value !== undefined) {
      cleanArgs[key] = value;
    }
  }
  return invoke<T>(command, cleanArgs);
}

export async function getSystemTelemetry(
  vaultRoot?: string
): Promise<SystemTelemetryResponse> {
  return invokeTauri<SystemTelemetryResponse>("get_system_telemetry", {
    vaultRoot,
  });
}

export async function setVaultRootOverride(
  vaultRoot: string | null
): Promise<SystemTelemetryResponse> {
  return invokeTauri<SystemTelemetryResponse>("set_vault_root_override", {
    vaultRoot,
  });
}

export interface ScanDirectoryOptions {
  skipTests?: boolean;
  excludeGlobs?: string[];
  respectGitignore?: boolean;
  includeDeps?: boolean;
  includeIac?: boolean;
  includeMcp?: boolean;
}

export async function scanDirectory(
  targetPath: string,
  options?: ScanDirectoryOptions
): Promise<ScanDirectoryResponse> {
  return invokeTauri<ScanDirectoryResponse>("scan_directory", {
    targetPath,
    skipTests: options?.skipTests,
    excludeGlobs: options?.excludeGlobs,
    respectGitignore: options?.respectGitignore,
    includeDeps: options?.includeDeps,
    includeIac: options?.includeIac,
    includeMcp: options?.includeMcp,
  });
}

export async function runDemoScan(): Promise<ScanDirectoryResponse> {
  return invokeTauri<ScanDirectoryResponse>("run_demo_scan", {});
}

export async function pickScanDirectory(
  purpose?: "scan" | "models"
): Promise<string | null> {
  return invokeTauri<string | null>("pick_scan_directory", { purpose });
}

export async function runGuardCheck(
  text: string,
  threshold?: number
): Promise<GuardCheckResponse> {
  return invokeTauri<GuardCheckResponse>("run_guard_check", {
    text,
    threshold,
  });
}

export async function searchOfflineRag(
  query: string,
  topK?: number
): Promise<RagSearchResponse> {
  return invokeTauri<RagSearchResponse>("search_offline_rag", { query, topK });
}

export async function getRagStatus(): Promise<RagStatusResponse> {
  return invokeTauri<RagStatusResponse>("get_rag_status", {});
}

export interface ExportScanReportArgs {
  alerts: VerifiedAlertDto[];
  format: ExportReportFormat;
  fileName: string;
  scanMeta?: ExportScanMeta;
  omitSuppressed?: boolean;
}

export async function exportScanReport(
  args: ExportScanReportArgs
): Promise<ExportReportResponse> {
  return invokeTauri<ExportReportResponse>("export_scan_report", args);
}

export interface ExportHarnessReportArgs {
  report: HarnessReport;
  format: HarnessExportFormat;
  fileName: string;
}

export async function exportHarnessReport(
  args: ExportHarnessReportArgs
): Promise<ExportReportResponse> {
  return invokeTauri<ExportReportResponse>("export_harness_report", args);
}

export async function loadArenaBenchmarks(
  vaultRoot?: string
): Promise<ArenaBenchmarksResponse> {
  return invokeTauri<ArenaBenchmarksResponse>("load_arena_benchmarks", {
    vaultRoot,
  });
}

export async function getAibomAndLicenses(): Promise<AibomAndLicensesResponse> {
  return invokeTauri<AibomAndLicensesResponse>("get_aibom_and_licenses", {});
}

export async function verifyVaultArtifacts(
  vaultRoot?: string
): Promise<VaultVerificationResponse> {
  return invokeTauri<VaultVerificationResponse>("verify_vault_artifacts", {
    vaultRoot,
  });
}

export async function verifyLocalAuditLog(): Promise<AuditLogStatusResponse> {
  return invokeTauri<AuditLogStatusResponse>("verify_local_audit_log", {});
}

export interface RunHostHarnessArgs {
  mode: "local" | "ssh_ro";
  sshTarget?: string | null;
  logFile?: string | null;
  dnsLogFile?: string | null;
  pid?: number | null;
  filter?: string | null;
  strictHostKey?: boolean;
  knownHostsPath?: string | null;
}

export async function runHostHarness(
  args: RunHostHarnessArgs
): Promise<HarnessReport> {
  return invokeTauri<HarnessReport>("run_host_harness", {
    mode: args.mode,
    sshTarget: args.sshTarget ?? undefined,
    logFile: args.logFile ?? undefined,
    dnsLogFile: args.dnsLogFile ?? undefined,
    pid: args.pid ?? undefined,
    filter: args.filter ?? undefined,
    strictHostKey: args.strictHostKey,
    knownHostsPath: args.knownHostsPath ?? undefined,
  });
}

export interface TestSshConnectionArgs {
  sshTarget: string;
  strictHostKey?: boolean;
  knownHostsPath?: string | null;
}

export async function testSshConnection(
  args: TestSshConnectionArgs
): Promise<SshConnectivityResult> {
  return invokeTauri<SshConnectivityResult>("test_ssh_connection", {
    sshTarget: args.sshTarget,
    strictHostKey: args.strictHostKey,
    knownHostsPath: args.knownHostsPath ?? undefined,
  });
}

export async function pickLogFile(): Promise<string | null> {
  return invokeTauri<string | null>("pick_log_file", {});
}

export interface GetHarnessTemplatesArgs {
  sshTarget?: string | null;
  intervalSecs?: number;
  webhookUrl?: string | null;
}

export async function getHarnessTemplates(
  args: GetHarnessTemplatesArgs
): Promise<HarnessTemplatesResponse> {
  return invokeTauri<HarnessTemplatesResponse>("get_harness_templates", {
    sshTarget: args.sshTarget ?? undefined,
    intervalSecs: args.intervalSecs,
    webhookUrl: args.webhookUrl ?? undefined,
  });
}

export async function getSavedHosts(): Promise<SavedHostProfile[]> {
  return invokeTauri<SavedHostProfile[]>("get_saved_hosts", {});
}

export async function saveHostProfile(
  profile: SavedHostProfile
): Promise<SavedHostProfile[]> {
  return invokeTauri<SavedHostProfile[]>("save_host_profile", { profile });
}

export async function deleteHostProfile(
  id: string
): Promise<SavedHostProfile[]> {
  return invokeTauri<SavedHostProfile[]>("delete_host_profile", { id });
}

export async function getFleetHosts(): Promise<FleetHostEntry[]> {
  return invokeTauri<FleetHostEntry[]>("get_fleet_hosts", {});
}

export async function saveFleetHost(
  host: FleetHostEntry
): Promise<FleetHostEntry[]> {
  return invokeTauri<FleetHostEntry[]>("save_fleet_host", { host });
}

export async function deleteFleetHost(
  selector: string
): Promise<FleetHostEntry[]> {
  return invokeTauri<FleetHostEntry[]>("delete_fleet_host", { selector });
}

export async function importSshConfigHosts(): Promise<FleetHostEntry[]> {
  return invokeTauri<FleetHostEntry[]>("import_ssh_config_hosts", {});
}

export async function runFleetHarnessCmd(args?: {
  group?: string | null;
  concurrency?: number;
  timeoutSecs?: number;
}): Promise<FleetReport> {
  return invokeTauri<FleetReport>("run_fleet_harness_cmd", {
    group: args?.group ?? undefined,
    concurrency: args?.concurrency,
    timeoutSecs: args?.timeoutSecs,
  });
}

export async function getSuppressions(): Promise<string[]> {
  return invokeTauri<string[]>("get_suppressions", {});
}

export async function toggleSuppression(
  fingerprint: string
): Promise<string[]> {
  return invokeTauri<string[]>("toggle_suppression", { fingerprint });
}

export async function readAuditTrail(
  limit?: number,
  actorFilter?: string | null
): Promise<AuditLogEntryDto[]> {
  return invokeTauri<AuditLogEntryDto[]>("read_audit_trail", {
    limit,
    actorFilter: actorFilter ?? undefined,
  });
}

export async function readFileContext(
  path: string,
  lineStart: number,
  lineEnd: number,
  radius = 25
): Promise<FileContextWindowDto> {
  return invokeTauri<FileContextWindowDto>("read_file_context_cmd", {
    path,
    lineStart,
    lineEnd,
    radius,
  });
}

export async function listBaselineEntries(): Promise<BaselineEntryDto[]> {
  return invokeTauri<BaselineEntryDto[]>("list_baseline_entries", {});
}

export interface MuteFindingWithTtlArgs {
  ruleId: string;
  filePath: string;
  snippet: string;
  reason: string;
  ttlDays: number | null;
}

export async function muteFindingWithTtl(
  args: MuteFindingWithTtlArgs
): Promise<BaselineEntryDto[]> {
  return invokeTauri<BaselineEntryDto[]>("mute_finding_with_ttl", {
    ruleId: args.ruleId,
    filePath: args.filePath,
    snippet: args.snippet,
    reason: args.reason,
    ttlDays: args.ttlDays ?? undefined,
  });
}

export async function unmuteBaselineEntry(
  fingerprint: string
): Promise<BaselineEntryDto[]> {
  return invokeTauri<BaselineEntryDto[]>("unmute_baseline_entry", {
    fingerprint,
  });
}

export async function discoverAndAuditIdeMcp(
  workspacePath?: string | null
): Promise<IdeMcpAuditResponse> {
  return invokeTauri<IdeMcpAuditResponse>("discover_and_audit_ide_mcp", {
    workspacePath: workspacePath ?? undefined,
  });
}

export async function previewInstallVaegisMcp(
  ide: string,
  configPath: string,
  command?: string | null
): Promise<McpInstallPreviewDto> {
  return invokeTauri<McpInstallPreviewDto>("preview_install_vaegis_mcp_cmd", {
    ide,
    configPath,
    command: command ?? undefined,
  });
}

export async function applyInstallVaegisMcp(
  ide: string,
  configPath: string,
  command?: string | null
): Promise<McpInstallResultDto> {
  return invokeTauri<McpInstallResultDto>("apply_install_vaegis_mcp_cmd", {
    ide,
    configPath,
    command: command ?? undefined,
  });
}

export async function pickModelFile(): Promise<string | null> {
  return invokeTauri<string | null>("pick_model_file", {});
}

export async function importLocalModel(
  sourcePath: string
): Promise<ImportModelResponse> {
  return invokeTauri<ImportModelResponse>("import_local_model_cmd", {
    sourcePath,
  });
}

export interface ExplainFindingLocalLlmArgs {
  title: string;
  cwe: string;
  snippet: string;
  endpoint?: string | null;
  requestId?: string | null;
}

export async function explainFindingLocalLlm(
  args: ExplainFindingLocalLlmArgs
): Promise<LocalLlmExplainResponse> {
  return invokeTauri<LocalLlmExplainResponse>("explain_finding_local_llm", {
    title: args.title,
    cwe: args.cwe,
    snippet: args.snippet,
    endpoint: args.endpoint ?? undefined,
    requestId: args.requestId ?? undefined,
  });
}

export async function getLocalLlmStatus(
  endpoint?: string | null
): Promise<LocalLlmStatusResponse> {
  return invokeTauri<LocalLlmStatusResponse>("get_local_llm_status", {
    endpoint: endpoint ?? undefined,
  });
}

export interface StartLocalLlmArgs {
  modelPath?: string | null;
  perfProfile?: PerfProfile | string | null;
  port?: number | null;
}

export async function startLocalLlm(
  args?: StartLocalLlmArgs
): Promise<LocalLlmStatusResponse> {
  return invokeTauri<LocalLlmStatusResponse>("start_local_llm", {
    modelPath: args?.modelPath ?? undefined,
    perfProfile: args?.perfProfile ?? undefined,
    port: args?.port ?? undefined,
  });
}

export async function stopLocalLlm(): Promise<LocalLlmStatusResponse> {
  return invokeTauri<LocalLlmStatusResponse>("stop_local_llm", {});
}

export async function setPerfProfile(
  profile: PerfProfile
): Promise<PerfProfile> {
  return invokeTauri<PerfProfile>("set_perf_profile", { profile });
}

export async function runLocalBenchmark(
  endpoint?: string | null
): Promise<LocalBenchmarkResponse> {
  return invokeTauri<LocalBenchmarkResponse>("run_local_benchmark", {
    endpoint: endpoint ?? undefined,
  });
}

export async function getTrayWatchStatus(): Promise<TrayWatchStatusDto> {
  return invokeTauri<TrayWatchStatusDto>("get_tray_watch_status", {});
}

export interface SetBackgroundWatchArgs {
  enabled: boolean;
  intervalSecs?: number;
  targetHostId?: string | null;
  minimizeToTray?: boolean;
}

export async function setBackgroundWatch(
  args: SetBackgroundWatchArgs
): Promise<TrayWatchStatusDto> {
  return invokeTauri<TrayWatchStatusDto>("set_background_watch", {
    enabled: args.enabled,
    intervalSecs: args.intervalSecs,
    targetHostId: args.targetHostId ?? undefined,
    minimizeToTray: args.minimizeToTray,
  });
}

export async function sendLocalChatMessage(
  request: LocalChatSendRequest
): Promise<LocalChatTurnResponse> {
  return invokeTauri<LocalChatTurnResponse>("send_local_chat_message", {
    request,
  });
}

export async function cancelLocalChat(): Promise<boolean> {
  return invokeTauri<boolean>("cancel_local_chat", {});
}

export async function resetLocalChatSession(): Promise<LocalChatSessionStatusDto> {
  return invokeTauri<LocalChatSessionStatusDto>(
    "reset_local_chat_session",
    {}
  );
}

export async function getLocalChatSessionStatus(): Promise<LocalChatSessionStatusDto> {
  return invokeTauri<LocalChatSessionStatusDto>(
    "get_local_chat_session_status",
    {}
  );
}

export async function pickLogFiles(): Promise<string[]> {
  return invokeTauri<string[]>("pick_log_files", {});
}

export async function analyzeLogFiles(
  request: LogAnalyzeRequestDto
): Promise<LogForensicsReportDto> {
  return invokeTauri<LogForensicsReportDto>("analyze_log_files", {
    request,
  });
}

export async function cancelLogAnalysis(
  requestId?: string | null
): Promise<boolean> {
  return invokeTauri<boolean>("cancel_log_analysis", {
    requestId: requestId ?? undefined,
  });
}

export async function sliceLogWindow(
  request: LogSliceRequestDto
): Promise<LogSliceWindowDto> {
  return invokeTauri<LogSliceWindowDto>("slice_log_window", {
    request,
  });
}

export interface ExportLogReportArgs {
  report: LogForensicsReportDto;
  format: LogExportFormat;
  fileName: string;
}

export async function exportLogReport(
  args: ExportLogReportArgs
): Promise<ExportReportResponse> {
  return invokeTauri<ExportReportResponse>("export_log_report", args);
}

export interface GetMcpProxyShieldInfoArgs {
  serverId?: string | null;
  command?: string | null;
  args?: string[] | null;
}

export async function getMcpProxyShieldInfo(
  params?: GetMcpProxyShieldInfoArgs
): Promise<McpProxyShieldInfoDto> {
  return invokeTauri<McpProxyShieldInfoDto>("get_mcp_proxy_shield_info", {
    serverId: params?.serverId ?? undefined,
    command: params?.command ?? undefined,
    args: params?.args ?? undefined,
  });
}

export async function listCanaryEntries(): Promise<CanaryRegistryDto> {
  return invokeTauri<CanaryRegistryDto>("list_canary_entries", {});
}

export interface EmitCanaryPackArgs {
  kind: CanaryKind | string;
  label: string;
  register: boolean;
  maxConns?: number;
}

export async function emitCanaryPack(
  args: EmitCanaryPackArgs
): Promise<EmitCanaryPackResponse> {
  return invokeTauri<EmitCanaryPackResponse>("emit_canary_pack", {
    kind: args.kind,
    label: args.label,
    register: args.register,
    maxConns: args.maxConns,
  });
}

export async function deleteCanaryEntry(id: string): Promise<CanaryRegistryDto> {
  return invokeTauri<CanaryRegistryDto>("delete_canary_entry", { id });
}

export async function buildWorkspaceExposureGraph(
  targetPath: string,
  topK?: number
): Promise<ExposureGraphReportDto> {
  return invokeTauri<ExposureGraphReportDto>("build_workspace_exposure_graph", {
    targetPath,
    topK,
  });
}
