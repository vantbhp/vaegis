import { invoke } from "@tauri-apps/api/core";
import type {
  AibomAndLicensesResponse,
  ArenaBenchmarksResponse,
  AuditLogStatusResponse,
  ExportReportFormat,
  ExportReportResponse,
  ExportScanMeta,
  GuardCheckResponse,
  HarnessExportFormat,
  HarnessReport,
  HarnessTemplatesResponse,
  RagSearchResponse,
  RagStatusResponse,
  SavedHostProfile,
  ScanDirectoryResponse,
  SshConnectivityResult,
  SystemTelemetryResponse,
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

export async function getSuppressions(): Promise<string[]> {
  return invokeTauri<string[]>("get_suppressions", {});
}

export async function toggleSuppression(
  fingerprint: string
): Promise<string[]> {
  return invokeTauri<string[]>("toggle_suppression", { fingerprint });
}
