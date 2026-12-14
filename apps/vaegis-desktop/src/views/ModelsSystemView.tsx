import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Award,
  Check,
  Copy,
  Cpu,
  FileCheck2,
  FolderOpen,
  Gauge,
  Globe,
  HardDrive,
  History,
  Link2,
  Lock,
  Play,
  RefreshCw,
  RotateCcw,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Square,
  Terminal,
  Upload,
  Zap,
} from "lucide-react";
import { StateShell } from "../components/StateShell";
import { SUPPORTED_LOCALES, useI18n, type Locale } from "../i18n";
import {
  getAibomAndLicenses,
  getLocalLlmStatus,
  getSystemTelemetry,
  importLocalModel,
  loadArenaBenchmarks,
  pickModelFile,
  pickScanDirectory,
  readAuditTrail,
  runLocalBenchmark,
  setPerfProfile,
  setVaultRootOverride,
  startLocalLlm,
  stopLocalLlm,
  verifyLocalAuditLog,
  verifyVaultArtifacts,
} from "../lib/ipc";
import type {
  AibomAndLicensesResponse,
  ArenaBenchmarksResponse,
  AuditLogEntryDto,
  AuditLogStatusResponse,
  ImportModelResponse,
  LocalBenchmarkResponse,
  LocalLlmStatusResponse,
  PerfProfile,
  SystemTelemetryResponse,
  VaultVerificationResponse,
  ViewStatus,
} from "../lib/types";

const AUDIT_ACTOR_FILTERS = [
  "all",
  "cli",
  "tui",
  "desktop",
  "mcp",
  "proxy",
  "watch",
] as const;
type AuditActorFilter = (typeof AUDIT_ACTOR_FILTERS)[number];

export interface ModelsSystemViewProps {
  telemetry: SystemTelemetryResponse | null;
  verifyVaultTrigger?: number;
  onTelemetryUpdated: (next: SystemTelemetryResponse) => void;
}

function formatPct(val: number | null): string {
  if (val === null || !Number.isFinite(val)) return "—";
  const pct = val <= 1 ? val * 100 : val;
  return `${pct.toFixed(1)}%`;
}

function shortHash(hash: string): string {
  if (hash.length <= 20) return hash;
  return `${hash.slice(0, 12)}…${hash.slice(-8)}`;
}

function getFitBadgeClass(fitPill?: string): string {
  if (fitPill === "fits_4b") return "badge badge-safe";
  if (fitPill === "tight") return "badge badge-warn";
  return "badge badge-critical";
}

function quantizePctClass(pct: number): string {
  const clamped = Math.max(0, Math.min(100, pct));
  if (clamped > 0 && clamped < 3.5) return "w-pct-2";
  const rounded = Math.round(clamped / 5) * 5;
  return `w-pct-${rounded}`;
}

function basenameOfPath(rawPath: string): string {
  const parts = rawPath.split(/[/\\]/);
  return parts[parts.length - 1] || rawPath;
}

function formatEndpointHostPort(endpoint: string): string {
  return endpoint
    .replace(/^https?:\/\//i, "")
    .replace(/\/.*$/, "");
}

function formatEngineKindLabel(
  status: LocalLlmStatusResponse | null,
  offlineLabel: string,
  loadingLabel: string
): string {
  if (!status || (!status.running && !status.ready)) return offlineLabel;
  if (!status.ready) return `${status.engineKind} · ${loadingLabel}`;
  if (status.engineKind === "basalt") return "Basalt";
  return "llama-server";
}

export function ModelsSystemView({
  telemetry,
  verifyVaultTrigger = 0,
  onTelemetryUpdated,
}: ModelsSystemViewProps) {
  const { locale, setLocale, t, formatBytes } = useI18n();
  const [status, setStatus] = useState<ViewStatus>("loading");
  const [error, setError] = useState<string | null>(null);
  const [aibom, setAibom] = useState<AibomAndLicensesResponse | null>(null);
  const [benchmarks, setBenchmarks] = useState<ArenaBenchmarksResponse | null>(
    null
  );
  const [folderHint, setFolderHint] = useState<string | null>(null);
  const [pickingFolder, setPickingFolder] = useState<boolean>(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Vault SHA-256 verification state
  const [verifyingVault, setVerifyingVault] = useState<boolean>(false);
  const [vaultVerification, setVaultVerification] =
    useState<VaultVerificationResponse | null>(null);
  const [vaultVerifyError, setVaultVerifyError] = useState<string | null>(null);

  // Local hash-chained audit trail state
  const [verifyingAudit, setVerifyingAudit] = useState<boolean>(false);
  const [auditStatus, setAuditStatus] = useState<AuditLogStatusResponse | null>(
    null
  );
  const [auditError, setAuditError] = useState<string | null>(null);
  const [auditEntries, setAuditEntries] = useState<AuditLogEntryDto[]>([]);
  const [auditActorFilter, setAuditActorFilter] =
    useState<AuditActorFilter>("all");

  // Local model importer state
  const [importPath, setImportPath] = useState<string>("");
  const [importingModel, setImportingModel] = useState<boolean>(false);
  const [importResult, setImportResult] = useState<ImportModelResponse | null>(
    null
  );
  const [importError, setImportError] = useState<string | null>(null);

  // Local AI Speed & Opt-in 4B Engine Control + Local Benchmark state
  const [llmStatus, setLlmStatus] = useState<LocalLlmStatusResponse | null>(
    null
  );
  const [selectedGgufPath, setSelectedGgufPath] = useState<string>("");
  const [savingProfile, setSavingProfile] = useState<boolean>(false);
  const [profileNotice, setProfileNotice] = useState<string | null>(null);
  const [togglingEngine, setTogglingEngine] = useState<boolean>(false);
  const [engineError, setEngineError] = useState<string | null>(null);
  const [benchmarking, setBenchmarking] = useState<boolean>(false);
  const [liveBenchmark, setLiveBenchmark] =
    useState<LocalBenchmarkResponse | null>(null);
  const [benchmarkError, setBenchmarkError] = useState<string | null>(null);

  const lastVerifyTriggerRef = useRef<number>(verifyVaultTrigger);

  const refreshLlmStatus = useCallback(async () => {
    try {
      const st = await getLocalLlmStatus();
      setLlmStatus(st);
      setSelectedGgufPath((prev) => {
        if (prev && st.discoveredGgufs.includes(prev)) return prev;
        if (st.activeModel) return st.activeModel;
        return st.discoveredGgufs[0] ?? "";
      });
    } catch {
      // Non-fatal in non-Tauri preview
    }
  }, []);

  const loadAuditEntries = useCallback(async (actor: AuditActorFilter) => {
    try {
      const list = await readAuditTrail(60, actor === "all" ? null : actor);
      setAuditEntries(list);
    } catch {
      // Non-fatal in non-Tauri preview
    }
  }, []);

  const checkAuditLog = useCallback(async () => {
    setVerifyingAudit(true);
    setAuditError(null);
    try {
      const res = await verifyLocalAuditLog();
      setAuditStatus(res);
      await loadAuditEntries(auditActorFilter);
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifyingAudit(false);
    }
  }, [auditActorFilter, loadAuditEntries]);

  const loadData = useCallback(async () => {
    setStatus("loading");
    setError(null);
    try {
      const [aibomRes, benchRes] = await Promise.all([
        getAibomAndLicenses(),
        loadArenaBenchmarks(),
      ]);
      setAibom(aibomRes);
      setBenchmarks(benchRes);
      setStatus("populated");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setStatus("error");
    }
  }, []);

  useEffect(() => {
    void loadData();
    void checkAuditLog();
    void refreshLlmStatus();
  }, [checkAuditLog, loadData, refreshLlmStatus]);

  const handleVerifyVault = useCallback(async () => {
    setVerifyingVault(true);
    setVaultVerifyError(null);
    try {
      const res = await verifyVaultArtifacts();
      setVaultVerification(res);
    } catch (err) {
      setVaultVerifyError(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifyingVault(false);
    }
  }, []);

  useEffect(() => {
    if (verifyVaultTrigger !== lastVerifyTriggerRef.current) {
      lastVerifyTriggerRef.current = verifyVaultTrigger;
      void handleVerifyVault();
    }
  }, [handleVerifyVault, verifyVaultTrigger]);

  const handleCopy = useCallback(async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(key);
      window.setTimeout(() => {
        setCopiedId((cur) => (cur === key ? null : cur));
      }, 1800);
    } catch {
      // Ignore clipboard error
    }
  }, []);

  const handlePickExistingModelFolder = useCallback(async () => {
    setPickingFolder(true);
    setFolderHint(null);
    try {
      const chosen = await pickScanDirectory("models");
      if (chosen && chosen.trim().length > 0) {
        const updated = await setVaultRootOverride(chosen);
        onTelemetryUpdated(updated);
        setVaultVerification(null);
        await loadData();
        await refreshLlmStatus();
      }
    } catch (err) {
      setFolderHint(err instanceof Error ? err.message : String(err));
    } finally {
      setPickingFolder(false);
    }
  }, [loadData, onTelemetryUpdated, refreshLlmStatus]);

  const handleResetFolder = useCallback(async () => {
    setPickingFolder(true);
    setFolderHint(null);
    try {
      const updated = await setVaultRootOverride(null);
      onTelemetryUpdated(updated);
      setVaultVerification(null);
      await loadData();
      await refreshLlmStatus();
    } catch (err) {
      setFolderHint(err instanceof Error ? err.message : String(err));
    } finally {
      setPickingFolder(false);
    }
  }, [loadData, onTelemetryUpdated, refreshLlmStatus]);

  const handleSelectPerfProfile = useCallback(
    async (profile: PerfProfile) => {
      setSavingProfile(true);
      setEngineError(null);
      setProfileNotice(null);
      try {
        const saved = await setPerfProfile(profile);
        setLlmStatus((prev) =>
          prev ? { ...prev, perfProfile: saved } : prev
        );
        setProfileNotice(t("system.profileSaved", { profile: saved }));
        await refreshLlmStatus();
      } catch (err) {
        setEngineError(err instanceof Error ? err.message : String(err));
      } finally {
        setSavingProfile(false);
      }
    },
    [refreshLlmStatus, t]
  );

  const handleToggle4bEngine = useCallback(async () => {
    setTogglingEngine(true);
    setEngineError(null);
    setProfileNotice(null);
    try {
      if (llmStatus?.managedByApp && llmStatus.running) {
        const stopped = await stopLocalLlm();
        setLlmStatus(stopped);
      } else {
        const started = await startLocalLlm({
          modelPath: selectedGgufPath || null,
          perfProfile: (llmStatus?.perfProfile as PerfProfile | undefined) ?? "balanced",
          port: 8080,
        });
        setLlmStatus(started);
      }
      await checkAuditLog();
    } catch (err) {
      setEngineError(err instanceof Error ? err.message : String(err));
      await refreshLlmStatus();
    } finally {
      setTogglingEngine(false);
    }
  }, [checkAuditLog, llmStatus, refreshLlmStatus, selectedGgufPath]);

  const handleRunLocalBenchmark = useCallback(async () => {
    setBenchmarking(true);
    setBenchmarkError(null);
    try {
      const res = await runLocalBenchmark(llmStatus?.endpoint ?? null);
      setLiveBenchmark(res);
    } catch (err) {
      setBenchmarkError(err instanceof Error ? err.message : String(err));
    } finally {
      setBenchmarking(false);
    }
  }, [llmStatus?.endpoint]);

  const runImportOnPath = useCallback(
    async (sourcePath: string) => {
      const trimmed = sourcePath.trim();
      if (!trimmed) return;
      setImportingModel(true);
      setImportError(null);
      setImportResult(null);
      try {
        const res = await importLocalModel(trimmed);
        setImportResult(res);
        setImportPath("");
        const refreshed = await getSystemTelemetry();
        onTelemetryUpdated(refreshed);
        await checkAuditLog();
        await refreshLlmStatus();
      } catch (err) {
        setImportError(err instanceof Error ? err.message : String(err));
      } finally {
        setImportingModel(false);
      }
    },
    [checkAuditLog, onTelemetryUpdated, refreshLlmStatus]
  );

  const handlePickAndImportModel = useCallback(async () => {
    setImportError(null);
    try {
      const chosen = await pickModelFile();
      if (chosen && chosen.trim().length > 0) {
        await runImportOnPath(chosen);
      }
    } catch (err) {
      setImportError(err instanceof Error ? err.message : String(err));
    }
  }, [runImportOnPath]);

  const handleSelectAuditActor = useCallback(
    (actor: AuditActorFilter) => {
      setAuditActorFilter(actor);
      void loadAuditEntries(actor);
    },
    [loadAuditEntries]
  );

  const hasBenchmarks =
    benchmarks !== null &&
    (benchmarks.vnSecbench.length > 0 ||
      benchmarks.externalBenchmarks.length > 0 ||
      benchmarks.guardReports.length > 0);

  const activeVaultPath =
    telemetry?.vaultRoot ?? aibom?.configuredVaultPath ?? "~/VAegis/vault";

  const cliSetupCommands = useMemo(
    () => [
      { id: "pull-all", cmd: "vaegis pull all" },
      { id: "pull-guard", cmd: "vaegis pull guard" },
      { id: "pull-4b", cmd: "vaegis pull 4b" },
      {
        id: "llama-server",
        cmd: `llama-server -m "${activeVaultPath}/VAegis-4B-Looped-Q4_K_M.gguf" --host 127.0.0.1 --port 8080`,
      },
    ],
    [activeVaultPath]
  );

  const verificationByRelPath = useMemo(() => {
    const map = new Map<string, VaultVerificationResponse["artifacts"][number]>();
    if (!vaultVerification) return map;
    for (const art of vaultVerification.artifacts) {
      map.set(art.relPath, art);
    }
    return map;
  }, [vaultVerification]);

  return (
    <div className="page-grid">
      {/* 0. Local AI Speed & Opt-in 4B Engine Control Card */}
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title panel-heading-inline">
            <Zap size={15} className="icon-accent" />
            <span>{t("system.speedEngineTitle")}</span>
          </h2>
          <div className="pill-row">
            <span
              className={`badge ${
                llmStatus?.ready
                  ? "badge-safe"
                  : llmStatus?.running
                    ? "badge-warn"
                    : "badge-neutral"
              }`}
            >
              {formatEngineKindLabel(
                llmStatus,
                t("system.engineOffline"),
                t("system.engineLoading")
              )}
            </span>
            <span className="badge badge-neutral mono-tech">
              {formatEndpointHostPort(
                llmStatus?.endpoint ?? "http://127.0.0.1:8080"
              )}
            </span>
            <span className="badge badge-info mono-tech">
              {t("system.engineCoresBadge", {
                cores:
                  llmStatus?.perfCores ?? telemetry?.hardware.cpuCores ?? 0,
              })}
            </span>
            <button
              type="button"
              className="btn btn-ghost btn-xs"
              onClick={() => void refreshLlmStatus()}
              disabled={togglingEngine}
              title={t("cta.refresh")}
              aria-label={t("cta.refresh")}
            >
              <RefreshCw size={12} />
            </button>
          </div>
        </div>

        <div className="panel-body">
          <div className="stack-sm">
            <span className="field-label">{t("system.speedProfileLabel")}</span>
            <div className="speed-profile-grid">
              {(
                [
                  {
                    id: "balanced" as const,
                    labelKey: "system.profileBalanced" as const,
                    hintKey: "system.profileBalancedHint" as const,
                  },
                  {
                    id: "max_speed" as const,
                    labelKey: "system.profileMaxSpeed" as const,
                    hintKey: "system.profileMaxSpeedHint" as const,
                  },
                  {
                    id: "low_ram" as const,
                    labelKey: "system.profileLowRam" as const,
                    hintKey: "system.profileLowRamHint" as const,
                  },
                ] as const
              ).map((opt) => {
                const active =
                  (llmStatus?.perfProfile ?? "balanced") === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    className={`speed-profile-btn${active ? " active" : ""}`}
                    aria-pressed={active}
                    disabled={savingProfile || togglingEngine}
                    onClick={() => void handleSelectPerfProfile(opt.id)}
                  >
                    <span className="speed-profile-title">
                      {t(opt.labelKey)}
                    </span>
                    <span className="speed-profile-hint mono-tech">
                      {t(opt.hintKey)}
                    </span>
                  </button>
                );
              })}
            </div>
            {profileNotice && (
              <div role="status" className="export-banner export-banner-ok">
                <span className="text-emerald">
                  {profileNotice}
                  {llmStatus?.running ? ` ${t("system.profileRestartHint")}` : ""}
                </span>
              </div>
            )}
          </div>

          <div className="stack-sm border-top-divider">
            <span className="field-label">{t("system.engineModelLabel")}</span>
            <div className="engine-control-row">
              {llmStatus && llmStatus.discoveredGgufs.length > 0 ? (
                <select
                  className="select-field mono-tech engine-model-select"
                  value={selectedGgufPath}
                  onChange={(e) => setSelectedGgufPath(e.target.value)}
                  disabled={togglingEngine || Boolean(llmStatus.managedByApp)}
                  aria-label={t("system.engineModelLabel")}
                >
                  {llmStatus.discoveredGgufs.map((gguf) => (
                    <option key={gguf} value={gguf}>
                      {basenameOfPath(gguf)}
                    </option>
                  ))}
                </select>
              ) : (
                <div className="vault-path-box mono-tech engine-model-select text-muted">
                  {llmStatus?.activeModel
                    ? basenameOfPath(llmStatus.activeModel)
                    : t("system.engineNoGguf")}
                </div>
              )}

              <div className="row-wrap">
                {llmStatus && llmStatus.modelProvenance !== "missing" && (
                  <span
                    className={`badge ${
                      llmStatus.modelProvenance === "official_verified"
                        ? "badge-safe"
                        : "badge-warn"
                    }`}
                    title={
                      llmStatus.modelSha256
                        ? `SHA-256: ${llmStatus.modelSha256}`
                        : undefined
                    }
                  >
                    {llmStatus.modelProvenanceLabel}
                  </span>
                )}
                {llmStatus?.managedByApp && llmStatus.running ? (
                  <button
                    type="button"
                    className="btn btn-danger-ghost"
                    onClick={() => void handleToggle4bEngine()}
                    disabled={togglingEngine}
                  >
                    <Square size={13} />
                    <span>
                      {togglingEngine
                        ? t("system.engineStopping")
                        : t("system.engineStopBtn")}
                    </span>
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => void handleToggle4bEngine()}
                    disabled={
                      togglingEngine ||
                      Boolean(llmStatus?.ready && !llmStatus.managedByApp)
                    }
                  >
                    <Play size={14} />
                    <span>
                      {togglingEngine
                        ? t("system.engineStarting")
                        : t("system.engineStartBtn")}
                    </span>
                  </button>
                )}

                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => void handleRunLocalBenchmark()}
                  disabled={benchmarking}
                >
                  <Gauge
                    size={14}
                    className={benchmarking ? "spin-inline" : undefined}
                  />
                  <span>
                    {benchmarking
                      ? t("system.benchRunning")
                      : t("system.benchRunBtn")}
                  </span>
                </button>
              </div>
            </div>

            <p className="text-secondary text-caption-compact">
              {t("system.engineOptInNote")}
            </p>

            {llmStatus && !llmStatus.managedByApp && llmStatus.ready && (
              <div role="status" className="export-banner export-banner-ok">
                <span className="text-emerald">
                  {t("system.engineExternalHint", {
                    engine:
                      llmStatus.engineKind === "basalt"
                        ? "Basalt"
                        : llmStatus.engineKind,
                  })}
                </span>
              </div>
            )}

            {llmStatus &&
              !llmStatus.llamaServerAvailable &&
              !llmStatus.ready && (
                <div role="status" className="hint-banner">
                  <AlertTriangle size={14} className="icon-accent" />
                  <span>{t("system.engineLlamaMissing")}</span>
                </div>
              )}

            {engineError && (
              <div role="alert" className="export-banner export-banner-err">
                <span className="text-crimson">{engineError}</span>
              </div>
            )}

            {benchmarkError && (
              <div role="alert" className="export-banner export-banner-err">
                <span className="text-crimson">{benchmarkError}</span>
              </div>
            )}

            {liveBenchmark && (
              <div className="bench-bento-grid">
                <div className="bench-card">
                  <div className="row-between-wrap">
                    <span className="field-label">
                      {t("system.benchGuardTitle")}
                    </span>
                    <div className="pill-row">
                      <span
                        className={`badge ${
                          liveBenchmark.guard.mode === "onnx_cpu"
                            ? "badge-safe"
                            : "badge-warn"
                        }`}
                      >
                        {liveBenchmark.guard.mode === "onnx_cpu"
                          ? "ONNX CPU"
                          : "REGEX"}
                      </span>
                      {liveBenchmark.guard.sha256Verified && (
                        <span className="badge badge-safe">SHA-256</span>
                      )}
                    </div>
                  </div>
                  <div className="bench-metrics-row">
                    <div className="bench-metric">
                      <span className="bench-metric-label">
                        {t("system.benchGuardP50")}
                      </span>
                      <span className="bench-metric-value">
                        {liveBenchmark.guard.warmP50Ms.toFixed(1)} ms
                      </span>
                    </div>
                    <div className="bench-metric">
                      <span className="bench-metric-label">
                        {t("system.benchGuardP95")}
                      </span>
                      <span className="bench-metric-value">
                        {liveBenchmark.guard.warmP95Ms.toFixed(1)} ms
                      </span>
                    </div>
                    <div className="bench-metric">
                      <span className="bench-metric-label">
                        {t("system.benchGuardMulti")}
                      </span>
                      <span className="bench-metric-value">
                        {liveBenchmark.guard.multiWindowMs.toFixed(1)} ms
                      </span>
                    </div>
                    <div className="bench-metric">
                      <span className="bench-metric-label">
                        {t("system.benchGuardLru")}
                      </span>
                      <span className="bench-metric-value">
                        {liveBenchmark.guard.lruHitMs.toFixed(2)} ms
                      </span>
                    </div>
                  </div>
                </div>

                <div className="bench-card">
                  <div className="row-between-wrap">
                    <span className="field-label">
                      {t("system.benchLlmTitle")}
                    </span>
                    <span
                      className={`badge ${
                        liveBenchmark.llm?.reachable
                          ? "badge-safe"
                          : "badge-neutral"
                      }`}
                    >
                      {liveBenchmark.llm?.reachable
                        ? liveBenchmark.llm.engineKind === "basalt"
                          ? "Basalt"
                          : "llama-server"
                        : t("system.engineOffline")}
                    </span>
                  </div>
                  {liveBenchmark.llm?.reachable ? (
                    <div className="bench-metrics-row-3">
                      <div className="bench-metric">
                        <span className="bench-metric-label">
                          {t("system.benchLlmTtft")}
                        </span>
                        <span className="bench-metric-value">
                          {liveBenchmark.llm.ttftMs !== null
                            ? `${Math.round(liveBenchmark.llm.ttftMs)} ms`
                            : "—"}
                        </span>
                      </div>
                      <div className="bench-metric">
                        <span className="bench-metric-label">
                          {t("system.benchLlmDecode")}
                        </span>
                        <span className="bench-metric-value">
                          {liveBenchmark.llm.decodeTokPerSec !== null
                            ? `${liveBenchmark.llm.decodeTokPerSec.toFixed(1)} tok/s`
                            : "—"}
                        </span>
                      </div>
                      <div className="bench-metric">
                        <span className="bench-metric-label">
                          {t("system.benchLlmPrefill")}
                        </span>
                        <span className="bench-metric-value">
                          {liveBenchmark.llm.prefillTokPerSec !== null
                            ? `${liveBenchmark.llm.prefillTokPerSec.toFixed(1)} tok/s`
                            : "—"}
                        </span>
                      </div>
                    </div>
                  ) : (
                    <p className="text-secondary text-caption-compact">
                      {t("system.benchLlmOffline")}
                    </p>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* 1. Local Model Vault + Existing Folder Override + SHA-256 Verification */}
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title panel-heading-inline">
            <HardDrive size={15} className="icon-accent" />
            <span>{t("system.vaultTitle")}</span>
          </h2>
          <div className="pill-row">
            {telemetry && (
              <span className={getFitBadgeClass(telemetry.fitPlan.fitPill)}>
                {telemetry.fitPlan.fitLabel} ·{" "}
                {telemetry.fitPlan.recommendedQuant.toUpperCase()}
              </span>
            )}
            {telemetry && (
              <span
                className={`badge ${
                  telemetry.forbiddenPickleCount === 0
                    ? "badge-safe"
                    : "badge-critical"
                }`}
              >
                {telemetry.forbiddenPickleCount === 0 ? (
                  <ShieldCheck size={12} />
                ) : (
                  <ShieldAlert size={12} />
                )}
                <span>
                  {telemetry.forbiddenPickleCount === 0
                    ? t("badge.picklesClean")
                    : t("badge.picklesWarn", {
                        count: telemetry.forbiddenPickleCount,
                      })}
                </span>
              </span>
            )}
          </div>
        </div>

        <div className="panel-body">
          <div className="row-between-wrap">
            <div className="stack-sm flex-grow-input">
              <span className="field-label">{t("system.vaultPathLabel")}</span>
              <div className="vault-path-box mono-tech">
                {telemetry?.vaultRoot ?? aibom?.configuredVaultPath ?? "—"}
              </div>
            </div>
            <div className="row-wrap">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void handlePickExistingModelFolder()}
                disabled={pickingFolder}
              >
                <FolderOpen size={15} />
                <span>{t("cta.useExistingFolder")}</span>
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => void handleVerifyVault()}
                disabled={verifyingVault}
              >
                <ShieldCheck size={14} />
                <span>
                  {verifyingVault
                    ? t("system.verifyingSha")
                    : t("system.verifyShaAction")}
                </span>
              </button>
              {telemetry?.vaultOverrideActive && (
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => void handleResetFolder()}
                  disabled={pickingFolder}
                >
                  <RotateCcw size={14} />
                  <span>{t("cta.resetFolder")}</span>
                </button>
              )}
            </div>
          </div>

          {folderHint && (
            <div role="status" className="hint-banner">
              <AlertTriangle size={14} className="icon-accent" />
              <span>{folderHint}</span>
            </div>
          )}

          {vaultVerifyError && (
            <div role="alert" className="export-banner export-banner-err">
              <span className="text-crimson">{vaultVerifyError}</span>
            </div>
          )}

          {vaultVerification && (
            <div
              role="status"
              className={`export-banner ${
                vaultVerification.mismatchCount > 0 ||
                vaultVerification.pickleBlockedCount > 0
                  ? "export-banner-err"
                  : "export-banner-ok"
              }`}
            >
              <span
                className={`font-semibold ${
                  vaultVerification.mismatchCount > 0 ||
                  vaultVerification.pickleBlockedCount > 0
                    ? "text-crimson"
                    : "text-emerald"
                }`}
              >
                {t("system.verifySummary", {
                  pins: vaultVerification.verifiedPinCount,
                  computed: vaultVerification.computedCount,
                  mismatches: vaultVerification.mismatchCount,
                  pickles: vaultVerification.pickleBlockedCount,
                })}
              </span>
            </div>
          )}

          {/* Visual RAM / VRAM Fit Gauge */}
          {telemetry && (
            <div className="ram-gauge-shell">
              <div className="row-between-wrap">
                <span className="field-label panel-heading-inline">
                  <Cpu size={13} className="icon-accent" />
                  <span>{t("system.ramGaugeTitle")}</span>
                </span>
                <span className="mono-tech mono-xs text-secondary">
                  {(
                    telemetry.fitPlan.guardCpuRamGb +
                    telemetry.fitPlan.llmEstimatedMemGb
                  ).toFixed(2)}{" "}
                  GB / {telemetry.fitPlan.effectivePoolGb.toFixed(1)} GB
                </span>
              </div>
              {(() => {
                const pool = Math.max(telemetry.fitPlan.effectivePoolGb, 0.1);
                const guardPct = Math.min(
                  100,
                  (telemetry.fitPlan.guardCpuRamGb / pool) * 100
                );
                const llmPct = Math.min(
                  Math.max(0, 100 - guardPct),
                  (telemetry.fitPlan.llmEstimatedMemGb / pool) * 100
                );
                const llmClass =
                  telemetry.fitPlan.fitPill === "wont_fit"
                    ? "ram-gauge-seg-over"
                    : telemetry.fitPlan.fitPill === "tight"
                      ? "ram-gauge-seg-tight"
                      : "ram-gauge-seg-llm";
                return (
                  <div
                    className="ram-gauge-bar"
                    role="img"
                    aria-label={telemetry.fitPlan.summary}
                  >
                    <div
                      className={`ram-gauge-seg-guard ${quantizePctClass(guardPct)}`}
                    />
                    <div
                      className={`${llmClass} ${quantizePctClass(llmPct)}`}
                    />
                  </div>
                );
              })()}
              <div className="ram-gauge-legend">
                <span>
                  <span className="legend-dot legend-dot-emerald" />
                  {t("system.ramGuardCpu")}:{" "}
                  <strong className="mono-tech">
                    {telemetry.fitPlan.guardCpuRamGb.toFixed(2)} GB
                  </strong>
                </span>
                <span>
                  <span className="legend-dot legend-dot-copper" />
                  {t("system.ramLlm4b", {
                    quant: telemetry.fitPlan.recommendedQuant.toUpperCase(),
                  })}
                  :{" "}
                  <strong className="mono-tech">
                    {telemetry.fitPlan.llmEstimatedMemGb.toFixed(2)} GB
                  </strong>
                </span>
                <span>
                  {t("system.ramHeadroom")}:{" "}
                  <strong className="mono-tech">
                    {telemetry.fitPlan.effectivePoolGb.toFixed(1)} GB
                  </strong>
                </span>
              </div>
            </div>
          )}

          {/* Import Local Model Weight (.gguf / .onnx / .safetensors) */}
          <div className="stack-sm border-top-divider">
            <div className="field-label panel-heading-inline">
              <Upload size={13} className="icon-accent" />
              <span>{t("system.importTitle")}</span>
            </div>
            <p className="text-secondary text-caption-compact">
              {t("system.importHint")}
            </p>
            <form
              className="toolbar"
              onSubmit={(e) => {
                e.preventDefault();
                void runImportOnPath(importPath);
              }}
            >
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => void handlePickAndImportModel()}
                disabled={importingModel}
              >
                <Upload size={13} />
                <span>
                  {importingModel
                    ? t("system.importing")
                    : t("system.importPickBtn")}
                </span>
              </button>
              <input
                type="text"
                className="input-field mono-tech flex-grow-input"
                value={importPath}
                onChange={(e) => setImportPath(e.target.value)}
                placeholder={t("system.importPathPlaceholder")}
                aria-label={t("system.importPathPlaceholder")}
              />
              <button
                type="submit"
                className="btn btn-ghost btn-sm"
                disabled={importingModel || !importPath.trim()}
              >
                <span>{t("system.importBtn")}</span>
              </button>
            </form>
            {importError && (
              <div role="alert" className="export-banner export-banner-err">
                <span className="text-crimson">{importError}</span>
              </div>
            )}
            {importResult && (
              <div
                role="status"
                className={`export-banner ${
                  importResult.status === "mismatch"
                    ? "export-banner-err"
                    : "export-banner-ok"
                }`}
              >
                <span
                  className={
                    importResult.status === "mismatch"
                      ? "text-crimson"
                      : "text-emerald"
                  }
                >
                  {t("system.importOk", {
                    name: importResult.name,
                    status: importResult.status,
                    sha: shortHash(importResult.sha256),
                  })}
                </span>
                {importResult.detail && (
                  <span className="mono-xs text-secondary">
                    {importResult.detail}
                  </span>
                )}
              </div>
            )}
          </div>

          {/* Local Detected Models Table */}
          <div className="stack-sm border-top-divider">
            <div className="field-label">
              {t("system.vaultModelsTitle", {
                count: telemetry?.vaultModels.length ?? 0,
              })}
            </div>
            {!telemetry || telemetry.vaultModels.length === 0 ? (
              <p className="text-secondary">{t("system.vaultModelsEmpty")}</p>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>{t("system.colArtifact")}</th>
                      <th>{t("system.colFormat")}</th>
                      <th>{t("system.colSize")}</th>
                      <th>{t("system.colSafety")}</th>
                      <th>{t("system.colPath")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {telemetry.vaultModels.map((model) => {
                      const verified = verificationByRelPath.get(model.relPath);
                      return (
                        <tr key={model.relPath}>
                          <td className="font-semibold">
                            <div>{model.name}</div>
                            {verified?.actualSha256 && (
                              <div
                                className="mono-xs text-muted"
                                title={verified.actualSha256}
                              >
                                SHA-256: {shortHash(verified.actualSha256)}
                              </div>
                            )}
                          </td>
                          <td>
                            <span className="badge badge-neutral">
                              {model.category}
                            </span>
                          </td>
                          <td>{formatBytes(model.sizeBytes)}</td>
                          <td>
                            {verified ? (
                              <span
                                className={`badge ${
                                  verified.status === "verified_pin"
                                    ? "badge-safe"
                                    : verified.status === "sha256_computed"
                                      ? "badge-info"
                                      : "badge-critical"
                                }`}
                                title={verified.detail ?? undefined}
                              >
                                {verified.status === "verified_pin"
                                  ? t("system.verifyStatusPin")
                                  : verified.status === "sha256_computed"
                                    ? t("system.verifyStatusComputed")
                                    : verified.status === "pickle_blocked"
                                      ? t("system.verifyStatusPickle")
                                      : t("system.verifyStatusMismatch")}
                              </span>
                            ) : (
                              <span
                                className={`badge ${
                                  model.formatSafe
                                    ? "badge-safe"
                                    : "badge-critical"
                                }`}
                              >
                                {model.formatSafe
                                  ? t("badge.safe")
                                  : t("badge.blocked")}
                              </span>
                            )}
                          </td>
                          <td>
                            <span className="mono-tech">{model.relPath}</span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* 1-Click Copyable CLI Quick Setup Commands */}
          <div className="stack-sm border-top-divider">
            <div className="field-label panel-heading-inline">
              <Terminal size={13} className="icon-accent" />
              <span>{t("system.cliQuickTitle")}</span>
            </div>
            <div className="stack-sm">
              {cliSetupCommands.map((item) => (
                <div key={item.id} className="cli-cmd-row">
                  <code className="cli-cmd-code">{item.cmd}</code>
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => void handleCopy(`cli-${item.id}`, item.cmd)}
                  >
                    {copiedId === `cli-${item.id}` ? (
                      <Check size={11} />
                    ) : (
                      <Copy size={11} />
                    )}
                    <span>
                      {copiedId === `cli-${item.id}`
                        ? t("cta.copied")
                        : t("cta.copy")}
                    </span>
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* Local Hash-Chained Audit Trail Status */}
          <div className="stack-sm border-top-divider">
            <div className="row-between-wrap">
              <div className="field-label panel-heading-inline">
                <Link2 size={13} className="icon-accent" />
                <span>{t("system.auditTitle")}</span>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-xs"
                onClick={() => void checkAuditLog()}
                disabled={verifyingAudit}
              >
                <RefreshCw
                  size={12}
                  className={verifyingAudit ? "spin-inline" : undefined}
                />
                <span>{t("system.auditCheckAction")}</span>
              </button>
            </div>
            {auditError ? (
              <div className="export-banner export-banner-err">
                <span className="text-crimson">{auditError}</span>
              </div>
            ) : auditStatus ? (
              <div className="row-between-wrap vault-path-box">
                <div className="row-wrap">
                  <span
                    className={`badge ${
                      !auditStatus.valid
                        ? "badge-critical"
                        : auditStatus.exists && auditStatus.totalEntries > 0
                          ? "badge-safe"
                          : "badge-neutral"
                    }`}
                  >
                    {!auditStatus.valid
                      ? t("system.auditBroken", {
                          seq: auditStatus.brokenAtSeq ?? 0,
                        })
                      : auditStatus.exists && auditStatus.totalEntries > 0
                        ? t("system.auditValid", {
                            count: auditStatus.totalEntries,
                          })
                        : t("system.auditEmpty")}
                  </span>
                  <span className="mono-tech mono-xs text-muted">
                    {auditStatus.path}
                  </span>
                </div>
                <span
                  className="mono-tech mono-xs text-secondary"
                  title={auditStatus.headHash}
                >
                  HEAD: {shortHash(auditStatus.headHash)}
                </span>
              </div>
            ) : null}

            {/* Unified Audit Trail Timeline */}
            <div className="stack-sm">
              <div className="row-between-wrap">
                <span className="field-label panel-heading-inline">
                  <History size={13} className="icon-accent" />
                  <span>{t("system.auditTimelineTitle")}</span>
                </span>
                <div className="pill-row">
                  {AUDIT_ACTOR_FILTERS.map((actor) => (
                    <button
                      key={actor}
                      type="button"
                      className={`btn btn-xs ${
                        auditActorFilter === actor ? "btn-primary" : "btn-ghost"
                      }`}
                      onClick={() => handleSelectAuditActor(actor)}
                    >
                      {actor === "all"
                        ? t("system.auditFilterAll")
                        : actor.toUpperCase()}
                    </button>
                  ))}
                </div>
              </div>
              {auditEntries.length === 0 ? (
                <p className="text-secondary m-0">
                  {t("system.auditEmpty")}
                </p>
              ) : (
                <div className="table-wrap table-scroll-bounded">
                  <table className="data-table data-table-compact">
                    <thead>
                      <tr>
                        <th>{t("system.auditColSeq")}</th>
                        <th>{t("system.auditColTime")}</th>
                        <th>{t("system.auditColActor")}</th>
                        <th>{t("system.auditColAction")}</th>
                        <th>{t("system.auditColSummary")}</th>
                        <th>{t("system.auditColNet")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {auditEntries.map((entry) => (
                        <tr key={`${entry.seq}-${entry.entry_hash}`}>
                          <td className="mono-tech">#{entry.seq}</td>
                          <td className="mono-xs text-muted">
                            {entry.timestamp_utc.replace("T", " ").slice(0, 19)}
                          </td>
                          <td>
                            <span className="badge badge-neutral mono-tech">
                              {entry.actor_mode}
                            </span>
                          </td>
                          <td className="mono-xs">{entry.action}</td>
                          <td className="text-secondary">
                            {entry.verdict_summary}
                          </td>
                          <td className="mono-xs text-emerald">
                            {entry.net_tx_bytes} B
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      <StateShell
        status={status}
        loadingLabel={t("system.aibomLoading")}
        errorMessage={error}
        onRetry={() => void loadData()}
      >
        {aibom && (
          <>
            {/* Pinned Official Community Artifacts (Click-to-Copy SHA-256 / Repo ID) */}
            {aibom.pinnedArtifacts.length > 0 && (
              <section className="panel">
                <div className="panel-header">
                  <h3 className="panel-title panel-heading-inline">
                    <ShieldCheck size={15} className="icon-emerald" />
                    <span>{t("system.pinnedTitle")}</span>
                  </h3>
                  <span className="badge badge-safe">
                    {t("badge.cleanVerified")}
                  </span>
                </div>
                <div className="panel-body panel-body-flush">
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>{t("system.colArtifact")}</th>
                          <th>{t("system.colRepo")}</th>
                          <th>{t("system.colSha256")}</th>
                          <th>{t("system.colLicense")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {aibom.pinnedArtifacts.map((art) => (
                          <tr key={art.name}>
                            <td className="font-semibold">{art.name}</td>
                            <td>
                              <div className="row-wrap">
                                <span className="mono-tech">
                                  {art.huggingfaceRepo}
                                </span>
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-xs"
                                  title={t("system.copyAria", {
                                    item: art.huggingfaceRepo,
                                  })}
                                  aria-label={t("system.copyAria", {
                                    item: art.huggingfaceRepo,
                                  })}
                                  onClick={() =>
                                    void handleCopy(
                                      `repo-${art.name}`,
                                      art.huggingfaceRepo
                                    )
                                  }
                                >
                                  {copiedId === `repo-${art.name}` ? (
                                    <Check size={11} />
                                  ) : (
                                    <Copy size={11} />
                                  )}
                                </button>
                              </div>
                            </td>
                            <td>
                              <div className="row-wrap">
                                <span
                                  className="mono-tech mono-xs text-secondary"
                                  title={art.sha256}
                                >
                                  {shortHash(art.sha256)}
                                </span>
                                {art.sha256 && (
                                  <button
                                    type="button"
                                    className="btn btn-ghost btn-xs"
                                    title={t("system.copyAria", {
                                      item: `SHA-256 ${art.name}`,
                                    })}
                                    aria-label={t("system.copyAria", {
                                      item: `SHA-256 ${art.name}`,
                                    })}
                                    onClick={() =>
                                      void handleCopy(
                                        `sha-${art.name}`,
                                        art.sha256
                                      )
                                    }
                                  >
                                    {copiedId === `sha-${art.name}` ? (
                                      <Check size={11} />
                                    ) : (
                                      <Copy size={11} />
                                    )}
                                  </button>
                                )}
                              </div>
                            </td>
                            <td>
                              <span className="badge badge-neutral">
                                {art.license}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </section>
            )}

            {/* 2. Clean Community AIBOM + 2026 VN Legal Corpus */}
            <section className="panel">
              <div className="panel-header">
                <h3 className="panel-title panel-heading-inline">
                  <FileCheck2 size={15} className="icon-accent" />
                  <span>{t("system.aibomTitle")}</span>
                </h3>
                <div className="pill-row">
                  <span className="mono-tech mono-xs text-muted">
                    v{aibom.schemaVersion} · {aibom.lastVerified}
                  </span>
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => void loadData()}
                  >
                    <RefreshCw size={12} />
                    <span>{t("cta.refresh")}</span>
                  </button>
                </div>
              </div>

              <div className="panel-body">
                {aibom.tiers.map((tier) => (
                  <div key={tier.id} className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>{t("system.colRole")}</th>
                          <th>{t("system.colBrand")}</th>
                          <th>{t("system.colUpstream")}</th>
                          <th>{t("system.colLicense")}</th>
                          <th>{t("system.colNotes")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {tier.components.map((comp) => (
                          <tr key={`${tier.id}-${comp.role}`}>
                            <td className="font-semibold">{comp.role}</td>
                            <td>{comp.brandName}</td>
                            <td>
                              <span className="mono-tech">
                                {comp.upstreamBase}
                              </span>
                            </td>
                            <td>
                              <span className="badge badge-neutral">
                                {comp.license}
                              </span>
                            </td>
                            <td className="text-secondary">{comp.notes}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ))}

                <div className="split-pane-equal border-top-divider">
                  <div className="stack-sm">
                    <div className="field-label panel-heading-inline">
                      <Scale size={13} className="icon-accent" />
                      <span>{t("system.vnCorpusTitle")}</span>
                    </div>
                    <ul className="corpus-list">
                      {aibom.vnComplianceCorpus.map((law, idx) => (
                        <li key={idx}>{law}</li>
                      ))}
                    </ul>
                  </div>

                  <div className="stack-md">
                    <div className="stack-sm">
                      <div className="field-label panel-heading-inline">
                        <Lock size={13} className="icon-accent" />
                        <span>{t("system.invariantsTitle")}</span>
                      </div>
                      <div className="pill-row">
                        <span className="text-muted mono-xs">
                          {t("system.allowedFormats")}:
                        </span>
                        {aibom.securityInvariants.allowedWeightFormats.map(
                          (fmt) => (
                            <span key={fmt} className="badge badge-safe">
                              .{fmt}
                            </span>
                          )
                        )}
                      </div>
                      <div className="pill-row">
                        <span className="text-muted mono-xs">
                          {t("system.forbiddenFormats")}:
                        </span>
                        {aibom.securityInvariants.forbiddenWeightFormats.map(
                          (fmt) => (
                            <span key={fmt} className="badge badge-critical">
                              .{fmt}
                            </span>
                          )
                        )}
                      </div>
                    </div>

                    <div className="stack-sm">
                      <span className="field-label">
                        {t("system.languageLabel")}
                      </span>
                      <div className="pill-row">
                        {SUPPORTED_LOCALES.map((code: Locale) => (
                          <button
                            key={code}
                            type="button"
                            className={`btn btn-sm ${
                              locale === code ? "btn-primary" : "btn-ghost"
                            }`}
                            aria-pressed={locale === code}
                            onClick={() => setLocale(code)}
                          >
                            <Globe size={13} />
                            <span>
                              {code === "en" ? "English" : "Tiếng Việt"}
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </section>

            {/* 3. Local Benchmark Summary — Only Rendered When Real Local JSON Exists */}
            {hasBenchmarks && benchmarks && (
              <section className="panel">
                <div className="panel-header">
                  <h3 className="panel-title panel-heading-inline">
                    <Award size={15} className="icon-accent" />
                    <span>{t("system.benchTitle")}</span>
                  </h3>
                  <span className="mono-tech mono-xs text-muted">
                    {benchmarks.evalReportsDir}
                  </span>
                </div>

                <div className="panel-body">
                  <div className="stack-md">
                    {benchmarks.vnSecbench.length > 0 && (
                      <div className="table-wrap">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>{t("system.benchVnSec")}</th>
                              <th>{t("system.colPassRate")}</th>
                              <th>{t("system.colPath")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {benchmarks.vnSecbench.map((row) => (
                              <tr key={row.file}>
                                <td className="font-semibold">{row.model}</td>
                                <td className="text-gold font-semibold">
                                  {row.passed}/{row.total} (
                                  {formatPct(row.passRate)})
                                </td>
                                <td>
                                  <span className="mono-tech">{row.file}</span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}

                    {benchmarks.externalBenchmarks.length > 0 && (
                      <div className="table-wrap">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>{t("system.benchExternal")}</th>
                              <th>{t("system.colComposite")}</th>
                              <th>CTI-MCQ</th>
                              <th>CyberMetric</th>
                              <th>CTI-RCM</th>
                            </tr>
                          </thead>
                          <tbody>
                            {benchmarks.externalBenchmarks.map((row) => (
                              <tr key={row.file}>
                                <td className="font-semibold">{row.model}</td>
                                <td className="text-gold font-semibold">
                                  {formatPct(row.composite)}
                                </td>
                                <td>{formatPct(row.ctiMcq)}</td>
                                <td>{formatPct(row.cyberMetric)}</td>
                                <td>{formatPct(row.ctiRcm)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}

                    {benchmarks.guardReports.length > 0 && (
                      <div className="table-wrap">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>{t("system.benchGuard")}</th>
                              <th>Recall</th>
                              <th>Hard-Neg FP</th>
                              <th>CPU p50</th>
                            </tr>
                          </thead>
                          <tbody>
                            {benchmarks.guardReports.map((row) => (
                              <tr key={row.file}>
                                <td>
                                  <span className="mono-tech">{row.file}</span>
                                </td>
                                <td className="text-emerald font-semibold">
                                  {formatPct(row.recall)}
                                </td>
                                <td>{formatPct(row.hardNegFpRate)}</td>
                                <td>{row.cpuLatencyP50Ms.toFixed(1)} ms</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>
              </section>
            )}

            {/* Compact MPL-2.0 & Feeds + Human-in-the-Loop + Wave-2 Waitlist */}
            <div className="split-pane-equal">
              <section className="panel">
                <div className="panel-header">
                  <h3 className="panel-title">{t("system.mplTitle")}</h3>
                </div>
                <div className="panel-body">
                  <div className="pill-row">
                    {aibom.mpl2TauriCrates.map((crate) => (
                      <span
                        key={crate.crateName}
                        className="badge badge-neutral"
                        title={crate.repository}
                      >
                        {crate.crateName} {crate.version}
                      </span>
                    ))}
                  </div>
                </div>
              </section>

              <section className="panel">
                <div className="panel-header">
                  <h3 className="panel-title">{t("system.feedsTitle")}</h3>
                </div>
                <div className="panel-body">
                  <div className="pill-row">
                    {aibom.knowledgeFeeds.map((feed) => (
                      <span
                        key={feed.name}
                        className="badge badge-neutral"
                        title={feed.attribution}
                      >
                        {feed.name}
                      </span>
                    ))}
                  </div>
                </div>
              </section>
            </div>

            <section className="panel panel-gold">
              <div className="panel-header">
                <h3 className="panel-title panel-heading-inline text-gold">
                  <AlertTriangle size={14} />
                  <span>{t("system.disclaimerTitle")}</span>
                </h3>
                <span className="badge badge-safe">{t("badge.readOnly")}</span>
              </div>
              <div className="panel-body">
                <p className="detail-body">
                  {locale === "vi"
                    ? aibom.aiAdvisoryDisclaimerVi
                    : aibom.aiAdvisoryDisclaimerEn}
                </p>
              </div>
            </section>

            <section className="waitlist-card">
              <div className="stack-sm">
                <h3 className="panel-title text-gold">
                  {t("system.waitlistTitle")}
                </h3>
                <p className="waitlist-desc">{t("system.waitlistDesc")}</p>
              </div>
              <span className="badge badge-copper">v-aegis.com</span>
            </section>
          </>
        )}
      </StateShell>
    </div>
  );
}
