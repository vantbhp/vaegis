import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BookmarkPlus,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  FileSearch,
  Globe,
  HardDrive,
  Network,
  Play,
  PlugZap,
  Radio,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Square,
  Terminal,
  X,
} from "lucide-react";
import { StateShell } from "../components/StateShell";
import { useI18n } from "../i18n";
import {
  deleteHostProfile,
  exportHarnessReport,
  getHarnessTemplates,
  getSavedHosts,
  pickLogFile,
  runHostHarness,
  saveHostProfile,
  testSshConnection,
} from "../lib/ipc";
import type {
  HarnessExportFormat,
  HarnessFinding,
  HarnessMode,
  HarnessReport,
  HarnessSeverity,
  HarnessTemplatesResponse,
  SavedHostProfile,
  SshConnectivityResult,
  ViewStatus,
} from "../lib/types";

type DetailSubtab = "processes" | "sockets" | "dns" | "logs";

export interface HarnessViewProps {
  inspectLocalTrigger?: number;
}

const DEFAULT_ROW_LIMIT = 60;

function severityBadgeClass(severity: HarnessSeverity): string {
  switch (severity) {
    case "CRITICAL":
      return "badge badge-critical";
    case "HIGH":
      return "badge badge-high";
    case "MEDIUM":
      return "badge badge-medium";
    default:
      return "badge badge-info";
  }
}

function tierBadgeClass(tier: string): string {
  switch (tier) {
    case "L3_URGENT":
      return "badge badge-critical";
    case "L2_SUSPECT":
      return "badge badge-warn";
    default:
      return "badge badge-neutral";
  }
}

function buildHarnessExportFilename(format: HarnessExportFormat): string {
  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  return `vaegis-harness-report-${ts}.${format}`;
}

export function HarnessView({ inspectLocalTrigger = 0 }: HarnessViewProps) {
  const { t, formatNumber } = useI18n();
  const [mode, setMode] = useState<HarnessMode>("local");

  // Local Host state
  const [localLogFile, setLocalLogFile] = useState<string | null>(null);
  const [localDnsLogFile, setLocalDnsLogFile] = useState<string | null>(null);
  const [localFilter, setLocalFilter] = useState<string>("");
  const [pidInput, setPidInput] = useState<string>("");

  // Remote VPS (SSH RO) state
  const [sshTarget, setSshTarget] = useState<string>("");
  const [remoteLogPath, setRemoteLogPath] = useState<string>("");
  const [strictHostKey, setStrictHostKey] = useState<boolean>(false);
  const [profileLabel, setProfileLabel] = useState<string>("");
  const [savedHosts, setSavedHosts] = useState<SavedHostProfile[]>([]);
  const [testingSsh, setTestingSsh] = useState<boolean>(false);
  const [sshTestResult, setSshTestResult] =
    useState<SshConnectivityResult | null>(null);
  const [sshTestError, setSshTestError] = useState<string | null>(null);
  const [watchIntervalSecs, setWatchIntervalSecs] = useState<number | null>(
    null
  );
  const [watchCycle, setWatchCycle] = useState<number>(0);
  const [showRoSetup, setShowRoSetup] = useState<boolean>(false);

  // 24/7 Watch Server state
  const [watchTargetInput, setWatchTargetInput] = useState<string>("");
  const [watchPeriod, setWatchPeriod] = useState<number>(60);
  const [watchWebhook, setWatchWebhook] = useState<string>("");
  const [templates, setTemplates] = useState<HarnessTemplatesResponse | null>(
    null
  );
  const [templatesError, setTemplatesError] = useState<string | null>(null);
  const [templatesLoading, setTemplatesLoading] = useState<boolean>(false);

  // Shared inspection report state
  const [status, setStatus] = useState<ViewStatus>("empty");
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [validationHint, setValidationHint] = useState<string | null>(null);
  const [report, setReport] = useState<HarnessReport | null>(null);
  const [detailTab, setDetailTab] = useState<DetailSubtab>("processes");
  const [showAllRows, setShowAllRows] = useState<boolean>(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [exportingFormat, setExportingFormat] =
    useState<HarnessExportFormat | null>(null);
  const [exportFeedback, setExportFeedback] = useState<{
    kind: "ok" | "error";
    message: string;
    outputPath?: string;
    sha256?: string;
  } | null>(null);

  const watchTimerRef = useRef<number | null>(null);
  const isFetchingRef = useRef<boolean>(false);
  const hasReportRef = useRef<boolean>(false);
  const lastInspectTriggerRef = useRef<number>(inspectLocalTrigger);

  useEffect(() => {
    hasReportRef.current = report !== null;
  }, [report]);

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const list = await getSavedHosts();
        if (active) setSavedHosts(list);
      } catch {
        // Non-fatal in non-Tauri preview
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const handleCopy = useCallback(async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => {
        setCopiedId((prev) => (prev === id ? null : prev));
      }, 1800);
    } catch {
      // Clipboard denied — fail silently
    }
  }, []);

  const loadTemplates = useCallback(
    async (
      targetOverride?: string,
      intervalOverride?: number,
      webhookOverride?: string
    ) => {
      setTemplatesLoading(true);
      setTemplatesError(null);
      try {
        const res = await getHarnessTemplates({
          sshTarget: (targetOverride ?? watchTargetInput).trim() || null,
          intervalSecs: intervalOverride ?? watchPeriod,
          webhookUrl: (webhookOverride ?? watchWebhook).trim() || null,
        });
        setTemplates(res);
      } catch (err) {
        setTemplatesError(err instanceof Error ? err.message : String(err));
      } finally {
        setTemplatesLoading(false);
      }
    },
    [watchTargetInput, watchPeriod, watchWebhook]
  );

  useEffect(() => {
    if (
      (mode === "watch_server" || showRoSetup) &&
      !templates &&
      !templatesLoading
    ) {
      void loadTemplates();
    }
  }, [mode, showRoSetup, templates, templatesLoading, loadTemplates]);

  const stopLiveWatch = useCallback(() => {
    if (watchTimerRef.current !== null) {
      window.clearInterval(watchTimerRef.current);
      watchTimerRef.current = null;
    }
    setWatchIntervalSecs(null);
  }, []);

  useEffect(() => {
    return () => {
      if (watchTimerRef.current !== null) {
        window.clearInterval(watchTimerRef.current);
      }
    };
  }, []);

  const parseOptionalPid = useCallback((): number | null => {
    const trimmed = pidInput.trim();
    if (!trimmed) return null;
    const parsed = Number.parseInt(trimmed, 10);
    if (!Number.isFinite(parsed) || parsed <= 0) return null;
    return parsed;
  }, [pidInput]);

  const runInspection = useCallback(
    async (targetMode: "local" | "ssh_ro", background = false) => {
      if (isFetchingRef.current) return;

      if (targetMode === "ssh_ro" && !sshTarget.trim()) {
        setValidationHint(t("harness.sshEmptyErr"));
        return;
      }

      isFetchingRef.current = true;
      const keepExistingVisible = background && hasReportRef.current;
      if (keepExistingVisible) {
        setIsRefreshing(true);
      } else {
        setStatus("loading");
      }
      setError(null);
      setValidationHint(null);

      try {
        const res = await runHostHarness({
          mode: targetMode,
          sshTarget: targetMode === "ssh_ro" ? sshTarget.trim() : null,
          logFile:
            targetMode === "local"
              ? localLogFile
              : remoteLogPath.trim() || null,
          dnsLogFile:
            targetMode === "local"
              ? localDnsLogFile ?? localLogFile
              : null,
          pid: parseOptionalPid(),
          filter: localFilter.trim() || null,
          strictHostKey: targetMode === "ssh_ro" ? strictHostKey : false,
        });
        setReport(res);
        setShowAllRows(false);
        setDetailTab((prev) => {
          if (prev === "dns" && !res.dns_analysis) return "processes";
          if (prev === "logs" && !res.log_slice) return "processes";
          return prev;
        });
        setStatus("populated");
        if (targetMode === "ssh_ro") {
          setWatchCycle((c) => c + 1);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (keepExistingVisible) {
          setValidationHint(msg);
        } else {
          setError(msg);
          setStatus("error");
        }
      } finally {
        setIsRefreshing(false);
        isFetchingRef.current = false;
      }
    },
    [
      localDnsLogFile,
      localFilter,
      localLogFile,
      parseOptionalPid,
      remoteLogPath,
      sshTarget,
      strictHostKey,
      t,
    ]
  );

  useEffect(() => {
    if (inspectLocalTrigger !== lastInspectTriggerRef.current) {
      lastInspectTriggerRef.current = inspectLocalTrigger;
      stopLiveWatch();
      setMode("local");
      void runInspection("local", false);
    }
  }, [inspectLocalTrigger, runInspection, stopLiveWatch]);

  const handleToggleLiveWatch = useCallback(
    (secs: number) => {
      if (watchIntervalSecs === secs) {
        stopLiveWatch();
        return;
      }
      if (!sshTarget.trim()) {
        setValidationHint(t("harness.sshEmptyErr"));
        return;
      }
      stopLiveWatch();
      setWatchIntervalSecs(secs);
      setWatchCycle(0);
      void runInspection("ssh_ro", hasReportRef.current);
      watchTimerRef.current = window.setInterval(() => {
        void runInspection("ssh_ro", true);
      }, secs * 1000);
    },
    [watchIntervalSecs, sshTarget, stopLiveWatch, runInspection, t]
  );

  const handleTestSsh = useCallback(async () => {
    const trimmed = sshTarget.trim();
    if (!trimmed) {
      setValidationHint(t("harness.sshEmptyErr"));
      return;
    }
    setTestingSsh(true);
    setSshTestResult(null);
    setSshTestError(null);
    setValidationHint(null);
    try {
      const res = await testSshConnection({
        sshTarget: trimmed,
        strictHostKey,
      });
      setSshTestResult(res);
    } catch (err) {
      setSshTestError(err instanceof Error ? err.message : String(err));
    } finally {
      setTestingSsh(false);
    }
  }, [sshTarget, strictHostKey, t]);

  const handleSaveHostProfile = useCallback(async () => {
    const target = sshTarget.trim();
    if (!target) {
      setValidationHint(t("harness.sshEmptyErr"));
      return;
    }
    const label = profileLabel.trim() || target;
    setValidationHint(null);
    try {
      const updated = await saveHostProfile({
        id: "",
        label,
        sshTarget: target,
        logFile: remoteLogPath.trim() || null,
        strictHostKey,
      });
      setSavedHosts(updated);
      setProfileLabel("");
    } catch (err) {
      setValidationHint(err instanceof Error ? err.message : String(err));
    }
  }, [profileLabel, remoteLogPath, sshTarget, strictHostKey, t]);

  const handleLoadHostProfile = (profile: SavedHostProfile) => {
    setSshTarget(profile.sshTarget);
    setRemoteLogPath(profile.logFile ?? "");
    setStrictHostKey(profile.strictHostKey);
    setSshTestResult(null);
    setSshTestError(null);
    setValidationHint(null);
  };

  const handleDeleteHostProfile = useCallback(async (id: string) => {
    try {
      const updated = await deleteHostProfile(id);
      setSavedHosts(updated);
    } catch (err) {
      setValidationHint(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const handleExportHarness = useCallback(
    async (format: HarnessExportFormat) => {
      if (!report) return;
      setExportingFormat(format);
      setExportFeedback(null);
      try {
        const res = await exportHarnessReport({
          report,
          format,
          fileName: buildHarnessExportFilename(format),
        });
        setExportFeedback({
          kind: "ok",
          message: t("scanner.exportOk", {
            format: res.format.toUpperCase(),
            bytes: formatNumber(res.bytesWritten),
          }),
          outputPath: res.outputPath,
          sha256: res.sha256,
        });
      } catch (err) {
        setExportFeedback({
          kind: "error",
          message: err instanceof Error ? err.message : String(err),
        });
      } finally {
        setExportingFormat(null);
      }
    },
    [formatNumber, report, t]
  );

  const handlePickLocalLog = useCallback(async (target: "log" | "dns") => {
    try {
      const selected = await pickLogFile();
      if (selected) {
        if (target === "dns") {
          setLocalDnsLogFile(selected);
        } else {
          setLocalLogFile(selected);
        }
      }
    } catch (err) {
      setValidationHint(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const handleSwitchMode = (nextMode: HarnessMode) => {
    if (nextMode !== "ssh_ro") {
      stopLiveWatch();
    }
    setValidationHint(null);
    setMode(nextMode);
  };

  const procCount = report?.processes?.total_observed ?? 0;
  const procFlagged = report?.processes?.suspicious_count ?? 0;
  const sockCount = report?.sockets?.total_observed ?? 0;
  const sockFlagged = report?.sockets?.suspicious_count ?? 0;
  const dnsSuspects =
    (report?.dns_analysis?.dga_suspects ?? 0) +
    (report?.dns_analysis?.beaconing_suspects ?? 0);
  const dnsQueries = report?.dns_analysis?.total_queries ?? 0;
  const dnsDomains = report?.dns_analysis?.unique_domains ?? 0;
  const quarantinedCount = report?.prompt_injection_quarantined_count ?? 0;
  const secretsRedacted = report?.secrets_redacted_count ?? 0;

  const allProcesses = report?.processes?.processes ?? [];
  const visibleProcesses = showAllRows
    ? allProcesses
    : allProcesses.slice(0, DEFAULT_ROW_LIMIT);

  const allSockets = report?.sockets?.sockets ?? [];
  const visibleSockets = showAllRows
    ? allSockets
    : allSockets.slice(0, DEFAULT_ROW_LIMIT);

  const allDns = report?.dns_analysis?.analyses ?? [];
  const visibleDns = showAllRows ? allDns : allDns.slice(0, DEFAULT_ROW_LIMIT);

  return (
    <div className="page-grid">
      {/* Crisp 3-Mode Segmented Pill Bar */}
      <div
        className="mode-pill-bar"
        role="tablist"
        aria-label={t("topbar.harness")}
      >
        <button
          type="button"
          role="tab"
          aria-selected={mode === "local"}
          className={`mode-pill${mode === "local" ? " active" : ""}`}
          onClick={() => handleSwitchMode("local")}
        >
          <HardDrive size={14} />
          <span>{t("harness.modeLocal")}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === "ssh_ro"}
          className={`mode-pill${mode === "ssh_ro" ? " active" : ""}`}
          onClick={() => handleSwitchMode("ssh_ro")}
        >
          <Server size={14} />
          <span>{t("harness.modeRemote")}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === "watch_server"}
          className={`mode-pill${mode === "watch_server" ? " active" : ""}`}
          onClick={() => handleSwitchMode("watch_server")}
        >
          <Radio size={14} />
          <span>{t("harness.modeWatch")}</span>
        </button>
      </div>

      {/* Mode 1: Local Host */}
      {mode === "local" && (
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title panel-heading-inline">
              <Network size={16} className="icon-accent" />
              <span>{t("harness.localTitle")}</span>
            </h2>
            <span className="badge badge-safe">
              <ShieldCheck size={12} />
              <span>{t("badge.readOnly")} · NET TX: 0 B</span>
            </span>
          </div>

          <div className="panel-body">
            <div className="toolbar">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void runInspection("local", false)}
                disabled={status === "loading"}
              >
                <Play size={14} />
                <span>
                  {status === "loading"
                    ? t("harness.inspecting")
                    : t("harness.inspectHost")}
                </span>
              </button>

              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => void handlePickLocalLog("log")}
                disabled={status === "loading"}
              >
                <FileSearch size={14} />
                <span>{t("harness.pickLog")}</span>
              </button>

              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => void handlePickLocalLog("dns")}
                disabled={status === "loading"}
              >
                <Globe size={14} />
                <span>{t("harness.pickDnsLog")}</span>
              </button>
            </div>

            <div className="harness-aux-grid">
              <input
                type="text"
                inputMode="numeric"
                className="input-field mono-tech"
                value={pidInput}
                onChange={(e) =>
                  setPidInput(e.target.value.replace(/[^0-9]/g, ""))
                }
                placeholder={t("harness.pidPlaceholder")}
                aria-label={t("harness.pidPlaceholder")}
              />
              <input
                type="text"
                className="input-field"
                value={localFilter}
                onChange={(e) => setLocalFilter(e.target.value)}
                placeholder={t("harness.filterPlaceholder")}
                aria-label={t("harness.filterPlaceholder")}
              />
            </div>

            {localLogFile && (
              <div className="harness-path-chip">
                <span className="mono-tech truncate-inline" title={localLogFile}>
                  LOG: {localLogFile}
                </span>
                <button
                  type="button"
                  className="btn btn-ghost btn-xs"
                  onClick={() => setLocalLogFile(null)}
                  title={t("harness.clearLog")}
                  aria-label={t("harness.clearLog")}
                >
                  <X size={12} />
                </button>
              </div>
            )}

            {localDnsLogFile && (
              <div className="harness-path-chip">
                <span
                  className="mono-tech truncate-inline"
                  title={localDnsLogFile}
                >
                  DNS: {localDnsLogFile}
                </span>
                <button
                  type="button"
                  className="btn btn-ghost btn-xs"
                  onClick={() => setLocalDnsLogFile(null)}
                  title={t("harness.clearLog")}
                  aria-label={t("harness.clearLog")}
                >
                  <X size={12} />
                </button>
              </div>
            )}

            {validationHint && (
              <div role="status" className="hint-banner">
                <AlertTriangle size={14} className="icon-accent" />
                <span>{validationHint}</span>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Mode 2: Remote VPS (SSH RO) */}
      {mode === "ssh_ro" && (
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title panel-heading-inline">
              <Server size={16} className="icon-accent" />
              <span>{t("harness.remoteTitle")}</span>
            </h2>
            <div className="row-wrap">
              {isRefreshing && (
                <span className="badge badge-info">
                  <RefreshCw size={11} className="spin-inline" />
                  <span>{t("harness.refreshing")}</span>
                </span>
              )}
              {watchIntervalSecs !== null ? (
                <span className="badge badge-copper">
                  <span className="status-dot status-dot-emerald" />
                  <span>
                    {t("harness.watchLiveMeta", {
                      secs: watchIntervalSecs,
                      cycle: watchCycle,
                    })}
                  </span>
                </span>
              ) : (
                <span className="badge badge-neutral">
                  <span>BatchMode=yes · ForwardAgent=no</span>
                </span>
              )}
            </div>
          </div>

          <div className="panel-body">
            {/* Saved Host Profiles (non-secret metadata only) */}
            <div className="saved-profiles-bar">
              <span className="field-label">{t("harness.savedProfiles")}:</span>
              {savedHosts.length === 0 ? (
                <span className="mono-xs text-muted">
                  {t("harness.noSavedProfiles")}
                </span>
              ) : (
                savedHosts.map((profile) => (
                  <span key={profile.id} className="saved-profile-chip">
                    <button
                      type="button"
                      className="saved-profile-load"
                      onClick={() => handleLoadHostProfile(profile)}
                      title={`${profile.sshTarget}${profile.logFile ? ` · ${profile.logFile}` : ""}`}
                    >
                      {profile.label}
                    </button>
                    <button
                      type="button"
                      className="saved-profile-del"
                      onClick={() => void handleDeleteHostProfile(profile.id)}
                      title={t("harness.deleteProfile", {
                        label: profile.label,
                      })}
                      aria-label={t("harness.deleteProfile", {
                        label: profile.label,
                      })}
                    >
                      <X size={11} />
                    </button>
                  </span>
                ))
              )}
            </div>

            <div className="harness-form-grid">
              <label className="stack-sm">
                <span className="field-label">{t("harness.sshTargetLabel")}</span>
                <input
                  type="text"
                  className="input-field mono-tech"
                  value={sshTarget}
                  onChange={(e) => {
                    setSshTarget(e.target.value);
                    if (validationHint) setValidationHint(null);
                  }}
                  placeholder={t("harness.sshTargetPlaceholder")}
                />
              </label>

              <label className="stack-sm">
                <span className="field-label">{t("harness.remoteLogLabel")}</span>
                <input
                  type="text"
                  className="input-field mono-tech"
                  value={remoteLogPath}
                  onChange={(e) => setRemoteLogPath(e.target.value)}
                  placeholder={t("harness.remoteLogPlaceholder")}
                />
              </label>
            </div>

            <div className="harness-aux-grid">
              <input
                type="text"
                inputMode="numeric"
                className="input-field mono-tech"
                value={pidInput}
                onChange={(e) =>
                  setPidInput(e.target.value.replace(/[^0-9]/g, ""))
                }
                placeholder={t("harness.pidPlaceholder")}
                aria-label={t("harness.pidPlaceholder")}
              />
              <div className="row-wrap">
                <input
                  type="text"
                  className="input-field flex-grow-input"
                  value={profileLabel}
                  onChange={(e) => setProfileLabel(e.target.value)}
                  placeholder={t("harness.profileLabelPlaceholder")}
                  aria-label={t("harness.profileLabelPlaceholder")}
                />
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => void handleSaveHostProfile()}
                >
                  <BookmarkPlus size={13} />
                  <span>{t("harness.saveProfile")}</span>
                </button>
              </div>
            </div>

            <div className="row-between-wrap">
              <div className="toolbar">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => void runInspection("ssh_ro", false)}
                  disabled={status === "loading"}
                >
                  <Play size={14} />
                  <span>
                    {status === "loading"
                      ? t("harness.inspecting")
                      : t("harness.inspectVps")}
                  </span>
                </button>

                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => void handleTestSsh()}
                  disabled={testingSsh || status === "loading"}
                >
                  <PlugZap size={14} />
                  <span>
                    {testingSsh
                      ? t("harness.testingSsh")
                      : t("harness.testSsh")}
                  </span>
                </button>

                <button
                  type="button"
                  className={`btn btn-sm ${
                    watchIntervalSecs === 30 ? "btn-primary" : "btn-ghost"
                  }`}
                  aria-pressed={watchIntervalSecs === 30}
                  onClick={() => handleToggleLiveWatch(30)}
                >
                  {watchIntervalSecs === 30 ? (
                    <Square size={12} />
                  ) : (
                    <Radio size={13} />
                  )}
                  <span>
                    {watchIntervalSecs === 30
                      ? t("harness.stopWatch")
                      : t("harness.watch30s")}
                  </span>
                </button>

                <button
                  type="button"
                  className={`btn btn-sm ${
                    watchIntervalSecs === 60 ? "btn-primary" : "btn-ghost"
                  }`}
                  aria-pressed={watchIntervalSecs === 60}
                  onClick={() => handleToggleLiveWatch(60)}
                >
                  {watchIntervalSecs === 60 ? (
                    <Square size={12} />
                  ) : (
                    <Radio size={13} />
                  )}
                  <span>
                    {watchIntervalSecs === 60
                      ? t("harness.stopWatch")
                      : t("harness.watch60s")}
                  </span>
                </button>
              </div>

              <label className="inline-check-label">
                <input
                  type="checkbox"
                  className="inline-check-input"
                  checked={strictHostKey}
                  onChange={(e) => setStrictHostKey(e.target.checked)}
                />
                <span>{t("harness.strictHostKey")}</span>
              </label>
            </div>

            {sshTestResult && (
              <div
                role="status"
                className={`export-banner ${
                  sshTestResult.reachable
                    ? "export-banner-ok"
                    : "export-banner-err"
                }`}
              >
                <span
                  className={
                    sshTestResult.reachable ? "text-emerald" : "text-crimson"
                  }
                >
                  {sshTestResult.reachable
                    ? t("harness.sshReachable", {
                        user: sshTestResult.remote_user ?? "unknown",
                        uname: sshTestResult.remote_uname ?? "remote",
                        ms: sshTestResult.latency_ms,
                        tx: sshTestResult.ssh_tx_bytes,
                      })
                    : t("harness.sshUnreachable", {
                        ms: sshTestResult.latency_ms,
                        detail: sshTestResult.detail,
                      })}
                </span>
              </div>
            )}

            {sshTestError && (
              <div role="alert" className="export-banner export-banner-err">
                <span className="text-crimson">{sshTestError}</span>
              </div>
            )}

            {validationHint && (
              <div role="status" className="hint-banner">
                <AlertTriangle size={14} className="icon-accent" />
                <span>{validationHint}</span>
              </div>
            )}

            <button
              type="button"
              className="collapsible-toggle"
              onClick={() => setShowRoSetup((prev) => !prev)}
              aria-expanded={showRoSetup}
            >
              <span className="collapsible-toggle-left">
                {showRoSetup ? (
                  <ChevronDown size={14} />
                ) : (
                  <ChevronRight size={14} />
                )}
                <Terminal size={14} className="icon-accent" />
                <span>{t("harness.setupToggle")}</span>
              </span>
              <span className="mono-xs text-muted">{t("harness.setupHint")}</span>
            </button>

            {showRoSetup && templates && (
              <div className="stack-sm">
                <div className="row-between">
                  <span className="field-label">setup-vaegis-ro.sh</span>
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() =>
                      void handleCopy("ro-setup", templates.vps_ro_setup_script)
                    }
                  >
                    {copiedId === "ro-setup" ? (
                      <Check size={12} />
                    ) : (
                      <Copy size={12} />
                    )}
                    <span>
                      {copiedId === "ro-setup" ? t("cta.copied") : t("cta.copy")}
                    </span>
                  </button>
                </div>
                <pre className="diff-block">{templates.vps_ro_setup_script}</pre>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Mode 3: 24/7 Watch Server */}
      {mode === "watch_server" && (
        <section className="panel panel-gold">
          <div className="panel-header">
            <h2 className="panel-title panel-heading-inline">
              <Radio size={16} className="icon-accent" />
              <span>{t("harness.watchTitle")}</span>
            </h2>
            <span className="badge badge-copper">
              <span>{t("harness.watchInvariants")}</span>
            </span>
          </div>

          <div className="panel-body">
            <div className="harness-form-grid">
              <label className="stack-sm">
                <span className="field-label">{t("harness.watchTargetLabel")}</span>
                <input
                  type="text"
                  className="input-field mono-tech"
                  value={watchTargetInput}
                  onChange={(e) => setWatchTargetInput(e.target.value)}
                  placeholder={t("harness.sshTargetPlaceholder")}
                />
              </label>

              <label className="stack-sm">
                <span className="field-label">{t("harness.watchWebhookLabel")}</span>
                <input
                  type="text"
                  className="input-field mono-tech"
                  value={watchWebhook}
                  onChange={(e) => setWatchWebhook(e.target.value)}
                  placeholder={t("harness.watchWebhookPlaceholder")}
                />
              </label>
            </div>

            <div className="toolbar">
              <label className="inline-select-label">
                <span>{t("harness.watchIntervalLabel")}</span>
                <select
                  className="select-field select-compact"
                  value={watchPeriod}
                  onChange={(e) => setWatchPeriod(Number(e.target.value))}
                >
                  <option value={30}>30s</option>
                  <option value={60}>60s</option>
                  <option value={300}>300s</option>
                  <option value={900}>900s</option>
                </select>
              </label>

              <button
                type="button"
                className="btn btn-primary"
                onClick={() =>
                  void loadTemplates(watchTargetInput, watchPeriod, watchWebhook)
                }
                disabled={templatesLoading}
              >
                <Terminal size={14} />
                <span>{t("harness.watchGenerate")}</span>
              </button>
            </div>

            {templatesError && (
              <div role="status" className="hint-banner">
                <AlertTriangle size={14} className="icon-accent" />
                <span>{templatesError}</span>
              </div>
            )}

            {templates && (
              <div className="stack-md">
                <div className="stack-sm">
                  <div className="row-between">
                    <span className="field-label">{t("harness.watchCliTitle")}</span>
                    <button
                      type="button"
                      className="btn btn-ghost btn-xs"
                      onClick={() =>
                        void handleCopy("watch-cli", templates.watch_cli_command)
                      }
                    >
                      {copiedId === "watch-cli" ? (
                        <Check size={12} />
                      ) : (
                        <Copy size={12} />
                      )}
                      <span>
                        {copiedId === "watch-cli" ? t("cta.copied") : t("cta.copy")}
                      </span>
                    </button>
                  </div>
                  <pre className="diff-block">{templates.watch_cli_command}</pre>
                </div>

                <div className="stack-sm">
                  <div className="row-between">
                    <span className="field-label">
                      {t("harness.watchSystemdTitle")}
                    </span>
                    <button
                      type="button"
                      className="btn btn-ghost btn-xs"
                      onClick={() =>
                        void handleCopy(
                          "watch-systemd",
                          templates.watch_systemd_unit
                        )
                      }
                    >
                      {copiedId === "watch-systemd" ? (
                        <Check size={12} />
                      ) : (
                        <Copy size={12} />
                      )}
                      <span>
                        {copiedId === "watch-systemd"
                          ? t("cta.copied")
                          : t("cta.copy")}
                      </span>
                    </button>
                  </div>
                  <pre className="diff-block">{templates.watch_systemd_unit}</pre>
                </div>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Results Surface (Local Host & Remote VPS modes) */}
      {mode !== "watch_server" && (
        <StateShell
          status={status}
          loadingLabel={t("harness.loading")}
          emptyTitle={
            mode === "ssh_ro"
              ? t("harness.remoteEmptyTitle")
              : t("harness.emptyTitle")
          }
          emptyDescription={
            mode === "ssh_ro"
              ? t("harness.remoteEmptyDesc")
              : t("harness.emptyDesc")
          }
          errorMessage={error}
          onRetry={() =>
            void runInspection(mode === "ssh_ro" ? "ssh_ro" : "local", false)
          }
        >
          {report && (
            <>
              {/* 4-Card KPI Strip */}
              <section className="kpi-strip">
                <article className="kpi-card">
                  <div className="kpi-label">
                    <span>{t("harness.kpiProcesses")}</span>
                    <Activity size={14} className="icon-accent" />
                  </div>
                  <div className="kpi-value">{formatNumber(procCount)}</div>
                  <div className="kpi-meta">
                    {t("harness.suspiciousMeta", { count: procFlagged })}
                  </div>
                </article>

                <article className="kpi-card">
                  <div className="kpi-label">
                    <span>{t("harness.kpiSockets")}</span>
                    <Network size={14} className="icon-accent" />
                  </div>
                  <div className="kpi-value">{formatNumber(sockCount)}</div>
                  <div className="kpi-meta">
                    {t("harness.suspiciousMeta", { count: sockFlagged })}
                  </div>
                </article>

                <article className="kpi-card">
                  <div className="kpi-label">
                    <span>{t("harness.kpiDns")}</span>
                    <Globe size={14} className="icon-accent" />
                  </div>
                  <div
                    className={`kpi-value ${
                      dnsSuspects > 0 ? "text-crimson" : "text-emerald"
                    }`}
                  >
                    {formatNumber(dnsSuspects)}
                  </div>
                  <div className="kpi-meta">
                    {t("harness.dnsMeta", {
                      queries: dnsQueries,
                      domains: dnsDomains,
                    })}
                  </div>
                </article>

                <article className="kpi-card">
                  <div className="kpi-label">
                    <span>{t("harness.kpiQuarantine")}</span>
                    {quarantinedCount > 0 ? (
                      <ShieldAlert size={14} className="icon-crimson" />
                    ) : (
                      <ShieldCheck size={14} className="icon-emerald" />
                    )}
                  </div>
                  <div
                    className={`kpi-value ${
                      quarantinedCount > 0 ? "text-amber" : "text-emerald"
                    }`}
                  >
                    {formatNumber(quarantinedCount)}
                  </div>
                  <div className="kpi-meta">
                    {t("harness.quarantineMeta", { secrets: secretsRedacted })}
                  </div>
                </article>
              </section>

              {/* Findings Panel + Honest SSH TX / Telemetry Egress + Export JSON/HTML */}
              <section className="panel">
                <div className="panel-header">
                  <h3 className="panel-title">
                    {t("harness.findingsTitle", {
                      count: report.findings.length,
                    })}
                  </h3>
                  <div className="row-wrap">
                    <div className="row-stats">
                      <span>{report.target}</span>
                      <span>
                        {report.tool_steps_executed}/{report.max_tool_steps} tools
                      </span>
                      <span>{report.elapsed_ms.toFixed(1)} ms</span>
                      <span>
                        {report.mode === "ssh_ro"
                          ? t("harness.sshTxMeta", {
                              sshTx: report.ssh_tx_bytes ?? 0,
                              egress: report.telemetry_egress_bytes ?? 0,
                            })
                          : `NET TX: ${report.telemetry_egress_bytes ?? report.net_tx_bytes} B`}
                      </span>
                    </div>
                    <button
                      type="button"
                      className="btn btn-ghost btn-xs"
                      onClick={() => void handleExportHarness("json")}
                      disabled={exportingFormat !== null}
                    >
                      <Download size={12} />
                      <span>
                        {exportingFormat === "json"
                          ? t("cta.exporting")
                          : t("harness.exportJson")}
                      </span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost btn-xs"
                      onClick={() => void handleExportHarness("html")}
                      disabled={exportingFormat !== null}
                    >
                      <Download size={12} />
                      <span>
                        {exportingFormat === "html"
                          ? t("cta.exporting")
                          : t("harness.exportHtml")}
                      </span>
                    </button>
                  </div>
                </div>

                <div className="panel-body">
                  {exportFeedback && (
                    <div
                      className={`export-banner ${
                        exportFeedback.kind === "ok"
                          ? "export-banner-ok"
                          : "export-banner-err"
                      }`}
                    >
                      <div
                        className={`font-semibold ${
                          exportFeedback.kind === "ok"
                            ? "text-emerald"
                            : "text-crimson"
                        }`}
                      >
                        {exportFeedback.message}
                      </div>
                      {exportFeedback.outputPath && (
                        <div className="row-between-wrap">
                          <span className="mono-tech hash-value">
                            {exportFeedback.outputPath}
                          </span>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() =>
                              void handleCopy(
                                "harness-export-path",
                                exportFeedback.outputPath!
                              )
                            }
                          >
                            {copiedId === "harness-export-path" ? (
                              <Check size={11} />
                            ) : (
                              <Copy size={11} />
                            )}
                            <span>
                              {copiedId === "harness-export-path"
                                ? t("cta.copied")
                                : t("scanner.copyPath")}
                            </span>
                          </button>
                        </div>
                      )}
                      {exportFeedback.sha256 && (
                        <div className="mono-tech hash-value">
                          SHA-256: {exportFeedback.sha256}
                        </div>
                      )}
                    </div>
                  )}

                  {report.batch_summary && (
                    <div className="vault-path-box">
                      {report.batch_summary.summary_note}
                    </div>
                  )}

                  {report.findings.length === 0 ? (
                    <div className="row-wrap text-secondary">
                      <ShieldCheck size={15} className="icon-emerald" />
                      <span>{t("harness.findingsClean")}</span>
                    </div>
                  ) : (
                    <div className="stack-sm">
                      {report.findings.map((finding: HarnessFinding) => (
                        <article key={finding.id} className="rag-card">
                          <div className="row-between-wrap">
                            <div className="row-wrap">
                              <span
                                className={severityBadgeClass(finding.severity)}
                              >
                                {finding.severity}
                              </span>
                              <span className={tierBadgeClass(finding.tier)}>
                                {finding.tier}
                              </span>
                              <span
                                className={`badge ${
                                  finding.verification_status === "VERIFIED"
                                    ? "badge-safe"
                                    : "badge-warn"
                                }`}
                              >
                                <Check size={11} />
                                <span>
                                  {finding.verification_status === "VERIFIED"
                                    ? t("harness.verified")
                                    : t("harness.unverified")}
                                </span>
                              </span>
                              {finding.prompt_injection_detected && (
                                <span className="badge badge-warn">
                                  <ShieldAlert size={11} />
                                  <span>{t("harness.quarantinedBadge")}</span>
                                </span>
                              )}
                              {finding.mitre_attack && (
                                <span className="badge badge-neutral mono-tech">
                                  {finding.mitre_attack}
                                </span>
                              )}
                            </div>
                            <span className="mono-xs text-muted">
                              {finding.id}
                            </span>
                          </div>

                          <div className="alert-row-title">{finding.title}</div>

                          <pre
                            className={`diff-block diff-block-wrap${
                              finding.prompt_injection_detected
                                ? " harness-quarantine-quote"
                                : ""
                            }`}
                          >
                            {finding.evidence_quote}
                          </pre>

                          <div className="row-between-wrap">
                            <span className="field-label">
                              {t("harness.containmentLabel")}
                            </span>
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              onClick={() =>
                                void handleCopy(
                                  `cmd-${finding.id}`,
                                  finding.suggested_containment_cmd
                                )
                              }
                            >
                              {copiedId === `cmd-${finding.id}` ? (
                                <Check size={12} />
                              ) : (
                                <Copy size={12} />
                              )}
                              <span>
                                {copiedId === `cmd-${finding.id}`
                                  ? t("cta.copied")
                                  : t("cta.copy")}
                              </span>
                            </button>
                          </div>
                          <code className="harness-cmd-box">
                            {finding.suggested_containment_cmd}
                          </code>
                        </article>
                      ))}
                    </div>
                  )}
                </div>
              </section>

              {/* Raw Telemetry Details (Processes / Sockets / DNS / Log Slice) */}
              <section className="panel">
                <div className="panel-header">
                  <div className="pill-row">
                    <button
                      type="button"
                      className={`btn btn-sm ${
                        detailTab === "processes" ? "btn-primary" : "btn-ghost"
                      }`}
                      aria-pressed={detailTab === "processes"}
                      onClick={() => {
                        setDetailTab("processes");
                        setShowAllRows(false);
                      }}
                    >
                      {t("harness.subtabProcesses", {
                        count: allProcesses.length,
                      })}
                    </button>
                    <button
                      type="button"
                      className={`btn btn-sm ${
                        detailTab === "sockets" ? "btn-primary" : "btn-ghost"
                      }`}
                      aria-pressed={detailTab === "sockets"}
                      onClick={() => {
                        setDetailTab("sockets");
                        setShowAllRows(false);
                      }}
                    >
                      {t("harness.subtabSockets", {
                        count: allSockets.length,
                      })}
                    </button>
                    {report.dns_analysis && (
                      <button
                        type="button"
                        className={`btn btn-sm ${
                          detailTab === "dns" ? "btn-primary" : "btn-ghost"
                        }`}
                        aria-pressed={detailTab === "dns"}
                        onClick={() => {
                          setDetailTab("dns");
                          setShowAllRows(false);
                        }}
                      >
                        {t("harness.subtabDns", {
                          count: allDns.length,
                        })}
                      </button>
                    )}
                    {report.log_slice && (
                      <button
                        type="button"
                        className={`btn btn-sm ${
                          detailTab === "logs" ? "btn-primary" : "btn-ghost"
                        }`}
                        aria-pressed={detailTab === "logs"}
                        onClick={() => setDetailTab("logs")}
                      >
                        {t("harness.subtabLogs", {
                          count: report.log_slice.lines.length,
                        })}
                      </button>
                    )}
                  </div>
                </div>

                <div className="panel-body panel-body-flush">
                  {detailTab === "processes" && (
                    <>
                      <div className="table-wrap table-scroll-bounded">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>{t("harness.colPid")}</th>
                              <th>{t("harness.colProcess")}</th>
                              <th>{t("harness.colLineage")}</th>
                              <th>{t("harness.colSha256")}</th>
                              <th>{t("harness.colFlags")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {visibleProcesses.map((proc) => (
                              <tr key={proc.pid}>
                                <td className="mono-tech">{proc.pid}</td>
                                <td>
                                  <div className="font-semibold">{proc.name}</div>
                                  {proc.exe_path && (
                                    <div className="mono-xs text-muted">
                                      {proc.exe_path}
                                    </div>
                                  )}
                                </td>
                                <td className="mono-xs text-secondary">
                                  {proc.lineage.join(" → ")}
                                </td>
                                <td className="mono-xs text-muted">
                                  {proc.exe_sha256
                                    ? `${proc.exe_sha256.slice(0, 16)}…`
                                    : "—"}
                                </td>
                                <td>
                                  {proc.suspicious_reasons.length > 0 ? (
                                    <span className="badge badge-high">
                                      {proc.suspicious_reasons.join(", ")}
                                    </span>
                                  ) : (
                                    <span className="badge badge-safe">
                                      {t("badge.safe")}
                                    </span>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      {allProcesses.length > DEFAULT_ROW_LIMIT && (
                        <div className="table-footer-bar">
                          <span>
                            {t("harness.showingRows", {
                              shown: visibleProcesses.length,
                              total: allProcesses.length,
                            })}
                          </span>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() => setShowAllRows((prev) => !prev)}
                          >
                            {showAllRows
                              ? t("harness.collapseRows")
                              : t("harness.showAllRows", {
                                  total: allProcesses.length,
                                })}
                          </button>
                        </div>
                      )}
                    </>
                  )}

                  {detailTab === "sockets" && (
                    <>
                      <div className="table-wrap table-scroll-bounded">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>{t("harness.colProto")}</th>
                              <th>{t("harness.colLocal")}</th>
                              <th>{t("harness.colRemote")}</th>
                              <th>{t("harness.colState")}</th>
                              <th>{t("harness.colProcess")}</th>
                              <th>{t("harness.colFlags")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {visibleSockets.map((sock, idx) => (
                              <tr
                                key={`${sock.proto}-${sock.local_addr}-${sock.remote_addr}-${idx}`}
                              >
                                <td className="mono-tech">{sock.proto}</td>
                                <td className="mono-xs">{sock.local_addr}</td>
                                <td className="mono-xs">{sock.remote_addr}</td>
                                <td>
                                  <span className="badge badge-neutral">
                                    {sock.state}
                                  </span>
                                </td>
                                <td className="mono-xs">
                                  {sock.proc_name}
                                  {sock.pid !== null ? ` (${sock.pid})` : ""}
                                </td>
                                <td>
                                  {sock.suspicious_reasons.length > 0 ? (
                                    <span className="badge badge-high">
                                      {sock.suspicious_reasons.join(", ")}
                                    </span>
                                  ) : (
                                    <span className="badge badge-safe">
                                      {t("badge.safe")}
                                    </span>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      {allSockets.length > DEFAULT_ROW_LIMIT && (
                        <div className="table-footer-bar">
                          <span>
                            {t("harness.showingRows", {
                              shown: visibleSockets.length,
                              total: allSockets.length,
                            })}
                          </span>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() => setShowAllRows((prev) => !prev)}
                          >
                            {showAllRows
                              ? t("harness.collapseRows")
                              : t("harness.showAllRows", {
                                  total: allSockets.length,
                                })}
                          </button>
                        </div>
                      )}
                    </>
                  )}

                  {detailTab === "dns" && report.dns_analysis && (
                    <>
                      <div className="table-wrap table-scroll-bounded">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>{t("harness.colDomain")}</th>
                              <th>{t("harness.colQueries")}</th>
                              <th>{t("harness.colEntropy")}</th>
                              <th>{t("harness.colIntervalCv")}</th>
                              <th>{t("harness.colFlags")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {visibleDns.map((d) => (
                              <tr key={d.domain}>
                                <td className="mono-tech">{d.domain}</td>
                                <td className="mono-tech">{d.query_count}</td>
                                <td className="mono-tech">
                                  {d.shannon_entropy.toFixed(3)}
                                </td>
                                <td className="mono-tech">
                                  {d.interval_cv !== null
                                    ? d.interval_cv.toFixed(4)
                                    : "—"}
                                </td>
                                <td>
                                  <div className="row-wrap">
                                    {d.dga_suspect && (
                                      <span className="badge badge-high">
                                        DGA
                                      </span>
                                    )}
                                    {d.beaconing_suspect && (
                                      <span className="badge badge-critical">
                                        C2 Beacon
                                      </span>
                                    )}
                                    {!d.dga_suspect && !d.beaconing_suspect && (
                                      <span className="badge badge-safe">
                                        {t("badge.safe")}
                                      </span>
                                    )}
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      {allDns.length > DEFAULT_ROW_LIMIT && (
                        <div className="table-footer-bar">
                          <span>
                            {t("harness.showingRows", {
                              shown: visibleDns.length,
                              total: allDns.length,
                            })}
                          </span>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() => setShowAllRows((prev) => !prev)}
                          >
                            {showAllRows
                              ? t("harness.collapseRows")
                              : t("harness.showAllRows", {
                                  total: allDns.length,
                                })}
                          </button>
                        </div>
                      )}
                    </>
                  )}

                  {detailTab === "logs" && report.log_slice && (
                    <div className="table-wrap table-scroll-bounded">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>{t("harness.colLine")}</th>
                            <th>{t("harness.colFlags")}</th>
                            <th>{t("harness.signalsCol")}</th>
                            <th>{t("harness.colLogContent")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {report.log_slice.lines.map((ln) => (
                            <tr key={ln.line_number}>
                              <td className="mono-tech">{ln.line_number}</td>
                              <td>
                                {ln.prompt_injection_detected ? (
                                  <span className="badge badge-warn">
                                    {t("harness.quarantinedBadge")}
                                  </span>
                                ) : ln.redaction_count > 0 ? (
                                  <span className="badge badge-medium">
                                    {ln.redaction_count} redacted
                                  </span>
                                ) : (
                                  <span className="badge badge-safe">
                                    {t("badge.safe")}
                                  </span>
                                )}
                              </td>
                              <td>
                                {ln.matched_signals &&
                                ln.matched_signals.length > 0 ? (
                                  <div className="pill-row">
                                    {ln.matched_signals.map((sig, sidx) => (
                                      <span
                                        key={`${ln.line_number}-${sig}-${sidx}`}
                                        className="badge badge-copper mono-tech"
                                      >
                                        {sig}
                                      </span>
                                    ))}
                                  </div>
                                ) : (
                                  <span className="text-muted">—</span>
                                )}
                              </td>
                              <td className="mono-xs">{ln.content}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </section>
            </>
          )}
        </StateShell>
      )}
    </div>
  );
}
