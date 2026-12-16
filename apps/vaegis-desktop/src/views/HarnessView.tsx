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
  MessageSquare,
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
  deleteFleetHost,
  deleteHostProfile,
  exportHarnessReport,
  getFleetHosts,
  getHarnessTemplates,
  getSavedHosts,
  importSshConfigHosts,
  pickLogFile,
  runFleetHarnessCmd,
  runHostHarness,
  saveFleetHost,
  saveHostProfile,
  testSshConnection,
} from "../lib/ipc";
import type {
  FleetCorrelationDto,
  FleetHostEntry,
  FleetReport,
  HarnessExportFormat,
  HarnessFinding,
  HarnessMode,
  HarnessReport,
  HarnessSeverity,
  HarnessTemplatesResponse,
  LocalChatAttachedContextDto,
  SavedHostProfile,
  SshConnectivityResult,
  ViewStatus,
} from "../lib/types";

type DetailSubtab =
  | "flows"
  | "ips"
  | "packages"
  | "processes"
  | "sockets"
  | "dns"
  | "logs"
  | "trace";

type FlowFilter = "all" | "outbound_pub" | "inbound" | "listen" | "new_only";

function formatCompactBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(0)} KB`;
  }
  return `${bytes} B`;
}

function formatCompactUptime(secs: number): string {
  const days = Math.floor(secs / 86400);
  const hours = Math.floor((secs % 86400) / 3600);
  const mins = Math.floor((secs % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

export interface HarnessViewProps {
  inspectLocalTrigger?: number;
  onAskInChat?: (
    ctx: LocalChatAttachedContextDto,
    starterPrompt?: string
  ) => void;
  onOpenInLogForensics?: (paths: string[]) => void;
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

function fleetCorrelationSeverityClass(severity: string): string {
  switch (severity.toUpperCase()) {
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

function buildFleetCorrelationPlaybook(corr: FleetCorrelationDto): string {
  return [
    `# VAegis Read-Only HITL Fleet Correlation Playbook (${corr.id})`,
    `- Severity: ${corr.severity}`,
    `- Kind: ${corr.kind}`,
    `- Indicator: ${corr.indicator}`,
    `- MITRE ATT&CK: ${corr.mitre_attack}`,
    `- Affected Hosts: ${corr.affected_hosts.join(", ")}`,
    `- Summary: ${corr.summary}`,
    "",
    "## Suggested Read-Only Verification / Containment Command (Review Before Running)",
    "```sh",
    corr.suggested_containment_cmd,
    "```",
  ].join("\n");
}

export function HarnessView({
  inspectLocalTrigger = 0,
  onAskInChat,
  onOpenInLogForensics,
}: HarnessViewProps) {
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

  // Multi-Host SSH Fleet state (shared fleet.toml)
  const [fleetHosts, setFleetHosts] = useState<FleetHostEntry[]>([]);
  const [fleetReport, setFleetReport] = useState<FleetReport | null>(null);
  const [fleetLoading, setFleetLoading] = useState<boolean>(false);
  const [fleetGroupFilter, setFleetGroupFilter] = useState<string>("all");
  const [fleetNewTarget, setFleetNewTarget] = useState<string>("");
  const [fleetNewLabel, setFleetNewLabel] = useState<string>("");
  const [fleetNewGroup, setFleetNewGroup] = useState<string>("prod");
  const [fleetError, setFleetError] = useState<string | null>(null);
  const [selectedFleetHostId, setSelectedFleetHostId] = useState<string | null>(
    null
  );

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
  const [detailTab, setDetailTab] = useState<DetailSubtab>("flows");
  const [flowFilter, setFlowFilter] = useState<FlowFilter>("all");
  const [newFlowKeys, setNewFlowKeys] = useState<string[]>([]);
  const [netThroughput, setNetThroughput] = useState<{
    rxKbps: number;
    txKbps: number;
  } | null>(null);
  const [showAllRows, setShowAllRows] = useState<boolean>(false);
  const prevFlowStateRef = useRef<{ target: string; keys: Set<string> } | null>(
    null
  );
  const prevNetSampleRef = useRef<{
    target: string;
    rx: number;
    tx: number;
    tsMs: number;
  } | null>(null);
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
      try {
        const fHosts = await getFleetHosts();
        if (active) setFleetHosts(fHosts);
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
        // Track Watch-cycle flow diff (`+NEW`) and live Net RX/TX KB/s throughput
        const nextFlowKeys = new Set(
          (res.network_flows?.flows ?? []).map((f) => f.flow_key)
        );
        const prevFlow = prevFlowStateRef.current;
        if (prevFlow && prevFlow.target === res.target && prevFlow.keys.size > 0) {
          const added: string[] = [];
          nextFlowKeys.forEach((k) => {
            if (!prevFlow.keys.has(k)) added.push(k);
          });
          setNewFlowKeys(added);
        } else {
          setNewFlowKeys([]);
        }
        prevFlowStateRef.current = { target: res.target, keys: nextFlowKeys };

        if (res.host_telemetry) {
          const nowMs = Date.now();
          const prevNet = prevNetSampleRef.current;
          if (
            prevNet &&
            prevNet.target === res.target &&
            nowMs - prevNet.tsMs >= 500
          ) {
            const dt = (nowMs - prevNet.tsMs) / 1000;
            const drx = Math.max(
              0,
              res.host_telemetry.net_rx_bytes_total - prevNet.rx
            );
            const dtx = Math.max(
              0,
              res.host_telemetry.net_tx_bytes_total - prevNet.tx
            );
            setNetThroughput({
              rxKbps: drx / dt / 1024,
              txKbps: dtx / dt / 1024,
            });
          } else if (!prevNet || prevNet.target !== res.target) {
            setNetThroughput(null);
          }
          prevNetSampleRef.current = {
            target: res.target,
            rx: res.host_telemetry.net_rx_bytes_total,
            tx: res.host_telemetry.net_tx_bytes_total,
            tsMs: nowMs,
          };
        }

        setReport(res);
        setShowAllRows(false);
        setDetailTab((prev) => {
          if (prev === "dns" && !res.dns_analysis) return "flows";
          if (prev === "logs" && !res.log_slice) return "flows";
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

  const handleImportSshFleet = useCallback(async () => {
    setFleetError(null);
    try {
      const updated = await importSshConfigHosts();
      setFleetHosts(updated);
    } catch (err) {
      setFleetError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const handleAddFleetHost = useCallback(async () => {
    const target = fleetNewTarget.trim();
    if (!target) {
      setFleetError("Enter an SSH target or ~/.ssh/config alias first.");
      return;
    }
    setFleetError(null);
    try {
      const updated = await saveFleetHost({
        id: "",
        label: fleetNewLabel.trim() || target,
        ssh_target: target,
        group: fleetNewGroup.trim() || "default",
        strict_host_key: false,
        enabled: true,
        log_file: null,
      });
      setFleetHosts(updated);
      setFleetNewTarget("");
      setFleetNewLabel("");
    } catch (err) {
      setFleetError(err instanceof Error ? err.message : String(err));
    }
  }, [fleetNewGroup, fleetNewLabel, fleetNewTarget]);

  const handleDeleteFleetHost = useCallback(async (selector: string) => {
    setFleetError(null);
    try {
      const updated = await deleteFleetHost(selector);
      setFleetHosts(updated);
    } catch (err) {
      setFleetError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const handleRunFleetInspect = useCallback(
    async (groupOverride?: string) => {
      setFleetLoading(true);
      setFleetError(null);
      try {
        const effGroup = groupOverride ?? fleetGroupFilter;
        const rep = await runFleetHarnessCmd({
          group: effGroup === "all" ? null : effGroup,
          concurrency: 6,
          timeoutSecs: 15,
        });
        setFleetReport(rep);
        const firstOnline = rep.nodes.find((n) => n.report !== null);
        if (firstOnline?.report) {
          setSelectedFleetHostId(firstOnline.host.id);
          setReport(firstOnline.report);
          setStatus("populated");
        }
      } catch (err) {
        setFleetError(err instanceof Error ? err.message : String(err));
      } finally {
        setFleetLoading(false);
      }
    },
    [fleetGroupFilter]
  );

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
          aria-selected={mode === "fleet"}
          className={`mode-pill${mode === "fleet" ? " active" : ""}`}
          onClick={() => handleSwitchMode("fleet")}
        >
          <Globe size={14} />
          <span>
            Fleet ({fleetHosts.length})
          </span>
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
                {onOpenInLogForensics && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => onOpenInLogForensics([localLogFile])}
                  >
                    {t("harness.openInLogForensics")}
                  </button>
                )}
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
                {onOpenInLogForensics && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => onOpenInLogForensics([localDnsLogFile])}
                  >
                    {t("harness.openInLogForensics")}
                  </button>
                )}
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

      {/* Mode 3: Multi-Host SSH Fleet (Zero-Agent Parallel Pull) */}
      {mode === "fleet" && (
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title panel-heading-inline">
              <Globe size={16} className="icon-accent" />
              <span>Multi-Host SSH Fleet (Zero-Agent Parallel Read-Only)</span>
            </h2>
            <span className="badge badge-safe">
              <ShieldCheck size={12} />
              <span>1-Shot SSH Probe · TELEMETRY TX: 0 B</span>
            </span>
          </div>

          <div className="panel-body stack-md">
            <div className="row-between-wrap">
              <div className="toolbar">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={fleetLoading}
                  onClick={() => void handleRunFleetInspect()}
                >
                  <Play size={14} />
                  <span>
                    {fleetLoading ? "Polling Fleet..." : "Inspect Fleet"}
                  </span>
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  disabled={fleetLoading}
                  onClick={() => void handleImportSshFleet()}
                >
                  <Download size={14} />
                  <span>Import ~/.ssh/config</span>
                </button>
              </div>

              <div className="pill-row">
                {[
                  "all",
                  ...Array.from(new Set(fleetHosts.map((h) => h.group))),
                ].map((grp) => (
                  <button
                    key={grp}
                    type="button"
                    className={`btn btn-xs ${
                      fleetGroupFilter === grp ? "btn-primary" : "btn-ghost"
                    }`}
                    onClick={() => setFleetGroupFilter(grp)}
                  >
                    {grp === "all" ? `All (${fleetHosts.length})` : grp}
                  </button>
                ))}
              </div>
            </div>

            <div className="harness-form-grid">
              <input
                type="text"
                className="input-field mono-tech"
                value={fleetNewTarget}
                onChange={(e) => setFleetNewTarget(e.target.value)}
                placeholder="SSH target or alias (e.g. prod-vps)"
                aria-label="Fleet SSH target"
              />
              <div className="row-wrap">
                <input
                  type="text"
                  className="input-field flex-grow-input"
                  value={fleetNewLabel}
                  onChange={(e) => setFleetNewLabel(e.target.value)}
                  placeholder="Label (optional)"
                  aria-label="Fleet host label"
                />
                <input
                  type="text"
                  className="input-field fleet-group-input"
                  value={fleetNewGroup}
                  onChange={(e) => setFleetNewGroup(e.target.value)}
                  placeholder="Group"
                  aria-label="Fleet group"
                />
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => void handleAddFleetHost()}
                >
                  <BookmarkPlus size={13} />
                  <span>Add Host</span>
                </button>
              </div>
            </div>

            {fleetError && (
              <div role="alert" className="export-banner export-banner-err">
                <span className="text-crimson">{fleetError}</span>
              </div>
            )}

            {fleetReport && (
              <section className="kpi-strip">
                <article className="kpi-card">
                  <div className="kpi-label">
                    <span>Fleet Nodes</span>
                    <Server size={14} className="icon-accent" />
                  </div>
                  <div className="kpi-value">{fleetReport.total_hosts}</div>
                  <div className="kpi-meta mono-xs">
                    {fleetReport.online_count} online ·{" "}
                    {fleetReport.degraded_count} alert ·{" "}
                    {fleetReport.offline_count} offline
                  </div>
                </article>
                <article className="kpi-card">
                  <div className="kpi-label">
                    <span>Cluster Findings</span>
                    <ShieldAlert size={14} className="icon-accent" />
                  </div>
                  <div
                    className={`kpi-value ${
                      fleetReport.total_findings > 0
                        ? "text-amber"
                        : "text-emerald"
                    }`}
                  >
                    {fleetReport.total_findings}
                  </div>
                  <div className="kpi-meta mono-xs">
                    {fleetReport.urgent_findings} L3 urgent
                  </div>
                </article>
                <article className="kpi-card">
                  <div className="kpi-label">
                    <span>OS Security Patches</span>
                    <Activity size={14} className="icon-accent" />
                  </div>
                  <div
                    className={`kpi-value ${
                      fleetReport.total_security_updates > 0
                        ? "text-amber"
                        : "text-emerald"
                    }`}
                  >
                    {fleetReport.total_security_updates}
                  </div>
                  <div className="kpi-meta mono-xs">Pending across fleet</div>
                </article>
                <article className="kpi-card">
                  <div className="kpi-label">
                    <span>Fleet Poll Speed</span>
                    <Network size={14} className="icon-accent" />
                  </div>
                  <div className="kpi-value text-emerald">
                    {(fleetReport.elapsed_ms / 1000).toFixed(1)}s
                  </div>
                  <div className="kpi-meta mono-xs">
                    SSH TX: {fleetReport.total_ssh_tx_bytes} B · EGRESS: 0 B
                  </div>
                </article>
              </section>
            )}

            {fleetReport && (fleetReport.correlations?.length ?? 0) > 0 && (
              <section className="panel fleet-corr-panel">
                <div className="panel-header">
                  <div className="stack-sm">
                    <h3 className="panel-title panel-heading-inline">
                      <ShieldAlert size={15} className="icon-accent" />
                      <span>
                        {t("harness.fleetCorrTitle", {
                          count: fleetReport.correlations.length,
                        })}
                      </span>
                    </h3>
                    <p className="text-secondary panel-subtitle-xs">
                      {t("harness.fleetCorrSubtitle")}
                    </p>
                  </div>
                  <span className="badge badge-critical">
                    {t("badge.readOnly")} · NET TX: 0 B
                  </span>
                </div>
                <div className="panel-body stack-sm">
                  {fleetReport.correlations.map((corr) => {
                    const kindLabel =
                      corr.kind === "coordinated_multi_host_ip"
                        ? t("harness.fleetCorrKindIp")
                        : corr.kind === "shared_suspicious_binary_hash"
                          ? t("harness.fleetCorrKindBinary")
                          : corr.kind === "shared_c2_or_dga_domain"
                            ? t("harness.fleetCorrKindC2")
                            : corr.kind === "lateral_ssh_pivot"
                              ? t("harness.fleetCorrKindPivot")
                              : corr.kind.toUpperCase();
                    const copyKey = `fleet-corr-${corr.id}`;
                    return (
                      <article key={corr.id} className="fleet-corr-card">
                        <div className="row-between-wrap">
                          <div className="pill-row">
                            <span
                              className={fleetCorrelationSeverityClass(
                                corr.severity
                              )}
                            >
                              {corr.severity}
                            </span>
                            <span className="badge badge-amber mono-tech">
                              {kindLabel}
                            </span>
                            <span className="badge badge-info mono-tech">
                              {corr.mitre_attack}
                            </span>
                            <span className="badge badge-neutral mono-tech">
                              {corr.indicator}
                            </span>
                          </div>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() =>
                              void handleCopy(
                                copyKey,
                                buildFleetCorrelationPlaybook(corr)
                              )
                            }
                          >
                            {copiedId === copyKey ? (
                              <Check size={11} />
                            ) : (
                              <Copy size={11} />
                            )}
                            <span>
                              {copiedId === copyKey
                                ? t("cta.copied")
                                : t("harness.fleetCorrCopyPlaybook")}
                            </span>
                          </button>
                        </div>

                        <div className="text-primary">{corr.summary}</div>

                        <div className="pill-row">
                          <span className="mono-xs text-muted">
                            {t("harness.fleetCorrHosts")}:
                          </span>
                          {corr.affected_hosts.map((host) => (
                            <span
                              key={`${corr.id}-${host}`}
                              className="badge badge-neutral mono-tech"
                            >
                              {host}
                            </span>
                          ))}
                        </div>

                        <div className="fleet-corr-cmd mono-tech">
                          <Terminal size={11} />{" "}
                          {corr.suggested_containment_cmd}
                        </div>
                      </article>
                    );
                  })}
                </div>
              </section>
            )}

            {fleetReport ? (
              <div className="table-wrap table-scroll-bounded">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Status</th>
                      <th>Host</th>
                      <th>Group</th>
                      <th>CPU / RAM / Disk</th>
                      <th>Flows</th>
                      <th>Sec Patch</th>
                      <th>Alerts</th>
                      <th>Latency</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {fleetReport.nodes.map((node) => {
                      const tel = node.report?.host_telemetry;
                      const isSelected = selectedFleetHostId === node.host.id;
                      return (
                        <tr
                          key={node.host.id}
                          className={
                            isSelected ? "fleet-row-selected" : undefined
                          }
                        >
                          <td>
                            <span
                              className={`badge ${
                                node.status === "ONLINE"
                                  ? "badge-safe"
                                  : node.status === "DEGRADED"
                                    ? "badge-warn"
                                    : "badge-critical"
                              }`}
                            >
                              {node.status}
                            </span>
                          </td>
                          <td>
                            <div className="font-semibold">
                              {node.host.label}
                            </div>
                            <div className="mono-xs text-muted">
                              {node.host.ssh_target}
                            </div>
                          </td>
                          <td>
                            <span className="badge badge-neutral">
                              {node.host.group}
                            </span>
                          </td>
                          <td className="mono-xs">
                            {tel ? (
                              <>
                                CPU {tel.cpu_pct.toFixed(0)}% · RAM{" "}
                                {tel.mem_used_pct.toFixed(0)}% · DSK{" "}
                                {tel.disks[0]
                                  ? `${tel.disks[0].used_pct.toFixed(0)}%`
                                  : "—"}
                              </>
                            ) : (
                              <span className="text-crimson">
                                {node.error ?? "unreachable"}
                              </span>
                            )}
                          </td>
                          <td className="mono-tech">
                            {node.report?.network_flows?.total_flows ?? "—"}
                          </td>
                          <td className="mono-tech">
                            {node.report?.os_packages?.security_updates_count ??
                              "—"}
                          </td>
                          <td className="mono-tech">
                            {node.report ? node.report.findings.length : "—"}
                          </td>
                          <td className="mono-xs">
                            {(node.elapsed_ms / 1000).toFixed(1)}s
                          </td>
                          <td>
                            <div className="row-wrap">
                              {node.report && (
                                <button
                                  type="button"
                                  className={`btn btn-xs ${
                                    isSelected ? "btn-primary" : "btn-ghost"
                                  }`}
                                  onClick={() => {
                                    setSelectedFleetHostId(node.host.id);
                                    setReport(node.report!);
                                    setStatus("populated");
                                  }}
                                >
                                  Inspect
                                </button>
                              )}
                              <button
                                type="button"
                                className="btn btn-ghost btn-xs"
                                aria-label={`Remove ${node.host.label}`}
                                onClick={() =>
                                  void handleDeleteFleetHost(node.host.id)
                                }
                              >
                                <X size={11} />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : fleetHosts.length > 0 ? (
              <div className="table-wrap table-scroll-bounded">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Label</th>
                      <th>SSH Target</th>
                      <th>Group</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {fleetHosts
                      .filter(
                        (h) =>
                          fleetGroupFilter === "all" ||
                          h.group === fleetGroupFilter
                      )
                      .map((h) => (
                        <tr key={h.id}>
                          <td className="font-semibold">{h.label}</td>
                          <td className="mono-tech">{h.ssh_target}</td>
                          <td>
                            <span className="badge badge-neutral">
                              {h.group}
                            </span>
                          </td>
                          <td>
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              onClick={() => void handleDeleteFleetHost(h.id)}
                            >
                              <X size={11} />
                            </button>
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="text-secondary">
                No fleet hosts configured yet. Click{" "}
                <strong>Import ~/.ssh/config</strong> to auto-discover your SSH
                hosts read-only.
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
              {/* Host / SSH Telemetry Vitals Strip */}
              {report.host_telemetry && (
                <section className="panel">
                  <div className="panel-header">
                    <h3 className="panel-title panel-heading-inline">
                      <Server size={15} className="icon-accent" />
                      <span>
                        {report.mode === "ssh_ro"
                          ? `SSH Host Telemetry — ${report.host_telemetry.hostname}`
                          : `Host Telemetry — ${report.host_telemetry.hostname}`}
                      </span>
                    </h3>
                    <div className="row-stats mono-xs">
                      <span>
                        {report.host_telemetry.os_label}{" "}
                        {report.host_telemetry.kernel_release} (
                        {report.host_telemetry.arch})
                      </span>
                      <span>
                        Uptime{" "}
                        {formatCompactUptime(report.host_telemetry.uptime_secs)}
                      </span>
                    </div>
                  </div>
                  <div className="panel-body">
                    <section className="kpi-strip">
                      <article className="kpi-card">
                        <div className="kpi-label">
                          <span>CPU ({report.host_telemetry.cpu_cores} cores)</span>
                          <Activity size={14} className="icon-accent" />
                        </div>
                        <div className="kpi-value">
                          {report.host_telemetry.cpu_pct.toFixed(1)}%
                        </div>
                        <div className="kpi-meta mono-xs">
                          Load {report.host_telemetry.load_1m.toFixed(2)} /{" "}
                          {report.host_telemetry.load_5m.toFixed(2)} /{" "}
                          {report.host_telemetry.load_15m.toFixed(2)}
                        </div>
                      </article>

                      <article className="kpi-card">
                        <div className="kpi-label">
                          <span>RAM &amp; Swap</span>
                          <HardDrive size={14} className="icon-accent" />
                        </div>
                        <div
                          className={`kpi-value ${
                            report.host_telemetry.mem_used_pct >= 85
                              ? "text-amber"
                              : ""
                          }`}
                        >
                          {report.host_telemetry.mem_used_gb.toFixed(1)} /{" "}
                          {report.host_telemetry.mem_total_gb.toFixed(1)} GB
                        </div>
                        <div className="kpi-meta mono-xs">
                          {report.host_telemetry.mem_used_pct.toFixed(0)}% used
                          {report.host_telemetry.swap_total_gb > 0
                            ? ` · Swap ${report.host_telemetry.swap_used_gb.toFixed(1)}/${report.host_telemetry.swap_total_gb.toFixed(1)} GB`
                            : ""}
                        </div>
                      </article>

                      <article className="kpi-card">
                        <div className="kpi-label">
                          <span>Disk Storage</span>
                          <HardDrive size={14} className="icon-accent" />
                        </div>
                        <div
                          className={`kpi-value ${
                            (report.host_telemetry.disks[0]?.used_pct ?? 0) >= 85
                              ? "text-crimson"
                              : ""
                          }`}
                        >
                          {report.host_telemetry.disks[0]
                            ? `${report.host_telemetry.disks[0].used_pct.toFixed(0)}%`
                            : "—"}
                        </div>
                        <div className="kpi-meta mono-xs">
                          {report.host_telemetry.disks[0]
                            ? `${report.host_telemetry.disks[0].mount_point}: ${report.host_telemetry.disks[0].used_gb.toFixed(1)}/${report.host_telemetry.disks[0].total_gb.toFixed(0)} GB`
                            : "No volume metrics"}
                          {report.host_telemetry.disks.length > 1
                            ? ` (+${report.host_telemetry.disks.length - 1} vols)`
                            : ""}
                        </div>
                      </article>

                      <article className="kpi-card">
                        <div className="kpi-label">
                          <span>Network I/O</span>
                          <Network size={14} className="icon-accent" />
                        </div>
                        <div className="kpi-value text-emerald">
                          {netThroughput
                            ? `↓${netThroughput.rxKbps.toFixed(1)} ↑${netThroughput.txKbps.toFixed(1)} KB/s`
                            : `↓${formatCompactBytes(report.host_telemetry.net_rx_bytes_total)}`}
                        </div>
                        <div className="kpi-meta mono-xs">
                          {netThroughput
                            ? `Total ↓${formatCompactBytes(report.host_telemetry.net_rx_bytes_total)} · ↑${formatCompactBytes(report.host_telemetry.net_tx_bytes_total)}`
                            : `↑${formatCompactBytes(report.host_telemetry.net_tx_bytes_total)} · ${report.host_telemetry.net_interfaces.length} iface(s)`}
                        </div>
                      </article>
                    </section>
                  </div>
                </section>
              )}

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

                  {quarantinedCount > 0 && (
                    <div className="quarantine-banner" role="region" aria-label={t("harness.quarantineInspectorTitle", { count: quarantinedCount })}>
                      <div className="row-between-wrap">
                        <span className="field-label panel-heading-inline text-amber">
                          <ShieldAlert size={14} />
                          <span>
                            {t("harness.quarantineInspectorTitle", {
                              count: quarantinedCount,
                            })}
                          </span>
                        </span>
                        <span className="badge badge-warn">
                          {quarantinedCount} isolated
                        </span>
                      </div>
                      <p className="text-secondary panel-subtitle-xs">
                        {t("harness.quarantineInspectorHint")}
                      </p>
                      {report.log_slice && (
                        <div className="stack-sm">
                          {report.log_slice.lines
                            .filter((ln) => ln.prompt_injection_detected)
                            .slice(0, 8)
                            .map((ln) => (
                              <div
                                key={`q-${ln.line_number}`}
                                className="vault-path-box mono-tech"
                              >
                                <div className="row-between-wrap">
                                  <span className="text-amber">
                                    Line {ln.line_number}
                                  </span>
                                  {ln.matched_signals &&
                                    ln.matched_signals.length > 0 && (
                                      <span className="mono-xs text-muted">
                                        {ln.matched_signals.join(", ")}
                                      </span>
                                    )}
                                </div>
                                <div className="mt-xs">
                                  {ln.content}
                                </div>
                              </div>
                            ))}
                        </div>
                      )}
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
                            <div className="row-wrap">
                              {onAskInChat && (
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-xs"
                                  onClick={() => {
                                    const anchorParts: string[] = [];
                                    if (finding.anchor.pid != null) {
                                      anchorParts.push(
                                        `pid:${finding.anchor.pid}`
                                      );
                                    }
                                    if (finding.anchor.ip_or_socket) {
                                      anchorParts.push(
                                        finding.anchor.ip_or_socket
                                      );
                                    }
                                    if (finding.anchor.domain) {
                                      anchorParts.push(finding.anchor.domain);
                                    }
                                    const snippetParts = [
                                      finding.evidence_quote,
                                    ];
                                    if (finding.suggested_containment_cmd) {
                                      snippetParts.push(
                                        `Suggested HITL containment: ${finding.suggested_containment_cmd}`
                                      );
                                    }
                                    onAskInChat(
                                      {
                                        sourceKind: "live",
                                        title: finding.title,
                                        referenceId:
                                          finding.mitre_attack ??
                                          finding.category,
                                        fileOrAnchor:
                                          anchorParts.length > 0
                                            ? anchorParts.join(" · ")
                                            : finding.id,
                                        snippet: snippetParts.join("\n"),
                                      },
                                      t("chat.askHarnessPrompt", {
                                        id: finding.id,
                                      })
                                    );
                                  }}
                                >
                                  <MessageSquare size={12} />
                                  <span>{t("harness.askInChat")}</span>
                                </button>
                              )}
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

              {/* Raw Telemetry Details (Live Flows / Access IPs / OS Patches / Processes / Sockets / DNS / Log Slice) */}
              <section className="panel">
                <div className="panel-header">
                  <div className="pill-row">
                    <button
                      type="button"
                      className={`btn btn-sm ${
                        detailTab === "flows" ? "btn-primary" : "btn-ghost"
                      }`}
                      aria-pressed={detailTab === "flows"}
                      onClick={() => setDetailTab("flows")}
                    >
                      Live Flows ({report.network_flows?.total_flows ?? 0}
                      {newFlowKeys.length > 0
                        ? ` · +${newFlowKeys.length} NEW`
                        : ""}
                      )
                    </button>
                    <button
                      type="button"
                      className={`btn btn-sm ${
                        detailTab === "ips" ? "btn-primary" : "btn-ghost"
                      }`}
                      aria-pressed={detailTab === "ips"}
                      onClick={() => setDetailTab("ips")}
                    >
                      Access IPs ({report.ip_access?.total_unique_ips ?? 0})
                    </button>
                    <button
                      type="button"
                      className={`btn btn-sm ${
                        detailTab === "packages" ? "btn-primary" : "btn-ghost"
                      }`}
                      aria-pressed={detailTab === "packages"}
                      onClick={() => setDetailTab("packages")}
                    >
                      OS Patches ({report.os_packages?.total_upgradable ?? 0})
                    </button>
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
                    <button
                      type="button"
                      className={`btn btn-sm ${
                        detailTab === "trace" ? "btn-primary" : "btn-ghost"
                      }`}
                      aria-pressed={detailTab === "trace"}
                      onClick={() => setDetailTab("trace")}
                    >
                      {t("harness.subtabTrace", {
                        count: report.tool_trace?.length ?? 0,
                      })}
                    </button>
                  </div>
                </div>

                <div className="panel-body panel-body-flush">
                  {detailTab === "ips" && (
                    <div className="table-wrap table-scroll-bounded">
                      {!report.ip_access || report.ip_access.entries.length === 0 ? (
                        <div className="panel-body text-secondary">
                          No external peer or SSH auth IPs observed on this host snapshot.
                        </div>
                      ) : (
                        <>
                          <div className="table-footer-bar">
                            <span>
                              Unique IPs: <strong>{report.ip_access.total_unique_ips}</strong> · Public:{" "}
                              <strong>{report.ip_access.public_ips_count}</strong> · Active peers:{" "}
                              <strong>{report.ip_access.active_peer_ips_count}</strong> · SSH auth:{" "}
                              <strong>{report.ip_access.accepted_auth_total}</strong> ok /{" "}
                              <strong
                                className={
                                  report.ip_access.failed_auth_total > 0
                                    ? "text-crimson"
                                    : "text-emerald"
                                }
                              >
                                {report.ip_access.failed_auth_total}
                              </strong>{" "}
                              failed
                            </span>
                          </div>
                          <table className="data-table">
                            <thead>
                              <tr>
                                <th>IP</th>
                                <th>Scope</th>
                                <th>Sockets</th>
                                <th>Ports</th>
                                <th>Auth OK / Fail</th>
                                <th>Users / Process</th>
                                <th>Risk Signals</th>
                                <th>HITL Block Cmd</th>
                              </tr>
                            </thead>
                            <tbody>
                              {report.ip_access.entries.map((entry) => {
                                const blockCmd = `sudo ufw insert 1 deny from ${entry.ip} to any`;
                                return (
                                  <tr key={entry.ip}>
                                    <td className="mono-tech font-semibold">{entry.ip}</td>
                                    <td>
                                      <span
                                        className={`badge ${
                                          entry.scope === "PUBLIC_INTERNET"
                                            ? "badge-warn"
                                            : "badge-neutral"
                                        }`}
                                      >
                                        {entry.scope}
                                      </span>
                                    </td>
                                    <td className="mono-tech">{entry.active_sockets}</td>
                                    <td className="mono-xs">
                                      {entry.local_ports.length > 0
                                        ? entry.local_ports.join(", ")
                                        : "—"}
                                    </td>
                                    <td className="mono-tech">
                                      {entry.accepted_logins} /{" "}
                                      <span
                                        className={
                                          entry.failed_auth_count > 0
                                            ? "text-crimson font-semibold"
                                            : ""
                                        }
                                      >
                                        {entry.failed_auth_count}
                                      </span>
                                    </td>
                                    <td className="mono-xs text-secondary">
                                      {[...entry.users_targeted, ...entry.processes].join(", ") ||
                                        "—"}
                                    </td>
                                    <td>
                                      {entry.risk_signals.length > 0 ? (
                                        <span className="badge badge-high">
                                          {entry.risk_signals.join(", ")}
                                        </span>
                                      ) : (
                                        <span className="badge badge-safe">
                                          {t("badge.safe")}
                                        </span>
                                      )}
                                    </td>
                                    <td>
                                      <button
                                        type="button"
                                        className="btn btn-ghost btn-xs"
                                        onClick={() => void handleCopy(`ip-${entry.ip}`, blockCmd)}
                                      >
                                        {copiedId === `ip-${entry.ip}` ? (
                                          <Check size={11} />
                                        ) : (
                                          <Copy size={11} />
                                        )}
                                        <span>
                                          {copiedId === `ip-${entry.ip}`
                                            ? t("cta.copied")
                                            : "UFW cmd"}
                                        </span>
                                      </button>
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </>
                      )}
                    </div>
                  )}

                  {detailTab === "packages" && (
                    <div className="table-wrap table-scroll-bounded">
                      {!report.os_packages ? (
                        <div className="panel-body text-secondary">
                          OS package posture was not collected in this snapshot.
                        </div>
                      ) : (
                        <>
                          <div className="table-footer-bar">
                            <span>
                              OS: <strong>{report.os_packages.os_pretty_name}</strong> (kernel{" "}
                              <span className="mono-tech">{report.os_packages.kernel_release}</span>)
                              · PM: <span className="mono-tech">{report.os_packages.package_manager}</span>{" "}
                              · Security:{" "}
                              <strong
                                className={
                                  report.os_packages.security_updates_count > 0
                                    ? "text-crimson"
                                    : "text-emerald"
                                }
                              >
                                {report.os_packages.security_updates_count}
                              </strong>{" "}
                              · Reboot:{" "}
                              <strong
                                className={
                                  report.os_packages.reboot_required
                                    ? "text-amber"
                                    : "text-emerald"
                                }
                              >
                                {report.os_packages.reboot_required ? "REQUIRED" : "No"}
                              </strong>
                            </span>
                          </div>
                          {report.os_packages.updates.length === 0 ? (
                            <div className="panel-body text-secondary">
                              {report.os_packages.notes[0] ??
                                "0 outdated OS packages observed in local package cache."}
                            </div>
                          ) : (
                            <table className="data-table">
                              <thead>
                                <tr>
                                  <th>Package</th>
                                  <th>Installed</th>
                                  <th>Candidate</th>
                                  <th>Classification</th>
                                  <th>Repository</th>
                                </tr>
                              </thead>
                              <tbody>
                                {report.os_packages.updates.map((upd) => (
                                  <tr key={`${upd.package}-${upd.candidate_version}`}>
                                    <td className="mono-tech font-semibold">{upd.package}</td>
                                    <td className="mono-xs text-muted">{upd.installed_version}</td>
                                    <td className="mono-xs text-emerald">
                                      {upd.candidate_version}
                                    </td>
                                    <td>
                                      {upd.is_security_update && upd.is_critical_exposed ? (
                                        <span className="badge badge-critical">
                                          SECURITY · EXPOSED
                                        </span>
                                      ) : upd.is_security_update ? (
                                        <span className="badge badge-high">SECURITY</span>
                                      ) : upd.is_critical_exposed ? (
                                        <span className="badge badge-warn">EXPOSED</span>
                                      ) : (
                                        <span className="badge badge-neutral">update</span>
                                      )}
                                    </td>
                                    <td className="mono-xs text-secondary">{upd.repository}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          )}
                        </>
                      )}
                    </div>
                  )}

                  {detailTab === "flows" && (
                    <div className="stack-sm">
                      <div className="row-between-wrap">
                        <div className="pill-row">
                          {(
                            [
                              ["all", "All Flows"],
                              ["outbound_pub", "Outbound Public"],
                              ["inbound", "Inbound"],
                              ["listen", "Listening"],
                              ["new_only", `+NEW (${newFlowKeys.length})`],
                            ] as const
                          ).map(([key, label]) => (
                            <button
                              key={key}
                              type="button"
                              className={`btn btn-xs ${
                                flowFilter === key ? "btn-primary" : "btn-ghost"
                              }`}
                              onClick={() => setFlowFilter(key)}
                            >
                              {label}
                            </button>
                          ))}
                        </div>
                        {report.network_flows && (
                          <div className="row-stats mono-xs">
                            <span>
                              Outbound Pub:{" "}
                              {report.network_flows.outbound_public_count}
                            </span>
                            <span>
                              Inbound Pub:{" "}
                              {report.network_flows.inbound_public_count}
                            </span>
                            <span>
                              Listening: {report.network_flows.listening_count}
                            </span>
                          </div>
                        )}
                      </div>

                      {!report.network_flows ||
                      report.network_flows.flows.length === 0 ? (
                        <div className="text-secondary">
                          No active network flows captured yet.
                        </div>
                      ) : (
                        <div className="table-wrap table-scroll-bounded">
                          <table className="data-table">
                            <thead>
                              <tr>
                                <th>Direction</th>
                                <th>Proto</th>
                                <th>Process / PID</th>
                                <th>Remote / Service</th>
                                <th>Scope</th>
                                <th>Conns</th>
                                <th>State / Diff</th>
                              </tr>
                            </thead>
                            <tbody>
                              {report.network_flows.flows
                                .filter((f) => {
                                  if (flowFilter === "outbound_pub") {
                                    return (
                                      f.direction === "OUTBOUND" &&
                                      f.remote_scope === "PUBLIC_INTERNET"
                                    );
                                  }
                                  if (flowFilter === "inbound") {
                                    return f.direction === "INBOUND";
                                  }
                                  if (flowFilter === "listen") {
                                    return f.direction === "LISTEN";
                                  }
                                  if (flowFilter === "new_only") {
                                    return newFlowKeys.includes(f.flow_key);
                                  }
                                  return true;
                                })
                                .map((f) => {
                                  const isNew = newFlowKeys.includes(f.flow_key);
                                  return (
                                    <tr key={f.flow_key}>
                                      <td>
                                        <span
                                          className={`badge ${
                                            f.direction === "OUTBOUND"
                                              ? "badge-warn"
                                              : f.direction === "INBOUND"
                                                ? "badge-info"
                                                : "badge-neutral"
                                          }`}
                                        >
                                          {f.direction}
                                        </span>
                                      </td>
                                      <td className="mono-xs">
                                        {f.proto.toUpperCase()}
                                      </td>
                                      <td className="mono-xs">
                                        {f.proc_name}
                                        {f.pid !== null ? ` (${f.pid})` : ""}
                                      </td>
                                      <td className="mono-tech">
                                        {f.direction === "LISTEN"
                                          ? `${f.local_endpoint}`
                                          : f.service_port !== null
                                            ? `${f.remote_ip}:${f.service_port}`
                                            : f.remote_ip}
                                      </td>
                                      <td>
                                        <span
                                          className={`badge ${
                                            f.remote_scope === "PUBLIC_INTERNET"
                                              ? "badge-warn"
                                              : "badge-neutral"
                                          }`}
                                        >
                                          {f.remote_scope}
                                        </span>
                                      </td>
                                      <td className="mono-tech">
                                        {f.conn_count}
                                      </td>
                                      <td>
                                        <div className="row-wrap">
                                          <span className="badge badge-neutral">
                                            {f.state}
                                          </span>
                                          {isNew && (
                                            <span className="badge badge-high">
                                              +NEW
                                            </span>
                                          )}
                                          {f.suspicious_reasons.length > 0 && (
                                            <span className="badge badge-critical">
                                              {f.suspicious_reasons.join(", ")}
                                            </span>
                                          )}
                                        </div>
                                      </td>
                                    </tr>
                                  );
                                })}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  )}

                  {detailTab === "processes" && (
                    <>
                      <div className="table-wrap table-scroll-bounded">
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>{t("harness.colPid")}</th>
                              <th>{t("harness.colProcess")}</th>
                              <th>CPU / MEM</th>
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
                                <td className="mono-xs">
                                  {(proc.cpu_pct ?? 0).toFixed(1)}% ·{" "}
                                  {(proc.mem_pct ?? 0).toFixed(1)}%
                                  {proc.rss_kb && proc.rss_kb > 0
                                    ? ` (${Math.round(proc.rss_kb / 1024)}M)`
                                    : ""}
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

                  {detailTab === "trace" && (
                    <div className="table-wrap table-scroll-bounded">
                      {!report.tool_trace || report.tool_trace.length === 0 ? (
                        <div className="panel-body text-secondary">
                          {t("harness.traceEmpty")}
                        </div>
                      ) : (
                        <table className="data-table">
                          <thead>
                            <tr>
                              <th>{t("harness.traceColTool")}</th>
                              <th>{t("harness.traceColArgs")}</th>
                              <th>{t("harness.traceColLatency")}</th>
                              <th>{t("harness.traceColStatus")}</th>
                              <th>{t("harness.traceColOutput")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {report.tool_trace.map((step, idx) => (
                              <tr key={`${step.tool}-${idx}`}>
                                <td className="mono-tech font-semibold">
                                  {step.tool}
                                </td>
                                <td className="mono-xs text-secondary">
                                  {step.args_summary}
                                </td>
                                <td className="mono-tech">
                                  {step.latency_ms} ms
                                </td>
                                <td>
                                  <span
                                    className={`badge ${
                                      step.status
                                        .toLowerCase()
                                        .includes("ok") ||
                                      step.status
                                        .toLowerCase()
                                        .includes("clean")
                                        ? "badge-safe"
                                        : "badge-warn"
                                    }`}
                                  >
                                    {step.status}
                                  </span>
                                </td>
                                <td className="mono-xs">
                                  {step.redacted_output}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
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
