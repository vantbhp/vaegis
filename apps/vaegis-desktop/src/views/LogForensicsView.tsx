import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Eye,
  FileText,
  FolderOpen,
  HardDrive,
  Lock,
  MessageSquare,
  Play,
  Plus,
  ScrollText,
  Server,
  Shield,
  ShieldAlert,
  Square,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { useI18n } from "../i18n";
import {
  analyzeLogFiles,
  cancelLogAnalysis,
  deleteCanaryEntry,
  emitCanaryPack,
  exportLogReport,
  isTauriRuntime,
  listCanaryEntries,
  pickLogFiles,
  sliceLogWindow,
} from "../lib/ipc";
import type {
  AlertSeverity,
  CanaryKind,
  CanaryRegistryDto,
  EmitCanaryPackResponse,
  EvidenceAnchorDto,
  ExportReportResponse,
  LocalChatAttachedContextDto,
  LogAlertDto,
  LogExportFormat,
  LogForensicsReportDto,
  LogProgressEventDto,
  LogSliceWindowDto,
  TimeBucketMetricDto,
} from "../lib/types";

export interface LogForensicsViewProps {
  onAskInChat?: (
    ctx: LocalChatAttachedContextDto,
    starterPrompt?: string
  ) => void;
  initialPaths?: string[] | null;
  onConsumeInitialPaths?: () => void;
}

type LogInputMode = "local" | "ssh";
type LogDetailTab = "alerts" | "templates" | "entities" | "brief";

const REMOTE_CAP_512_MIB = 536_870_912;
const REMOTE_CAP_2_GIB = 2_147_483_648;
const REMOTE_CAP_FULL = 0;

function formatBytesHuman(bytes: number): string {
  const kib = 1024;
  const mib = kib * 1024;
  const gib = mib * 1024;
  const tib = gib * 1024;
  if (bytes >= tib) return `${(bytes / tib).toFixed(2)} TiB`;
  if (bytes >= gib) return `${(bytes / gib).toFixed(2)} GiB`;
  if (bytes >= mib) return `${(bytes / mib).toFixed(2)} MiB`;
  if (bytes >= kib) return `${(bytes / kib).toFixed(1)} KiB`;
  return `${bytes} B`;
}

function severityBadgeClass(sev: AlertSeverity | string): string {
  const lower = sev.toLowerCase();
  if (lower === "critical") return "badge badge-critical";
  if (lower === "high") return "badge badge-high";
  if (lower === "medium") return "badge badge-medium";
  if (lower === "low") return "badge badge-low";
  return "badge badge-info";
}

function counterAofCategoryMeta(
  category: string
): { labelKey: "logs.catCanaryTripwire" | "logs.catKillChain" | "logs.catPayloadMutation" | "logs.catMachineCadence"; className: string } | null {
  switch (category) {
    case "canary_tripwire":
      return {
        labelKey: "logs.catCanaryTripwire",
        className: "badge badge-aof-canary mono-tech",
      };
    case "kill_chain_progression":
      return {
        labelKey: "logs.catKillChain",
        className: "badge badge-aof-killchain mono-tech",
      };
    case "iterative_payload_mutation":
      return {
        labelKey: "logs.catPayloadMutation",
        className: "badge badge-aof-mutation mono-tech",
      };
    case "machine_cadence_burst":
      return {
        labelKey: "logs.catMachineCadence",
        className: "badge badge-aof-cadence mono-tech",
      };
    default:
      return null;
  }
}

function statusCodeBadgeClass(codeStr: string): string {
  const code = Number(codeStr);
  if (code >= 500) return "badge badge-critical mono-tech";
  if (code >= 400) return "badge badge-amber mono-tech";
  if (code >= 300) return "badge badge-info mono-tech";
  if (code >= 200) return "badge badge-emerald mono-tech";
  return "badge badge-neutral mono-tech";
}

function spikeHeightClass(heightStep: number): string {
  const clamped = Math.max(0, Math.min(20, Math.round(heightStep)));
  return `spike-h-${clamped}`;
}

function parseTimestampEpochSecs(raw: string | null | undefined): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const ms = Date.parse(trimmed);
  if (Number.isFinite(ms)) {
    return Math.floor(ms / 1000);
  }
  return null;
}

function alertMatchesBucket(
  alert: LogAlertDto,
  bucket: TimeBucketMetricDto
): boolean {
  const start = bucket.startEpochSecs;
  const width = bucket.bucketWidthSecs;
  if (start !== null && width !== null && width > 0) {
    const end = start + width;
    const candidates: Array<string | null | undefined> = [
      alert.firstSeen,
      alert.lastSeen,
      ...alert.anchors.map((a) => a.timestamp),
    ];
    for (const ts of candidates) {
      const ep = parseTimestampEpochSecs(ts);
      if (ep !== null && ep >= start && ep <= end) {
        return true;
      }
    }
    const firstEp = parseTimestampEpochSecs(alert.firstSeen);
    const lastEp = parseTimestampEpochSecs(alert.lastSeen);
    if (firstEp !== null && lastEp !== null && firstEp <= end && lastEp >= start) {
      return true;
    }
  }
  const labelPrefix = bucket.bucketLabel.trim();
  if (labelPrefix.length >= 5) {
    if (alert.firstSeen?.includes(labelPrefix) || alert.lastSeen?.includes(labelPrefix)) {
      return true;
    }
    if (alert.anchors.some((a) => a.timestamp?.includes(labelPrefix))) {
      return true;
    }
  }
  return false;
}

function buildLogExportFilename(format: LogExportFormat): string {
  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  if (format === "sarif") return `vaegis-log-forensics-${ts}.sarif.json`;
  return `vaegis-log-forensics-${ts}.${format}`;
}

export function LogForensicsView({
  onAskInChat,
  initialPaths = null,
  onConsumeInitialPaths,
}: LogForensicsViewProps) {
  const { t, formatNumber } = useI18n();

  // Mode & input state
  const [mode, setMode] = useState<LogInputMode>("local");
  const [localPaths, setLocalPaths] = useState<string[]>([]);
  const [manualPath, setManualPath] = useState<string>("");

  // Remote SSH state
  const [sshTarget, setSshTarget] = useState<string>("");
  const [remoteLogPath, setRemoteLogPath] = useState<string>(
    "/var/log/nginx/access.log"
  );
  const [remoteMaxBytes, setRemoteMaxBytes] = useState<number>(REMOTE_CAP_512_MIB);
  const [sshPort, setSshPort] = useState<string>("");
  const [sshKey, setSshKey] = useState<string>("");
  const [strictHostKey, setStrictHostKey] = useState<boolean>(false);

  // Filters
  const [since, setSince] = useState<string>("");
  const [until, setUntil] = useState<string>("");
  const [filterExpr, setFilterExpr] = useState<string>("");

  // Execution & streaming progress state
  const [analyzing, setAnalyzing] = useState<boolean>(false);
  const [cancelling, setCancelling] = useState<boolean>(false);
  const [progress, setProgress] = useState<LogProgressEventDto | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<LogForensicsReportDto | null>(null);

  // Detail views & histogram window filter
  const [activeSubtab, setActiveSubtab] = useState<LogDetailTab>("alerts");
  const [selectedBucketIdx, setSelectedBucketIdx] = useState<number | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Export state
  const [exportingFmt, setExportingFmt] = useState<LogExportFormat | null>(null);
  const [exportResult, setExportResult] = useState<ExportReportResponse | null>(null);

  // ±25L Evidence Drawer state
  const [drawerOpen, setDrawerOpen] = useState<boolean>(false);
  const [drawerLoading, setDrawerLoading] = useState<boolean>(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);
  const [drawerWindow, setDrawerWindow] = useState<LogSliceWindowDto | null>(null);
  const [drawerTitleMeta, setDrawerTitleMeta] = useState<string>("");

  // v1.1.4 Passive Canaries & Offloaded Tarpit Deception state
  const [canaryOpen, setCanaryOpen] = useState<boolean>(false);
  const [canaryRegistry, setCanaryRegistry] = useState<CanaryRegistryDto | null>(
    null
  );
  const [canaryLabel, setCanaryLabel] = useState<string>("prod-decoy");
  const [canaryMaxConns, setCanaryMaxConns] = useState<string>("4");
  const [canaryRegister, setCanaryRegister] = useState<boolean>(false);
  const [canaryLoading, setCanaryLoading] = useState<boolean>(false);
  const [canaryError, setCanaryError] = useState<string | null>(null);
  const [emittedPack, setEmittedPack] = useState<EmitCanaryPackResponse | null>(
    null
  );

  const activeRequestIdRef = useRef<string | null>(null);

  const markCopied = useCallback((key: string, text: string) => {
    void navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 1500);
  }, []);

  const loadCanaryRegistryState = useCallback(async () => {
    try {
      const reg = await listCanaryEntries();
      setCanaryRegistry(reg);
    } catch {
      // Non-fatal in non-Tauri preview
    }
  }, []);

  useEffect(() => {
    void loadCanaryRegistryState();
  }, [loadCanaryRegistryState]);

  const handleEmitCanary = useCallback(
    async (kind: CanaryKind) => {
      setCanaryLoading(true);
      setCanaryError(null);
      try {
        const parsedMax = Number.parseInt(canaryMaxConns.trim(), 10);
        const effMaxConns =
          Number.isFinite(parsedMax) && parsedMax > 0
            ? Math.min(64, parsedMax)
            : 4;
        const res = await emitCanaryPack({
          kind,
          label: canaryLabel.trim() || "vaegis-decoy",
          register: canaryRegister,
          maxConns: effMaxConns,
        });
        setEmittedPack(res);
        setCanaryRegistry(res.registry);
      } catch (err) {
        setCanaryError(err instanceof Error ? err.message : String(err));
      } finally {
        setCanaryLoading(false);
      }
    },
    [canaryLabel, canaryMaxConns, canaryRegister]
  );

  const handleDeleteCanary = useCallback(async (id: string) => {
    setCanaryError(null);
    try {
      const updated = await deleteCanaryEntry(id);
      setCanaryRegistry(updated);
    } catch (err) {
      setCanaryError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  // Subscribe to throttled Rust progress events ("vaegis://log-progress")
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlistenFn: (() => void) | null = null;
    let disposed = false;

    void listen<LogProgressEventDto>("vaegis://log-progress", (event) => {
      const payload = event.payload;
      if (
        activeRequestIdRef.current &&
        payload.requestId !== activeRequestIdRef.current
      ) {
        return;
      }
      setProgress(payload);
    }).then((fn) => {
      if (disposed) {
        fn();
      } else {
        unlistenFn = fn;
      }
    });

    return () => {
      disposed = true;
      if (unlistenFn) {
        unlistenFn();
      }
    };
  }, []);

  const runAnalysis = useCallback(
    async (overrideLocalPaths?: string[]) => {
      const targetMode: LogInputMode = overrideLocalPaths ? "local" : mode;
      const sources =
        targetMode === "local"
          ? (overrideLocalPaths ?? localPaths)
              .map((p) => p.trim())
              .filter((p) => p.length > 0)
          : [remoteLogPath.trim()].filter((p) => p.length > 0);

      if (sources.length === 0) {
        return;
      }
      if (targetMode === "ssh" && sshTarget.trim().length === 0) {
        return;
      }

      const reqId = `log-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      activeRequestIdRef.current = reqId;
      setAnalyzing(true);
      setCancelling(false);
      setError(null);
      setExportResult(null);
      setSelectedBucketIdx(null);
      setProgress(null);

      const parsedPort = Number.parseInt(sshPort.trim(), 10);
      const validPort =
        Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort <= 65535
          ? parsedPort
          : undefined;

      try {
        const res = await analyzeLogFiles({
          sources,
          requestId: reqId,
          since: since.trim() || undefined,
          until: until.trim() || undefined,
          filter: filterExpr.trim() || undefined,
          sshTarget: targetMode === "ssh" ? sshTarget.trim() : undefined,
          sshPort: targetMode === "ssh" ? validPort : undefined,
          sshKey: targetMode === "ssh" ? sshKey.trim() || undefined : undefined,
          strictHostKey: targetMode === "ssh" ? strictHostKey : undefined,
          remoteMaxBytes: targetMode === "ssh" ? remoteMaxBytes : undefined,
        });
        setReport(res);
        setActiveSubtab("alerts");
      } catch (err: unknown) {
        const msg =
          err instanceof Error ? err.message : String(err ?? "Analysis failed");
        setError(msg);
      } finally {
        if (activeRequestIdRef.current === reqId) {
          activeRequestIdRef.current = null;
        }
        setAnalyzing(false);
        setCancelling(false);
      }
    },
    [
      filterExpr,
      localPaths,
      mode,
      remoteLogPath,
      remoteMaxBytes,
      since,
      sshKey,
      sshPort,
      sshTarget,
      strictHostKey,
      until,
    ]
  );

  // Consume initial paths passed from HarnessView or CommandPalette
  useEffect(() => {
    if (!initialPaths || initialPaths.length === 0) return;
    const clean = Array.from(
      new Set(initialPaths.map((p) => p.trim()).filter((p) => p.length > 0))
    );
    if (clean.length === 0) return;
    setMode("local");
    setLocalPaths(clean);
    onConsumeInitialPaths?.();
    void runAnalysis(clean);
  }, [initialPaths, onConsumeInitialPaths, runAnalysis]);

  const handleBrowseFiles = useCallback(async () => {
    setError(null);
    try {
      const picked = await pickLogFiles();
      if (picked.length > 0) {
        setLocalPaths((prev) => {
          const merged = new Set(prev);
          for (const p of picked) {
            const trimmed = p.trim();
            if (trimmed) merged.add(trimmed);
          }
          return Array.from(merged);
        });
      }
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : String(err ?? "File picker failed");
      setError(msg);
    }
  }, []);

  const handleAddManualPath = useCallback(() => {
    const trimmed = manualPath.trim();
    if (!trimmed) return;
    setLocalPaths((prev) => (prev.includes(trimmed) ? prev : [...prev, trimmed]));
    setManualPath("");
  }, [manualPath]);

  const handleRemovePath = useCallback((pathToRemove: string) => {
    setLocalPaths((prev) => prev.filter((p) => p !== pathToRemove));
  }, []);

  const handleCancel = useCallback(async () => {
    setCancelling(true);
    try {
      await cancelLogAnalysis(activeRequestIdRef.current);
    } catch {
      // Best-effort abort
    }
  }, []);

  const handleInspectAnchor = useCallback(
    async (anchor: EvidenceAnchorDto, titleHint?: string) => {
      setDrawerOpen(true);
      setDrawerLoading(true);
      setDrawerError(null);
      setDrawerWindow(null);
      setDrawerTitleMeta(
        titleHint
          ? `${titleHint} · L${anchor.lineNumber}`
          : `${anchor.filePath} · L${anchor.lineNumber}`
      );

      const activeRemoteTarget = report?.remoteSshTarget ?? null;
      const parsedPort = Number.parseInt(sshPort.trim(), 10);
      const validPort =
        Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort <= 65535
          ? parsedPort
          : undefined;

      try {
        const win = await sliceLogWindow({
          source: anchor.filePath,
          targetLine: anchor.lineNumber,
          byteOffsetHint: anchor.byteOffset,
          radius: 25,
          redact: true,
          sshTarget: activeRemoteTarget ?? undefined,
          sshPort: activeRemoteTarget ? validPort : undefined,
          sshKey: activeRemoteTarget ? sshKey.trim() || undefined : undefined,
          strictHostKey: activeRemoteTarget ? strictHostKey : undefined,
        });
        setDrawerWindow(win);
      } catch (err: unknown) {
        const msg =
          err instanceof Error
            ? err.message
            : String(err ?? "Failed to slice log window");
        setDrawerError(msg);
      } finally {
        setDrawerLoading(false);
      }
    },
    [report?.remoteSshTarget, sshKey, sshPort, strictHostKey]
  );

  const handleExport = useCallback(
    async (format: LogExportFormat) => {
      if (!report) return;
      setExportingFmt(format);
      setError(null);
      try {
        const res = await exportLogReport({
          report,
          format,
          fileName: buildLogExportFilename(format),
        });
        setExportResult(res);
      } catch (err: unknown) {
        const msg =
          err instanceof Error ? err.message : String(err ?? "Export failed");
        setError(msg);
      } finally {
        setExportingFmt(null);
      }
    },
    [report]
  );

  const handleAskBriefInChat = useCallback(() => {
    if (!report || !onAskInChat) return;
    onAskInChat(
      {
        sourceKind: "log",
        title: `Log Forensic Brief · ${report.primarySource}`,
        referenceId: report.streamSha256.slice(0, 12),
        fileOrAnchor: `${report.primarySource} (${formatNumber(report.totalLines)} lines)`,
        snippet: report.forensicBrief.markdown,
      },
      t("logs.askBriefPrompt")
    );
  }, [formatNumber, onAskInChat, report, t]);

  const handleAskAlertInChat = useCallback(
    (alert: LogAlertDto) => {
      if (!onAskInChat) return;
      const firstAnchor = alert.anchors[0];
      const anchorLines = alert.anchors
        .slice(0, 3)
        .map(
          (a) =>
            `[L${a.lineNumber} @${a.byteOffset}] ${a.quarantined ? "[QUARANTINED] " : ""}${a.excerpt}`
        )
        .join("\n");
      const snippetParts = [
        `Rule: ${alert.ruleId} (${alert.severity}) · ${alert.cweId}${alert.mitreAttack ? ` · ${alert.mitreAttack}` : ""}`,
        `Summary: ${alert.summary}`,
        alert.sourceEntity
          ? `Source Entity: ${alert.sourceEntity}${alert.entityScope ? ` (${alert.entityScope})` : ""}`
          : "",
        `Hits: ${alert.count}`,
        anchorLines ? `Redacted Anchors:\n${anchorLines}` : "",
        alert.suggestedContainmentCmd
          ? `Suggested Read-Only HITL Containment: ${alert.suggestedContainmentCmd}`
          : "",
      ].filter(Boolean);

      onAskInChat(
        {
          sourceKind: "log",
          title: `[${alert.ruleId}] ${alert.title}`,
          referenceId: alert.cweId,
          fileOrAnchor: firstAnchor
            ? `${firstAnchor.filePath}:L${firstAnchor.lineNumber}`
            : report?.primarySource ?? null,
          snippet: snippetParts.join("\n"),
        },
        t("logs.askAlertPrompt", {
          rule: alert.ruleId,
          cwe: alert.cweId,
          count: formatNumber(alert.count),
        })
      );
    },
    [formatNumber, onAskInChat, report?.primarySource, t]
  );

  const handleAskSliceInChat = useCallback(() => {
    if (!drawerWindow || !onAskInChat) return;
    const excerptText = drawerWindow.lines
      .map(
        (l) =>
          `${l.isTarget ? ">>" : "  "} L${l.lineNumber}: ${l.content}`
      )
      .join("\n");
    onAskInChat(
      {
        sourceKind: "log",
        title: `Log Window ±${drawerWindow.radius}L · L${drawerWindow.targetLine}`,
        referenceId: `L${drawerWindow.targetLine}`,
        fileOrAnchor: `${drawerWindow.source}:L${drawerWindow.targetLine}`,
        snippet: excerptText,
      },
      t("logs.askSlicePrompt", {
        line: formatNumber(drawerWindow.targetLine),
        source: drawerWindow.source,
      })
    );
    setDrawerOpen(false);
  }, [drawerWindow, formatNumber, onAskInChat, t]);

  const selectedBucket = useMemo(() => {
    if (!report || selectedBucketIdx === null) return null;
    return report.timeSeries[selectedBucketIdx] ?? null;
  }, [report, selectedBucketIdx]);

  const filteredAlerts = useMemo(() => {
    if (!report) return [];
    if (!selectedBucket) return report.alerts;
    return report.alerts.filter((a) => alertMatchesBucket(a, selectedBucket));
  }, [report, selectedBucket]);

  const critHighCount = useMemo(() => {
    if (!report) return 0;
    return report.alerts.filter(
      (a) =>
        a.severity.toLowerCase() === "critical" ||
        a.severity.toLowerCase() === "high"
    ).length;
  }, [report]);

  const spikeCount = useMemo(() => {
    if (!report) return 0;
    return report.timeSeries.filter((b) => b.isSpike).length;
  }, [report]);

  const maxTemplateCount = useMemo(() => {
    if (!report || report.templates.length === 0) return 1;
    return Math.max(1, ...report.templates.map((tpl) => tpl.count));
  }, [report]);

  const canAnalyze =
    !analyzing &&
    (mode === "local"
      ? localPaths.length > 0
      : sshTarget.trim().length > 0 && remoteLogPath.trim().length > 0);

  return (
    <div className="log-shell">
      {/* Control Panel */}
      <section className="panel log-control-panel">
        <div className="log-mode-row">
          <div className="mode-pill-bar" role="tablist" aria-label="Log source mode">
            <button
              type="button"
              role="tab"
              aria-selected={mode === "local"}
              className={`mode-pill${mode === "local" ? " active" : ""}`}
              onClick={() => setMode("local")}
            >
              <HardDrive size={13} aria-hidden="true" />
              <span>{t("logs.modeLocal")}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "ssh"}
              className={`mode-pill${mode === "ssh" ? " active" : ""}`}
              onClick={() => setMode("ssh")}
            >
              <Server size={13} aria-hidden="true" />
              <span>{t("logs.modeSsh")}</span>
            </button>
          </div>

          <span className="badge badge-safe">
            <Lock size={11} aria-hidden="true" />
            <span>{t("logs.readOnlyBadge")}</span>
          </span>
        </div>

        {mode === "local" ? (
          <>
            <div className="log-input-row">
              <button
                type="button"
                className="btn"
                onClick={() => void handleBrowseFiles()}
                disabled={analyzing}
              >
                <FolderOpen size={14} aria-hidden="true" />
                <span>{t("logs.browseBtn")}</span>
              </button>

              <input
                type="text"
                className="input-field log-manual-input mono-tech"
                value={manualPath}
                onChange={(e) => setManualPath(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    handleAddManualPath();
                  }
                }}
                placeholder={t("logs.addPathPlaceholder")}
                aria-label={t("logs.addPathPlaceholder")}
                disabled={analyzing}
              />

              <button
                type="button"
                className="btn btn-ghost"
                onClick={handleAddManualPath}
                disabled={analyzing || manualPath.trim().length === 0}
              >
                <Plus size={14} aria-hidden="true" />
                <span>{t("logs.addPathBtn")}</span>
              </button>
            </div>

            {localPaths.length > 0 && (
              <div className="log-chips-row">
                {localPaths.map((p) => (
                  <span key={p} className="log-file-chip" title={p}>
                    <span className="log-file-chip-path mono-tech">{p}</span>
                    <button
                      type="button"
                      className="btn btn-ghost btn-xs"
                      onClick={() => handleRemovePath(p)}
                      disabled={analyzing}
                      aria-label={`${t("logs.removePathAria")} ${p}`}
                    >
                      <X size={11} aria-hidden="true" />
                    </button>
                  </span>
                ))}
                {localPaths.length > 1 && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => setLocalPaths([])}
                    disabled={analyzing}
                  >
                    {t("logs.clearAllPaths")}
                  </button>
                )}
              </div>
            )}
          </>
        ) : (
          <>
            <div className="log-ssh-grid">
              <label className="log-field-group">
                <span className="log-field-label">{t("logs.sshTargetLabel")}</span>
                <input
                  type="text"
                  className="input-field mono-tech"
                  value={sshTarget}
                  onChange={(e) => setSshTarget(e.target.value)}
                  placeholder={t("logs.sshTargetPlaceholder")}
                  disabled={analyzing}
                />
              </label>

              <label className="log-field-group">
                <span className="log-field-label">{t("logs.remotePathLabel")}</span>
                <input
                  type="text"
                  className="input-field mono-tech"
                  value={remoteLogPath}
                  onChange={(e) => setRemoteLogPath(e.target.value)}
                  placeholder={t("logs.remotePathPlaceholder")}
                  disabled={analyzing}
                />
              </label>

              <label className="log-field-group">
                <span className="log-field-label">{t("logs.remoteCapLabel")}</span>
                <select
                  className="select-field"
                  value={remoteMaxBytes}
                  onChange={(e) => setRemoteMaxBytes(Number(e.target.value))}
                  disabled={analyzing}
                >
                  <option value={REMOTE_CAP_512_MIB}>{t("logs.remoteCap512")}</option>
                  <option value={REMOTE_CAP_2_GIB}>{t("logs.remoteCap2g")}</option>
                  <option value={REMOTE_CAP_FULL}>{t("logs.remoteCapFull")}</option>
                </select>
              </label>
            </div>

            <div className="log-ssh-opt-row">
              <label className="log-field-group">
                <span className="log-field-label">{t("logs.sshPortLabel")}</span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  className="input-field mono-tech"
                  value={sshPort}
                  onChange={(e) => setSshPort(e.target.value)}
                  placeholder={t("logs.sshPortPlaceholder")}
                  disabled={analyzing}
                />
              </label>

              <label className="log-field-group">
                <span className="log-field-label">{t("logs.sshKeyLabel")}</span>
                <input
                  type="text"
                  className="input-field mono-tech"
                  value={sshKey}
                  onChange={(e) => setSshKey(e.target.value)}
                  placeholder={t("logs.sshKeyPlaceholder")}
                  disabled={analyzing}
                />
              </label>

              <button
                type="button"
                className={`chat-toggle-pill${strictHostKey ? " active" : ""}`}
                onClick={() => setStrictHostKey((v) => !v)}
                aria-pressed={strictHostKey}
                disabled={analyzing}
              >
                <Lock size={12} aria-hidden="true" />
                <span>{t("logs.strictHostKey")}</span>
              </button>
            </div>
          </>
        )}

        {/* Filters & Actions */}
        <div className="log-filter-bar">
          <input
            type="text"
            className="input-field mono-tech"
            value={since}
            onChange={(e) => setSince(e.target.value)}
            placeholder={t("logs.sincePlaceholder")}
            aria-label={t("logs.sincePlaceholder")}
            disabled={analyzing}
          />
          <input
            type="text"
            className="input-field mono-tech"
            value={until}
            onChange={(e) => setUntil(e.target.value)}
            placeholder={t("logs.untilPlaceholder")}
            aria-label={t("logs.untilPlaceholder")}
            disabled={analyzing}
          />
          <input
            type="text"
            className="input-field mono-tech"
            value={filterExpr}
            onChange={(e) => setFilterExpr(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && canAnalyze) {
                e.preventDefault();
                void runAnalysis();
              }
            }}
            placeholder={t("logs.filterPlaceholder")}
            aria-label={t("logs.filterPlaceholder")}
            disabled={analyzing}
          />

          <div className="log-actions-inline">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void runAnalysis()}
              disabled={!canAnalyze}
            >
              <Play size={14} aria-hidden="true" />
              <span>{analyzing ? t("logs.analyzingBtn") : t("logs.analyzeBtn")}</span>
            </button>

            {analyzing && (
              <button
                type="button"
                className="btn btn-danger-ghost"
                onClick={() => void handleCancel()}
                disabled={cancelling}
              >
                <Square size={13} aria-hidden="true" />
                <span>
                  {cancelling ? t("logs.cancellingBtn") : t("logs.cancelBtn")}
                </span>
              </button>
            )}
          </div>
        </div>
      </section>

      {/* Collapsible Passive Canaries & Offloaded Tarpit Deception Panel */}
      <section className="panel">
        <div className="panel-body stack-sm">
          <button
            type="button"
            className="collapsible-toggle"
            onClick={() => setCanaryOpen((prev) => !prev)}
            aria-expanded={canaryOpen}
          >
            <span className="collapsible-toggle-left">
              {canaryOpen ? (
                <ChevronDown size={14} aria-hidden="true" />
              ) : (
                <ChevronRight size={14} aria-hidden="true" />
              )}
              <Shield size={14} className="icon-accent" aria-hidden="true" />
              <span>{t("logs.canaryTitle")}</span>
            </span>
            <span className="badge badge-safe mono-tech">
              {t("logs.canaryActiveCount", {
                count: canaryRegistry?.activeMarkerCount ?? 0,
              })}
            </span>
          </button>

          {canaryOpen && (
            <div className="stack-md border-top-divider">
              <p className="text-secondary panel-subtitle-xs">
                {t("logs.canarySubtitle")}
              </p>

              <div className="canary-form-grid">
                <label className="log-field-group">
                  <span className="log-field-label">
                    {t("logs.canaryLabelPlaceholder")}
                  </span>
                  <input
                    type="text"
                    className="input-field mono-tech"
                    value={canaryLabel}
                    onChange={(e) => setCanaryLabel(e.target.value)}
                    placeholder={t("logs.canaryLabelPlaceholder")}
                    disabled={canaryLoading}
                  />
                </label>
                <label className="log-field-group">
                  <span className="log-field-label">
                    {t("logs.canaryMaxConnsLabel")}
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={64}
                    className="input-field mono-tech"
                    value={canaryMaxConns}
                    onChange={(e) => setCanaryMaxConns(e.target.value)}
                    disabled={canaryLoading}
                  />
                </label>
              </div>

              <div className="row-between-wrap">
                <label className="inline-check-label">
                  <input
                    type="checkbox"
                    className="inline-check-input"
                    checked={canaryRegister}
                    onChange={(e) => setCanaryRegister(e.target.checked)}
                    disabled={canaryLoading}
                  />
                  <span>{t("logs.canaryRegisterCheck")}</span>
                </label>

                <div className="row-wrap">
                  <button
                    type="button"
                    className="btn btn-primary btn-xs"
                    disabled={canaryLoading}
                    onClick={() => void handleEmitCanary("bundle")}
                  >
                    <Shield size={12} aria-hidden="true" />
                    <span>
                      {canaryLoading
                        ? t("logs.canaryEmitting")
                        : t("logs.canaryEmitBundleBtn")}
                    </span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    disabled={canaryLoading}
                    onClick={() => void handleEmitCanary("nginx_tarpit")}
                  >
                    <Terminal size={12} aria-hidden="true" />
                    <span>{t("logs.canaryEmitNginxBtn")}</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    disabled={canaryLoading}
                    onClick={() => void handleEmitCanary("caddy_tarpit")}
                  >
                    <Terminal size={12} aria-hidden="true" />
                    <span>{t("logs.canaryEmitCaddyBtn")}</span>
                  </button>
                </div>
              </div>

              {canaryError && (
                <div role="alert" className="export-banner export-banner-err">
                  <span className="text-crimson">{canaryError}</span>
                </div>
              )}

              {emittedPack && (
                <div className="stack-sm">
                  <div className="row-between-wrap">
                    <span
                      className={
                        emittedPack.registered
                          ? "badge badge-safe"
                          : "badge badge-neutral"
                      }
                    >
                      {emittedPack.registered
                        ? t("logs.canaryRegisteredBadge")
                        : t("logs.canaryDryRunBadge")}
                    </span>
                    <span className="mono-xs text-muted">
                      NET TX: {emittedPack.netTxBytes} B
                    </span>
                  </div>

                  {emittedPack.entries.map((entry) => (
                    <article key={entry.id} className="canary-entry-card">
                      <div className="row-between-wrap">
                        <div className="pill-row">
                          <span className="badge badge-info mono-tech">
                            {entry.kind}
                          </span>
                          <span className="mono-tech mono-xs text-muted">
                            {entry.id}
                          </span>
                          <span className="font-semibold">{entry.label}</span>
                        </div>
                        <button
                          type="button"
                          className="btn btn-ghost btn-xs"
                          onClick={() =>
                            markCopied(`canary-decoy-${entry.id}`, entry.decoyPayload)
                          }
                        >
                          {copiedKey === `canary-decoy-${entry.id}` ? (
                            <Check size={11} aria-hidden="true" />
                          ) : (
                            <Copy size={11} aria-hidden="true" />
                          )}
                          <span>
                            {copiedKey === `canary-decoy-${entry.id}`
                              ? t("cta.copied")
                              : t("logs.canaryCopyPayload")}
                          </span>
                        </button>
                      </div>
                      <pre className="diff-block canary-output-pre mono-tech">
                        {entry.decoyPayload}
                      </pre>
                      <span className="text-secondary panel-subtitle-xs">
                        {entry.placementHint}
                      </span>
                    </article>
                  ))}

                  {emittedPack.nginxTarpitSnippet && (
                    <div className="stack-sm">
                      <div className="row-between-wrap">
                        <span className="field-label">Nginx Passive Tarpit</span>
                        <button
                          type="button"
                          className="btn btn-ghost btn-xs"
                          onClick={() =>
                            markCopied(
                              "canary-nginx",
                              emittedPack.nginxTarpitSnippet ?? ""
                            )
                          }
                        >
                          {copiedKey === "canary-nginx" ? (
                            <Check size={11} aria-hidden="true" />
                          ) : (
                            <Copy size={11} aria-hidden="true" />
                          )}
                          <span>
                            {copiedKey === "canary-nginx"
                              ? t("cta.copied")
                              : t("logs.canaryCopyNginx")}
                          </span>
                        </button>
                      </div>
                      <pre className="diff-block canary-output-pre mono-tech">
                        {emittedPack.nginxTarpitSnippet}
                      </pre>
                    </div>
                  )}

                  {emittedPack.caddyTarpitSnippet && (
                    <div className="stack-sm">
                      <div className="row-between-wrap">
                        <span className="field-label">Caddy Passive Tarpit</span>
                        <button
                          type="button"
                          className="btn btn-ghost btn-xs"
                          onClick={() =>
                            markCopied(
                              "canary-caddy",
                              emittedPack.caddyTarpitSnippet ?? ""
                            )
                          }
                        >
                          {copiedKey === "canary-caddy" ? (
                            <Check size={11} aria-hidden="true" />
                          ) : (
                            <Copy size={11} aria-hidden="true" />
                          )}
                          <span>
                            {copiedKey === "canary-caddy"
                              ? t("cta.copied")
                              : t("logs.canaryCopyCaddy")}
                          </span>
                        </button>
                      </div>
                      <pre className="diff-block canary-output-pre mono-tech">
                        {emittedPack.caddyTarpitSnippet}
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {/* Registered Tripwire Entries */}
              <div className="stack-sm border-top-divider">
                <span className="field-label">
                  {t("logs.canaryRegistryTitle", {
                    count: canaryRegistry?.entries.length ?? 0,
                  })}
                </span>
                {!canaryRegistry || canaryRegistry.entries.length === 0 ? (
                  <p className="text-secondary panel-subtitle-xs">
                    {t("logs.canaryRegistryEmpty")}
                  </p>
                ) : (
                  <div className="stack-sm">
                    {canaryRegistry.entries.map((entry) => (
                      <div key={entry.id} className="canary-entry-card">
                        <div className="row-between-wrap">
                          <div className="pill-row">
                            <span className="badge badge-aof-canary mono-tech">
                              {entry.kind}
                            </span>
                            <span className="mono-tech mono-xs">
                              {entry.id}
                            </span>
                            <span className="font-semibold">{entry.label}</span>
                          </div>
                          <button
                            type="button"
                            className="btn btn-danger-ghost btn-xs"
                            onClick={() => void handleDeleteCanary(entry.id)}
                          >
                            <Trash2 size={11} aria-hidden="true" />
                            <span>{t("logs.canaryDeleteBtn")}</span>
                          </button>
                        </div>
                        <span className="canary-marker-text mono-tech">
                          {entry.kind === "unicode_marker"
                            ? `[Zero-Width Unicode Watermark · ${entry.marker.length} chars]`
                            : entry.marker}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Error Banner */}
      {error && (
        <div className="chat-error-banner" role="alert">
          <AlertTriangle size={15} aria-hidden="true" />
          <span className="chat-error-text">{error}</span>
          <button
            type="button"
            className="btn btn-ghost btn-xs"
            onClick={() => setError(null)}
            aria-label={t("logs.drawerClose")}
          >
            <X size={12} aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Live Streaming Progress Bar */}
      {analyzing && (
        <section className="log-progress-panel" aria-live="polite">
          <div className="log-progress-header">
            <span>{t("logs.progressTitle")}</span>
            <span className="mono-tech">
              {progress?.percent !== null && progress?.percent !== undefined
                ? `${progress.percent.toFixed(1)}%`
                : "..."}
            </span>
          </div>
          <progress
            className="log-progress-meter"
            value={progress?.percent ?? undefined}
            max={100}
          />
          <div className="log-progress-stats mono-tech">
            {progress ? (
              <>
                <span>
                  {t("logs.progressFile", {
                    idx: progress.fileIndex + 1,
                    total: progress.fileCount,
                  })}
                </span>
                <span>
                  {t("logs.progressLines", {
                    lines: formatNumber(progress.linesProcessed),
                  })}
                </span>
                <span>
                  {formatBytesHuman(progress.bytesReadUncompressed)} (
                  {formatBytesHuman(progress.bytesReadDisk)} disk)
                </span>
                <span>
                  {t("logs.progressThroughput", {
                    mbps: progress.throughputMbPerSec.toFixed(1),
                  })}
                </span>
                <span>
                  {t("logs.progressRedactions", {
                    count: formatNumber(progress.redactionsApplied),
                  })}
                </span>
                {progress.quarantinedCount > 0 && (
                  <span className="badge badge-amber">
                    {t("logs.progressQuarantined", {
                      count: formatNumber(progress.quarantinedCount),
                    })}
                  </span>
                )}
              </>
            ) : (
              <span>{t("logs.analyzingBtn")}</span>
            )}
          </div>
        </section>
      )}

      {/* Empty State */}
      {!report && !analyzing && (
        <section className="panel log-empty-card">
          <div className="chat-empty-icon" aria-hidden="true">
            <ScrollText size={20} />
          </div>
          <h2 className="log-empty-title">{t("logs.emptyTitle")}</h2>
          <p className="log-empty-desc">{t("logs.emptyDesc")}</p>
        </section>
      )}

      {/* Report Dashboard */}
      {report && (
        <>
          {/* 4 KPI Cards */}
          <section className="log-kpi-grid" aria-label="Log forensics summary">
            <div className="kpi-card">
              <span className="kpi-label">{t("logs.kpiVolume")}</span>
              <span className="kpi-value mono-tech">
                {formatNumber(report.totalLines)}
              </span>
              <span className="kpi-meta">
                {t("logs.kpiVolumeMeta", {
                  uncomp: formatBytesHuman(report.uncompressedBytesRead),
                  disk: formatBytesHuman(report.diskBytesRead),
                  format: report.detectedFormat,
                })}
              </span>
            </div>

            <div className="kpi-card">
              <span className="kpi-label">{t("logs.kpiAlerts")}</span>
              <span className="kpi-value mono-tech">
                {formatNumber(report.alerts.length)}
              </span>
              <span className="kpi-meta">
                {t("logs.kpiAlertsMeta", {
                  crit: formatNumber(critHighCount),
                  spikes: formatNumber(spikeCount),
                })}
              </span>
            </div>

            <div className="kpi-card">
              <span className="kpi-label">{t("logs.kpiHygiene")}</span>
              <span className="kpi-value mono-tech">
                {formatNumber(report.secretsRedactedCount)}
              </span>
              <span className="kpi-meta">
                {t("logs.kpiHygieneMeta", {
                  inj: formatNumber(report.promptInjectionsDetected),
                  onnx: formatNumber(report.forensicBrief.onnxChecksRun),
                })}
              </span>
            </div>

            <div className="kpi-card">
              <span className="kpi-label">{t("logs.kpiThroughput")}</span>
              <span className="kpi-value mono-tech">
                {report.throughputMbPerSec.toFixed(1)} MB/s
              </span>
              <span className="kpi-meta">
                {report.remoteSshTarget
                  ? t("logs.kpiSshMeta", {
                      lps: formatNumber(Math.round(report.linesPerSec)),
                      rx: formatBytesHuman(report.sshRxBytes),
                      tx: formatNumber(report.sshTxBytes),
                    })
                  : t("logs.kpiThroughputMeta", {
                      lps: formatNumber(Math.round(report.linesPerSec)),
                      ms: report.elapsedMs.toFixed(0),
                      tx: formatNumber(report.netTxBytes),
                    })}
              </span>
            </div>
          </section>

          {/* Clickable Time-Bucket Spike Histogram (Zero inline styles!) */}
          {report.timeSeries.length > 0 && (
            <section className="panel log-histogram-panel">
              <div className="log-histogram-head">
                <span className="panel-title">{t("logs.histogramTitle")}</span>
                <span className="kpi-meta">{t("logs.histogramHint")}</span>
              </div>

              <div
                className="log-histogram-chart"
                role="group"
                aria-label={t("logs.histogramTitle")}
              >
                {report.timeSeries.map((bucket, idx) => {
                  const isSelected = selectedBucketIdx === idx;
                  const barTone =
                    bucket.securityHits > 0
                      ? " log-spike-bar-crit"
                      : bucket.isSpike
                        ? " log-spike-bar-spike"
                        : "";
                  return (
                    <button
                      key={`${bucket.bucketLabel}-${idx}`}
                      type="button"
                      className={`log-spike-col${isSelected ? " active" : ""}`}
                      onClick={() =>
                        setSelectedBucketIdx((prev) => (prev === idx ? null : idx))
                      }
                      aria-pressed={isSelected}
                      title={`${bucket.bucketLabel} · ${bucket.totalLines} lines · err=${bucket.errorLines} · 5xx=${bucket.http5xx} · sec=${bucket.securityHits} · z=${bucket.zScore.toFixed(2)}`}
                    >
                      <span
                        className={`log-spike-bar ${spikeHeightClass(bucket.heightStep)}${barTone}`}
                      />
                    </button>
                  );
                })}
              </div>

              <div className="log-histogram-foot mono-tech">
                <span>{report.firstTimestamp ?? report.timeSeries[0]?.bucketLabel}</span>
                <span>
                  {report.lastTimestamp ??
                    report.timeSeries[report.timeSeries.length - 1]?.bucketLabel}
                </span>
              </div>

              {selectedBucket && (
                <div className="log-window-banner">
                  <span className="mono-tech">
                    {t("logs.histogramBucketSummary", {
                      label: selectedBucket.bucketLabel,
                      total: formatNumber(selectedBucket.totalLines),
                      err: formatNumber(selectedBucket.errorLines),
                      s5xx: formatNumber(selectedBucket.http5xx),
                      auth: formatNumber(selectedBucket.authFailures),
                      sec: formatNumber(selectedBucket.securityHits),
                      z: selectedBucket.zScore.toFixed(2),
                    })}
                  </span>
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => setSelectedBucketIdx(null)}
                  >
                    <X size={12} aria-hidden="true" />
                    <span>{t("logs.histogramClear")}</span>
                  </button>
                </div>
              )}
            </section>
          )}

          {/* 4 Detail Tabs */}
          <section className="panel">
            <div className="panel-body">
              <div className="log-tabs-bar" role="tablist">
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeSubtab === "alerts"}
                  className={`mode-pill${activeSubtab === "alerts" ? " active" : ""}`}
                  onClick={() => setActiveSubtab("alerts")}
                >
                  <ShieldAlert size={13} aria-hidden="true" />
                  <span>
                    {t("logs.tabAlerts", { count: filteredAlerts.length })}
                  </span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeSubtab === "templates"}
                  className={`mode-pill${activeSubtab === "templates" ? " active" : ""}`}
                  onClick={() => setActiveSubtab("templates")}
                >
                  <FileText size={13} aria-hidden="true" />
                  <span>
                    {t("logs.tabTemplates", { count: report.templates.length })}
                  </span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeSubtab === "entities"}
                  className={`mode-pill${activeSubtab === "entities" ? " active" : ""}`}
                  onClick={() => setActiveSubtab("entities")}
                >
                  <Server size={13} aria-hidden="true" />
                  <span>{t("logs.tabEntities")}</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeSubtab === "brief"}
                  className={`mode-pill${activeSubtab === "brief" ? " active" : ""}`}
                  onClick={() => setActiveSubtab("brief")}
                >
                  <ScrollText size={13} aria-hidden="true" />
                  <span>{t("logs.tabBrief")}</span>
                </button>
              </div>

              {/* Tab 1: Alerts */}
              {activeSubtab === "alerts" && (
                <div className="log-alert-list">
                  {filteredAlerts.length === 0 ? (
                    <p className="kpi-meta">
                      {selectedBucket
                        ? t("logs.noAlertsInWindow")
                        : t("logs.noAlerts")}
                    </p>
                  ) : (
                    filteredAlerts.map((alert) => {
                      const primaryAnchor = alert.anchors[0];
                      const aofBadge = counterAofCategoryMeta(alert.category);
                      return (
                        <article key={alert.id} className="log-alert-card">
                          <div className="log-alert-head">
                            <div className="log-alert-title-row">
                              <span className={severityBadgeClass(alert.severity)}>
                                {alert.severity}
                              </span>
                              {aofBadge && (
                                <span className={aofBadge.className}>
                                  {t(aofBadge.labelKey)}
                                </span>
                              )}
                              <span className="badge badge-neutral mono-tech">
                                {alert.ruleId}
                              </span>
                              <span className="badge badge-copper mono-tech">
                                {alert.cweId}
                              </span>
                              {alert.mitreAttack && (
                                <span className="badge badge-info mono-tech">
                                  {alert.mitreAttack}
                                </span>
                              )}
                              <span className="badge badge-neutral mono-tech">
                                {t("logs.hitsCount", {
                                  count: formatNumber(alert.count),
                                })}
                              </span>
                              {alert.sourceEntity && (
                                <span className="badge badge-amber mono-tech">
                                  {alert.sourceEntity}
                                  {alert.entityScope ? ` (${alert.entityScope})` : ""}
                                </span>
                              )}
                            </div>

                            <div className="log-actions-inline">
                              {primaryAnchor && (
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-xs"
                                  onClick={() =>
                                    void handleInspectAnchor(
                                      primaryAnchor,
                                      alert.ruleId
                                    )
                                  }
                                >
                                  <Eye size={12} aria-hidden="true" />
                                  <span>{t("logs.inspectWindowBtn")}</span>
                                </button>
                              )}
                              {onAskInChat && (
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-xs"
                                  onClick={() => handleAskAlertInChat(alert)}
                                >
                                  <MessageSquare size={12} aria-hidden="true" />
                                  <span>{t("logs.askInChatBtn")}</span>
                                </button>
                              )}
                            </div>
                          </div>

                          <div className="log-alert-title">{alert.title}</div>
                          <p className="log-alert-summary">{alert.summary}</p>

                          {alert.anchors.length > 0 && (
                            <div className="log-anchor-list">
                              {alert.anchors.map((anc, aIdx) => (
                                <div
                                  key={`${alert.id}-anc-${anc.lineNumber}-${aIdx}`}
                                  className="log-anchor-row"
                                >
                                  <div className="log-anchor-main">
                                    <span className="log-anchor-loc mono-tech">
                                      [L{anc.lineNumber} @{anc.byteOffset}]
                                    </span>
                                    {anc.quarantined && (
                                      <span className="badge badge-critical">
                                        {t("logs.quarantinedBadge")}
                                      </span>
                                    )}
                                    <span
                                      className="log-anchor-excerpt mono-tech"
                                      title={anc.excerpt}
                                    >
                                      {anc.excerpt}
                                    </span>
                                  </div>
                                  <button
                                    type="button"
                                    className="btn btn-ghost btn-xs"
                                    onClick={() =>
                                      void handleInspectAnchor(anc, alert.ruleId)
                                    }
                                  >
                                    <Eye size={11} aria-hidden="true" />
                                    <span>{t("logs.inspectWindowBtn")}</span>
                                  </button>
                                </div>
                              ))}
                            </div>
                          )}

                          {alert.suggestedContainmentCmd && (
                            <div className="log-containment-row">
                              <span className="log-containment-cmd mono-tech">
                                <Terminal size={11} aria-hidden="true" />{" "}
                                {t("logs.containmentLabel")}{" "}
                                {alert.suggestedContainmentCmd}
                              </span>
                              <button
                                type="button"
                                className="btn btn-ghost btn-xs"
                                onClick={() =>
                                  markCopied(
                                    `cmd-${alert.id}`,
                                    alert.suggestedContainmentCmd ?? ""
                                  )
                                }
                              >
                                {copiedKey === `cmd-${alert.id}` ? (
                                  <Check size={11} aria-hidden="true" />
                                ) : (
                                  <Copy size={11} aria-hidden="true" />
                                )}
                                <span>
                                  {copiedKey === `cmd-${alert.id}`
                                    ? t("cta.copied")
                                    : t("cta.copy")}
                                </span>
                              </button>
                            </div>
                          )}
                        </article>
                      );
                    })
                  )}
                </div>
              )}

              {/* Tab 2: Top Templates */}
              {activeSubtab === "templates" && (
                <div className="log-tpl-list">
                  {report.templates.length === 0 ? (
                    <p className="kpi-meta">{t("logs.noTemplates")}</p>
                  ) : (
                    report.templates.map((tpl) => (
                      <div key={tpl.templateId} className="log-tpl-row">
                        <div className="log-tpl-freq">
                          <span className="log-tpl-count mono-tech">
                            x{formatNumber(tpl.count)}
                          </span>
                          <progress
                            className="log-tpl-meter"
                            value={tpl.count}
                            max={maxTemplateCount}
                          />
                        </div>
                        <span
                          className={
                            tpl.isErrorLike
                              ? "badge badge-high"
                              : "badge badge-neutral"
                          }
                        >
                          {tpl.isErrorLike
                            ? t("logs.tplError")
                            : t("logs.tplInfo")}
                        </span>
                        <span className="log-tpl-pattern mono-tech">
                          {tpl.pattern}
                        </span>
                        <button
                          type="button"
                          className="btn btn-ghost btn-xs"
                          onClick={() =>
                            void handleInspectAnchor(
                              tpl.sampleAnchor,
                              `Template #${tpl.templateId}`
                            )
                          }
                        >
                          <Eye size={11} aria-hidden="true" />
                          <span>
                            {t("logs.inspectWindowBtn")} (L
                            {tpl.sampleAnchor.lineNumber})
                          </span>
                        </button>
                      </div>
                    ))
                  )}
                </div>
              )}

              {/* Tab 3: Top IPs & Endpoints */}
              {activeSubtab === "entities" && (
                <div>
                  {Object.keys(report.statusCodeCounts).length > 0 && (
                    <>
                      <div className="log-entity-card-title">
                        {t("logs.statusCodesTitle")}
                      </div>
                      <div className="log-status-pills">
                        {Object.entries(report.statusCodeCounts).map(
                          ([code, count]) => (
                            <span key={code} className={statusCodeBadgeClass(code)}>
                              HTTP {code}: {formatNumber(count)}
                            </span>
                          )
                        )}
                      </div>
                    </>
                  )}

                  <div className="log-entities-grid">
                    {/* Top Source IPs */}
                    <div className="log-entity-card">
                      <span className="log-entity-card-title">
                        {t("logs.topIpsTitle")}
                      </span>
                      {report.topSourceIps.length === 0 ? (
                        <span className="kpi-meta">{t("logs.noEntityData")}</span>
                      ) : (
                        <div className="log-entity-list">
                          {report.topSourceIps.map((item) => (
                            <div key={item.value} className="log-entity-row">
                              <span
                                className="log-entity-val mono-tech"
                                title={item.value}
                              >
                                {item.value}
                              </span>
                              <span className="log-entity-meta">
                                {item.scope && (
                                  <span className="badge badge-neutral">
                                    {item.scope}
                                  </span>
                                )}
                                {item.extra && (
                                  <span className="badge badge-amber mono-tech">
                                    {item.extra}
                                  </span>
                                )}
                                <span className="mono-tech">
                                  {formatNumber(item.count)}
                                </span>
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* Top Paths */}
                    <div className="log-entity-card">
                      <span className="log-entity-card-title">
                        {t("logs.topPathsTitle")}
                      </span>
                      {report.topPaths.length === 0 ? (
                        <span className="kpi-meta">{t("logs.noEntityData")}</span>
                      ) : (
                        <div className="log-entity-list">
                          {report.topPaths.map((item) => (
                            <div key={item.value} className="log-entity-row">
                              <span
                                className="log-entity-val mono-tech"
                                title={item.value}
                              >
                                {item.value}
                              </span>
                              <span className="log-entity-meta">
                                {item.extra && (
                                  <span className="badge badge-amber mono-tech">
                                    {item.extra}
                                  </span>
                                )}
                                <span className="mono-tech">
                                  {formatNumber(item.count)}
                                </span>
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* Top Users */}
                    <div className="log-entity-card">
                      <span className="log-entity-card-title">
                        {t("logs.topUsersTitle")}
                      </span>
                      {report.topUsers.length === 0 ? (
                        <span className="kpi-meta">{t("logs.noEntityData")}</span>
                      ) : (
                        <div className="log-entity-list">
                          {report.topUsers.map((item) => (
                            <div key={item.value} className="log-entity-row">
                              <span
                                className="log-entity-val mono-tech"
                                title={item.value}
                              >
                                {item.value}
                              </span>
                              <span className="log-entity-meta">
                                {item.extra && (
                                  <span className="badge badge-high mono-tech">
                                    {item.extra}
                                  </span>
                                )}
                                <span className="mono-tech">
                                  {formatNumber(item.count)}
                                </span>
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* Top Domains */}
                    <div className="log-entity-card">
                      <span className="log-entity-card-title">
                        {t("logs.topDomainsTitle")}
                      </span>
                      {report.topDomains.length === 0 ? (
                        <span className="kpi-meta">{t("logs.noEntityData")}</span>
                      ) : (
                        <div className="log-entity-list">
                          {report.topDomains.map((item) => (
                            <div key={item.value} className="log-entity-row">
                              <span
                                className="log-entity-val mono-tech"
                                title={item.value}
                              >
                                {item.value}
                              </span>
                              <span className="log-entity-meta">
                                {item.extra && (
                                  <span className="badge badge-critical mono-tech">
                                    {item.extra}
                                  </span>
                                )}
                                <span className="mono-tech">
                                  {formatNumber(item.count)}
                                </span>
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {/* Tab 4: Forensic Brief */}
              {activeSubtab === "brief" && (
                <div>
                  <div className="log-brief-toolbar">
                    <div className="log-actions-inline">
                      <span className="kpi-meta mono-tech">
                        {t("logs.briefMeta", {
                          bytes: formatNumber(report.forensicBrief.byteLen),
                          budget: formatNumber(
                            report.forensicBrief.maxBytesBudget
                          ),
                          tokens: formatNumber(
                            report.forensicBrief.estimatedTokens
                          ),
                          inc: report.forensicBrief.includedAlerts,
                          tot: report.forensicBrief.totalAlerts,
                          quar: report.forensicBrief.quarantinedExcerpts,
                          onnx: report.forensicBrief.onnxChecksRun,
                        })}
                      </span>
                      {report.forensicBrief.truncated && (
                        <span className="badge badge-amber">
                          {t("logs.briefTruncated")}
                        </span>
                      )}
                    </div>

                    <div className="log-actions-inline">
                      {onAskInChat && (
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={handleAskBriefInChat}
                        >
                          <MessageSquare size={13} aria-hidden="true" />
                          <span>{t("logs.askInChatBtn")}</span>
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() =>
                          markCopied("brief-md", report.forensicBrief.markdown)
                        }
                      >
                        {copiedKey === "brief-md" ? (
                          <Check size={13} aria-hidden="true" />
                        ) : (
                          <Copy size={13} aria-hidden="true" />
                        )}
                        <span>
                          {copiedKey === "brief-md"
                            ? t("cta.copied")
                            : t("cta.copy")}
                        </span>
                      </button>
                      {(
                        [
                          ["md", t("logs.exportMd")],
                          ["json", t("logs.exportJson")],
                          ["sarif", t("logs.exportSarif")],
                          ["html", t("logs.exportHtml")],
                        ] as Array<[LogExportFormat, string]>
                      ).map(([fmt, label]) => (
                        <button
                          key={fmt}
                          type="button"
                          className="btn btn-ghost btn-sm"
                          disabled={exportingFmt !== null}
                          onClick={() => void handleExport(fmt)}
                        >
                          <Download size={12} aria-hidden="true" />
                          <span>
                            {exportingFmt === fmt ? t("cta.exporting") : label}
                          </span>
                        </button>
                      ))}
                    </div>
                  </div>

                  {exportResult && (
                    <div className="log-export-banner" role="status">
                      <span className="mono-tech">
                        {t("logs.exportedBanner", {
                          format: exportResult.format.toUpperCase(),
                          bytes: formatNumber(exportResult.bytesWritten),
                          sha: exportResult.sha256.slice(0, 12),
                          path: exportResult.outputPath,
                        })}
                      </span>
                      <button
                        type="button"
                        className="btn btn-ghost btn-xs"
                        onClick={() => setExportResult(null)}
                      >
                        <X size={12} aria-hidden="true" />
                      </button>
                    </div>
                  )}

                  <pre className="log-brief-pre mono-tech">
                    {report.forensicBrief.markdown}
                  </pre>
                </div>
              )}
            </div>
          </section>

          {/* Optional Blind Spots & Notes */}
          {(report.blindSpots.length > 0 || report.notes.length > 0) && (
            <section className="panel">
              <div className="panel-header">
                <span className="panel-title">
                  {t("logs.blindSpotsTitle", {
                    count: report.blindSpots.length + report.notes.length,
                  })}
                </span>
              </div>
              <div className="log-notes-list">
                {report.blindSpots.map((bs, idx) => (
                  <div key={`bs-${idx}`} className="mono-tech">
                    [{bs.stage}] {bs.path}: {bs.reason}
                  </div>
                ))}
                {report.notes.map((note, idx) => (
                  <div key={`note-${idx}`}>{note}</div>
                ))}
              </div>
            </section>
          )}
        </>
      )}

      {/* Exact ±25L Evidence Drawer */}
      {drawerOpen && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) {
              setDrawerOpen(false);
            }
          }}
        >
          <div
            className="log-drawer-dialog"
            role="dialog"
            aria-modal="true"
            aria-label={t("logs.drawerTitle")}
          >
            <div className="log-drawer-header">
              <div>
                <div className="panel-title">{t("logs.drawerTitle")}</div>
                <div className="kpi-meta mono-tech">{drawerTitleMeta}</div>
              </div>
              <div className="log-actions-inline">
                {drawerWindow?.usedFastSeek && (
                  <span className="badge badge-emerald">
                    {t("logs.drawerFastSeek")}
                  </span>
                )}
                {drawerWindow?.compressedGzip && (
                  <span className="badge badge-info">{t("logs.drawerGzip")}</span>
                )}
                {drawerWindow?.remoteSshTarget && (
                  <span className="badge badge-copper">{t("logs.drawerSsh")}</span>
                )}
                <button
                  type="button"
                  className="btn btn-ghost btn-xs"
                  onClick={() => setDrawerOpen(false)}
                  aria-label={t("logs.drawerClose")}
                >
                  <X size={14} aria-hidden="true" />
                </button>
              </div>
            </div>

            <div className="log-drawer-body">
              {drawerLoading && (
                <p className="kpi-meta">{t("logs.drawerLoading")}</p>
              )}
              {drawerError && (
                <div className="chat-error-banner" role="alert">
                  <AlertTriangle size={14} aria-hidden="true" />
                  <span className="chat-error-text">{drawerError}</span>
                </div>
              )}
              {drawerWindow && (
                <div className="log-slice-table">
                  {drawerWindow.lines.map((line) => (
                    <div
                      key={`${line.lineNumber}-${line.byteOffset}`}
                      className={`log-slice-row${line.isTarget ? " log-slice-row-target" : ""}`}
                    >
                      <span className="log-slice-marker mono-tech">
                        {line.isTarget ? ">>" : ""}
                      </span>
                      <span className="log-slice-ln mono-tech">
                        {line.lineNumber}
                      </span>
                      <span className="log-slice-text mono-tech">
                        {line.content}
                      </span>
                      <span className="log-slice-badges">
                        {line.redactionsApplied > 0 && (
                          <span className="badge badge-amber">
                            {t("logs.redactedBadge")}
                          </span>
                        )}
                        {line.promptInjectionDetected && (
                          <span className="badge badge-critical">
                            {t("logs.quarantinedBadge")}
                          </span>
                        )}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="log-drawer-footer">
              <span className="kpi-meta mono-tech">
                {drawerWindow
                  ? t("logs.drawerMeta", {
                      line: formatNumber(drawerWindow.targetLine),
                      redactions: formatNumber(drawerWindow.totalRedactions),
                      inj: formatNumber(drawerWindow.promptInjectionsFlagged),
                    })
                  : ""}
              </span>
              <div className="log-actions-inline">
                {drawerWindow && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() =>
                      markCopied(
                        "drawer-excerpt",
                        drawerWindow.lines
                          .map(
                            (l) =>
                              `${l.isTarget ? ">>" : "  "} L${l.lineNumber}: ${l.content}`
                          )
                          .join("\n")
                      )
                    }
                  >
                    {copiedKey === "drawer-excerpt" ? (
                      <Check size={13} aria-hidden="true" />
                    ) : (
                      <Copy size={13} aria-hidden="true" />
                    )}
                    <span>
                      {copiedKey === "drawer-excerpt"
                        ? t("cta.copied")
                        : t("logs.drawerCopyExcerpt")}
                    </span>
                  </button>
                )}
                {drawerWindow && onAskInChat && (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={handleAskSliceInChat}
                  >
                    <MessageSquare size={13} aria-hidden="true" />
                    <span>{t("logs.askInChatBtn")}</span>
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setDrawerOpen(false)}
                >
                  {t("logs.drawerClose")}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
