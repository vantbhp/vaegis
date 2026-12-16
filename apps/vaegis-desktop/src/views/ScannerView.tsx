import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  AlertTriangle,
  Bot,
  Check,
  Clock,
  Code2,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  FolderOpen,
  FolderSearch,
  GitBranch,
  Lock,
  MessageSquare,
  ShieldCheck,
  Sparkles,
  Terminal,
  X,
} from "lucide-react";
import type { OsFamily } from "../App";
import { StateShell } from "../components/StateShell";
import { useI18n } from "../i18n";
import {
  buildWorkspaceExposureGraph,
  explainFindingLocalLlm,
  exportScanReport,
  isTauriRuntime,
  muteFindingWithTtl,
  pickScanDirectory,
  readFileContext,
  runDemoScan,
  scanDirectory,
  unmuteBaselineEntry,
} from "../lib/ipc";
import type {
  AlertSeverity,
  AlertSourceKind,
  ExportReportFormat,
  ExposureGraphReportDto,
  FileContextWindowDto,
  LlmExplainChunkEvent,
  LocalChatAttachedContextDto,
  LocalLlmExplainResponse,
  ScanDirectoryResponse,
  VerifiedAlertDto,
  ViewStatus,
} from "../lib/types";

type SeverityFilter = "All" | "Critical" | "High" | "Medium" | "Low" | "Info";
type SourceFilter = "All" | AlertSourceKind;

export interface ScannerViewProps {
  osFamily?: OsFamily;
  isActive?: boolean;
  initialScanPath?: string | null;
  demoScanTrigger?: number;
  onConsumedInitialPath?: () => void;
  onAskInChat?: (
    ctx: LocalChatAttachedContextDto,
    starterPrompt?: string
  ) => void;
}

const SEVERITY_FILTERS: SeverityFilter[] = [
  "All",
  "Critical",
  "High",
  "Medium",
  "Low",
  "Info",
];

const SOURCE_FILTERS: SourceFilter[] = ["All", "sast", "deps", "iac", "mcp"];

function buildAlertCompositeKey(alert: VerifiedAlertDto, idx: number): string {
  return `${alert.id}-${alert.filePath}-${alert.lineStart}-${idx}`;
}

function getSeverityBadgeClass(severity: AlertSeverity): string {
  switch (severity) {
    case "Critical":
      return "badge badge-critical";
    case "High":
      return "badge badge-high";
    case "Medium":
      return "badge badge-medium";
    case "Low":
      return "badge badge-low";
    default:
      return "badge badge-neutral";
  }
}

function buildDefaultExportFilename(format: ExportReportFormat): string {
  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  const ext =
    format === "sarif"
      ? "sarif.json"
      : format === "html"
        ? "html"
        : format === "md"
          ? "md"
          : "cdx.json";
  return `vaegis-scan-report-${ts}.${ext}`;
}

function buildHitlPlaybook(alert: VerifiedAlertDto): string {
  const lines = [
    `# VAegis HITL Remediation Playbook — ${alert.ruleId}`,
    `- Title: ${alert.title}`,
    `- Severity: ${alert.severity} (${alert.sourceKind.toUpperCase()})`,
    `- Location: ${alert.filePath}:${alert.lineStart}`,
  ];
  if (alert.cwe) lines.push(`- CWE: ${alert.cwe}`);
  if (alert.cve) lines.push(`- CVE: ${alert.cve}`);
  if (alert.packageName) {
    lines.push(
      `- Package: ${alert.packageName}@${alert.packageVersion ?? "unknown"} -> fixed in ${alert.fixedIn ?? "latest"}`
    );
  }
  if (alert.remediationSummary) {
    lines.push("", "## Recommended Fix (Review Before Applying)", alert.remediationSummary);
  }
  if (alert.suggestedContainmentCmd) {
    lines.push("", "## Advisory Containment Command", "```sh", alert.suggestedContainmentCmd, "```");
  }
  if (alert.unifiedDiff) {
    lines.push("", "## Proposed Patch Diff", "```diff", alert.unifiedDiff, "```");
  }
  return lines.join("\n");
}

function renderUnifiedDiff(diff: string) {
  return diff.split("\n").map((line, index) => {
    let className: string | undefined;
    if (line.startsWith("+++") || line.startsWith("---")) {
      className = "diff-line-hunk";
    } else if (line.startsWith("+")) {
      className = "diff-line-add";
    } else if (line.startsWith("-")) {
      className = "diff-line-del";
    } else if (line.startsWith("@@")) {
      className = "diff-line-hunk";
    }
    return (
      <span key={index} className={className}>
        {line}
        {"\n"}
      </span>
    );
  });
}

export function ScannerView({
  osFamily = "linux",
  isActive = true,
  initialScanPath,
  demoScanTrigger = 0,
  onConsumedInitialPath,
  onAskInChat,
}: ScannerViewProps) {
  const { t, formatNumber } = useI18n();
  const [targetPath, setTargetPath] = useState<string>("");
  const pathPlaceholder =
    osFamily === "windows" ? "C:\\Projects\\service" : "~/projects/service";
  const [skipTests, setSkipTests] = useState<boolean>(true);
  const [searchFilter, setSearchFilter] = useState<string>("");
  const [status, setStatus] = useState<ViewStatus>("empty");
  const [error, setError] = useState<string | null>(null);
  const [validationHint, setValidationHint] = useState<string | null>(null);
  const [pickingFolder, setPickingFolder] = useState<boolean>(false);
  const [togglingFp, setTogglingFp] = useState<boolean>(false);
  const [scanResult, setScanResult] = useState<ScanDirectoryResponse | null>(
    null
  );
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("All");
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>("All");
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [exportingFormat, setExportingFormat] =
    useState<ExportReportFormat | null>(null);
  const [exportFeedback, setExportFeedback] = useState<{
    kind: "ok" | "error";
    message: string;
    outputPath?: string;
    sha256?: string;
  } | null>(null);

  // Wave 1.1: ±25-line Context Viewer, TTL Mute Popover, Local 4B Explainer
  const [contextWindow, setContextWindow] =
    useState<FileContextWindowDto | null>(null);
  const [contextLoading, setContextLoading] = useState<boolean>(false);
  const [contextError, setContextError] = useState<string | null>(null);
  const [mutePopoverOpen, setMutePopoverOpen] = useState<boolean>(false);
  const [muteTtlDays, setMuteTtlDays] = useState<number | null>(30);
  const [muteReason, setMuteReason] = useState<string>("");
  const [llmExplain, setLlmExplain] =
    useState<LocalLlmExplainResponse | null>(null);
  const [llmLoading, setLlmLoading] = useState<boolean>(false);
  const [llmError, setLlmError] = useState<string | null>(null);
  const [llmStreamText, setLlmStreamText] = useState<string>("");
  const [llmStreamTtftMs, setLlmStreamTtftMs] = useState<number | null>(null);
  const [llmStreamTokPerSec, setLlmStreamTokPerSec] = useState<number | null>(
    null
  );

  // v1.1.4 Unified Exposure Graph & Top-K Choke Points
  const [exposureGraph, setExposureGraph] =
    useState<ExposureGraphReportDto | null>(null);
  const [exposureLoading, setExposureLoading] = useState<boolean>(false);
  const [exposureError, setExposureError] = useState<string | null>(null);
  const [exposureVisible, setExposureVisible] = useState<boolean>(false);

  const rowRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const lastDemoTriggerRef = useRef<number>(demoScanTrigger);
  const activeExplainRequestIdRef = useRef<string | null>(null);

  const severityLabel = useCallback(
    (sev: SeverityFilter | AlertSeverity): string => {
      switch (sev) {
        case "All":
          return t("scanner.filterAll");
        case "Critical":
          return t("badge.critical");
        case "High":
          return t("badge.high");
        case "Medium":
          return t("badge.medium");
        case "Low":
          return t("badge.low");
        case "Info":
          return t("badge.info");
      }
    },
    [t]
  );

  const copyText = useCallback(
    async (key: string, value: string) => {
      try {
        await navigator.clipboard.writeText(value);
        setCopiedKey(key);
        window.setTimeout(() => {
          setCopiedKey((current) => (current === key ? null : current));
        }, 1800);
      } catch (err) {
        setExportFeedback({
          kind: "error",
          message: t("scanner.copyErr", {
            error: err instanceof Error ? err.message : String(err),
          }),
        });
      }
    },
    [t]
  );

  const runScanOnPath = useCallback(
    async (pathToScan: string, skipTestsOverride?: boolean) => {
      const trimmed = pathToScan.trim();
      if (!trimmed) {
        setValidationHint(t("scanner.pathEmptyErr"));
        return;
      }

      setStatus("loading");
      setError(null);
      setValidationHint(null);
      setExportFeedback(null);

      try {
        const response = await scanDirectory(trimmed, {
          skipTests: skipTestsOverride ?? skipTests,
          respectGitignore: true,
          includeDeps: true,
          includeIac: true,
          includeMcp: true,
        });
        setScanResult(response);
        setSeverityFilter("All");
        setSourceFilter("All");
        setSearchFilter("");
        setSelectedIndex(0);
        setContextWindow(null);
        setLlmExplain(null);
        setMutePopoverOpen(false);
        setStatus("populated");
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.toLowerCase().includes("does not exist")) {
          setValidationHint(t("scanner.pathMissingHint", { path: trimmed }));
          setStatus(scanResult ? "populated" : "empty");
        } else {
          setError(msg);
          setStatus("error");
        }
      }
    },
    [scanResult, skipTests, t]
  );

  const handleRunDemoScan = useCallback(async () => {
    setStatus("loading");
    setError(null);
    setValidationHint(null);
    setExportFeedback(null);
    try {
      const response = await runDemoScan();
      setScanResult(response);
      setSeverityFilter("All");
      setSourceFilter("All");
      setSearchFilter("");
      setSelectedIndex(0);
      setContextWindow(null);
      setLlmExplain(null);
      setMutePopoverOpen(false);
      setStatus("populated");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setStatus("error");
    }
  }, []);

  useEffect(() => {
    if (initialScanPath && initialScanPath.trim().length > 0) {
      setTargetPath(initialScanPath);
      void runScanOnPath(initialScanPath);
      onConsumedInitialPath?.();
    }
  }, [initialScanPath, onConsumedInitialPath, runScanOnPath]);

  useEffect(() => {
    if (demoScanTrigger !== lastDemoTriggerRef.current) {
      lastDemoTriggerRef.current = demoScanTrigger;
      void handleRunDemoScan();
    }
  }, [demoScanTrigger, handleRunDemoScan]);

  const handleBrowseFolder = useCallback(
    async (autoScanAfterPick: boolean) => {
      setPickingFolder(true);
      setValidationHint(null);
      try {
        const chosen = await pickScanDirectory("scan");
        if (chosen && chosen.trim().length > 0) {
          setTargetPath(chosen);
          if (autoScanAfterPick) {
            await runScanOnPath(chosen);
          }
        }
      } catch (err) {
        setValidationHint(err instanceof Error ? err.message : String(err));
      } finally {
        setPickingFolder(false);
      }
    },
    [runScanOnPath]
  );

  const handleScan = useCallback(async () => {
    const trimmed = targetPath.trim();
    if (!trimmed) {
      setValidationHint(t("scanner.pathEmptyErr"));
      return;
    }
    await runScanOnPath(trimmed);
  }, [runScanOnPath, t, targetPath]);

  const severityCounts = useMemo(() => {
    const counts: Record<SeverityFilter, number> = {
      All: 0,
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
      Info: 0,
    };
    if (!scanResult) return counts;
    counts.All = scanResult.alerts.length;
    for (const alert of scanResult.alerts) {
      if (
        alert.severity === "Critical" ||
        alert.severity === "High" ||
        alert.severity === "Medium" ||
        alert.severity === "Low" ||
        alert.severity === "Info"
      ) {
        counts[alert.severity] += 1;
      }
    }
    return counts;
  }, [scanResult]);

  const suppressedCount = useMemo(() => {
    if (!scanResult) return 0;
    return scanResult.alerts.filter((a) => a.falsePositive).length;
  }, [scanResult]);

  const sourceCounts = useMemo(() => {
    const counts: Record<SourceFilter, number> = {
      All: 0,
      sast: 0,
      deps: 0,
      iac: 0,
      mcp: 0,
      live: 0,
      log: 0,
      canary: 0,
      exposure: 0,
    };
    if (!scanResult) return counts;
    counts.All = scanResult.alerts.length;
    for (const alert of scanResult.alerts) {
      const src = alert.sourceKind ?? "sast";
      if (src in counts) {
        counts[src] += 1;
      }
    }
    return counts;
  }, [scanResult]);

  const sourceLabel = useCallback(
    (src: SourceFilter): string => {
      switch (src) {
        case "All":
          return t("scanner.sourceAll");
        case "sast":
          return t("scanner.sourceSast");
        case "deps":
          return t("scanner.sourceDeps");
        case "iac":
          return t("scanner.sourceIac");
        case "mcp":
          return t("scanner.sourceMcp");
        case "log":
          return "LOG";
        case "canary":
          return "CANARY";
        case "exposure":
          return "EXPOSURE";
        default:
          return "LIVE";
      }
    },
    [t]
  );

  const filteredAlerts = useMemo(() => {
    if (!scanResult) return [];
    const q = searchFilter.trim().toLowerCase();
    return scanResult.alerts.filter((a) => {
      if (severityFilter !== "All" && a.severity !== severityFilter) {
        return false;
      }
      if (sourceFilter !== "All" && (a.sourceKind ?? "sast") !== sourceFilter) {
        return false;
      }
      if (!q) return true;
      return (
        a.ruleId.toLowerCase().includes(q) ||
        a.title.toLowerCase().includes(q) ||
        a.filePath.toLowerCase().includes(q) ||
        (a.cwe ?? "").toLowerCase().includes(q) ||
        (a.cve ?? "").toLowerCase().includes(q) ||
        (a.packageName ?? "").toLowerCase().includes(q)
      );
    });
  }, [scanResult, searchFilter, severityFilter, sourceFilter]);

  useEffect(() => {
    setSelectedIndex((prev) => {
      if (filteredAlerts.length === 0) return 0;
      return Math.min(prev, filteredAlerts.length - 1);
    });
  }, [filteredAlerts.length]);

  useEffect(() => {
    if (!isActive) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) {
        return;
      }
      const target = event.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return;
      }
      if (filteredAlerts.length === 0) return;

      if (event.key === "j" || event.key === "ArrowDown") {
        event.preventDefault();
        setSelectedIndex((prev) => {
          const next = prev < filteredAlerts.length - 1 ? prev + 1 : prev;
          rowRefs.current[next]?.scrollIntoView({ block: "nearest" });
          return next;
        });
      } else if (event.key === "k" || event.key === "ArrowUp") {
        event.preventDefault();
        setSelectedIndex((prev) => {
          const next = prev > 0 ? prev - 1 : 0;
          rowRefs.current[next]?.scrollIntoView({ block: "nearest" });
          return next;
        });
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [filteredAlerts.length, isActive]);

  const selectedAlert: VerifiedAlertDto | null =
    filteredAlerts[selectedIndex] ?? null;
  const selectedAlertKey = selectedAlert
    ? buildAlertCompositeKey(selectedAlert, selectedIndex)
    : null;

  useEffect(() => {
    activeExplainRequestIdRef.current = null;
    setContextWindow(null);
    setContextError(null);
    setLlmExplain(null);
    setLlmError(null);
    setLlmStreamText("");
    setLlmStreamTtftMs(null);
    setLlmStreamTokPerSec(null);
    setMutePopoverOpen(false);
  }, [selectedAlertKey]);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    let active = true;
    let unlistenFn: (() => void) | null = null;
    void listen<LlmExplainChunkEvent>("vaegis://llm-explain-chunk", (event) => {
      if (!active) return;
      const payload = event.payload;
      if (
        !payload ||
        payload.requestId !== activeExplainRequestIdRef.current
      ) {
        return;
      }
      if (payload.delta) {
        setLlmStreamText((prev) => prev + payload.delta);
      }
      if (payload.ttftMs !== null && Number.isFinite(payload.ttftMs)) {
        setLlmStreamTtftMs(payload.ttftMs);
      }
      if (
        payload.tokensPerSec !== null &&
        Number.isFinite(payload.tokensPerSec)
      ) {
        setLlmStreamTokPerSec(payload.tokensPerSec);
      }
    }).then((unlisten) => {
      if (!active) {
        unlisten();
      } else {
        unlistenFn = unlisten;
      }
    });
    return () => {
      active = false;
      if (unlistenFn) unlistenFn();
    };
  }, []);

  const handleLoadContext = useCallback(async (alert: VerifiedAlertDto) => {
    if (scanResult?.demoMode) {
      setContextError(t("scanner.contextDemoUnavailable"));
      return;
    }
    setContextLoading(true);
    setContextError(null);
    try {
      const targetFile =
        alert.filePath.startsWith("/") ||
        /^[A-Za-z]:[\\/]/.test(alert.filePath) ||
        !scanResult?.targetPath
          ? alert.filePath
          : `${scanResult.targetPath.replace(/\/+$/, "")}/${alert.filePath}`;
      const win = await readFileContext(
        targetFile,
        alert.lineStart,
        alert.lineEnd,
        25
      );
      setContextWindow(win);
    } catch (err) {
      setContextError(err instanceof Error ? err.message : String(err));
    } finally {
      setContextLoading(false);
    }
  }, [scanResult, t]);

  const handleApplyMuteTtl = useCallback(
    async (alert: VerifiedAlertDto) => {
      setTogglingFp(true);
      try {
        const entries = await muteFindingWithTtl({
          ruleId: alert.ruleId,
          filePath: alert.filePath,
          snippet: alert.snippet,
          reason: muteReason.trim() || "Muted via VAegis Desktop HITL",
          ttlDays: muteTtlDays,
        });
        const activeFps = new Set(
          entries.filter((e) => e.active).map((e) => e.fingerprint)
        );
        setScanResult((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            alerts: prev.alerts.map((item) => ({
              ...item,
              falsePositive: item.falsePositive || activeFps.has(item.fingerprint),
            })),
          };
        });
        setMutePopoverOpen(false);
        setMuteReason("");
      } catch (err) {
        setExportFeedback({
          kind: "error",
          message: err instanceof Error ? err.message : String(err),
        });
      } finally {
        setTogglingFp(false);
      }
    },
    [muteReason, muteTtlDays]
  );

  const handleRestoreFinding = useCallback(async (alert: VerifiedAlertDto) => {
    if (!alert.fingerprint) return;
    setTogglingFp(true);
    try {
      await unmuteBaselineEntry(alert.fingerprint);
      setScanResult((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          alerts: prev.alerts.map((item) =>
            item.fingerprint === alert.fingerprint
              ? { ...item, falsePositive: false }
              : item
          ),
        };
      });
    } catch (err) {
      setExportFeedback({
        kind: "error",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setTogglingFp(false);
    }
  }, []);

  const handleExplainLocalLlm = useCallback(async (alert: VerifiedAlertDto) => {
    const reqId = `explain-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    activeExplainRequestIdRef.current = reqId;
    setLlmLoading(true);
    setLlmError(null);
    setLlmExplain(null);
    setLlmStreamText("");
    setLlmStreamTtftMs(null);
    setLlmStreamTokPerSec(null);
    try {
      const res = await explainFindingLocalLlm({
        title: alert.title,
        cwe: alert.cwe ?? alert.ruleId,
        snippet: alert.snippet || alert.title,
        requestId: reqId,
      });
      if (activeExplainRequestIdRef.current === reqId) {
        setLlmExplain(res);
        if (res.ttftMs !== undefined && res.ttftMs !== null) {
          setLlmStreamTtftMs(res.ttftMs);
        }
        if (res.tokensPerSec !== undefined && res.tokensPerSec !== null) {
          setLlmStreamTokPerSec(res.tokensPerSec);
        }
      }
    } catch (err) {
      if (activeExplainRequestIdRef.current === reqId) {
        setLlmError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (activeExplainRequestIdRef.current === reqId) {
        setLlmLoading(false);
      }
    }
  }, []);

  const handleExport = useCallback(
    async (format: ExportReportFormat) => {
      if (!scanResult) return;
      setExportingFormat(format);
      setExportFeedback(null);
      const fileName = buildDefaultExportFilename(format);
      try {
        const res = await exportScanReport({
          alerts: scanResult.alerts,
          format,
          fileName,
          omitSuppressed: true,
          scanMeta: {
            targetPath: scanResult.targetPath,
            filesScanned: scanResult.filesScanned,
            redactionsDetected: scanResult.redactionsDetected,
          },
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
    [formatNumber, scanResult, t]
  );

  const cliScanCommand = useMemo(() => {
    const p = (scanResult && !scanResult.demoMode
      ? scanResult.targetPath
      : targetPath.trim());
    if (!p) return null;
    const escaped = p.replace(/([\\"$`])/g, "\\$1");
    return `vaegis scan "${escaped}" --fail-on high`;
  }, [scanResult, targetPath]);

  const effectiveGraphTarget = useMemo(() => {
    if (scanResult && !scanResult.demoMode && scanResult.targetPath.trim()) {
      return scanResult.targetPath.trim();
    }
    return targetPath.trim();
  }, [scanResult, targetPath]);

  const handleBuildExposureGraph = useCallback(async () => {
    if (!effectiveGraphTarget) {
      setExposureError(t("scanner.exposureDemoHint"));
      setExposureVisible(true);
      return;
    }
    setExposureLoading(true);
    setExposureError(null);
    setExposureVisible(true);
    try {
      const report = await buildWorkspaceExposureGraph(effectiveGraphTarget, 5);
      setExposureGraph(report);
    } catch (err) {
      setExposureError(err instanceof Error ? err.message : String(err));
    } finally {
      setExposureLoading(false);
    }
  }, [effectiveGraphTarget, t]);

  return (
    <div className="page-grid">
      <section className="panel">
        <div className="panel-header">
          <div className="row-wrap">
            <h2 className="panel-title">{t("scanner.title")}</h2>
            {scanResult?.demoMode && (
              <span className="badge badge-copper">
                <Sparkles size={11} />
                <span>{t("scanner.demoBadge")}</span>
              </span>
            )}
          </div>
          <span className="badge badge-safe">
            <Lock size={12} />
            <span>{t("badge.readOnly")}</span>
          </span>
        </div>

        <div className="panel-body">
          <form
            className="toolbar"
            onSubmit={(e) => {
              e.preventDefault();
              void handleScan();
            }}
          >
            <input
              type="text"
              className="input-field mono-tech flex-grow-input"
              value={targetPath}
              onChange={(e) => {
                setTargetPath(e.target.value);
                if (validationHint) setValidationHint(null);
              }}
              placeholder={pathPlaceholder}
              aria-label={t("scanner.targetPathLabel")}
            />
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => void handleBrowseFolder(true)}
              disabled={status === "loading" || pickingFolder}
            >
              <FolderOpen size={15} />
              <span>{t("cta.browse")}</span>
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => void handleRunDemoScan()}
              disabled={status === "loading" || pickingFolder}
            >
              <Sparkles size={14} />
              <span>{t("scanner.trySample")}</span>
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={status === "loading" || pickingFolder}
            >
              <FolderSearch size={15} />
              <span>
                {status === "loading" ? t("cta.scanning") : t("cta.scanFolder")}
              </span>
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => void handleBuildExposureGraph()}
              disabled={
                exposureLoading ||
                status === "loading" ||
                !effectiveGraphTarget
              }
              title={
                effectiveGraphTarget
                  ? effectiveGraphTarget
                  : t("scanner.exposureDemoHint")
              }
            >
              <GitBranch size={14} />
              <span>
                {exposureLoading
                  ? t("scanner.exposureBuilding")
                  : t("scanner.exposureBtn")}
              </span>
            </button>
          </form>

          <div className="row-between-wrap">
            <label className="inline-check-label">
              <input
                type="checkbox"
                className="inline-check-input"
                checked={skipTests}
                onChange={(e) => setSkipTests(e.target.checked)}
              />
              <span>{t("scanner.skipTests")}</span>
            </label>

            {cliScanCommand && (
              <button
                type="button"
                className="btn btn-ghost btn-xs"
                onClick={() => void copyText("cli-scan", cliScanCommand)}
                title={cliScanCommand}
              >
                {copiedKey === "cli-scan" ? (
                  <Check size={12} />
                ) : (
                  <Terminal size={12} />
                )}
                <span>
                  {copiedKey === "cli-scan"
                    ? t("cta.copied")
                    : t("scanner.copyCli")}
                </span>
              </button>
            )}
          </div>

          {validationHint && (
            <div role="status" className="hint-banner">
              <AlertTriangle size={14} className="icon-accent" />
              <span>{validationHint}</span>
            </div>
          )}

          {scanResult && status === "populated" && (
            <div className="row-between-wrap border-top-divider">
              <div className="row-stats">
                <span>
                  {t("scanner.statFiles")}:{" "}
                  <strong className="text-primary">
                    {scanResult.filesScanned}
                  </strong>
                </span>
                {scanResult.skippedFiles > 0 && (
                  <span>
                    {t("scanner.statSkipped")}:{" "}
                    <strong className="text-primary">
                      {scanResult.skippedFiles}
                    </strong>
                  </span>
                )}
                <span>
                  {t("scanner.statAlerts")}:{" "}
                  <strong className="text-primary">
                    {scanResult.alerts.length}
                  </strong>
                </span>
                {suppressedCount > 0 && (
                  <span>
                    {t("scanner.statSuppressed")}:{" "}
                    <strong className="text-amber">{suppressedCount}</strong>
                  </span>
                )}
                <span>
                  {t("scanner.statRedactions")}:{" "}
                  <strong className="text-primary">
                    {scanResult.redactionsDetected}
                  </strong>
                </span>
                {(scanResult.lockfilesScanned > 0 ||
                  scanResult.totalDependencies > 0) && (
                  <>
                    <span>
                      {t("scanner.statLockfiles")}:{" "}
                      <strong className="text-primary">
                        {scanResult.lockfilesScanned}
                      </strong>
                    </span>
                    <span>
                      {t("scanner.statDeps")}:{" "}
                      <strong className="text-primary">
                        {scanResult.totalDependencies}
                      </strong>
                    </span>
                    <span>
                      {t("scanner.statCves")}:{" "}
                      <strong
                        className={
                          scanResult.cveCount > 0
                            ? "text-crimson"
                            : "text-emerald"
                        }
                      >
                        {scanResult.cveCount}
                      </strong>
                    </span>
                  </>
                )}
                <span>
                  {t("scanner.statElapsed")}:{" "}
                  <strong className="text-primary">
                    {scanResult.elapsedMs} ms
                  </strong>
                </span>
                {scanResult.readOnlyVerified && (
                  <span className="badge badge-safe">
                    <ShieldCheck size={12} />
                    <span>{t("badge.readOnly")}</span>
                  </span>
                )}
                {(scanResult.blindSpots?.length ?? 0) > 0 && (
                  <span className="badge badge-warn">
                    <span>
                      BLIND SPOTS: {scanResult.blindSpots?.length ?? 0}
                    </span>
                  </span>
                )}
              </div>

              <div className="row-wrap">
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => void handleExport("sarif")}
                  disabled={exportingFormat !== null}
                >
                  <Download size={13} />
                  <span>
                    {exportingFormat === "sarif"
                      ? t("cta.exporting")
                      : t("cta.exportSarif")}
                  </span>
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => void handleExport("html")}
                  disabled={exportingFormat !== null}
                >
                  <Download size={13} />
                  <span>
                    {exportingFormat === "html"
                      ? t("cta.exporting")
                      : t("cta.exportHtml")}
                  </span>
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => void handleExport("md")}
                  disabled={exportingFormat !== null}
                >
                  <Download size={13} />
                  <span>
                    {exportingFormat === "md"
                      ? t("cta.exporting")
                      : t("cta.exportMd")}
                  </span>
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => void handleExport("sbom")}
                  disabled={exportingFormat !== null}
                >
                  <Download size={13} />
                  <span>
                    {exportingFormat === "sbom"
                      ? t("cta.exporting")
                      : t("cta.exportSbom")}
                  </span>
                </button>
              </div>
            </div>
          )}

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
                  exportFeedback.kind === "ok" ? "text-emerald" : "text-crimson"
                }`}
              >
                {exportFeedback.message}
              </div>
              {exportFeedback.outputPath && (
                <div className="row-between-wrap">
                  <div className="text-secondary">
                    {t("scanner.exportPath")}:{" "}
                    <span className="mono-tech hash-value">
                      {exportFeedback.outputPath}
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() =>
                      void copyText("export-path", exportFeedback.outputPath!)
                    }
                  >
                    {copiedKey === "export-path" ? (
                      <Check size={11} />
                    ) : (
                      <Copy size={11} />
                    )}
                    <span>
                      {copiedKey === "export-path"
                        ? t("cta.copied")
                        : t("scanner.copyPath")}
                    </span>
                  </button>
                </div>
              )}
              {exportFeedback.sha256 && (
                <div className="row-between-wrap">
                  <div className="text-secondary">
                    SHA-256:{" "}
                    <span className="mono-tech hash-value">
                      {exportFeedback.sha256}
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() =>
                      void copyText("export-sha", exportFeedback.sha256!)
                    }
                  >
                    {copiedKey === "export-sha" ? (
                      <Check size={11} />
                    ) : (
                      <Copy size={11} />
                    )}
                    <span>
                      {copiedKey === "export-sha"
                        ? t("cta.copied")
                        : t("scanner.copySha")}
                    </span>
                  </button>
                </div>
              )}
            </div>
          )}

          {scanResult && (scanResult.blindSpots?.length ?? 0) > 0 && (
            <details className="export-banner export-banner-err">
              <summary className="font-semibold text-amber details-summary-clickable">
                BLIND SPOTS ({scanResult.blindSpots?.length ?? 0} paths not fully inspected — never silently treated as clean)
              </summary>
              <ul className="mono-tech mono-xs blindspot-list">
                {scanResult.blindSpots?.slice(0, 20).map((bs, idx) => (
                  <li key={`${bs.stage}-${bs.path}-${idx}`}>
                    [{bs.stage}] {bs.path} — {bs.reason}
                  </li>
                ))}
              </ul>
            </details>
          )}
        </div>
      </section>

      {exposureVisible && (
        <section className="panel exposure-panel">
          <div className="panel-header">
            <div className="row-wrap">
              <h3 className="panel-title panel-heading-inline">
                <GitBranch size={15} className="icon-accent" />
                <span>{t("scanner.exposureTitle")}</span>
              </h3>
              <span className="badge badge-safe">
                <Lock size={11} />
                <span>
                  {t("badge.readOnly")} · NET TX:{" "}
                  {exposureGraph?.netTxBytes ?? 0} B
                </span>
              </span>
            </div>
            <div className="row-wrap">
              {exposureGraph && (
                <button
                  type="button"
                  className="btn btn-ghost btn-xs"
                  onClick={() =>
                    void copyText("exposure-md", exposureGraph.markdown)
                  }
                >
                  {copiedKey === "exposure-md" ? (
                    <Check size={11} />
                  ) : (
                    <Copy size={11} />
                  )}
                  <span>
                    {copiedKey === "exposure-md"
                      ? t("cta.copied")
                      : t("scanner.exposureCopyMd")}
                  </span>
                </button>
              )}
              <button
                type="button"
                className="btn btn-ghost btn-xs"
                onClick={() => setExposureVisible(false)}
                aria-label={t("scanner.exposureClose")}
              >
                <X size={12} />
                <span>{t("scanner.exposureClose")}</span>
              </button>
            </div>
          </div>

          <div className="panel-body stack-md">
            {exposureLoading && (
              <div className="text-secondary panel-subtitle-sm">
                {t("scanner.exposureBuilding")}
              </div>
            )}

            {exposureError && (
              <div role="alert" className="export-banner export-banner-err">
                <span className="text-crimson">{exposureError}</span>
              </div>
            )}

            {exposureGraph && !exposureLoading && (
              <>
                <div className="exposure-metrics-strip">
                  <span className="exposure-metric-pill">
                    <span>{t("scanner.exposureNodes")}</span>
                    <strong className="mono-tech">
                      {formatNumber(exposureGraph.nodes.length)}
                    </strong>
                  </span>
                  <span className="exposure-metric-pill">
                    <span>{t("scanner.exposureEdges")}</span>
                    <strong className="mono-tech">
                      {formatNumber(exposureGraph.edges.length)}
                    </strong>
                  </span>
                  <span className="exposure-metric-pill">
                    <span>{t("scanner.exposurePaths")}</span>
                    <strong className="mono-tech">
                      {formatNumber(exposureGraph.attackPaths.length)}
                    </strong>
                  </span>
                  <span className="exposure-metric-pill">
                    <span>{t("scanner.exposureEntrypoints")}</span>
                    <strong className="mono-tech">
                      {formatNumber(exposureGraph.externalEntrypoints)}
                    </strong>
                  </span>
                  <span className="exposure-metric-pill">
                    <span>{t("scanner.exposureCrownJewels")}</span>
                    <strong className="mono-tech">
                      {formatNumber(exposureGraph.crownJewels)}
                    </strong>
                  </span>
                </div>

                {exposureGraph.chokePoints.length > 0 && (
                  <div className="stack-sm">
                    <span className="field-label">
                      {t("scanner.exposureChokeTitle", {
                        count: exposureGraph.chokePoints.length,
                      })}
                    </span>
                    <div className="table-wrap table-scroll-bounded">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>{t("scanner.exposureColRank")}</th>
                            <th>{t("scanner.exposureColNode")}</th>
                            <th>{t("scanner.exposureColBroken")}</th>
                            <th>{t("scanner.exposureColCoverage")}</th>
                            <th>{t("scanner.exposureColFix")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {exposureGraph.chokePoints.map((cp) => (
                            <tr key={`${cp.rank}-${cp.nodeId}`}>
                              <td className="mono-tech font-semibold">
                                #{cp.rank}
                              </td>
                              <td>
                                <div className="font-semibold">{cp.label}</div>
                                <div className="mono-tech mono-xs text-muted">
                                  {cp.primaryRuleId}
                                </div>
                              </td>
                              <td className="mono-tech">{cp.pathsBroken}</td>
                              <td className="mono-tech text-emerald">
                                {cp.coveragePct.toFixed(1)}%
                              </td>
                              <td className="text-secondary">
                                {cp.recommendedFix}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                <div className="stack-sm">
                  <span className="field-label">
                    {t("scanner.exposurePathsTitle", {
                      count: exposureGraph.attackPaths.length,
                    })}
                  </span>
                  {exposureGraph.attackPaths.length === 0 ? (
                    <div className="text-secondary panel-subtitle-xs">
                      {t("scanner.exposureEmptyPaths")}
                    </div>
                  ) : (
                    <div className="stack-sm">
                      {exposureGraph.attackPaths.slice(0, 8).map((path) => (
                        <article key={path.id} className="exposure-path-card">
                          <div className="row-between-wrap">
                            <div className="pill-row">
                              <span className="badge badge-neutral mono-tech">
                                {path.id}
                              </span>
                              <span
                                className={getSeverityBadgeClass(
                                  path.severity as AlertSeverity
                                )}
                              >
                                {path.severity}
                              </span>
                              <span className="badge badge-copper mono-tech">
                                Risk {path.riskScore}/100
                              </span>
                              {path.mitreChain.map((mitre) => (
                                <span
                                  key={`${path.id}-${mitre}`}
                                  className="badge badge-info mono-tech"
                                >
                                  {mitre}
                                </span>
                              ))}
                            </div>
                          </div>
                          <div className="exposure-node-chain mono-tech">
                            {path.nodeIds.join(" → ")}
                          </div>
                          <p className="text-secondary panel-subtitle-xs">
                            {path.summary}
                          </p>
                        </article>
                      ))}
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        </section>
      )}

      <StateShell
        status={status}
        loadingLabel={t("scanner.loading")}
        emptyTitle={t("scanner.emptyTitle")}
        emptyDescription={t("scanner.emptyDesc")}
        emptyAction={
          <div className="row-wrap">
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => void handleBrowseFolder(true)}
              disabled={pickingFolder}
            >
              <FolderOpen size={14} />
              <span>{t("cta.chooseFolderScan")}</span>
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => void handleRunDemoScan()}
              disabled={pickingFolder}
            >
              <Sparkles size={14} />
              <span>{t("scanner.trySample")}</span>
            </button>
          </div>
        }
        errorMessage={error}
        onRetry={() => void handleScan()}
      >
        {scanResult && (
          <>
            <div className="stack-sm">
              <div className="pill-row">
                {SOURCE_FILTERS.map((src) => {
                  const active = sourceFilter === src;
                  return (
                    <button
                      key={src}
                      type="button"
                      className={`btn btn-xs ${
                        active ? "btn-primary" : "btn-ghost"
                      }`}
                      aria-pressed={active}
                      onClick={() => {
                        setSourceFilter(src);
                        setSelectedIndex(0);
                      }}
                    >
                      <span>{sourceLabel(src)}</span>
                      <span className="tabular-nums">({sourceCounts[src]})</span>
                    </button>
                  );
                })}
              </div>

              <div className="row-between-wrap">
                <div className="pill-row">
                  {SEVERITY_FILTERS.map((sev) => {
                    const active = severityFilter === sev;
                    return (
                      <button
                        key={sev}
                        type="button"
                        className={`btn btn-sm ${
                          active ? "btn-primary" : "btn-ghost"
                        }`}
                        aria-pressed={active}
                        onClick={() => {
                          setSeverityFilter(sev);
                          setSelectedIndex(0);
                        }}
                      >
                        <span>{severityLabel(sev)}</span>
                        <span className="tabular-nums">
                          ({severityCounts[sev]})
                        </span>
                      </button>
                    );
                  })}
                </div>

                <input
                  type="text"
                  className="input-field flex-grow-input"
                  value={searchFilter}
                  onChange={(e) => {
                    setSearchFilter(e.target.value);
                    setSelectedIndex(0);
                  }}
                  placeholder={t("scanner.searchPlaceholder")}
                  aria-label={t("scanner.searchPlaceholder")}
                />
              </div>
            </div>

            <div className="split-pane">
              <section className="panel">
                <div className="panel-header">
                  <h3 className="panel-title">
                    {t("scanner.feedTitle", { count: filteredAlerts.length })}
                  </h3>
                  <span className="mono-tech mono-xs text-muted">
                    {t("scanner.feedKeys")}
                  </span>
                </div>

                <div className="panel-body panel-body-flush">
                  {filteredAlerts.length === 0 ? (
                    <div className="panel-body text-secondary">
                      {scanResult.alerts.length === 0
                        ? t("scanner.feedEmptyNone")
                        : t("scanner.feedEmptyFilter", {
                            severity: severityLabel(severityFilter),
                          })}
                    </div>
                  ) : (
                    <div>
                      {filteredAlerts.map((alert, idx) => {
                        const isSelected = idx === selectedIndex;
                        const rowKey = buildAlertCompositeKey(alert, idx);
                        return (
                          <button
                            key={rowKey}
                            ref={(el) => {
                              rowRefs.current[idx] = el;
                            }}
                            type="button"
                            className={`alert-row${
                              isSelected ? " selected" : ""
                            }${alert.falsePositive ? " alert-row-suppressed" : ""}`}
                            onClick={() => setSelectedIndex(idx)}
                          >
                            <div className="row-between">
                              <div className="pill-row">
                                <span
                                  className={getSeverityBadgeClass(
                                    alert.severity
                                  )}
                                >
                                  {severityLabel(alert.severity)}
                                </span>
                                <span className="badge badge-neutral mono-tech">
                                  {(alert.sourceKind ?? "sast").toUpperCase()}
                                </span>
                                {alert.kevRansomware ? (
                                  <span className="badge badge-critical mono-tech">
                                    KEV-RANSOMWARE
                                  </span>
                                ) : alert.isCisaKev ? (
                                  <span className="badge badge-critical mono-tech">
                                    CISA KEV
                                  </span>
                                ) : null}
                                {alert.crownJewel && (
                                  <span className="badge badge-warn mono-tech">
                                    CROWN JEWEL
                                  </span>
                                )}
                                {alert.falsePositive && (
                                  <span className="badge badge-warn">
                                    {t("scanner.suppressedBadge")}
                                  </span>
                                )}
                              </div>
                              <span className="mono-tech mono-xs text-muted">
                                {alert.ruleId}
                                {alert.cwe ? ` · ${alert.cwe}` : ""}
                              </span>
                            </div>
                            <div className="alert-row-title">{alert.title}</div>
                            <div className="mono-tech alert-row-path">
                              {alert.filePath}:{alert.lineStart}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              </section>

              <section className="panel">
                <div className="panel-header">
                  <h3 className="panel-title">{t("scanner.detailTitle")}</h3>
                  {selectedAlert && (
                    <div className="row-wrap">
                      <button
                        type="button"
                        className="btn btn-ghost btn-xs"
                        onClick={() =>
                          void copyText(
                            `playbook-${selectedAlertKey}`,
                            buildHitlPlaybook(selectedAlert)
                          )
                        }
                      >
                        {copiedKey === `playbook-${selectedAlertKey}` ? (
                          <Check size={12} />
                        ) : (
                          <Copy size={12} />
                        )}
                        <span>
                          {copiedKey === `playbook-${selectedAlertKey}`
                            ? t("cta.copied")
                            : t("scanner.copyPlaybook")}
                        </span>
                      </button>

                      <button
                        type="button"
                        className="btn btn-ghost btn-xs"
                        onClick={() =>
                          void handleExplainLocalLlm(selectedAlert)
                        }
                        disabled={llmLoading}
                      >
                        <Bot size={12} />
                        <span>
                          {llmLoading
                            ? t("scanner.explainingLocal4b")
                            : t("scanner.explainLocal4b")}
                        </span>
                      </button>

                      {onAskInChat && (
                        <button
                          type="button"
                          className="btn btn-ghost btn-xs"
                          onClick={() => {
                            const ruleRef =
                              selectedAlert.cwe ??
                              selectedAlert.cve ??
                              selectedAlert.ruleId;
                            const anchor = `${selectedAlert.filePath}:${selectedAlert.lineStart}`;
                            onAskInChat(
                              {
                                sourceKind: selectedAlert.sourceKind,
                                title: selectedAlert.title,
                                referenceId: ruleRef,
                                fileOrAnchor: anchor,
                                snippet:
                                  selectedAlert.exactQuote ||
                                  selectedAlert.snippet ||
                                  selectedAlert.remediationSummary ||
                                  "",
                              },
                              t("chat.askScannerPrompt", {
                                rule: ruleRef,
                                anchor,
                              })
                            );
                          }}
                        >
                          <MessageSquare size={12} />
                          <span>{t("scanner.askInChat")}</span>
                        </button>
                      )}

                      {selectedAlert.fingerprint &&
                        (selectedAlert.falsePositive ? (
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() =>
                              void handleRestoreFinding(selectedAlert)
                            }
                            disabled={togglingFp}
                          >
                            <Eye size={12} />
                            <span>{t("scanner.restoreFinding")}</span>
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() =>
                              setMutePopoverOpen((prev) => !prev)
                            }
                            disabled={togglingFp}
                            aria-expanded={mutePopoverOpen}
                          >
                            <Clock size={12} />
                            <span>{t("scanner.muteTtlAction")}</span>
                          </button>
                        ))}
                    </div>
                  )}
                </div>

                <div className="panel-body">
                  {!selectedAlert ? (
                    <p className="text-secondary">
                      {t("scanner.detailSelectHint")}
                    </p>
                  ) : (
                    <div className="stack-lg">
                      <div className="stack-sm">
                        <div className="pill-row">
                          <span
                            className={getSeverityBadgeClass(
                              selectedAlert.severity
                            )}
                          >
                            <AlertTriangle size={12} />
                            <span>{severityLabel(selectedAlert.severity)}</span>
                          </span>
                          <span className="badge badge-safe">
                            {t("scanner.deterministicVerified")}
                          </span>
                          {selectedAlert.falsePositive && (
                            <span className="badge badge-warn">
                              {t("scanner.suppressedBadge")}
                            </span>
                          )}
                        </div>

                        <h4 className="detail-heading">{selectedAlert.title}</h4>

                        <div className="row-stats">
                          <span>
                            {t("scanner.rule")}:{" "}
                            <code>{selectedAlert.ruleId}</code>
                          </span>
                          {selectedAlert.cwe && (
                            <span>
                              CWE: <code>{selectedAlert.cwe}</code>
                            </span>
                          )}
                          {selectedAlert.cve && (
                            <span>
                              CVE: <code>{selectedAlert.cve}</code>
                            </span>
                          )}
                        </div>

                        <div className="mono-tech detail-path">
                          <FileCode2 size={13} />
                          <span>
                            {selectedAlert.filePath}:{selectedAlert.lineStart}
                            {selectedAlert.lineEnd > selectedAlert.lineStart
                              ? `-${selectedAlert.lineEnd}`
                              : ""}
                          </span>
                        </div>
                      </div>

                      {selectedAlert.complianceTags.length > 0 && (
                        <div className="stack-sm">
                          <div className="field-label">
                            {t("scanner.complianceLabel")}
                          </div>
                          <div className="pill-row">
                            {selectedAlert.complianceTags.map((tag) => (
                              <span key={tag} className="badge badge-info">
                                {tag}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}

                      {mutePopoverOpen && (
                        <div className="mute-popover-box">
                          <div className="field-label">
                            {t("scanner.muteTtlTitle")}
                          </div>
                          <div className="pill-row">
                            {(
                              [
                                { days: 7, key: "scanner.ttl7d" },
                                { days: 30, key: "scanner.ttl30d" },
                                { days: 90, key: "scanner.ttl90d" },
                                { days: null, key: "scanner.ttlPermanent" },
                              ] as const
                            ).map((opt) => (
                              <button
                                key={opt.key}
                                type="button"
                                className={`btn btn-xs ${
                                  muteTtlDays === opt.days
                                    ? "btn-primary"
                                    : "btn-ghost"
                                }`}
                                onClick={() => setMuteTtlDays(opt.days)}
                              >
                                {t(opt.key)}
                              </button>
                            ))}
                          </div>
                          <input
                            type="text"
                            className="input-field"
                            value={muteReason}
                            onChange={(e) => setMuteReason(e.target.value)}
                            placeholder={t("scanner.muteReasonPlaceholder")}
                          />
                          <div className="row-wrap">
                            <button
                              type="button"
                              className="btn btn-primary btn-xs"
                              disabled={togglingFp}
                              onClick={() =>
                                void handleApplyMuteTtl(selectedAlert)
                              }
                            >
                              <EyeOff size={11} />
                              <span>{t("scanner.muteApply")}</span>
                            </button>
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              onClick={() => setMutePopoverOpen(false)}
                            >
                              {t("scanner.muteCancel")}
                            </button>
                          </div>
                        </div>
                      )}

                      {selectedAlert.packageName && (
                        <div className="hint-banner">
                          <AlertTriangle size={13} className="icon-accent" />
                          <span className="mono-tech">
                            {t("scanner.packageUpgrade", {
                              pkg: selectedAlert.packageName,
                              ver: selectedAlert.packageVersion ?? "unknown",
                              fix: selectedAlert.fixedIn ?? "latest",
                            })}
                          </span>
                        </div>
                      )}

                      {(llmLoading || llmExplain || llmError || llmStreamText.length > 0) && (
                        <div className="llm-explain-box">
                          <div className="row-between-wrap">
                            <span className="field-label panel-heading-inline">
                              <Bot size={13} className="icon-accent" />
                              <span>{t("scanner.explainTitle")}</span>
                            </span>
                            <div className="pill-row">
                              {llmLoading ? (
                                <span className="badge badge-copper">
                                  {t("scanner.explainStreamingBadge")}
                                </span>
                              ) : (
                                llmExplain && (
                                  <span
                                    className={`badge ${
                                      llmExplain.available
                                        ? "badge-safe"
                                        : "badge-warn"
                                    }`}
                                  >
                                    {llmExplain.available
                                      ? t("scanner.explainOnlineBadge")
                                      : t("scanner.explainOfflineBadge")}
                                  </span>
                                )
                              )}
                              {llmStreamTtftMs !== null && (
                                <span className="badge badge-info mono-tech">
                                  {t("scanner.explainTtft", {
                                    ms: Math.round(llmStreamTtftMs),
                                  })}
                                </span>
                              )}
                              {llmStreamTokPerSec !== null && (
                                <span className="badge badge-safe mono-tech">
                                  {t("scanner.explainTokSec", {
                                    tps: llmStreamTokPerSec.toFixed(1),
                                  })}
                                </span>
                              )}
                              {llmExplain && (
                                <span className="mono-xs text-muted">
                                  {llmExplain.latencyMs} ms ·{" "}
                                  {llmExplain.redactionsApplied} redacted
                                </span>
                              )}
                            </div>
                          </div>
                          {llmError ? (
                            <span className="text-crimson">{llmError}</span>
                          ) : (
                            <p className="llm-explain-body">
                              {llmLoading
                                ? llmStreamText
                                : llmExplain?.explanation ?? llmStreamText}
                              {llmLoading && (
                                <span
                                  className="stream-cursor"
                                  aria-hidden="true"
                                />
                              )}
                            </p>
                          )}
                        </div>
                      )}

                      <div className="stack-sm">
                        <div className="row-between-wrap">
                          <div className="field-label">
                            {t("scanner.evidenceLabel")}
                          </div>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            disabled={contextLoading}
                            onClick={() => {
                              if (contextWindow) {
                                setContextWindow(null);
                              } else {
                                void handleLoadContext(selectedAlert);
                              }
                            }}
                          >
                            <Code2 size={12} />
                            <span>
                              {contextLoading
                                ? t("scanner.contextLoading")
                                : contextWindow
                                  ? t("scanner.contextHide")
                                  : t("scanner.contextLoad")}
                            </span>
                          </button>
                        </div>

                        {contextError && (
                          <div className="hint-banner">
                            <AlertTriangle size={13} className="icon-accent" />
                            <span>{contextError}</span>
                          </div>
                        )}

                        {contextWindow ? (
                          <div className="stack-sm">
                            <div className="row-between-wrap">
                              <span className="mono-xs text-muted">
                                {t("scanner.contextTitle")} (L
                                {contextWindow.window_start}–L
                                {contextWindow.window_end} /{" "}
                                {contextWindow.total_lines})
                              </span>
                              {contextWindow.total_redactions > 0 && (
                                <span className="badge badge-warn">
                                  {t("scanner.contextRedacted", {
                                    count: contextWindow.total_redactions,
                                  })}
                                </span>
                              )}
                            </div>
                            <div className="context-code-viewer">
                              {contextWindow.lines.map((ln) => (
                                <div
                                  key={ln.line_number}
                                  className={`context-code-line${
                                    ln.is_highlighted ? " highlighted" : ""
                                  }`}
                                >
                                  <span className="context-line-no">
                                    {ln.line_number}
                                  </span>
                                  <span className="context-line-text">
                                    {ln.content}
                                  </span>
                                </div>
                              ))}
                            </div>
                          </div>
                        ) : (
                          <pre className="diff-block">
                            {selectedAlert.snippet || t("scanner.noSnippet")}
                          </pre>
                        )}
                      </div>

                      {selectedAlert.suggestedContainmentCmd && (
                        <div className="stack-sm">
                          <div className="row-between-wrap">
                            <span className="field-label">
                              {t("scanner.containmentCmd")}
                            </span>
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              onClick={() =>
                                void copyText(
                                  `contain-${selectedAlertKey}`,
                                  selectedAlert.suggestedContainmentCmd!
                                )
                              }
                            >
                              {copiedKey === `contain-${selectedAlertKey}` ? (
                                <Check size={11} />
                              ) : (
                                <Copy size={11} />
                              )}
                              <span>
                                {copiedKey === `contain-${selectedAlertKey}`
                                  ? t("cta.copied")
                                  : t("cta.copy")}
                              </span>
                            </button>
                          </div>
                          <code className="harness-cmd-box">
                            {selectedAlert.suggestedContainmentCmd}
                          </code>
                        </div>
                      )}

                      {selectedAlert.remediationSummary && (
                        <div className="stack-sm">
                          <div className="field-label">
                            {t("scanner.remediationLabel")}
                          </div>
                          <p className="detail-body">
                            {selectedAlert.remediationSummary}
                          </p>
                        </div>
                      )}

                      <div className="stack-sm">
                        <div className="row-between">
                          <span className="field-label">
                            {t("scanner.diffLabel")}
                          </span>
                          {selectedAlert.unifiedDiff && selectedAlertKey && (
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() =>
                                void copyText(
                                  selectedAlertKey,
                                  selectedAlert.unifiedDiff!
                                )
                              }
                            >
                              {copiedKey === selectedAlertKey ? (
                                <Check size={13} />
                              ) : (
                                <Copy size={13} />
                              )}
                              <span>
                                {copiedKey === selectedAlertKey
                                  ? t("cta.copied")
                                  : t("cta.copyPatch")}
                              </span>
                            </button>
                          )}
                        </div>
                        {selectedAlert.unifiedDiff ? (
                          <pre className="diff-block">
                            {renderUnifiedDiff(selectedAlert.unifiedDiff)}
                          </pre>
                        ) : (
                          <p className="text-muted">{t("scanner.noDiff")}</p>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              </section>
            </div>
          </>
        )}
      </StateShell>
    </div>
  );
}
