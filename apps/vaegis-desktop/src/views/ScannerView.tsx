import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  FolderOpen,
  FolderSearch,
  Lock,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import type { OsFamily } from "../App";
import { StateShell } from "../components/StateShell";
import { useI18n } from "../i18n";
import {
  exportScanReport,
  pickScanDirectory,
  runDemoScan,
  scanDirectory,
  toggleSuppression,
} from "../lib/ipc";
import type {
  AlertSeverity,
  ScanDirectoryResponse,
  VerifiedAlertDto,
  ViewStatus,
} from "../lib/types";

type SeverityFilter = "All" | "Critical" | "High" | "Medium" | "Low" | "Info";

export interface ScannerViewProps {
  osFamily?: OsFamily;
  isActive?: boolean;
  initialScanPath?: string | null;
  demoScanTrigger?: number;
  onConsumedInitialPath?: () => void;
}

const SEVERITY_FILTERS: SeverityFilter[] = [
  "All",
  "Critical",
  "High",
  "Medium",
  "Low",
  "Info",
];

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

function buildDefaultExportFilename(format: "sarif" | "html"): string {
  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  const ext = format === "sarif" ? "sarif.json" : "html";
  return `vaegis-scan-report-${ts}.${ext}`;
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
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [exportingFormat, setExportingFormat] = useState<
    "sarif" | "html" | null
  >(null);
  const [exportFeedback, setExportFeedback] = useState<{
    kind: "ok" | "error";
    message: string;
    outputPath?: string;
    sha256?: string;
  } | null>(null);

  const rowRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const lastDemoTriggerRef = useRef<number>(demoScanTrigger);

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
        });
        setScanResult(response);
        setSeverityFilter("All");
        setSearchFilter("");
        setSelectedIndex(0);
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
      setSearchFilter("");
      setSelectedIndex(0);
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

  const filteredAlerts = useMemo(() => {
    if (!scanResult) return [];
    const q = searchFilter.trim().toLowerCase();
    return scanResult.alerts.filter((a) => {
      if (severityFilter !== "All" && a.severity !== severityFilter) {
        return false;
      }
      if (!q) return true;
      return (
        a.ruleId.toLowerCase().includes(q) ||
        a.title.toLowerCase().includes(q) ||
        a.filePath.toLowerCase().includes(q) ||
        (a.cwe ?? "").toLowerCase().includes(q) ||
        (a.cve ?? "").toLowerCase().includes(q)
      );
    });
  }, [scanResult, searchFilter, severityFilter]);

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

  const handleToggleFalsePositive = useCallback(
    async (alert: VerifiedAlertDto) => {
      if (!alert.fingerprint) return;
      setTogglingFp(true);
      try {
        const updatedList = await toggleSuppression(alert.fingerprint);
        const fpSet = new Set(updatedList);
        setScanResult((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            alerts: prev.alerts.map((item) => ({
              ...item,
              falsePositive: fpSet.has(item.fingerprint),
            })),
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
    },
    []
  );

  const handleExport = useCallback(
    async (format: "sarif" | "html") => {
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
        </div>
      </section>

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
                  {selectedAlert && selectedAlert.fingerprint && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-xs"
                      onClick={() =>
                        void handleToggleFalsePositive(selectedAlert)
                      }
                      disabled={togglingFp}
                      aria-pressed={selectedAlert.falsePositive}
                    >
                      {selectedAlert.falsePositive ? (
                        <Eye size={12} />
                      ) : (
                        <EyeOff size={12} />
                      )}
                      <span>
                        {selectedAlert.falsePositive
                          ? t("scanner.restoreFinding")
                          : t("scanner.markFalsePositive")}
                      </span>
                    </button>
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

                      <div className="stack-sm">
                        <div className="field-label">
                          {t("scanner.evidenceLabel")}
                        </div>
                        <pre className="diff-block">
                          {selectedAlert.snippet || t("scanner.noSnippet")}
                        </pre>
                      </div>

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
