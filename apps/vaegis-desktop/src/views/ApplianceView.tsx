import { useCallback, useEffect, useState } from "react";
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  FolderOpen,
  History,
  Lock,
  Network,
  Play,
  Plug,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Square,
  XCircle,
} from "lucide-react";
import { StateShell } from "../components/StateShell";
import { useI18n } from "../i18n";
import {
  discoverAndAuditIdeMcp,
  getTrayWatchStatus,
  pickScanDirectory,
  readAuditTrail,
  setBackgroundWatch,
} from "../lib/ipc";
import type {
  AuditLogEntryDto,
  NavTab,
  SystemTelemetryResponse,
  TrayWatchStatusDto,
  ViewStatus,
} from "../lib/types";

export interface ApplianceViewProps {
  telemetry: SystemTelemetryResponse | null;
  status: ViewStatus;
  error: string | null;
  onRefresh: () => void;
  onNavigate: (tab: NavTab) => void;
  onQuickScanFolder: (path: string) => void;
}

const COMMUNITY_LLM_REPO = "vantbhp/VAegis-4B-Looped";

function formatMb(mb: number): string {
  if (!Number.isFinite(mb) || mb <= 0) return "0 MB";
  if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GB`;
  return `${Math.round(mb)} MB`;
}

function getFitBadgeClass(fitPill: string): string {
  if (fitPill === "fits_4b") return "badge badge-safe";
  if (fitPill === "tight") return "badge badge-warn";
  return "badge badge-critical";
}

export function ApplianceView({
  telemetry,
  status,
  error,
  onRefresh,
  onNavigate,
  onQuickScanFolder,
}: ApplianceViewProps) {
  const { t, formatNumber } = useI18n();
  const [detailsOpen, setDetailsOpen] = useState<boolean>(true);
  const [copiedRepo, setCopiedRepo] = useState<boolean>(false);
  const [pickingFolder, setPickingFolder] = useState<boolean>(false);
  const [pickHint, setPickHint] = useState<string | null>(null);

  // Wave 1.1 Live Security Posture state
  const [trayStatus, setTrayStatus] = useState<TrayWatchStatusDto | null>(null);
  const [togglingWatch, setTogglingWatch] = useState<boolean>(false);
  const [mcpCounts, setMcpCounts] = useState<{
    installed: number;
    total: number;
  } | null>(null);
  const [recentEvents, setRecentEvents] = useState<AuditLogEntryDto[]>([]);

  const loadPosture = useCallback(async () => {
    try {
      const [tray, audit, mcp] = await Promise.all([
        getTrayWatchStatus().catch(() => null),
        readAuditTrail(5, null).catch(() => []),
        discoverAndAuditIdeMcp(null).catch(() => null),
      ]);
      if (tray) setTrayStatus(tray);
      setRecentEvents(audit);
      if (mcp) {
        const installed = mcp.ideConfigs.filter((c) => c.vaegisInstalled).length;
        setMcpCounts({ installed, total: mcp.ideConfigs.length });
      }
    } catch {
      // Non-fatal in preview
    }
  }, []);

  useEffect(() => {
    void loadPosture();
  }, [loadPosture, telemetry]);

  const handleToggleTrayWatch = useCallback(async () => {
    if (!trayStatus) return;
    setTogglingWatch(true);
    try {
      const next = await setBackgroundWatch({
        enabled: !trayStatus.enabled,
        intervalSecs: trayStatus.intervalSecs,
        targetHostId: trayStatus.targetHostId,
      });
      setTrayStatus(next);
    } catch (err) {
      setPickHint(err instanceof Error ? err.message : String(err));
    } finally {
      setTogglingWatch(false);
    }
  }, [trayStatus]);

  const handleToggleMinimizeToTray = useCallback(
    async (checked: boolean) => {
      if (!trayStatus) return;
      try {
        const next = await setBackgroundWatch({
          enabled: trayStatus.enabled,
          intervalSecs: trayStatus.intervalSecs,
          targetHostId: trayStatus.targetHostId,
          minimizeToTray: checked,
        });
        setTrayStatus(next);
      } catch (err) {
        setPickHint(err instanceof Error ? err.message : String(err));
      }
    },
    [trayStatus]
  );

  const effectiveStatus: ViewStatus =
    status === "populated" && !telemetry ? "empty" : status;

  const handleCopyModelId = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(COMMUNITY_LLM_REPO);
      setCopiedRepo(true);
      window.setTimeout(() => setCopiedRepo(false), 1800);
    } catch {
      // Clipboard unavailable in restricted context
    }
  }, []);

  const handleQuickPickAndScan = useCallback(async () => {
    setPickingFolder(true);
    setPickHint(null);
    try {
      const chosen = await pickScanDirectory("scan");
      if (chosen && chosen.trim().length > 0) {
        onQuickScanFolder(chosen);
      }
    } catch (err) {
      setPickHint(err instanceof Error ? err.message : String(err));
    } finally {
      setPickingFolder(false);
    }
  }, [onQuickScanFolder]);

  return (
    <div className="page-grid">
      <StateShell
        status={effectiveStatus}
        loadingLabel={t("appliance.loading")}
        emptyTitle={t("appliance.emptyTitle")}
        emptyDescription={t("appliance.emptyDesc")}
        errorMessage={error}
        onRetry={onRefresh}
      >
        {telemetry && (
          <>
            {/* Frameless Top Command Bar — Direct Actions, Zero Nested Box */}
            <section className="appliance-hero-bar">
              <div className="appliance-hero-copy">
                <h2 className="appliance-hero-title">
                  {t("appliance.quickScanTitle")}
                </h2>
                <p className="appliance-hero-sub">
                  {t("appliance.quickScanHint")}
                </p>
              </div>
              <div className="row-wrap">
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => onNavigate("harness")}
                >
                  <Network size={14} />
                  <span>{t("appliance.quickHarnessAction")}</span>
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => void handleQuickPickAndScan()}
                  disabled={pickingFolder}
                >
                  <FolderOpen size={14} />
                  <span>{t("appliance.quickScanAction")}</span>
                </button>
              </div>
            </section>

            {pickHint && (
              <div role="status" className="hint-banner">
                <span>{pickHint}</span>
              </div>
            )}

            {/* ONE Continuous Unified Appliance Console (Signal Bus + Aligned 3-Column Metrics) */}
            <section className="appliance-console">
              <div className="appliance-console-head">
                <span className="appliance-console-title">
                  {t("appliance.pipelineTitle")}
                </span>
                <div className="row-wrap">
                  <span className="badge badge-safe">
                    <Lock size={11} />
                    <span>{t("badge.readOnly")}</span>
                  </span>
                  <span
                    className={`badge ${
                      telemetry.forbiddenPickleCount === 0
                        ? "badge-safe"
                        : "badge-critical"
                    }`}
                  >
                    {telemetry.forbiddenPickleCount === 0 ? (
                      <ShieldCheck size={11} />
                    ) : (
                      <ShieldAlert size={11} />
                    )}
                    <span>
                      {telemetry.forbiddenPickleCount === 0
                        ? t("badge.picklesClean")
                        : t("badge.picklesWarn", {
                            count: telemetry.forbiddenPickleCount,
                          })}
                    </span>
                  </span>
                </div>
              </div>

              {/* Seamless Hairline-Divided 5-Stage Bus (Zero Box-in-Box) */}
              <div className="pipeline-bus">
                <button
                  type="button"
                  className="pipeline-seg"
                  onClick={() => onNavigate("scanner")}
                >
                  <div className="pipeline-seg-head">
                    <span className="pipeline-seg-index">01</span>
                    <span className="status-dot status-dot-emerald" />
                  </div>
                  <span className="pipeline-seg-title">
                    {t("appliance.stage1")}
                  </span>
                  <span className="pipeline-seg-meta">SAST · CWE/CVE</span>
                </button>

                <button
                  type="button"
                  className="pipeline-seg"
                  onClick={() => onNavigate("guard")}
                >
                  <div className="pipeline-seg-head">
                    <span className="pipeline-seg-index">02</span>
                    <span className="status-dot status-dot-emerald" />
                  </div>
                  <span className="pipeline-seg-title">
                    {t("appliance.stage2")}
                  </span>
                  <span className="pipeline-seg-meta">Entropy + PII</span>
                </button>

                <button
                  type="button"
                  className="pipeline-seg"
                  onClick={() => onNavigate("guard")}
                >
                  <div className="pipeline-seg-head">
                    <span className="pipeline-seg-index">03</span>
                    <span
                      className={`status-dot ${
                        telemetry.guardOnnxReady
                          ? "status-dot-emerald"
                          : "status-dot-amber"
                      }`}
                    />
                  </div>
                  <span className="pipeline-seg-title">
                    {t("appliance.stage3")}
                  </span>
                  <span className="pipeline-seg-meta">
                    {telemetry.guardOnnxReady
                      ? t("appliance.stage3Meta")
                      : t("badge.regexFallback")}
                  </span>
                </button>

                <button
                  type="button"
                  className="pipeline-seg"
                  onClick={() => onNavigate("system")}
                >
                  <div className="pipeline-seg-head">
                    <span className="pipeline-seg-index">04</span>
                    <span
                      className={`status-dot ${
                        telemetry.llm4bReady
                          ? "status-dot-emerald"
                          : "status-dot-amber"
                      }`}
                    />
                  </div>
                  <span className="pipeline-seg-title">
                    {t("appliance.stage4")}
                  </span>
                  <span className="pipeline-seg-meta">
                    {telemetry.fitPlan.fitLabel} ·{" "}
                    {telemetry.fitPlan.recommendedQuant.toUpperCase()}
                  </span>
                </button>

                <button
                  type="button"
                  className="pipeline-seg"
                  onClick={() => onNavigate("scanner")}
                >
                  <div className="pipeline-seg-head">
                    <span className="pipeline-seg-index">05</span>
                    <span className="status-dot status-dot-emerald" />
                  </div>
                  <span className="pipeline-seg-title">
                    {t("appliance.stage5")}
                  </span>
                  <span className="pipeline-seg-meta">SARIF · HTML</span>
                </button>

                <div
                  className={`pipeline-bus-end${
                    telemetry.netTxBytes === 0 ? "" : " pipeline-bus-end-warn"
                  }`}
                >
                  <span
                    className={`status-dot ${
                      telemetry.netTxBytes === 0
                        ? "status-dot-emerald"
                        : "status-dot-crimson"
                    }`}
                  />
                  <span className="pipeline-terminal-value">
                    {t("appliance.stage6", { bytes: telemetry.netTxBytes })}
                  </span>
                </div>
              </div>

              {/* Integrated 3-Column Telemetry Strip (Uniform Baseline, Shared Hairlines) */}
              <div className="console-metrics-row">
                <div className="console-metric-cell">
                  <div className="console-metric-label">
                    <span>{t("appliance.kpiHardware")}</span>
                    <span className={getFitBadgeClass(telemetry.fitPlan.fitPill)}>
                      {telemetry.fitPlan.fitLabel}
                    </span>
                  </div>
                  <div className="console-metric-value">
                    {telemetry.hardware.accelerator}
                    {telemetry.hardware.gpuName
                      ? ` · ${telemetry.hardware.gpuName}`
                      : ""}
                  </div>
                  <div className="console-metric-meta">
                    {t("appliance.kpiHardwareMeta", {
                      vram: formatMb(telemetry.hardware.vramMb),
                      ram: formatMb(telemetry.hardware.totalRamMb),
                      cores: telemetry.hardware.cpuCores,
                      quant: telemetry.fitPlan.recommendedQuant.toUpperCase(),
                    })}
                  </div>
                </div>

                <div className="console-metric-cell">
                  <div className="console-metric-label">
                    <span>{t("appliance.kpiEngine")}</span>
                    <button
                      type="button"
                      className="inline-copy-btn"
                      onClick={() => void handleCopyModelId()}
                    >
                      {copiedRepo ? <Check size={11} /> : <Copy size={11} />}
                      <span>{copiedRepo ? t("cta.copied") : t("cta.copy")}</span>
                    </button>
                  </div>
                  <div className="console-metric-value">
                    {telemetry.llm4bReady
                      ? t("appliance.kpiEngineReady", {
                          count: telemetry.vaultModels.length,
                        })
                      : t("appliance.kpiEngineNeedModel")}
                  </div>
                  <div className="console-metric-meta mono-tech truncate-inline">
                    {COMMUNITY_LLM_REPO}
                  </div>
                </div>

                <div className="console-metric-cell">
                  <div className="console-metric-label">
                    <span>{t("appliance.kpiAirGap")}</span>
                    <span className="mono-tech mono-xs text-muted">
                      CVE-2026-15976
                    </span>
                  </div>
                  <div
                    className={`console-metric-value ${
                      telemetry.netTxBytes === 0 ? "text-emerald" : "text-crimson"
                    }`}
                  >
                    {t("badge.txBytes", { bytes: telemetry.netTxBytes })}
                  </div>
                  <div className="console-metric-meta">
                    {telemetry.netTxBytes === 0
                      ? t("appliance.kpiAirGapOk")
                      : t("appliance.kpiAirGapWarn")}
                  </div>
                </div>
              </div>
            </section>

            {/* Wave 1.1: Live Security Posture (Background Tray Watch + Protected IDE MCP + Latest 5 Audit Events) */}
            <section className="panel">
              <div className="panel-header">
                <h3 className="panel-title panel-heading-inline">
                  <ShieldCheck size={15} className="icon-accent" />
                  <span>{t("appliance.postureTitle")}</span>
                </h3>
                <button
                  type="button"
                  className="btn btn-ghost btn-xs"
                  onClick={() => onNavigate("system")}
                >
                  <History size={12} />
                  <span>{t("appliance.recentAuditViewAll")}</span>
                </button>
              </div>
              <div className="panel-body">
                <div className="posture-strip">
                  <div className="rag-card">
                    <div className="row-between-wrap">
                      <span className="field-label panel-heading-inline">
                        <Radio size={13} className="icon-accent" />
                        <span>{t("appliance.trayWatchLabel")}</span>
                      </span>
                      <span
                        className={`badge ${
                          trayStatus?.enabled ? "badge-safe" : "badge-neutral"
                        }`}
                      >
                        {trayStatus?.enabled
                          ? t("appliance.trayWatchOn", {
                              secs: trayStatus.intervalSecs,
                            })
                          : t("appliance.trayWatchOff")}
                      </span>
                    </div>
                    <div className="text-secondary" style={{ fontSize: "12.5px" }}>
                      {trayStatus?.lastStatusNote ?? "Idle · Read-Only"}
                    </div>
                    <div className="row-between-wrap">
                      <button
                        type="button"
                        className={`btn btn-xs ${
                          trayStatus?.enabled ? "btn-ghost" : "btn-primary"
                        }`}
                        disabled={!trayStatus || togglingWatch}
                        onClick={() => void handleToggleTrayWatch()}
                      >
                        {trayStatus?.enabled ? (
                          <Square size={11} />
                        ) : (
                          <Play size={11} />
                        )}
                        <span>
                          {trayStatus?.enabled
                            ? t("appliance.trayWatchToggleOff")
                            : t("appliance.trayWatchToggleOn")}
                        </span>
                      </button>
                      {trayStatus && (
                        <label className="inline-check-label">
                          <input
                            type="checkbox"
                            className="inline-check-input"
                            checked={trayStatus.minimizeToTray}
                            onChange={(e) =>
                              void handleToggleMinimizeToTray(e.target.checked)
                            }
                          />
                          <span>{t("appliance.trayMinimizeLabel")}</span>
                        </label>
                      )}
                    </div>
                  </div>

                  <div className="rag-card">
                    <div className="row-between-wrap">
                      <span className="field-label panel-heading-inline">
                        <Plug size={13} className="icon-accent" />
                        <span>{t("appliance.mcpProtectedLabel")}</span>
                      </span>
                      <span
                        className={`badge ${
                          mcpCounts && mcpCounts.installed > 0
                            ? "badge-safe"
                            : "badge-warn"
                        }`}
                      >
                        {mcpCounts
                          ? `${mcpCounts.installed} / ${mcpCounts.total}`
                          : "—"}
                      </span>
                    </div>
                    <div className="text-secondary" style={{ fontSize: "12.5px" }}>
                      {mcpCounts
                        ? t("appliance.mcpProtectedMeta", {
                            installed: mcpCounts.installed,
                            total: mcpCounts.total,
                          })
                        : t("shell.probing")}
                    </div>
                    <div className="row-wrap">
                      <button
                        type="button"
                        className="btn btn-ghost btn-xs"
                        onClick={() => onNavigate("mcp")}
                      >
                        <Plug size={11} />
                        <span>{t("appliance.mcpOpenAction")}</span>
                      </button>
                    </div>
                  </div>
                </div>

                <div className="stack-sm border-top-divider">
                  <div className="field-label panel-heading-inline">
                    <History size={12} className="icon-accent" />
                    <span>{t("appliance.recentAuditTitle")}</span>
                  </div>
                  {recentEvents.length === 0 ? (
                    <p className="text-secondary" style={{ margin: 0 }}>
                      {t("appliance.recentAuditEmpty")}
                    </p>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table data-table-compact">
                        <tbody>
                          {recentEvents.map((ev) => (
                            <tr key={`${ev.seq}-${ev.entry_hash}`}>
                              <td className="mono-xs text-muted">#{ev.seq}</td>
                              <td>
                                <span className="badge badge-neutral mono-tech">
                                  {ev.actor_mode}
                                </span>
                              </td>
                              <td className="mono-xs">{ev.action}</td>
                              <td className="text-secondary">
                                {ev.verdict_summary}
                              </td>
                              <td className="cell-right mono-xs text-muted">
                                {ev.timestamp_utc
                                  .replace("T", " ")
                                  .slice(0, 19)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>
            </section>

            {/* Continuous 2-Column System Ledger (Balances Viewport with Zero Dead Space) */}
            <section className="appliance-ledger">
              <button
                type="button"
                className="ledger-header-toggle"
                onClick={() => setDetailsOpen((prev) => !prev)}
                aria-expanded={detailsOpen}
              >
                <span className="collapsible-toggle-left">
                  {detailsOpen ? (
                    <ChevronDown size={14} className="icon-accent" />
                  ) : (
                    <ChevronRight size={14} className="icon-accent" />
                  )}
                  <Cpu size={14} className="icon-muted" />
                  <span>{t("appliance.systemDetailsToggle")}</span>
                </span>
                <span className="mono-tech mono-xs text-muted">
                  {telemetry.allocationPlan.profile} · {telemetry.doctor.platform}
                </span>
              </button>

              {detailsOpen && (
                <div className="ledger-split">
                  <div className="ledger-pane">
                    <div className="ledger-pane-title">
                      {t("appliance.allocTitle")}
                    </div>
                    <table className="data-table data-table-compact">
                      <tbody>
                        <tr>
                          <td className="text-secondary">
                            {t("appliance.paramProfile")}
                          </td>
                          <td className="cell-right">
                            {telemetry.allocationPlan.profile}
                          </td>
                        </tr>
                        <tr>
                          <td className="text-secondary">
                            {t("appliance.paramPrecision")}
                          </td>
                          <td className="cell-right">
                            <span className="mono-tech">
                              {telemetry.allocationPlan.precision}
                            </span>
                          </td>
                        </tr>
                        <tr>
                          <td className="text-secondary">
                            {t("appliance.paramMaxBatch")} /{" "}
                            {t("appliance.paramMaxK")}
                          </td>
                          <td className="cell-right">
                            {telemetry.allocationPlan.maxBatch} · K=
                            {telemetry.allocationPlan.maxK}
                          </td>
                        </tr>
                        <tr>
                          <td className="text-secondary">
                            {t("appliance.paramMaxCtx")}
                          </td>
                          <td className="cell-right">
                            {t("appliance.tokensUnit", {
                              count: formatNumber(
                                telemetry.allocationPlan.maxCtx
                              ),
                            })}
                          </td>
                        </tr>
                        <tr>
                          <td className="text-secondary">
                            {t("appliance.paramChunkPrefill")}
                          </td>
                          <td className="cell-right">
                            {t("appliance.tokensUnit", {
                              count: formatNumber(
                                telemetry.allocationPlan.chunkPrefillTokens
                              ),
                            })}
                          </td>
                        </tr>
                        <tr>
                          <td className="text-secondary">
                            {t("appliance.paramEmbedder")} ·{" "}
                            {t("appliance.paramPeakVram")}
                          </td>
                          <td className="cell-right">
                            {telemetry.allocationPlan.embedderDevice} ·{" "}
                            {telemetry.allocationPlan.targetPeakVramPct}%
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>

                  <div className="ledger-pane">
                    <div className="ledger-pane-head">
                      <span className="ledger-pane-title">
                        {t("appliance.doctorTitle")}
                      </span>
                      <span className="mono-tech mono-xs text-muted">
                        {telemetry.doctor.recommendedBackend}
                      </span>
                    </div>
                    <table className="data-table data-table-compact">
                      <tbody>
                        {telemetry.doctor.tools
                          .filter((tool) => {
                            const isMac = telemetry.hardware.os
                              .toLowerCase()
                              .includes("mac");
                            return !(
                              isMac &&
                              tool.name === "nvidia-smi" &&
                              !tool.available
                            );
                          })
                          .map((tool) => (
                            <tr key={tool.name}>
                              <td className="mono-tech">{tool.name}</td>
                              <td>
                                <span
                                  className={`badge ${
                                    tool.available
                                      ? "badge-safe"
                                      : "badge-warn"
                                  }`}
                                >
                                  {tool.available ? (
                                    <CheckCircle2 size={11} />
                                  ) : (
                                    <XCircle size={11} />
                                  )}
                                  <span>
                                    {tool.available
                                      ? t("badge.ready")
                                      : t("badge.missing")}
                                  </span>
                                </span>
                              </td>
                              <td className="cell-right">
                                {tool.path ? (
                                  <span className="mono-tech mono-xs text-secondary">
                                    {tool.path}
                                  </span>
                                ) : (
                                  <span className="text-muted">
                                    {t("appliance.notInstalled")}
                                  </span>
                                )}
                              </td>
                            </tr>
                          ))}
                      </tbody>
                    </table>

                    {telemetry.doctor.notes.length > 0 && (
                      <div className="ledger-notes">
                        <ul className="doctor-notes-list">
                          {telemetry.doctor.notes.map((note, idx) => (
                            <li key={idx}>{note}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </section>
          </>
        )}
      </StateShell>
    </div>
  );
}
