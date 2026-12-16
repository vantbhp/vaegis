import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FolderOpen,
  History,
  Lock,
  Plug,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { StateShell } from "../components/StateShell";
import { useI18n } from "../i18n";
import {
  applyInstallVaegisMcp,
  discoverAndAuditIdeMcp,
  getMcpProxyShieldInfo,
  pickScanDirectory,
  previewInstallVaegisMcp,
  readAuditTrail,
} from "../lib/ipc";
import type {
  AuditLogEntryDto,
  DiscoveredIdeMcpDto,
  IdeMcpAuditResponse,
  McpInstallPreviewDto,
  McpProxyShieldInfoDto,
  ViewStatus,
} from "../lib/types";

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

function severityBadgeClass(sev: string): string {
  switch (sev) {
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

export function McpShieldView() {
  const { t } = useI18n();
  const [workspacePath, setWorkspacePath] = useState<string>("");
  const [status, setStatus] = useState<ViewStatus>("loading");
  const [error, setError] = useState<string | null>(null);
  const [auditResult, setAuditResult] = useState<IdeMcpAuditResponse | null>(
    null
  );
  const [mcpAuditEntries, setMcpAuditEntries] = useState<AuditLogEntryDto[]>(
    []
  );
  const [pickingFolder, setPickingFolder] = useState<boolean>(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // v1.1.4 MCP Runtime Firewall (vaegis mcp-proxy) state
  const [proxyServerId, setProxyServerId] = useState<string>("filesystem");
  const [proxyCommand, setProxyCommand] = useState<string>("npx");
  const [proxyArgsInput, setProxyArgsInput] = useState<string>(
    "-y @modelcontextprotocol/server-filesystem /path/to/workspace"
  );
  const [proxyShieldInfo, setProxyShieldInfo] =
    useState<McpProxyShieldInfoDto | null>(null);
  const [proxyLoading, setProxyLoading] = useState<boolean>(false);
  const [proxyError, setProxyError] = useState<string | null>(null);

  // HITL Install Preview Modal state
  const [previewingIde, setPreviewingIde] = useState<string | null>(null);
  const [installPreview, setInstallPreview] =
    useState<McpInstallPreviewDto | null>(null);
  const [applyingInstall, setApplyingInstall] = useState<boolean>(false);
  const [installFeedback, setInstallFeedback] = useState<{
    kind: "ok" | "error";
    message: string;
  } | null>(null);

  const loadMcpAuditTrail = useCallback(async () => {
    try {
      const entries = await readAuditTrail(25, "mcp");
      setMcpAuditEntries(entries);
    } catch {
      // Non-fatal in non-Tauri preview
    }
  }, []);

  const loadProxyShieldInfo = useCallback(
    async (opts?: { serverId?: string; command?: string; argsText?: string }) => {
      setProxyLoading(true);
      setProxyError(null);
      try {
        const effServer = (opts?.serverId ?? proxyServerId).trim() || "filesystem";
        const effCmd = (opts?.command ?? proxyCommand).trim() || "npx";
        const rawArgs = (opts?.argsText ?? proxyArgsInput).trim();
        const parsedArgs = rawArgs.length > 0 ? rawArgs.split(/\s+/) : [];
        const info = await getMcpProxyShieldInfo({
          serverId: effServer,
          command: effCmd,
          args: parsedArgs,
        });
        setProxyShieldInfo(info);
      } catch (err) {
        setProxyError(err instanceof Error ? err.message : String(err));
      } finally {
        setProxyLoading(false);
      }
    },
    [proxyArgsInput, proxyCommand, proxyServerId]
  );

  const runAudit = useCallback(
    async (wsOverride?: string) => {
      setStatus("loading");
      setError(null);
      try {
        const ws = (wsOverride ?? workspacePath).trim() || null;
        const res = await discoverAndAuditIdeMcp(ws);
        setAuditResult(res);
        setStatus("populated");
        await loadMcpAuditTrail();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
        setStatus("error");
      }
    },
    [loadMcpAuditTrail, workspacePath]
  );

  useEffect(() => {
    void runAudit();
    void loadProxyShieldInfo();
    // Initial mount discovery only
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handlePickWorkspace = useCallback(async () => {
    setPickingFolder(true);
    try {
      const chosen = await pickScanDirectory("scan");
      if (chosen && chosen.trim().length > 0) {
        setWorkspacePath(chosen);
        await runAudit(chosen);
      }
    } catch (err) {
      setInstallFeedback({
        kind: "error",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setPickingFolder(false);
    }
  }, [runAudit]);

  const handleOpenInstallPreview = useCallback(
    async (ide: DiscoveredIdeMcpDto) => {
      setPreviewingIde(ide.ide);
      setInstallFeedback(null);
      try {
        const preview = await previewInstallVaegisMcp(ide.ide, ide.configPath);
        setInstallPreview(preview);
      } catch (err) {
        setInstallFeedback({
          kind: "error",
          message: err instanceof Error ? err.message : String(err),
        });
      } finally {
        setPreviewingIde(null);
      }
    },
    []
  );

  const handleApplyInstall = useCallback(async () => {
    if (!installPreview) return;
    setApplyingInstall(true);
    try {
      const result = await applyInstallVaegisMcp(
        installPreview.ide,
        installPreview.configPath
      );
      setInstallPreview(null);
      setInstallFeedback({
        kind: "ok",
        message: t("mcp.installSuccess", {
          ide: result.ide,
          path: result.configPath,
          backup: result.backupPath ?? "none (new file)",
        }),
      });
      await runAudit();
    } catch (err) {
      setInstallFeedback({
        kind: "error",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setApplyingInstall(false);
    }
  }, [installPreview, runAudit, t]);

  const handleCopy = useCallback(async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(key);
      window.setTimeout(() => {
        setCopiedId((cur) => (cur === key ? null : cur));
      }, 1800);
    } catch {
      // Ignore clipboard failure
    }
  }, []);

  const ideConfigs = auditResult?.ideConfigs ?? [];
  const findings = auditResult?.alerts ?? [];

  return (
    <div className="page-grid">
      <section className="panel">
        <div className="panel-header">
          <div className="stack-sm">
            <h2 className="panel-title panel-heading-inline">
              <Plug size={15} className="icon-accent" />
              <span>{t("mcp.title")}</span>
            </h2>
            <p className="text-secondary panel-subtitle-sm">
              {t("mcp.subtitle")}
            </p>
          </div>
          <span className="badge badge-safe">
            <Lock size={11} />
            <span>{t("badge.readOnly")} · NET TX: 0 B</span>
          </span>
        </div>

        <div className="panel-body">
          <form
            className="toolbar"
            onSubmit={(e) => {
              e.preventDefault();
              void runAudit();
            }}
          >
            <input
              type="text"
              className="input-field mono-tech flex-grow-input"
              value={workspacePath}
              onChange={(e) => setWorkspacePath(e.target.value)}
              placeholder={t("mcp.workspacePlaceholder")}
              aria-label={t("mcp.workspacePlaceholder")}
            />
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => void handlePickWorkspace()}
              disabled={status === "loading" || pickingFolder}
            >
              <FolderOpen size={14} />
              <span>{t("cta.browse")}</span>
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={status === "loading"}
            >
              <RefreshCw
                size={14}
                className={status === "loading" ? "spin-inline" : undefined}
              />
              <span>
                {status === "loading" ? t("mcp.auditing") : t("mcp.auditAction")}
              </span>
            </button>
          </form>

          {installFeedback && (
            <div
              role="status"
              className={`export-banner ${
                installFeedback.kind === "ok"
                  ? "export-banner-ok"
                  : "export-banner-err"
              }`}
            >
              <span
                className={
                  installFeedback.kind === "ok" ? "text-emerald" : "text-crimson"
                }
              >
                {installFeedback.message}
              </span>
            </div>
          )}
        </div>
      </section>

      <StateShell
        status={status}
        loadingLabel={t("mcp.auditing")}
        errorMessage={error}
        onRetry={() => void runAudit()}
      >
        {auditResult && (
          <>
            {/* 1. Auto-detected Local IDEs */}
            <section className="panel">
              <div className="panel-header">
                <h3 className="panel-title panel-heading-inline">
                  <ShieldCheck size={15} className="icon-emerald" />
                  <span>{t("mcp.idesTitle", { count: ideConfigs.length })}</span>
                </h3>
                <span className="mono-tech mono-xs text-muted">
                  {auditResult.filesScanned} files audited
                </span>
              </div>

              <div className="panel-body panel-body-flush">
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>{t("mcp.colIde")}</th>
                        <th>{t("mcp.colConfigPath")}</th>
                        <th>{t("mcp.colServers")}</th>
                        <th>{t("mcp.colStatus")}</th>
                        <th>{t("mcp.colAction")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {ideConfigs.map((ide) => (
                        <tr key={`${ide.ide}-${ide.configPath}`}>
                          <td className="font-semibold">{ide.label}</td>
                          <td>
                            <span
                              className="mono-tech mono-xs text-secondary"
                              title={ide.configPath}
                            >
                              {ide.configPath}
                            </span>
                          </td>
                          <td className="mono-tech">{ide.serverCount}</td>
                          <td>
                            {ide.vaegisInstalled ? (
                              <span className="badge badge-safe">
                                <CheckCircle2 size={11} />
                                <span>{t("mcp.statusInstalled")}</span>
                              </span>
                            ) : ide.exists ? (
                              <span className="badge badge-warn">
                                <AlertTriangle size={11} />
                                <span>{t("mcp.statusNotConfigured")}</span>
                              </span>
                            ) : (
                              <span className="badge badge-neutral">
                                <span>{t("mcp.statusMissing")}</span>
                              </span>
                            )}
                          </td>
                          <td>
                            <button
                              type="button"
                              className={`btn btn-xs ${
                                ide.vaegisInstalled ? "btn-ghost" : "btn-primary"
                              }`}
                              disabled={previewingIde === ide.ide}
                              onClick={() => void handleOpenInstallPreview(ide)}
                            >
                              <Plug size={11} />
                              <span>
                                {ide.vaegisInstalled
                                  ? t("mcp.reinstallBtn")
                                  : t("mcp.installBtn")}
                              </span>
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>

            {/* 2. MCP & SKILL.md Security Findings */}
            <section className="panel">
              <div className="panel-header">
                <h3 className="panel-title panel-heading-inline">
                  <ShieldAlert size={15} className="icon-accent" />
                  <span>{t("mcp.findingsTitle", { count: findings.length })}</span>
                </h3>
                {auditResult.redactedSecretsCount > 0 && (
                  <span className="badge badge-warn">
                    {auditResult.redactedSecretsCount} redacted
                  </span>
                )}
              </div>

              <div className="panel-body">
                {findings.length === 0 ? (
                  <div className="row-wrap text-secondary">
                    <ShieldCheck size={15} className="icon-emerald" />
                    <span>{t("mcp.findingsClean")}</span>
                  </div>
                ) : (
                  <div className="stack-sm">
                    {findings.map((finding, idx) => {
                      const remText =
                        finding.unifiedDiff ??
                        finding.remediationSummary ??
                        finding.title;
                      const key = `mcp-f-${finding.id}-${idx}`;
                      return (
                        <article key={key} className="rag-card">
                          <div className="row-between-wrap">
                            <div className="pill-row">
                              <span className={severityBadgeClass(finding.severity)}>
                                {finding.severity}
                              </span>
                              <span className="badge badge-neutral mono-tech">
                                {finding.ruleId}
                              </span>
                              {finding.cwe && (
                                <span className="badge badge-info mono-tech">
                                  {finding.cwe}
                                </span>
                              )}
                            </div>
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              onClick={() => void handleCopy(key, remText)}
                            >
                              {copiedId === key ? (
                                <Check size={11} />
                              ) : (
                                <Copy size={11} />
                              )}
                              <span>
                                {copiedId === key ? t("cta.copied") : t("cta.copy")}
                              </span>
                            </button>
                          </div>

                          <div className="alert-row-title">{finding.title}</div>
                          <div className="mono-tech mono-xs text-muted">
                            {finding.filePath}:{finding.lineStart}
                          </div>

                          {finding.snippet && (
                            <pre className="diff-block">{finding.snippet}</pre>
                          )}

                          {finding.remediationSummary && (
                            <p className="detail-body m-0">
                              {finding.remediationSummary}
                            </p>
                          )}
                        </article>
                      );
                    })}
                  </div>
                )}
              </div>
            </section>

            {/* 3. MCP Runtime Firewall (vaegis mcp-proxy) — Inline L7 AI-Client Guard */}
            <section className="panel">
              <div className="panel-header">
                <div className="stack-sm">
                  <h3 className="panel-title panel-heading-inline">
                    <ShieldCheck size={15} className="icon-emerald" />
                    <span>{t("mcp.proxyTitle")}</span>
                  </h3>
                  <p className="text-secondary panel-subtitle-xs">
                    {t("mcp.proxySubtitle")}
                  </p>
                </div>
                <div className="row-wrap">
                  <span className="badge badge-safe">
                    <Lock size={11} />
                    <span>{t("mcp.proxyBadge")}</span>
                  </span>
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    disabled={proxyLoading}
                    onClick={() => void loadProxyShieldInfo()}
                  >
                    <RefreshCw
                      size={11}
                      className={proxyLoading ? "spin-inline" : undefined}
                    />
                    <span>{t("cta.refresh")}</span>
                  </button>
                </div>
              </div>

              <div className="panel-body stack-md">
                {proxyError && (
                  <div role="alert" className="export-banner export-banner-err">
                    <span className="text-crimson">{proxyError}</span>
                  </div>
                )}

                {/* Cryptographic SHA-256 Schema Pins (OWASP MCP03) */}
                <div className="stack-sm">
                  <div className="row-between-wrap">
                    <span className="field-label">
                      {t("mcp.proxyPinsTitle", {
                        count: proxyShieldInfo?.pinnedTools.length ?? 0,
                      })}
                    </span>
                    {proxyShieldInfo && (
                      <span className="mono-tech mono-xs text-muted">
                        {t("mcp.proxyStorePathLabel")}:{" "}
                        {proxyShieldInfo.pinStorePath}
                      </span>
                    )}
                  </div>

                  {!proxyShieldInfo || proxyShieldInfo.pinnedTools.length === 0 ? (
                    <div className="export-banner">
                      <span className="text-secondary panel-subtitle-xs">
                        {t("mcp.proxyPinsEmpty")}
                      </span>
                    </div>
                  ) : (
                    <div className="table-wrap table-scroll-bounded">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>{t("mcp.proxyPinColServer")}</th>
                            <th>{t("mcp.proxyPinColTool")}</th>
                            <th>{t("mcp.proxyPinColSha")}</th>
                            <th>{t("mcp.proxyPinColVerified")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {proxyShieldInfo.pinnedTools.map((pin) => (
                            <tr key={`${pin.serverId}::${pin.toolName}`}>
                              <td>
                                <span className="badge badge-info mono-tech">
                                  {pin.serverId}
                                </span>
                              </td>
                              <td className="font-semibold mono-tech">
                                {pin.toolName}
                              </td>
                              <td
                                className="mono-tech mono-xs text-emerald"
                                title={pin.schemaSha256}
                              >
                                {pin.schemaSha256.slice(0, 20)}...
                              </td>
                              <td className="mono-xs text-muted">
                                {pin.lastVerifiedUtc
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

                {/* Wrapper JSON Snippet Generator */}
                <div className="stack-sm border-top-divider">
                  <div className="row-between-wrap">
                    <span className="field-label">{t("mcp.proxyGenTitle")}</span>
                    {proxyShieldInfo && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-xs"
                        onClick={() =>
                          void handleCopy(
                            "mcp-proxy-snippet",
                            proxyShieldInfo.wrapperSnippetJson
                          )
                        }
                      >
                        {copiedId === "mcp-proxy-snippet" ? (
                          <Check size={11} />
                        ) : (
                          <Copy size={11} />
                        )}
                        <span>
                          {copiedId === "mcp-proxy-snippet"
                            ? t("cta.copied")
                            : t("mcp.proxyCopySnippet")}
                        </span>
                      </button>
                    )}
                  </div>

                  <form
                    className="stack-sm"
                    onSubmit={(e) => {
                      e.preventDefault();
                      void loadProxyShieldInfo();
                    }}
                  >
                    <div className="mcp-proxy-grid">
                      <label className="mcp-proxy-field">
                        <span className="field-label">
                          {t("mcp.proxyServerIdLabel")}
                        </span>
                        <input
                          type="text"
                          className="input-field mono-tech"
                          value={proxyServerId}
                          onChange={(e) => setProxyServerId(e.target.value)}
                          placeholder="filesystem"
                        />
                      </label>
                      <label className="mcp-proxy-field">
                        <span className="field-label">
                          {t("mcp.proxyCommandLabel")}
                        </span>
                        <input
                          type="text"
                          className="input-field mono-tech"
                          value={proxyCommand}
                          onChange={(e) => setProxyCommand(e.target.value)}
                          placeholder="npx"
                        />
                      </label>
                      <label className="mcp-proxy-field">
                        <span className="field-label">
                          {t("mcp.proxyArgsLabel")}
                        </span>
                        <input
                          type="text"
                          className="input-field mono-tech"
                          value={proxyArgsInput}
                          onChange={(e) => setProxyArgsInput(e.target.value)}
                          placeholder="-y @modelcontextprotocol/server-filesystem /workspace"
                        />
                      </label>
                    </div>
                    <div className="row-between-wrap">
                      <span className="mono-xs text-muted">
                        NET TX: {proxyShieldInfo?.netTxBytes ?? 0} B · OWASP MCP03
                        SHA-256 Pinning
                      </span>
                      <button
                        type="submit"
                        className="btn btn-primary btn-xs"
                        disabled={proxyLoading}
                      >
                        <Plug size={11} />
                        <span>{t("mcp.proxyGenerateBtn")}</span>
                      </button>
                    </div>
                  </form>

                  {proxyShieldInfo && (
                    <pre className="diff-block mcp-proxy-snippet-box mono-tech">
                      {proxyShieldInfo.wrapperSnippetJson}
                    </pre>
                  )}
                </div>
              </div>
            </section>

            {/* 4. Recent actor_mode === "mcp" Audit Trail Events */}
            <section className="panel">
              <div className="panel-header">
                <h3 className="panel-title panel-heading-inline">
                  <History size={15} className="icon-accent" />
                  <span>{t("mcp.auditLogTitle")}</span>
                </h3>
                <button
                  type="button"
                  className="btn btn-ghost btn-xs"
                  onClick={() => void loadMcpAuditTrail()}
                >
                  <RefreshCw size={11} />
                  <span>{t("cta.refresh")}</span>
                </button>
              </div>
              <div className="panel-body panel-body-flush">
                {mcpAuditEntries.length === 0 ? (
                  <div className="panel-body text-secondary">
                    {t("mcp.auditLogEmpty")}
                  </div>
                ) : (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>{t("system.auditColSeq")}</th>
                          <th>{t("system.auditColTime")}</th>
                          <th>{t("system.auditColAction")}</th>
                          <th>{t("system.auditColSummary")}</th>
                          <th>{t("system.auditColNet")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {mcpAuditEntries.map((entry) => (
                          <tr key={`${entry.seq}-${entry.entry_hash}`}>
                            <td className="mono-tech">#{entry.seq}</td>
                            <td className="mono-xs text-muted">
                              {entry.timestamp_utc.replace("T", " ").slice(0, 19)}
                            </td>
                            <td>
                              <span className="badge badge-info mono-tech">
                                {entry.action}
                              </span>
                            </td>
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
            </section>
          </>
        )}
      </StateShell>

      {/* HITL Install Diff Preview Modal */}
      {installPreview && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget && !applyingInstall) {
              setInstallPreview(null);
            }
          }}
        >
          <div
            className="modal-dialog"
            role="dialog"
            aria-modal="true"
            aria-label={t("mcp.modalTitle", { ide: installPreview.ide })}
          >
            <div className="panel-header">
              <h3 className="panel-title">
                {t("mcp.modalTitle", { ide: installPreview.ide })}
              </h3>
              <button
                type="button"
                className="btn btn-ghost btn-xs"
                onClick={() => setInstallPreview(null)}
                disabled={applyingInstall}
              >
                <X size={13} />
              </button>
            </div>
            <div className="modal-body-scroll">
              <p className="text-secondary m-0">
                {t("mcp.modalHint")}
              </p>
              <div className="vault-path-box mono-tech">
                {installPreview.configPath}
              </div>
              <pre className="diff-block">
                {renderUnifiedDiff(installPreview.unifiedDiff)}
              </pre>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setInstallPreview(null)}
                disabled={applyingInstall}
              >
                {t("mcp.modalCancel")}
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => void handleApplyInstall()}
                disabled={applyingInstall}
              >
                <ShieldCheck size={13} />
                <span>
                  {applyingInstall ? t("mcp.modalApplying") : t("mcp.modalApply")}
                </span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
