import { useCallback, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  AlertTriangle,
  BookOpen,
  Bot,
  Check,
  Copy,
  Lock,
  MessageSquare,
  Paperclip,
  Play,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  Trash2,
  User,
  X,
} from "lucide-react";
import { useI18n } from "../i18n";
import {
  cancelLocalChat,
  getLocalChatSessionStatus,
  isTauriRuntime,
  resetLocalChatSession,
  sendLocalChatMessage,
  startLocalLlm,
} from "../lib/ipc";
import type {
  LocalChatAttachedContextDto,
  LocalChatChunkEvent,
  LocalChatCitationDto,
  LocalChatGuardDto,
  LocalChatSessionStatusDto,
} from "../lib/types";

export interface ChatViewProps {
  isActive?: boolean;
  pendingContext?: LocalChatAttachedContextDto | null;
  pendingPrompt?: string | null;
  onConsumedPending?: () => void;
}

interface ChatTranscriptMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  streaming?: boolean;
  available?: boolean;
  cancelled?: boolean;
  model?: string | null;
  ttftMs?: number | null;
  decodeTokPerSec?: number | null;
  redactionsApplied?: number;
  guard?: LocalChatGuardDto | null;
  ragCitations?: LocalChatCitationDto[];
  ragMode?: string | null;
}

export function ChatView({
  isActive = true,
  pendingContext = null,
  pendingPrompt = null,
  onConsumedPending,
}: ChatViewProps) {
  const { t, formatNumber } = useI18n();
  const [sessionStatus, setSessionStatus] =
    useState<LocalChatSessionStatusDto | null>(null);
  const [statusLoading, setStatusLoading] = useState<boolean>(false);
  const [startingEngine, setStartingEngine] = useState<boolean>(false);
  const [clearingSession, setClearingSession] = useState<boolean>(false);

  // Guardrail & grounding toggles (RAG ON, Auto-Redact ON, Strict Guard OFF by default)
  const [useRag, setUseRag] = useState<boolean>(true);
  const [redactSecrets, setRedactSecrets] = useState<boolean>(true);
  const [strictGuard, setStrictGuard] = useState<boolean>(false);

  // Attached context state (sent on next turn when dirty; detached on next turn when cleared)
  const [attachedContext, setAttachedContext] =
    useState<LocalChatAttachedContextDto | null>(null);
  const [attachedDirty, setAttachedDirty] = useState<boolean>(false);
  const [clearAttachedOnNextSend, setClearAttachedOnNextSend] =
    useState<boolean>(false);

  // Transcript & composer state
  const [messages, setMessages] = useState<ChatTranscriptMessage[]>([]);
  const [input, setInput] = useState<string>("");
  const [isStreaming, setIsStreaming] = useState<boolean>(false);
  const [isStopping, setIsStopping] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const activeRequestIdRef = useRef<string | null>(null);
  const composerRef = useRef<HTMLTextAreaElement | null>(null);
  const transcriptEndRef = useRef<HTMLDivElement | null>(null);

  const refreshStatus = useCallback(async () => {
    if (!isTauriRuntime()) return;
    setStatusLoading(true);
    try {
      const next = await getLocalChatSessionStatus();
      setSessionStatus(next);
    } catch (err: unknown) {
      const msg =
        err instanceof Error ? err.message : String(err ?? "Status IPC error");
      setError(msg);
    } finally {
      setStatusLoading(false);
    }
  }, []);

  useEffect(() => {
    if (isActive) {
      void refreshStatus();
    }
  }, [isActive, refreshStatus]);

  // Consume context / starter prompt pushed from ScannerView or HarnessView
  useEffect(() => {
    if (!pendingContext && !pendingPrompt) return;
    if (pendingContext) {
      setAttachedContext(pendingContext);
      setAttachedDirty(true);
      setClearAttachedOnNextSend(false);
    }
    if (pendingPrompt && pendingPrompt.trim().length > 0) {
      setInput(pendingPrompt);
    }
    onConsumedPending?.();
    window.setTimeout(() => {
      composerRef.current?.focus();
    }, 30);
  }, [pendingContext, pendingPrompt, onConsumedPending]);

  // Subscribe to live loopback SSE chunks from Rust backend
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlistenFn: (() => void) | null = null;
    let disposed = false;

    void listen<LocalChatChunkEvent>("vaegis://chat-chunk", (event) => {
      const payload = event.payload;
      const activeId = activeRequestIdRef.current;
      if (!activeId || payload.requestId !== activeId) {
        return;
      }
      setMessages((prev) =>
        prev.map((msg) => {
          if (msg.id !== `assistant-${activeId}`) {
            return msg;
          }
          return {
            ...msg,
            content: payload.delta
              ? `${msg.content}${payload.delta}`
              : msg.content,
            ttftMs: payload.ttftMs ?? msg.ttftMs,
            decodeTokPerSec: payload.tokensPerSec ?? msg.decodeTokPerSec,
            cancelled: payload.cancelled || msg.cancelled,
            streaming: !payload.done,
          };
        })
      );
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

  useEffect(() => {
    transcriptEndRef.current?.scrollIntoView({
      behavior: isStreaming ? "auto" : "smooth",
      block: "end",
    });
  }, [messages, isStreaming]);

  const handleStartEngine = useCallback(async () => {
    setStartingEngine(true);
    setError(null);
    try {
      await startLocalLlm();
      await refreshStatus();
    } catch (err: unknown) {
      const msg =
        err instanceof Error
          ? err.message
          : String(err ?? "Failed to start local 4B engine");
      setError(msg);
    } finally {
      setStartingEngine(false);
    }
  }, [refreshStatus]);

  const handleClearSession = useCallback(async () => {
    setClearingSession(true);
    setError(null);
    try {
      if (isTauriRuntime()) {
        const nextStatus = await resetLocalChatSession();
        setSessionStatus(nextStatus);
      }
      activeRequestIdRef.current = null;
      setMessages([]);
      setAttachedContext(null);
      setAttachedDirty(false);
      setClearAttachedOnNextSend(false);
      setIsStreaming(false);
      setIsStopping(false);
    } catch (err: unknown) {
      const msg =
        err instanceof Error
          ? err.message
          : String(err ?? "Failed to reset session");
      setError(msg);
    } finally {
      setClearingSession(false);
    }
  }, []);

  const handleStopStream = useCallback(async () => {
    if (!isStreaming) return;
    setIsStopping(true);
    try {
      await cancelLocalChat();
    } catch (err: unknown) {
      const msg =
        err instanceof Error
          ? err.message
          : String(err ?? "Failed to cancel chat stream");
      setError(msg);
    }
  }, [isStreaming]);

  const handleDetachContext = useCallback(() => {
    setAttachedContext(null);
    setAttachedDirty(false);
    setClearAttachedOnNextSend(true);
  }, []);

  const handleCopyMessage = useCallback(async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => {
        setCopiedId((prev) => (prev === id ? null : prev));
      }, 1500);
    } catch {
      // ignore clipboard error in non-secure webview contexts
    }
  }, []);

  const sendPromptText = useCallback(
    async (rawText: string) => {
      const trimmed = rawText.trim();
      if (!trimmed || isStreaming) return;

      const requestId = `chat-${Date.now()}-${Math.random()
        .toString(36)
        .slice(2, 8)}`;
      activeRequestIdRef.current = requestId;
      setError(null);
      setInput("");
      setIsStreaming(true);
      setIsStopping(false);

      const userMsgId = `user-${requestId}`;
      const assistantMsgId = `assistant-${requestId}`;

      setMessages((prev) => [
        ...prev,
        { id: userMsgId, role: "user", content: trimmed },
        {
          id: assistantMsgId,
          role: "assistant",
          content: "",
          streaming: true,
        },
      ]);

      const shouldSendAttached = attachedDirty && attachedContext !== null;
      const shouldClearAttached = clearAttachedOnNextSend;

      try {
        const res = await sendLocalChatMessage({
          message: trimmed,
          requestId,
          useRag,
          redactSecrets,
          strictGuard,
          maxTokens: 2048,
          attachedContext: shouldSendAttached ? attachedContext : null,
          clearAttachedContext: shouldClearAttached,
        });

        setAttachedDirty(false);
        setClearAttachedOnNextSend(false);

        setMessages((prev) =>
          prev.map((msg) => {
            if (msg.id !== assistantMsgId) return msg;
            return {
              ...msg,
              content: res.assistantReply,
              streaming: false,
              available: res.available,
              cancelled: res.cancelled,
              model: res.model,
              ttftMs: res.ttftMs,
              decodeTokPerSec: res.decodeTokPerSec,
              redactionsApplied: res.redactionsApplied,
              guard: res.guard,
              ragCitations: res.ragCitations,
              ragMode: res.ragMode ?? null,
            };
          })
        );

        setSessionStatus((prev) =>
          prev
            ? {
                ...prev,
                turnCount: res.turnCount,
                contextUsedTokens: res.contextUsage.usedTokens,
                contextLimitTokens: res.contextUsage.limitTokens,
                contextPercentUsed: res.contextUsage.percentUsed,
                attachedContextTitle: res.attachedContextTitle,
              }
            : prev
        );
      } catch (err: unknown) {
        const msg =
          err instanceof Error
            ? err.message
            : String(err ?? "Local chat IPC error");
        setError(msg);
        setMessages((prev) =>
          prev.map((m) =>
            m.id === assistantMsgId
              ? {
                  ...m,
                  content: m.content || msg,
                  streaming: false,
                  available: false,
                }
              : m
          )
        );
      } finally {
        activeRequestIdRef.current = null;
        setIsStreaming(false);
        setIsStopping(false);
      }
    },
    [
      attachedContext,
      attachedDirty,
      clearAttachedOnNextSend,
      isStreaming,
      redactSecrets,
      strictGuard,
      useRag,
    ]
  );

  const handleComposerKeyDown = useCallback(
    (event: React.KeyboardEvent<HTMLTextAreaElement>) => {
      if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        if (!isStreaming && input.trim().length > 0) {
          void sendPromptText(input);
        }
      }
    },
    [input, isStreaming, sendPromptText]
  );

  const llmOnline = Boolean(
    sessionStatus?.llmStatus.ready || sessionStatus?.llmStatus.running
  );
  const activeProfile = sessionStatus?.llmStatus.perfProfile ?? "balanced";
  const ctxUsed = sessionStatus?.contextUsedTokens ?? 0;
  const ctxLimit = sessionStatus?.contextLimitTokens ?? 8192;
  const ctxPct = Math.min(
    100,
    Math.max(0, sessionStatus?.contextPercentUsed ?? 0)
  );
  const ctxLabel = t("chat.ctxLabel", {
    used: formatNumber(ctxUsed),
    limit: formatNumber(ctxLimit),
    pct: ctxPct,
  });

  const starterPrompts = [
    {
      id: "starter-sast",
      label: t("chat.starter1Label"),
      prompt: t("chat.starter1Prompt"),
    },
    {
      id: "starter-vn",
      label: t("chat.starter2Label"),
      prompt: t("chat.starter2Prompt"),
    },
    {
      id: "starter-hitl",
      label: t("chat.starter3Label"),
      prompt: t("chat.starter3Prompt"),
    },
  ];

  const handleStarterClick = useCallback(
    (prompt: string) => {
      if (llmOnline && !isStreaming) {
        void sendPromptText(prompt);
      } else {
        setInput(prompt);
        composerRef.current?.focus();
      }
    },
    [isStreaming, llmOnline, sendPromptText]
  );

  return (
    <div className="chat-shell">
      {/* Control Strip */}
      <section className="panel chat-control-panel">
        <div className="chat-control-row">
          <div className="chat-control-group">
            <span
              className={`badge ${llmOnline ? "badge-safe" : "badge-warn"}`}
              title={sessionStatus?.llmStatus.detail ?? undefined}
            >
              <span
                className={`status-dot ${
                  llmOnline ? "status-dot-emerald" : "status-dot-amber"
                }`}
                aria-hidden="true"
              />
              <span>
                {llmOnline ? t("chat.engineOnline") : t("chat.engineOffline")}
              </span>
            </span>

            <span className="badge badge-neutral mono-tech">
              {activeProfile}
            </span>

            {sessionStatus?.llmStatus.modelProvenanceLabel &&
              sessionStatus.llmStatus.modelProvenance !== "missing" && (
                <span
                  className={`badge ${
                    sessionStatus.llmStatus.modelProvenance === "official_verified"
                      ? "badge-safe"
                      : "badge-warn"
                  }`}
                  title={
                    sessionStatus.llmStatus.modelSha256
                      ? `SHA-256: ${sessionStatus.llmStatus.modelSha256}`
                      : undefined
                  }
                >
                  {sessionStatus.llmStatus.modelProvenanceLabel}
                </span>
              )}

            {!llmOnline && (
              <button
                type="button"
                className="btn btn-primary btn-xs"
                onClick={() => void handleStartEngine()}
                disabled={startingEngine}
              >
                <Play size={12} aria-hidden="true" />
                <span>
                  {startingEngine
                    ? t("chat.engineStarting")
                    : t("chat.startEngineCta")}
                </span>
              </button>
            )}

            <button
              type="button"
              className="btn btn-ghost btn-xs"
              onClick={() => void refreshStatus()}
              disabled={statusLoading}
              title={t("chat.refreshStatus")}
              aria-label={t("chat.refreshStatus")}
            >
              <RefreshCw
                size={12}
                className={statusLoading ? "spin-inline" : undefined}
                aria-hidden="true"
              />
            </button>
          </div>

          <div className="chat-control-group">
            <div className="chat-ctx-wrap" title={ctxLabel}>
              <progress
                className="chat-ctx-meter"
                value={ctxPct}
                max={100}
                aria-label={ctxLabel}
              />
              <span className="chat-ctx-text mono-tech">{ctxLabel}</span>
            </div>

            <span className="badge badge-safe mono-tech">
              <Lock size={11} aria-hidden="true" />
              <span>{t("chat.ramOnlyBadge")}</span>
            </span>

            <button
              type="button"
              className="btn btn-ghost btn-xs"
              onClick={() => void handleClearSession()}
              disabled={clearingSession}
            >
              <Trash2 size={12} aria-hidden="true" />
              <span>
                {clearingSession ? t("chat.clearing") : t("chat.clearSession")}
              </span>
            </button>
          </div>
        </div>

        <div className="chat-toggle-row">
          <button
            type="button"
            className={`chat-toggle-pill${useRag ? " active" : ""}`}
            aria-pressed={useRag}
            onClick={() => setUseRag((prev) => !prev)}
          >
            <BookOpen size={12} aria-hidden="true" />
            <span>{t("chat.toggleRag")}</span>
          </button>

          <button
            type="button"
            className={`chat-toggle-pill${redactSecrets ? " active" : ""}`}
            aria-pressed={redactSecrets}
            onClick={() => setRedactSecrets((prev) => !prev)}
          >
            <ShieldCheck size={12} aria-hidden="true" />
            <span>{t("chat.toggleRedact")}</span>
          </button>

          <button
            type="button"
            className={`chat-toggle-pill${strictGuard ? " active-strict" : ""}`}
            aria-pressed={strictGuard}
            onClick={() => setStrictGuard((prev) => !prev)}
            title={t("chat.strictGuardTooltip")}
          >
            <ShieldAlert size={12} aria-hidden="true" />
            <span>{t("chat.toggleStrictGuard")}</span>
          </button>
        </div>
      </section>

      {/* Error Banner */}
      {error && (
        <div className="chat-error-banner" role="alert">
          <AlertTriangle size={14} aria-hidden="true" />
          <span className="chat-error-text">{error}</span>
          <button
            type="button"
            className="btn btn-ghost btn-xs"
            onClick={() => setError(null)}
            aria-label={t("cta.clear")}
          >
            <X size={12} aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Attached Security Context Card */}
      {(attachedContext || sessionStatus?.attachedContextTitle) && (
        <section className="chat-attached-card">
          <div className="row-between-wrap">
            <div className="row-wrap">
              <span className="badge badge-accent">
                <Paperclip size={11} aria-hidden="true" />
                <span>
                  {t("chat.attachedBadge", {
                    kind: (attachedContext?.sourceKind ?? "context").toUpperCase(),
                  })}
                </span>
              </span>
              <span className="chat-attached-title">
                {attachedContext?.title ?? sessionStatus?.attachedContextTitle}
              </span>
              {attachedContext?.referenceId && (
                <span className="badge badge-neutral mono-tech">
                  {attachedContext.referenceId}
                </span>
              )}
              {attachedContext?.fileOrAnchor && (
                <span className="chat-attached-anchor mono-tech">
                  {attachedContext.fileOrAnchor}
                </span>
              )}
            </div>

            <button
              type="button"
              className="btn btn-ghost btn-xs"
              onClick={handleDetachContext}
              title={t("chat.detachContext")}
              aria-label={t("chat.detachContext")}
            >
              <X size={13} aria-hidden="true" />
            </button>
          </div>

          {attachedContext?.snippet && (
            <details className="chat-attached-details">
              <summary className="details-summary-clickable chat-attached-summary">
                {t("chat.attachedPreviewToggle")}
              </summary>
              <pre className="diff-block diff-block-wrap">
                {attachedContext.snippet}
              </pre>
            </details>
          )}
        </section>
      )}

      {/* Transcript Area */}
      <section className="panel chat-transcript-panel">
        <div className="chat-transcript-scroll">
          {messages.length === 0 ? (
            <div className="chat-empty-state">
              <div className="chat-empty-icon" aria-hidden="true">
                <MessageSquare size={22} />
              </div>
              <h2 className="chat-empty-title">{t("chat.emptyTitle")}</h2>
              <p className="chat-empty-desc">{t("chat.emptyDesc")}</p>

              <div className="chat-starters-grid">
                {starterPrompts.map((starter) => (
                  <button
                    key={starter.id}
                    type="button"
                    className="chat-starter-card"
                    onClick={() => handleStarterClick(starter.prompt)}
                  >
                    <span className="chat-starter-title">
                      <Sparkles size={13} className="icon-accent" aria-hidden="true" />
                      <span>{starter.label}</span>
                    </span>
                    <span className="chat-starter-body">{starter.prompt}</span>
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <div className="chat-messages-list">
              {messages.map((msg) => {
                const isUser = msg.role === "user";
                const guardFlagged = Boolean(msg.guard?.flagged);
                const guardBlocked = Boolean(msg.guard?.blocked);
                const citations = msg.ragCitations ?? [];
                const hasTelemetry =
                  msg.ttftMs != null ||
                  msg.decodeTokPerSec != null ||
                  (msg.redactionsApplied ?? 0) > 0;

                return (
                  <article
                    key={msg.id}
                    className={`chat-msg ${
                      isUser ? "chat-msg-user" : "chat-msg-assistant"
                    }`}
                  >
                    <header className="chat-msg-header">
                      <div className="row-wrap">
                        <span className="chat-msg-role">
                          {isUser ? (
                            <User size={13} aria-hidden="true" />
                          ) : (
                            <Bot size={13} className="icon-accent" aria-hidden="true" />
                          )}
                          <span>
                            {isUser
                              ? t("chat.roleUser")
                              : t("chat.roleAssistant")}
                          </span>
                        </span>

                        {!isUser && msg.model && (
                          <span className="badge badge-neutral mono-tech">
                            {msg.model}
                          </span>
                        )}

                        {msg.streaming && (
                          <span className="badge badge-accent">
                            {t("chat.streamingBadge")}
                          </span>
                        )}

                        {msg.cancelled && (
                          <span className="badge badge-warn">
                            {t("chat.cancelledBadge")}
                          </span>
                        )}

                        {!isUser && msg.available === false && !msg.streaming && (
                          <span className="badge badge-warn">
                            {t("chat.offlineNotice")}
                          </span>
                        )}
                      </div>

                      {!msg.streaming && msg.content.length > 0 && (
                        <button
                          type="button"
                          className="btn btn-ghost btn-xs"
                          onClick={() =>
                            void handleCopyMessage(msg.id, msg.content)
                          }
                        >
                          {copiedId === msg.id ? (
                            <Check size={12} aria-hidden="true" />
                          ) : (
                            <Copy size={12} aria-hidden="true" />
                          )}
                          <span>
                            {copiedId === msg.id
                              ? t("cta.copied")
                              : t("cta.copy")}
                          </span>
                        </button>
                      )}
                    </header>

                    {guardFlagged && msg.guard && (
                      <div
                        className={`chat-guard-banner ${
                          guardBlocked
                            ? "chat-guard-blocked"
                            : "chat-guard-isolated"
                        }`}
                      >
                        <ShieldAlert size={13} aria-hidden="true" />
                        <span>
                          {guardBlocked
                            ? t("chat.guardBlockedBanner", {
                                category: msg.guard.category,
                                score: msg.guard.score.toFixed(2),
                              })
                            : t("chat.guardIsolatedBanner", {
                                category: msg.guard.category,
                                score: msg.guard.score.toFixed(2),
                              })}
                        </span>
                      </div>
                    )}

                    <div className="chat-msg-body">
                      {msg.content}
                      {msg.streaming && (
                        <span className="stream-cursor" aria-hidden="true" />
                      )}
                    </div>

                    {citations.length > 0 && (
                      <details className="chat-citations">
                        <summary className="details-summary-clickable chat-citations-summary">
                          <BookOpen size={12} aria-hidden="true" />
                          <span>
                            {t("chat.citationsToggle", {
                              count: citations.length,
                            })}
                          </span>
                          {msg.ragMode && (
                            <span className="badge badge-info mono-tech">
                              {msg.ragMode}
                            </span>
                          )}
                        </summary>
                        <div className="chat-citations-list">
                          {citations.map((cit) => (
                            <div
                              key={`${cit.id}-${cit.hop ?? 0}`}
                              className="chat-citation-chip"
                            >
                              <div className="row-between-wrap">
                                <div className="row-wrap">
                                  <span className="chat-citation-id mono-tech">
                                    {cit.id}
                                  </span>
                                  {cit.hop != null && cit.hop > 0 && (
                                    <span className="badge badge-info mono-tech">
                                      {`[GRAPH ${cit.hop}-HOP]`}
                                    </span>
                                  )}
                                  {cit.isKev && (
                                    <span className="badge badge-critical mono-tech">
                                      [KEV]
                                    </span>
                                  )}
                                </div>
                                <span className="chat-citation-score mono-tech">
                                  {cit.source} · {cit.score.toFixed(1)}
                                </span>
                              </div>
                              {cit.hop != null && cit.hop > 0 && cit.hopPath && (
                                <div className="chat-citation-score mono-tech">
                                  {cit.hopPath}
                                </div>
                              )}
                              <div className="chat-citation-title">
                                {cit.title}
                              </div>
                              <p className="chat-citation-snippet">
                                {cit.snippet}
                              </p>
                            </div>
                          ))}
                        </div>
                      </details>
                    )}

                    {!isUser && hasTelemetry && (
                      <footer className="chat-msg-telemetry mono-tech">
                        {msg.ttftMs != null && (
                          <span>
                            {t("chat.telemetryTtft", {
                              ms: msg.ttftMs.toFixed(0),
                            })}
                          </span>
                        )}
                        {msg.decodeTokPerSec != null && (
                          <span>
                            {t("chat.telemetryTps", {
                              tps: msg.decodeTokPerSec.toFixed(1),
                            })}
                          </span>
                        )}
                        {(msg.redactionsApplied ?? 0) > 0 && (
                          <span>
                            {t("chat.telemetryRedacted", {
                              count: msg.redactionsApplied ?? 0,
                            })}
                          </span>
                        )}
                      </footer>
                    )}
                  </article>
                );
              })}
              <div ref={transcriptEndRef} />
            </div>
          )}
        </div>

        {/* Composer */}
        <div className="chat-composer">
          <textarea
            ref={composerRef}
            className="chat-composer-input"
            rows={2}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={handleComposerKeyDown}
            placeholder={t("chat.composerPlaceholder")}
            aria-label={t("chat.composerPlaceholder")}
          />

          <div className="chat-composer-actions">
            {isStreaming ? (
              <button
                type="button"
                className="btn btn-danger-ghost btn-sm"
                onClick={() => void handleStopStream()}
                disabled={isStopping}
              >
                <Square size={12} aria-hidden="true" />
                <span>
                  {isStopping ? t("chat.stoppingBtn") : t("chat.stopBtn")}
                </span>
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => void sendPromptText(input)}
                disabled={input.trim().length === 0}
              >
                <Send size={13} aria-hidden="true" />
                <span>{t("chat.sendBtn")}</span>
              </button>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
