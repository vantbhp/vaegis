import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Database,
  Search,
  Tag,
} from "lucide-react";
import { StateShell } from "../components/StateShell";
import { useI18n, type Locale } from "../i18n";
import { getRagStatus, searchOfflineRag } from "../lib/ipc";
import type {
  RagHit,
  RagSearchResponse,
  RagStatusResponse,
  ViewStatus,
} from "../lib/types";

interface QuickChip {
  label: string;
  query: string;
}

const QUICK_CHIPS: Record<Locale, QuickChip[]> = {
  en: [
    { label: "Cybersecurity Law 116/2025", query: "Luat ANM 116/2025 an ninh mang" },
    { label: "PDPL 91/2025 / ND13", query: "ND13-D23 du lieu ca nhan 91/2025" },
    { label: "Circular 09/2020 NHNN", query: "TT09-NHNN 09/2020 TLS" },
    { label: "CWE-89 SQL Injection", query: "CWE-89 SQL Injection" },
    { label: "MITRE T1059", query: "MITRE T1059" },
  ],
  vi: [
    { label: "Luật ANM 116/2025", query: "Luat ANM 116/2025 an ninh mang" },
    { label: "Luật BVDLCN 91/2025", query: "ND13-D23 du lieu ca nhan 91/2025" },
    { label: "Thông tư 09/2020", query: "TT09-NHNN 09/2020 TLS" },
    { label: "CWE-89 SQL Injection", query: "CWE-89 SQL Injection" },
    { label: "MITRE T1059", query: "MITRE T1059" },
  ],
};

const SNIPPET_PREVIEW_CHARS = 240;
const TOP_K_OPTIONS = [3, 5, 10, 20];

export function KnowledgeView() {
  const { locale, t, formatNumber } = useI18n();
  const [query, setQuery] = useState<string>("");
  const [topK, setTopK] = useState<number>(5);
  const [status, setStatus] = useState<ViewStatus>("empty");
  const [error, setError] = useState<string | null>(null);
  const [validationHint, setValidationHint] = useState<string | null>(null);
  const [result, setResult] = useState<RagSearchResponse | null>(null);
  const [ragStatus, setRagStatus] = useState<RagStatusResponse | null>(null);
  const [expandedHits, setExpandedHits] = useState<Record<string, boolean>>({});
  const [copiedHitKey, setCopiedHitKey] = useState<string | null>(null);

  const quickChips = QUICK_CHIPS[locale];

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const info = await getRagStatus();
        if (active) setRagStatus(info);
      } catch {
        // Non-fatal in preview mode without Tauri IPC
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const executeSearch = useCallback(
    async (searchText: string, k: number) => {
      const trimmed = searchText.trim();
      if (!trimmed) {
        setValidationHint(t("knowledge.emptyErr"));
        return;
      }

      setStatus("loading");
      setError(null);
      setValidationHint(null);
      setExpandedHits({});
      try {
        const response = await searchOfflineRag(trimmed, k);
        setResult(response);
        setStatus(response.hits.length === 0 ? "empty" : "populated");
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
        setStatus("error");
      }
    },
    [t]
  );

  const handleChipClick = (chip: QuickChip) => {
    setQuery(chip.query);
    void executeSearch(chip.query, topK);
  };

  const toggleExpanded = (hitKey: string) => {
    setExpandedHits((prev) => ({ ...prev, [hitKey]: !prev[hitKey] }));
  };

  const handleCopyCitation = useCallback(async (hitKey: string, hit: RagHit) => {
    const citation = `[${hit.docId}] ${hit.title} (${hit.source})\n${hit.snippet}`;
    try {
      await navigator.clipboard.writeText(citation);
      setCopiedHitKey(hitKey);
      window.setTimeout(() => {
        setCopiedHitKey((cur) => (cur === hitKey ? null : cur));
      }, 1800);
    } catch {
      // Clipboard denied
    }
  }, []);

  return (
    <div className="page-grid">
      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">{t("knowledge.title")}</h2>
          {ragStatus && (
            <span
              className="badge badge-safe"
              title={ragStatus.snapshotPath}
            >
              <Database size={11} />
              <span>
                {ragStatus.source === "builtin_2026_seed"
                  ? t("knowledge.indexBuiltinBadge", {
                      count: formatNumber(ragStatus.docCount),
                    })
                  : t("knowledge.indexDiskBadge", {
                      count: formatNumber(ragStatus.docCount),
                    })}
              </span>
            </span>
          )}
        </div>

        <div className="panel-body">
          <form
            className="toolbar"
            onSubmit={(e) => {
              e.preventDefault();
              void executeSearch(query, topK);
            }}
          >
            <input
              type="text"
              className="input-field flex-grow-input"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                if (validationHint) setValidationHint(null);
              }}
              placeholder={t("knowledge.placeholder")}
              aria-label={t("knowledge.searchLabel")}
            />
            <label className="inline-select-label">
              <span>{t("knowledge.topK")}</span>
              <select
                className="select-field select-compact"
                value={topK}
                onChange={(e) => setTopK(Number(e.target.value))}
                aria-label={t("knowledge.topK")}
              >
                {TOP_K_OPTIONS.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt}
                  </option>
                ))}
              </select>
            </label>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={status === "loading"}
            >
              <Search size={14} />
              <span>
                {status === "loading" ? t("cta.searching") : t("cta.search")}
              </span>
            </button>
          </form>

          <div className="pill-row">
            {quickChips.map((chip) => (
              <button
                key={chip.label}
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => handleChipClick(chip)}
                disabled={status === "loading"}
              >
                <BookOpen size={13} />
                <span>{chip.label}</span>
              </button>
            ))}
          </div>

          {validationHint && (
            <div role="status" className="hint-banner">
              <AlertTriangle size={14} className="icon-accent" />
              <span>{validationHint}</span>
            </div>
          )}

          {result && (
            <div className="row-stats border-top-divider">
              <span className="inline-icon-meta">
                <Database size={13} className="icon-accent" />
                {t("knowledge.indexedDocs")}:{" "}
                <strong className="text-primary">
                  {formatNumber(result.indexDocCount)}
                </strong>
              </span>
              <span className="inline-icon-meta">
                <Clock size={13} className="icon-accent" />
                {t("knowledge.queryTime")}:{" "}
                <strong className="text-primary">{result.elapsedMs} ms</strong>
              </span>
              <span>
                {t("knowledge.returnedHits")}:{" "}
                <strong className="text-primary">{result.hits.length}</strong>
              </span>
              {result.snapshotPath && (
                <span
                  className="mono-tech mono-xs text-muted"
                  title={result.snapshotPath}
                >
                  {t("knowledge.snapshotLabel")}: {result.snapshotPath}
                </span>
              )}
            </div>
          )}
        </div>
      </section>

      <StateShell
        status={status}
        loadingLabel={t("knowledge.loading")}
        emptyTitle={
          result
            ? t("knowledge.emptyNoMatchTitle")
            : t("knowledge.emptyInitialTitle")
        }
        emptyDescription={
          result
            ? t("knowledge.emptyNoMatchDesc", {
                query: result.query,
                total: formatNumber(result.indexDocCount),
              })
            : t("knowledge.emptyInitialDesc")
        }
        errorMessage={error}
        onRetry={() => void executeSearch(query, topK)}
      >
        {result && result.hits.length > 0 && (
          <section className="panel">
            <div className="panel-header">
              <h3 className="panel-title">
                {t("knowledge.resultsTitle", { count: result.hits.length })}
              </h3>
            </div>
            <div className="panel-body">
              <div className="stack-md">
                {result.hits.map((hit, idx) => {
                  const hitKey = `${hit.docId}-${idx}`;
                  const isLong = hit.snippet.length > SNIPPET_PREVIEW_CHARS;
                  const isExpanded = Boolean(expandedHits[hitKey]);
                  const displayedSnippet =
                    isLong && !isExpanded
                      ? `${hit.snippet.slice(0, SNIPPET_PREVIEW_CHARS).trimEnd()}…`
                      : hit.snippet;

                  return (
                    <article key={hitKey} className="rag-card">
                      <div className="row-between-wrap">
                        <div className="pill-row">
                          <span className="badge badge-copper tabular-nums">
                            #{idx + 1}
                          </span>
                          <span className="badge badge-info">{hit.source}</span>
                          <span className="mono-tech mono-xs text-muted">
                            {hit.docId}
                          </span>
                        </div>
                        <div className="row-wrap">
                          <span className="badge badge-neutral tabular-nums">
                            {t("knowledge.score", {
                              score: hit.score.toFixed(2),
                            })}
                          </span>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() => void handleCopyCitation(hitKey, hit)}
                          >
                            {copiedHitKey === hitKey ? (
                              <Check size={11} />
                            ) : (
                              <Copy size={11} />
                            )}
                            <span>
                              {copiedHitKey === hitKey
                                ? t("cta.copied")
                                : t("knowledge.copyCitation")}
                            </span>
                          </button>
                        </div>
                      </div>

                      <h4 className="rag-card-title">{hit.title}</h4>
                      <p className="rag-snippet">{displayedSnippet}</p>

                      {isLong && (
                        <div>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => toggleExpanded(hitKey)}
                            aria-expanded={isExpanded}
                          >
                            {isExpanded ? (
                              <ChevronUp size={13} />
                            ) : (
                              <ChevronDown size={13} />
                            )}
                            <span>
                              {isExpanded
                                ? t("cta.showLess")
                                : t("cta.showMore")}
                            </span>
                          </button>
                        </div>
                      )}

                      {hit.tags.length > 0 && (
                        <div className="pill-row">
                          <Tag size={12} className="icon-muted" />
                          {hit.tags.map((tag) => (
                            <span key={tag} className="badge badge-neutral">
                              {tag}
                            </span>
                          ))}
                        </div>
                      )}
                    </article>
                  );
                })}
              </div>
            </div>
          </section>
        )}
      </StateShell>
    </div>
  );
}
