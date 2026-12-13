import type { ReactNode } from "react";
import { AlertTriangle, Inbox, RefreshCw } from "lucide-react";
import { useI18n } from "../i18n";
import type { ViewStatus } from "../lib/types";

export interface StateShellProps {
  status: ViewStatus;
  loadingLabel?: string;
  emptyTitle?: string;
  emptyDescription?: string;
  emptyAction?: ReactNode;
  errorMessage?: string | null;
  onRetry?: () => void;
  children?: ReactNode;
}

export function StateShell({
  status,
  loadingLabel,
  emptyTitle,
  emptyDescription,
  emptyAction,
  errorMessage,
  onRetry,
  children,
}: StateShellProps) {
  const { t } = useI18n();

  if (status === "loading") {
    return (
      <div className="state-shell-box" role="status" aria-live="polite">
        <div className="spinner" aria-hidden="true" />
        <p className="state-shell-title">
          {loadingLabel ?? t("shell.loadingDefault")}
        </p>
      </div>
    );
  }

  if (status === "error") {
    return (
      <div className="state-shell-box state-shell-error" role="alert">
        <div className="state-shell-error-header">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{t("shell.engineErrorTitle")}</span>
        </div>
        <p className="state-shell-error-msg">
          {errorMessage || t("shell.engineErrorFallback")}
        </p>
        {onRetry ? (
          <button type="button" className="btn btn-sm" onClick={onRetry}>
            <RefreshCw size={13} aria-hidden="true" />
            <span>{t("cta.retry")}</span>
          </button>
        ) : null}
      </div>
    );
  }

  if (status === "empty") {
    return (
      <div className="state-shell-box">
        <div className="state-shell-icon" aria-hidden="true">
          <Inbox size={18} />
        </div>
        <p className="state-shell-title">
          {emptyTitle ?? t("shell.emptyTitleDefault")}
        </p>
        <p className="state-shell-desc">
          {emptyDescription ?? t("shell.emptyDescDefault")}
        </p>
        {emptyAction ? <div>{emptyAction}</div> : null}
      </div>
    );
  }

  return <>{children}</>;
}
