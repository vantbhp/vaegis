import { Cpu, Globe, Lock, RefreshCw, Search } from "lucide-react";
import type { OsFamily } from "../App";
import { SUPPORTED_LOCALES, useI18n, type DictKey, type Locale } from "../i18n";
import type { NavTab, SystemTelemetryResponse, ViewStatus } from "../lib/types";

const TOPBAR_TITLE_KEYS: Record<NavTab, DictKey> = {
  appliance: "topbar.appliance",
  scanner: "topbar.scanner",
  guard: "topbar.guard",
  mcp: "topbar.mcp",
  harness: "topbar.harness",
  knowledge: "topbar.knowledge",
  system: "topbar.system",
  chat: "topbar.chat",
  logs: "topbar.logs",
};

export interface TopBarProps {
  activeTab: NavTab;
  telemetry: SystemTelemetryResponse | null;
  telemetryStatus: ViewStatus;
  osFamily?: OsFamily;
  onRefresh: () => void;
  onOpenCommandPalette: () => void;
}

function formatOsDisplayName(osFamily: OsFamily): string {
  switch (osFamily) {
    case "macos":
      return "macOS";
    case "windows":
      return "Windows";
    case "linux":
      return "Linux";
  }
}

function formatAcceleratorShort(accelerator: string): string {
  const lower = accelerator.trim().toLowerCase();
  if (lower.includes("metal")) return "Metal";
  if (lower.includes("cuda")) return "CUDA";
  if (lower.includes("rocm")) return "ROCm";
  if (lower.includes("vulkan")) return "Vulkan";
  if (lower.includes("directml")) return "DirectML";
  if (lower.includes("cpu") || lower.length === 0) return "CPU";
  return accelerator.trim();
}

function getFitPillClass(fitPill?: string): string {
  switch (fitPill) {
    case "fits_4b":
      return "fit-pill-text fit-pill-ok";
    case "tight":
      return "fit-pill-text fit-pill-tight";
    default:
      return "fit-pill-text fit-pill-no";
  }
}

export function TopBar({
  activeTab,
  telemetry,
  telemetryStatus,
  osFamily = "linux",
  onRefresh,
  onOpenCommandPalette,
}: TopBarProps) {
  const { locale, setLocale, t } = useI18n();
  const isLoading = telemetryStatus === "loading";
  const netTxBytes = telemetry ? telemetry.netTxBytes : 0;
  const osDisplayName = formatOsDisplayName(osFamily);
  const cmdHint = osFamily === "macos" ? "⌘K" : "Ctrl+K";

  return (
    <header className="topbar" data-tauri-drag-region>
      <div className="topbar-left" data-tauri-drag-region>
        <h1 className="topbar-title">{t(TOPBAR_TITLE_KEYS[activeTab])}</h1>
      </div>

      <div className="topbar-right">
        <button
          type="button"
          className="topbar-cmd-btn"
          onClick={onOpenCommandPalette}
          title={`${t("topbar.commandPalette")} (${cmdHint})`}
          aria-label={`${t("topbar.commandPalette")} (${cmdHint})`}
        >
          <Search size={12} aria-hidden="true" className="icon-muted" />
          <span className="topbar-cmd-kbd">{cmdHint}</span>
        </button>

        {/* Unified quiet telemetry strip — zero stacked competing pill borders */}
        <div
          className="topbar-status-strip"
          title={
            telemetry
              ? `${t("shell.hwTooltip", {
                  os: osDisplayName,
                  arch: telemetry.hardware.arch,
                  gpu: telemetry.hardware.gpuName
                    ? ` · ${telemetry.hardware.gpuName}`
                    : "",
                  cores: telemetry.hardware.cpuCores,
                  ramGb: Math.round(telemetry.hardware.totalRamMb / 1024),
                })} · ${telemetry.fitPlan.summary} · ${t("topbar.airGapTooltip")}`
              : t("topbar.airGapTooltip")
          }
        >
          <span className="topbar-strip-seg topbar-strip-hw">
            <Cpu size={12} aria-hidden="true" className="icon-muted" />
            {telemetry ? (
              <>
                <span>
                  {osDisplayName} ·{" "}
                  {formatAcceleratorShort(telemetry.hardware.accelerator)}
                </span>
                <span className={getFitPillClass(telemetry.fitPlan.fitPill)}>
                  {telemetry.fitPlan.fitLabel}
                </span>
              </>
            ) : (
              <span>
                {osDisplayName} · {isLoading ? t("shell.probing") : t("shell.offline")}
              </span>
            )}
          </span>

          <span className="hw-badge-divider" aria-hidden="true" />

          <span className="topbar-strip-seg topbar-strip-airgap">
            <span
              className={`status-dot ${
                netTxBytes === 0 ? "status-dot-emerald" : "status-dot-crimson"
              }`}
              aria-hidden="true"
            />
            <Lock size={11} aria-hidden="true" />
            <span>{t("badge.airGap")}</span>
            <span className="topbar-strip-tx mono-tech">
              {t("badge.txBytes", { bytes: netTxBytes })}
            </span>
          </span>
        </div>

        <div
          className="locale-toggle"
          role="group"
          aria-label={t("topbar.localeAria")}
        >
          <Globe size={12} aria-hidden="true" className="locale-toggle-icon" />
          {SUPPORTED_LOCALES.map((code: Locale) => (
            <button
              key={code}
              type="button"
              className={`locale-toggle-btn${locale === code ? " active" : ""}`}
              onClick={() => setLocale(code)}
              aria-pressed={locale === code}
            >
              {code.toUpperCase()}
            </button>
          ))}
        </div>

        <button
          type="button"
          className="topbar-icon-btn"
          onClick={onRefresh}
          disabled={isLoading}
          title={t("topbar.refresh")}
          aria-label={t("topbar.refresh")}
        >
          <RefreshCw
            size={14}
            className={isLoading ? "spin-inline" : undefined}
            aria-hidden="true"
          />
        </button>
      </div>
    </header>
  );
}
