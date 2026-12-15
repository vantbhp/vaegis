import type { ComponentType } from "react";
import {
  BookOpen,
  Cpu,
  HardDrive,
  MessageSquare,
  Network,
  Plug,
  ScanSearch,
  ScrollText,
  Server,
  ShieldAlert,
} from "lucide-react";
import vaegisSymbolDark from "../assets/vaegis-symbol-dark.webp";
import type { OsFamily } from "../App";
import { useI18n, type DictKey } from "../i18n";
import type { NavTab, SystemTelemetryResponse, ViewStatus } from "../lib/types";

export interface NavItemConfig {
  id: NavTab;
  labelKey: DictKey;
  shortcutKey: string;
  icon: ComponentType<{ size?: number; className?: string }>;
}

export const NAV_ITEMS: NavItemConfig[] = [
  { id: "appliance", labelKey: "nav.appliance", shortcutKey: "1", icon: Server },
  { id: "scanner", labelKey: "nav.scanner", shortcutKey: "2", icon: ScanSearch },
  { id: "guard", labelKey: "nav.guard", shortcutKey: "3", icon: ShieldAlert },
  { id: "mcp", labelKey: "nav.mcp", shortcutKey: "4", icon: Plug },
  { id: "harness", labelKey: "nav.harness", shortcutKey: "5", icon: Network },
  { id: "knowledge", labelKey: "nav.knowledge", shortcutKey: "6", icon: BookOpen },
  { id: "system", labelKey: "nav.system", shortcutKey: "7", icon: Cpu },
  { id: "chat", labelKey: "nav.chat", shortcutKey: "8", icon: MessageSquare },
  { id: "logs", labelKey: "nav.logs", shortcutKey: "9", icon: ScrollText },
];

function formatNavShortcut(shortcutKey: string, osFamily: OsFamily): string {
  return osFamily === "macos" ? `⌘${shortcutKey}` : `Ctrl+${shortcutKey}`;
}

export interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  telemetry: SystemTelemetryResponse | null;
  telemetryStatus: ViewStatus;
  osFamily?: OsFamily;
}

export function Sidebar({
  activeTab,
  onSelectTab,
  telemetry,
  telemetryStatus,
  osFamily = "linux",
}: SidebarProps) {
  const { t } = useI18n();
  const modelCount = telemetry?.vaultModels.length ?? null;
  const vaultMissing = telemetry !== null && !telemetry.vaultExists;
  const pickleWarning = (telemetry?.forbiddenPickleCount ?? 0) > 0;

  const vaultDotClass =
    telemetryStatus === "error"
      ? "status-dot status-dot-crimson"
      : pickleWarning || vaultMissing
        ? "status-dot status-dot-amber"
        : telemetry && modelCount !== null && modelCount > 0
          ? "status-dot status-dot-emerald"
          : "status-dot status-dot-muted";

  const vaultStatusSummary =
    telemetryStatus === "loading"
      ? t("shell.probing")
      : telemetryStatus === "error"
        ? t("shell.offline")
        : vaultMissing
          ? t("shell.unmounted")
          : telemetry
            ? t("shell.assetsCount", { count: telemetry.vaultModels.length })
            : t("shell.offline");

  return (
    <aside className="sidebar" aria-label={t("nav.primaryAria")}>
      <div className="sidebar-drag-inset" data-tauri-drag-region />

      <div className="sidebar-brand" data-tauri-drag-region>
        <div className="brand-mark" aria-hidden="true">
          <img
            src={vaegisSymbolDark}
            alt={t("brand.logoAlt")}
            width={24}
            height={24}
            className="brand-logo-img"
          />
        </div>
        <div className="brand-meta">
          <span className="brand-name">{t("brand.name")}</span>
          <span className="brand-sub">{t("brand.sub")}</span>
        </div>
      </div>

      <nav className="sidebar-nav">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              className={`nav-item${isActive ? " active" : ""}`}
              onClick={() => onSelectTab(item.id)}
              aria-current={isActive ? "page" : undefined}
            >
              <span className="nav-item-main">
                <Icon size={15} className="nav-icon" />
                <span className="nav-item-label">{t(item.labelKey)}</span>
              </span>
              <span className="nav-kbd" aria-hidden="true">
                {formatNavShortcut(item.shortcutKey, osFamily)}
              </span>
            </button>
          );
        })}
      </nav>

      <div className="sidebar-footer">
        <div className="vault-status-row">
          <span className="vault-status-title">
            <span className={vaultDotClass} aria-hidden="true" />
            <HardDrive size={12} aria-hidden="true" />
            <span>{t("shell.localVault")}</span>
          </span>
          <span className="vault-status-count">{vaultStatusSummary}</span>
        </div>
        <div
          className="vault-status-path mono-tech"
          title={telemetry?.vaultRoot ?? t("shell.noVaultPath")}
        >
          {telemetry?.vaultRoot ?? t("shell.noActiveIpc")}
        </div>
        <div className="sidebar-edition-row">
          <span className="edition-pill">{t("brand.edition")}</span>
          <button
            type="button"
            className="waitlist-link"
            onClick={() => onSelectTab("system")}
          >
            {t("brand.waitlist")}
          </button>
        </div>
      </div>
    </aside>
  );
}
