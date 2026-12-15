import { useEffect, useMemo, useRef, useState, type ComponentType } from "react";
import {
  BookOpen,
  Copy,
  Cpu,
  FolderOpen,
  Globe,
  MessageSquare,
  Network,
  Plug,
  RefreshCw,
  ScanSearch,
  ScrollText,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { OsFamily } from "../App";
import { useI18n } from "../i18n";
import type { NavTab } from "../lib/types";

export interface CommandPaletteProps {
  open: boolean;
  osFamily: OsFamily;
  onClose: () => void;
  onSelectTab: (tab: NavTab) => void;
  onPickAndScan: () => void;
  onPickAndAnalyzeLogs: () => void;
  onRunDemoScan: () => void;
  onInspectLocalHost: () => void;
  onVerifyVaultSha: () => void;
  onRefreshTelemetry: () => void;
}

interface PaletteCommand {
  id: string;
  label: string;
  keywords: string;
  group: "nav" | "action";
  shortcut?: string;
  icon: ComponentType<{ size?: number; className?: string }>;
  run: () => void;
}

export function CommandPalette({
  open,
  osFamily,
  onClose,
  onSelectTab,
  onPickAndScan,
  onPickAndAnalyzeLogs,
  onRunDemoScan,
  onInspectLocalHost,
  onVerifyVaultSha,
  onRefreshTelemetry,
}: CommandPaletteProps) {
  const { locale, setLocale, t } = useI18n();
  const [query, setQuery] = useState<string>("");
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const modPrefix = osFamily === "macos" ? "⌘" : "Ctrl+";

  const commands = useMemo<PaletteCommand[]>(
    () => [
      {
        id: "action-pick-scan",
        label: t("cmd.pickScan"),
        keywords: "scan folder browse directory sast read-only quet thu muc",
        group: "action",
        icon: FolderOpen,
        run: () => onPickAndScan(),
      },
      {
        id: "action-pick-logs",
        label: t("cmd.analyzeLogs"),
        keywords: "log forensics large file gz nginx syslog ssh stream phan tich log",
        group: "action",
        icon: ScrollText,
        run: () => onPickAndAnalyzeLogs(),
      },
      {
        id: "action-demo-scan",
        label: t("cmd.tryDemo"),
        keywords: "demo sample vulnerable repo test quet du an mau",
        group: "action",
        icon: Sparkles,
        run: () => onRunDemoScan(),
      },
      {
        id: "action-inspect-host",
        label: t("cmd.inspectHost"),
        keywords: "harness inspect local host process socket dns kiem tra may",
        group: "action",
        icon: Network,
        run: () => onInspectLocalHost(),
      },
      {
        id: "action-copy-pull-all",
        label: t("cmd.copyPullAll"),
        keywords: "vaegis pull all cli download model copy sao chep",
        group: "action",
        icon: Copy,
        run: () => {
          void navigator.clipboard?.writeText("vaegis pull all");
        },
      },
      {
        id: "action-verify-vault",
        label: t("cmd.verifyVault"),
        keywords: "sha256 verify vault integrity hash xac minh kho",
        group: "action",
        icon: ShieldCheck,
        run: () => onVerifyVaultSha(),
      },
      {
        id: "action-toggle-lang",
        label: t("cmd.toggleLang"),
        keywords: "language locale en vi english vietnamese ngon ngu",
        group: "action",
        icon: Globe,
        run: () => setLocale(locale === "en" ? "vi" : "en"),
      },
      {
        id: "action-refresh-telemetry",
        label: t("cmd.refreshTelemetry"),
        keywords: "refresh telemetry hardware doctor reload lam moi",
        group: "action",
        icon: RefreshCw,
        run: () => onRefreshTelemetry(),
      },
      {
        id: "nav-appliance",
        label: t("cmd.goTab", { tab: t("nav.appliance") }),
        keywords: "appliance overview home thiet bi",
        group: "nav",
        shortcut: `${modPrefix}1`,
        icon: Server,
        run: () => onSelectTab("appliance"),
      },
      {
        id: "nav-scanner",
        label: t("cmd.goTab", { tab: t("nav.scanner") }),
        keywords: "scanner sast code quet ma",
        group: "nav",
        shortcut: `${modPrefix}2`,
        icon: ScanSearch,
        run: () => onSelectTab("scanner"),
      },
      {
        id: "nav-guard",
        label: t("cmd.goTab", { tab: t("nav.guard") }),
        keywords: "guard prompt injection redactor phong ve",
        group: "nav",
        shortcut: `${modPrefix}3`,
        icon: ShieldAlert,
        run: () => onSelectTab("guard"),
      },
      {
        id: "nav-mcp",
        label: t("cmd.goTab", { tab: t("nav.mcp") }),
        keywords: "mcp shield ide cursor claude antigravity skill tool poisoning khien mcp",
        group: "nav",
        shortcut: `${modPrefix}4`,
        icon: Plug,
        run: () => onSelectTab("mcp"),
      },
      {
        id: "nav-harness",
        label: t("cmd.goTab", { tab: t("nav.harness") }),
        keywords: "harness ssh vps watch giam sat",
        group: "nav",
        shortcut: `${modPrefix}5`,
        icon: Network,
        run: () => onSelectTab("harness"),
      },
      {
        id: "nav-knowledge",
        label: t("cmd.goTab", { tab: t("nav.knowledge") }),
        keywords: "knowledge rag compliance mitre cwe tri thuc",
        group: "nav",
        shortcut: `${modPrefix}6`,
        icon: BookOpen,
        run: () => onSelectTab("knowledge"),
      },
      {
        id: "nav-system",
        label: t("cmd.goTab", { tab: t("nav.system") }),
        keywords: "models vault aibom audit system mo hinh kho",
        group: "nav",
        shortcut: `${modPrefix}7`,
        icon: Cpu,
        run: () => onSelectTab("system"),
      },
      {
        id: "nav-chat",
        label: t("cmd.goTab", { tab: t("nav.chat") }),
        keywords: "chat 4b llm air-gapped security assistant ram-only hoi dap bao mat",
        group: "nav",
        shortcut: `${modPrefix}8`,
        icon: MessageSquare,
        run: () => onSelectTab("chat"),
      },
      {
        id: "nav-logs",
        label: t("cmd.goTab", { tab: t("nav.logs") }),
        keywords: "log forensics large file gz nginx syslog ssh stream spike phan tich log",
        group: "nav",
        shortcut: `${modPrefix}9`,
        icon: ScrollText,
        run: () => onSelectTab("logs"),
      },
    ],
    [
      locale,
      modPrefix,
      onInspectLocalHost,
      onPickAndAnalyzeLogs,
      onPickAndScan,
      onRefreshTelemetry,
      onRunDemoScan,
      onSelectTab,
      onVerifyVaultSha,
      setLocale,
      t,
    ]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter(
      (cmd) =>
        cmd.label.toLowerCase().includes(q) ||
        cmd.keywords.toLowerCase().includes(q)
    );
  }, [commands, query]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setSelectedIndex(0);
      window.setTimeout(() => {
        inputRef.current?.focus();
      }, 10);
    }
  }, [open]);

  useEffect(() => {
    setSelectedIndex((prev) => {
      if (filtered.length === 0) return 0;
      return Math.min(prev, filtered.length - 1);
    });
  }, [filtered.length]);

  useEffect(() => {
    if (!open) return;
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (filtered.length === 0) return;
      if (event.key === "ArrowDown") {
        event.preventDefault();
        setSelectedIndex((prev) => (prev + 1) % filtered.length);
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        setSelectedIndex((prev) =>
          prev === 0 ? filtered.length - 1 : prev - 1
        );
      } else if (event.key === "Enter") {
        event.preventDefault();
        const item = filtered[selectedIndex];
        if (item) {
          onClose();
          item.run();
        }
      }
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [filtered, onClose, open, selectedIndex]);

  if (!open) return null;

  return (
    <div
      className="cmd-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        className="cmd-dialog"
        role="dialog"
        aria-modal="true"
        aria-label={t("topbar.commandPalette")}
      >
        <div className="cmd-input-row">
          <Search size={15} className="icon-muted" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            className="cmd-input"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
            placeholder={t("cmd.placeholder")}
            aria-label={t("cmd.placeholder")}
          />
          <span className="badge badge-neutral mono-tech">ESC</span>
        </div>

        <div className="cmd-list" role="listbox">
          {filtered.length === 0 ? (
            <div className="cmd-empty">{t("cmd.empty")}</div>
          ) : (
            filtered.map((cmd, idx) => {
              const Icon = cmd.icon;
              const isSelected = idx === selectedIndex;
              return (
                <button
                  key={cmd.id}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  className={`cmd-item${isSelected ? " selected" : ""}`}
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={() => {
                    onClose();
                    cmd.run();
                  }}
                >
                  <span className="cmd-item-main">
                    <Icon size={15} className="icon-accent" />
                    <span>{cmd.label}</span>
                  </span>
                  <span className="cmd-item-meta mono-tech">
                    {cmd.shortcut ??
                      (cmd.group === "nav"
                        ? t("cmd.groupNav")
                        : t("cmd.groupAction"))}
                  </span>
                </button>
              );
            })
          )}
        </div>

        <div className="cmd-footer">
          <span>{t("cmd.navHint")}</span>
          <span className="mono-tech">VAegis</span>
        </div>
      </div>
    </div>
  );
}
