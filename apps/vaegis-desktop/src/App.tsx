import { useCallback, useEffect, useState } from "react";
import { CommandPalette } from "./components/CommandPalette";
import { Sidebar } from "./components/Sidebar";
import { TopBar } from "./components/TopBar";
import {
  getSystemTelemetry,
  pickLogFiles,
  pickScanDirectory,
} from "./lib/ipc";
import type {
  LocalChatAttachedContextDto,
  NavTab,
  SystemTelemetryResponse,
  ViewStatus,
} from "./lib/types";
import { ApplianceView } from "./views/ApplianceView";
import { ChatView } from "./views/ChatView";
import { GuardView } from "./views/GuardView";
import { HarnessView } from "./views/HarnessView";
import { KnowledgeView } from "./views/KnowledgeView";
import { LogForensicsView } from "./views/LogForensicsView";
import { McpShieldView } from "./views/McpShieldView";
import { ModelsSystemView } from "./views/ModelsSystemView";
import { ScannerView } from "./views/ScannerView";

export type OsFamily = "macos" | "windows" | "linux";

export function detectOsFamily(hardwareOs?: string | null): OsFamily {
  const fromTelemetry = (hardwareOs ?? "").trim().toLowerCase();
  if (fromTelemetry.includes("mac") || fromTelemetry.includes("darwin")) {
    return "macos";
  }
  if (fromTelemetry.includes("win")) {
    return "windows";
  }
  if (fromTelemetry.includes("linux")) {
    return "linux";
  }
  if (typeof navigator !== "undefined") {
    const hint = `${navigator.platform ?? ""} ${navigator.userAgent ?? ""}`.toLowerCase();
    if (hint.includes("mac") || hint.includes("darwin")) {
      return "macos";
    }
    if (hint.includes("win")) {
      return "windows";
    }
  }
  return "linux";
}

const SHORTCUT_TAB_MAP: Record<string, NavTab> = {
  "1": "appliance",
  "2": "scanner",
  "3": "guard",
  "4": "mcp",
  "5": "harness",
  "6": "knowledge",
  "7": "system",
  "8": "chat",
  "9": "logs",
};

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>("appliance");
  const [paletteOpen, setPaletteOpen] = useState<boolean>(false);
  const [pendingScanPath, setPendingScanPath] = useState<string | null>(null);
  const [pendingLogPaths, setPendingLogPaths] = useState<string[] | null>(null);
  const [demoScanTrigger, setDemoScanTrigger] = useState<number>(0);
  const [inspectLocalTrigger, setInspectLocalTrigger] = useState<number>(0);
  const [verifyVaultTrigger, setVerifyVaultTrigger] = useState<number>(0);
  const [pendingChatContext, setPendingChatContext] =
    useState<LocalChatAttachedContextDto | null>(null);
  const [pendingChatPrompt, setPendingChatPrompt] = useState<string | null>(
    null
  );
  const [telemetry, setTelemetry] = useState<SystemTelemetryResponse | null>(
    null
  );
  const [telemetryStatus, setTelemetryStatus] = useState<ViewStatus>("loading");
  const [telemetryError, setTelemetryError] = useState<string | null>(null);

  const refreshTelemetry = useCallback(async () => {
    setTelemetryStatus("loading");
    setTelemetryError(null);
    try {
      const data = await getSystemTelemetry();
      setTelemetry(data);
      setTelemetryStatus("populated");
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : String(err ?? "Unknown IPC error");
      setTelemetry(null);
      setTelemetryError(message);
      setTelemetryStatus("error");
    }
  }, []);

  useEffect(() => {
    void refreshTelemetry();
  }, [refreshTelemetry]);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (!(event.metaKey || event.ctrlKey) || event.altKey || event.shiftKey) {
        return;
      }
      if (event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((prev) => !prev);
        return;
      }
      const nextTab = SHORTCUT_TAB_MAP[event.key];
      if (nextTab) {
        event.preventDefault();
        setPaletteOpen(false);
        setActiveTab(nextTab);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);

  const handleQuickScanFolder = useCallback((folderPath: string) => {
    setPendingScanPath(folderPath);
    setActiveTab("scanner");
  }, []);

  const handlePalettePickAndScan = useCallback(() => {
    void (async () => {
      try {
        const chosen = await pickScanDirectory("scan");
        if (chosen && chosen.trim().length > 0) {
          setPendingScanPath(chosen);
          setActiveTab("scanner");
        }
      } catch {
        setActiveTab("scanner");
      }
    })();
  }, []);

  const handlePalettePickAndAnalyzeLogs = useCallback(() => {
    void (async () => {
      try {
        const chosen = await pickLogFiles();
        if (chosen && chosen.length > 0) {
          setPendingLogPaths(chosen);
          setActiveTab("logs");
        }
      } catch {
        setActiveTab("logs");
      }
    })();
  }, []);

  const handleOpenInLogForensics = useCallback((paths: string[]) => {
    const clean = paths.map((p) => p.trim()).filter((p) => p.length > 0);
    if (clean.length > 0) {
      setPendingLogPaths(clean);
    }
    setActiveTab("logs");
  }, []);

  const handleConsumedInitialLogPaths = useCallback(() => {
    setPendingLogPaths(null);
  }, []);

  const handlePaletteRunDemoScan = useCallback(() => {
    setActiveTab("scanner");
    setDemoScanTrigger((n) => n + 1);
  }, []);

  const handlePaletteInspectLocalHost = useCallback(() => {
    setActiveTab("harness");
    setInspectLocalTrigger((n) => n + 1);
  }, []);

  const handlePaletteVerifyVaultSha = useCallback(() => {
    setActiveTab("system");
    setVerifyVaultTrigger((n) => n + 1);
  }, []);

  const handleConsumedInitialPath = useCallback(() => {
    setPendingScanPath(null);
  }, []);

  const handleAskInChat = useCallback(
    (ctx: LocalChatAttachedContextDto, starterPrompt?: string) => {
      setPendingChatContext(ctx);
      setPendingChatPrompt(starterPrompt ?? null);
      setActiveTab("chat");
    },
    []
  );

  const handleConsumedPendingChat = useCallback(() => {
    setPendingChatContext(null);
    setPendingChatPrompt(null);
  }, []);

  const handleTelemetryUpdated = useCallback(
    (next: SystemTelemetryResponse) => {
      setTelemetry(next);
      setTelemetryStatus("populated");
      setTelemetryError(null);
    },
    []
  );

  const osFamily = detectOsFamily(telemetry?.hardware.os);

  return (
    <div className="app-shell" data-platform={osFamily}>
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        telemetry={telemetry}
        telemetryStatus={telemetryStatus}
        osFamily={osFamily}
      />

      <div className="main-column">
        <TopBar
          activeTab={activeTab}
          telemetry={telemetry}
          telemetryStatus={telemetryStatus}
          osFamily={osFamily}
          onRefresh={refreshTelemetry}
          onOpenCommandPalette={() => setPaletteOpen(true)}
        />

        <main className="workspace-scroll">
          <div className="workspace-inner">
            <div
              className={
                activeTab === "appliance" ? "tab-panel" : "tab-panel-hidden"
              }
              hidden={activeTab !== "appliance"}
            >
              <ApplianceView
                telemetry={telemetry}
                status={telemetryStatus}
                error={telemetryError}
                onRefresh={refreshTelemetry}
                onNavigate={setActiveTab}
                onQuickScanFolder={handleQuickScanFolder}
              />
            </div>

            <div
              className={
                activeTab === "scanner" ? "tab-panel" : "tab-panel-hidden"
              }
              hidden={activeTab !== "scanner"}
            >
              <ScannerView
                osFamily={osFamily}
                isActive={activeTab === "scanner" && !paletteOpen}
                initialScanPath={pendingScanPath}
                demoScanTrigger={demoScanTrigger}
                onConsumedInitialPath={handleConsumedInitialPath}
                onAskInChat={handleAskInChat}
              />
            </div>

            <div
              className={
                activeTab === "guard" ? "tab-panel" : "tab-panel-hidden"
              }
              hidden={activeTab !== "guard"}
            >
              <GuardView />
            </div>

            <div
              className={
                activeTab === "mcp" ? "tab-panel" : "tab-panel-hidden"
              }
              hidden={activeTab !== "mcp"}
            >
              <McpShieldView />
            </div>

            <div
              className={
                activeTab === "harness" ? "tab-panel" : "tab-panel-hidden"
              }
              hidden={activeTab !== "harness"}
            >
              <HarnessView
                inspectLocalTrigger={inspectLocalTrigger}
                onAskInChat={handleAskInChat}
                onOpenInLogForensics={handleOpenInLogForensics}
              />
            </div>

            <div
              className={
                activeTab === "knowledge" ? "tab-panel" : "tab-panel-hidden"
              }
              hidden={activeTab !== "knowledge"}
            >
              <KnowledgeView />
            </div>

            <div
              className={
                activeTab === "system" ? "tab-panel" : "tab-panel-hidden"
              }
              hidden={activeTab !== "system"}
            >
              <ModelsSystemView
                telemetry={telemetry}
                verifyVaultTrigger={verifyVaultTrigger}
                onTelemetryUpdated={handleTelemetryUpdated}
              />
            </div>

            <div
              className={
                activeTab === "chat" ? "tab-panel" : "tab-panel-hidden"
              }
              hidden={activeTab !== "chat"}
            >
              <ChatView
                isActive={activeTab === "chat"}
                pendingContext={pendingChatContext}
                pendingPrompt={pendingChatPrompt}
                onConsumedPending={handleConsumedPendingChat}
              />
            </div>

            <div
              className={
                activeTab === "logs" ? "tab-panel" : "tab-panel-hidden"
              }
              hidden={activeTab !== "logs"}
            >
              <LogForensicsView
                onAskInChat={handleAskInChat}
                initialPaths={pendingLogPaths}
                onConsumeInitialPaths={handleConsumedInitialLogPaths}
              />
            </div>
          </div>
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        osFamily={osFamily}
        onClose={() => setPaletteOpen(false)}
        onSelectTab={setActiveTab}
        onPickAndScan={handlePalettePickAndScan}
        onPickAndAnalyzeLogs={handlePalettePickAndAnalyzeLogs}
        onRunDemoScan={handlePaletteRunDemoScan}
        onInspectLocalHost={handlePaletteInspectLocalHost}
        onVerifyVaultSha={handlePaletteVerifyVaultSha}
        onRefreshTelemetry={() => void refreshTelemetry()}
      />
    </div>
  );
}

export default App;
