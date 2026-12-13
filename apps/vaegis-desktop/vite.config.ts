import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const env =
  (globalThis as { process?: { env?: Record<string, string | undefined> } })
    .process?.env ?? {};

const tauriPlatform = env.TAURI_ENV_PLATFORM;
const tauriDebug = Boolean(env.TAURI_ENV_DEBUG);

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: "127.0.0.1",
    fs: {
      strict: true,
    },
    watch: {
      ignored: ["**/src-tauri/**"],
    },
  },
  envPrefix: ["VITE_", "TAURI_ENV_*"],
  build: {
    target: tauriPlatform === "windows" ? "chrome105" : "safari15",
    minify: !tauriDebug,
    sourcemap: tauriDebug,
    assetsInlineLimit: 0,
  },
});
