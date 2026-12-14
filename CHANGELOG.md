# Changelog

All notable changes to **VAegis Community** (`vantbhp/vaegis`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.1] - 2026-12-14

### Added

- **Local AI Speed & Inference Engine (`crates/vaegis-core`, `crates/vaegis-lite`):**
  - **CPU ONNX Guard Acceleration (`guard_onnx.rs`, `hw_probe.rs`):** Enabled ORT `GraphOptimizationLevel::Level3`, P-core thread pinning (`sysctl hw.perflevel0.physicalcpu` on Apple Silicon), L2-hot single-window evaluation with confidence early-exit, startup `warmup()`, and a 256-entry LRU verdict cache (`0 GB VRAM`).
  - **Local 4B `llama-server` Performance Profiles (`runtime.rs`, `config.rs`):** Added `perf_profile` (`balanced` default, `max_speed`, `low_ram`) with `--flash-attn on`, `Q8_0` / `Q4_0` KV cache quantization, prefix prompt reuse (`--cache-reuse 256`, `--slot-prompt-similarity 0.50`), continuous batching, P-core thread allocation, and lossless 0-RAM `N-gram` speculative decoding in `max_speed`. Also accepts Basalt-compatible `/health` (`{"loaded":true}`) responses strictly on `127.0.0.1` loopback.
  - **Opt-In Local LLM Lifecycle & Benchmarking (`vaegis llm`, `vaegis bench`):** Added `vaegis llm start|stop|status`, `vaegis up --auto-llm` (with automatic cleanup guard), `vaegis bench [--guard] [--llm] [--iterations N] [--json]`, and `vaegis setup --models-dir <dir> --profile <preset>`.
- **Unified Model Auto-Discovery & Interactive Controls (`paths.rs`, `tui/`, `apps/vaegis-desktop`):**
  - **Recursive Local Model Discovery (`discover_local_models`):** Symlink-safe depth-bounded scan prioritizing verified `vaegis-guard-enterprise-noncn-int8.onnx` + `tokenizer.json` and `VAegis-4B-Looped-Q4_K_M.gguf` while maintaining the CVE-2026-15976 pickle ban.
  - **TUI `[s]` 10-Row Settings & Live Hot-Reload:** Cycle `Perf Profile`, edit `Models / Vault Dir` with `[a]` auto-discover, pick ONNX Guard / 4B GGUF models with `[ONNX ✓]` / `[REGEX fallback]` status, and hot-reload the ONNX Guard engine in-place on `[w]` Save (fail-closed on hash mismatch).
  - **Desktop App (`VAegis.app`):** Bidirectional Vault Root <-> `config.toml` sync, Local AI Speed & Engine Control card (`Balanced` / `Max Speed` / `Low RAM`, opt-in Start/Stop 4B, Run Benchmark), and live SSE token streaming (`vaegis://llm-explain-chunk`) with TTFT / `tok/s` telemetry in Scanner explanations.

### Fixed

- **Instant-Open TUI & Instant-Quit (`tui/mod.rs`, `tui/worker.rs`, `vaegis-lite/src/main.rs`):** Moved startup ONNX reload, host/fleet polling, and optional static scan dispatch onto the background `TuiWorker` so the first frame renders immediately; prevented accidental auto-scan of `$HOME` or `/` when `--scan` is omitted; detached shutdown signaling so pressing `q` exits cleanly without blocking on in-flight background scans.

## [1.1.0] - 2026-12-14

### Added

- **Unified Air-Gapped AppSec & AI-Sec Engines (`crates/vaegis-core`):**
  - **Dependency & Supply-Chain CVE + CycloneDX 1.6 SBOM Scanner (`deps_audit`):** Parses 6 lockfile ecosystems (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `go.mod`), matches offline OSV + CISA KEV + MITRE CTID ATT&CK snapshot (`osv_kev_snapshot.json` with SHA-256 verification and 30-day freshness alert), exports CycloneDX 1.6 SBOM, and reports explicit `BLIND SPOTS` on unparseable lockfiles.
  - **IaC Security Auditor (`iac_audit`):** 32 offline deterministic rules across Dockerfiles, Kubernetes YAML, Terraform HCL, and GitHub Actions workflows.
  - **MCP & AI Agent Shield (`mcp_audit`):** Auto-discovers 6 IDEs (Claude Code, Cursor, Antigravity, Windsurf, VS Code Copilot, Zed), enforces `VAEGIS-MCP-001..006` policy checks (allowlist/denylist, Crown Jewels, secret/over-privileged configs), and provides safe `--install` dry-run/apply with backup.
  - **Baseline & False-Positive Governance (`baseline.rs`, `paths.rs`):** Unified `PlatformPaths` (`config.toml`, `audit_trail.jsonl`, `baseline.json`, `fleet.toml`, `osv_kev_snapshot.json`) shared across CLI, TUI, and Desktop; TTL-based muting with line-independent fingerprints, symlink-safe `±25L` pre-slice secret redaction, and anti-FP allowlist.
- **Live Host & Zero-Agent Multi-Host SSH Fleet Harness (`network_harness.rs`, `fleet.rs`):**
  - **1-Shot Read-Only SSH Probe:** Batches processes (with `%CPU`/`%MEM`/`RSS`), sockets, `/proc` host telemetry (CPU/loadavg, RAM/swap, disk mounts, net RX/TX counters), OS packages & security patch posture, Access IP intelligence (0 GeoIP egress), and sanitized live log stream into a single read-only SSH handshake (~5× faster on remote hosts/AWS SSM).
  - **Directional Live Network Flows:** Zero-extra-I/O `OUTBOUND` / `INBOUND` / `LISTEN` / `LOCAL` flow aggregation with `[+NEW]` Watch diffing and live `↓↑ KB/s` throughput deltas.
  - **Zero-Agent Multi-Host SSH Fleet (Tier A):** Shared `fleet.toml` inventory (`0o600`, symlink-safe, injection-resistant), read-only `~/.ssh/config` auto-discovery (`vaegis fleet import-ssh`), bounded parallel inspection (`vaegis fleet inspect`, `vaegis inspect --fleet`, `vaegis tui --fleet`), and per-host `ONLINE` / `DEGRADED` / `OFFLINE` isolation.
- **3-Pane Combat TUI & Desktop Workbench (`crates/vaegis-core/src/tui`, `apps/vaegis-desktop`):**
  - **TUI (`vaegis tui`):** 3-pane combat workbench with `1:LIVE` / `2:STATIC` modes, persistent Host Vitals bar, 5 LIVE sub-views (`v`: Alerts, Fleet Matrix, Flows & Telemetry, Access IPs & Patches, Processes & Logs), direct Fleet Matrix shortcut (`F`), in-TUI `~/.ssh/config` import (`I`), Host/SSH & Watch modal (`h`), Quarantine Inspector (`g`), and Settings panel (`s`).
  - **Desktop App (`VAegis.app`, Tauri v2):** Native macOS System Tray Watch indicator, Unified Scanner (SAST + Deps/SBOM + IaC + MCP), 4-card SSH/Local Host Telemetry Strip, Live Flows (`+N NEW`) filter bar, and Multi-Host **Fleet** management tab with 1-click `~/.ssh/config` import and per-host drill-down.

### Fixed

- Eliminated production false positives observed on rootless Podman / reverse-proxy hosts: excluded HTTP access logs and systemd/Podman `.scope` lifecycle units from DNS/DGA parsing, restricted opportunistic live-stream DNS beacon checks to explicit resolver markers (`mean >= 5.0s`), normalized IPv4-mapped IPv6 (`::ffff:x.x.x.x`) addresses in scope classification and UFW playbooks, recognized inbound server sockets and standard infra ports (`25, 465, 3306, 5432, 6379`), and replaced transient Watch snapshot findings per poll instead of accumulating stale alerts.

## [1.0.0] - 2026-12-13

### Added

- **Core Air-Gapped Security Engine (`crates/vaegis-core`):**
  - Read-only SAST scanner and Shannon-entropy secret redactor with SARIF 2.1.0 and HTML report exporters.
  - Native CPU ONNX Prompt Injection Guard (`ort`, `0 GB VRAM` footprint) alongside deterministic evidence verification (`[✓ VER]` / `[? UNV]`).
  - Strict model supply-chain policy (`CVE-2026-15976`) enforcing SHA-256 verification and allowing only `.safetensors`, `.gguf`, and `.onnx` artifacts while rejecting pickle checkpoints (`.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`, `.pickle`).
  - Offline Tantivy BM25 + Reciprocal Rank Fusion (RRF) knowledge retrieval.
  - Read-only Local and Zero-Agent SSH Host/Network Inspection Harness and hardened systemd unit emitter.
  - Loopback-only (`127.0.0.1`) Axum local proxy and Ratatui terminal UI.
  - Tamper-evident hash-chained audit trail (`vaegis audit verify`).
- **CLI, TUI & Ecosystem Integrations (`crates/vaegis-lite` & repo root):**
  - Interactive first-run `setup`, hardware planner (`doctor --plan`), offline model `pull`, `scan` (with `--fail-on` CI gating), `guard`, `inspect`, `watch`, `tui`, `up`, `demo`, `mcp` (air-gapped MCP server), `audit`, `version`, and shell `completions`.
  - Reusable GitHub Composite Action (`action.yml`) and pre-commit hooks (`.pre-commit-hooks.yaml`).
  - Verified Linux/macOS (`scripts/install.sh`) and Windows (`scripts/install.ps1`) installers supporting HTTPS Ed25519 signature verification and fully air-gapped `--from-file` installation.
- **Standalone Community Desktop (`apps/vaegis-desktop`):**
  - Tauri v2 + React desktop appliance with strict Content Security Policy (zero inline styles), covering `Appliance`, `Scanner`, `Guard`, `Harness`, `Knowledge`, and `Models & System`.
- **OpenSSF Supply-Chain & Release Hardening:**
  - SHA-pinned GitHub Actions workflows for CI (`ci.yml`), OpenSSF Scorecard (`scorecard.yml`), CodeQL SAST (`codeql.yml`), CLI release (`release-cli.yml`), and Community Desktop release (`release-desktop-community.yml`).
  - `cargo-auditable` release binaries, CycloneDX 1.6 SBOMs, Ed25519 + Sigstore Cosign signed checksums (`SHA256SUMS` and `SHA256SUMS-desktop`), and GitHub SLSA Build Provenance attestations.
  - Complete Apache-2.0 §4(d) attribution bundle (`LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES.md`, and `docs/licenses/upstream/`).
  - Governance & security documentation (`SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.gitleaks.toml`, `.github/dependabot.yml`, `.github/CODEOWNERS`, `rust-toolchain.toml`).
