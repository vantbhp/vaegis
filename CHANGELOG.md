# Changelog

All notable changes to **VAegis-Sec Community** (`vantbhp/vaegis-sec`, formerly `vantbhp/vaegis`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.7] - 2027-01-01

### Changed

- **Rust Toolchain Upgrade (`rust-toolchain.toml`):** Upgraded pinned Rust toolchain from `1.100.1` to `1.101.0` (`rustfmt` + `clippy`).
- **Workspace & Tauri Rust Dependencies (`Cargo.toml`, `Cargo.lock`, `apps/vaegis-desktop/src-tauri/Cargo.toml`, `Cargo.lock`):**
  - Upgraded `tokenizers` `1.0.0-rc.6 -> 1.0.1` (stable), `tokio` `1.54.2 -> 1.55.1`, `reqwest` `0.13.5 -> 0.13.6`, `flate2` `1.1 -> 1.2.0`, `jiff` `1.1 -> 1.2.0`, `thiserror` `2.0.21 -> 2.0.30`, `tracing` `0.1.44 -> 0.1.45`, `tracing-subscriber` `0.3.23 -> 0.3.24`, `tao` `0.38.0 -> 0.38.1`, `wry` `0.58.2 -> 0.58.3`, and `muda` `0.22.2 -> 0.22.3`.
  - Replaced yanked transitive crate `field-offset v0.3.6` with `v0.3.8` in Desktop Tauri `Cargo.lock` to satisfy strict `cargo-deny` advisory checks.
- **Desktop Frontend Dependencies (`apps/vaegis-desktop/package.json`, `pnpm-lock.yaml`):** Upgraded `lucide-react` `1.91.0 -> 1.98.0`, `vite` `8.4.2 -> 8.4.6`, `@vitejs/plugin-react` `6.3.1 -> 6.4.0`, `typescript` `7.0.2 -> 7.1.2`, and `@types/react` `19.3.3 -> 19.3.4`.
- **CI/CD & Supply-Chain Workflows (`.github/workflows/codeql.yml`, `scorecard.yml`, `.github/dependabot.yml`):** Upgraded pinned `github/codeql-action/{init,analyze,upload-sarif}` from `v4.39.6` to `v4.39.7` (`536ab0cf61cdc964bbc218ac93b5274e7c297b2c`) and grouped `github/codeql-action*` updates in Dependabot to prevent split-version CodeQL failures.

## [1.1.6] - 2026-12-18

### Added

- **macOS Read-Only `codesign` Provenance & OS-Aware HITL Playbooks (`crates/vaegis-core/src/network_harness.rs`):**
  - Added bounded, strictly read-only `/usr/bin/codesign` provenance inspection (`-dvvv` + `--verify --no-strict`, cached per unique binary) for flagged or queried local macOS processes, surfacing `codesign_status` on `ProcessEntry` and inside `HRN-*` finding evidence quotes.
  - Added OS-aware Read-Only HITL containment playbooks: macOS local findings now suggest `ps -p <pid> -o pid,ppid,user,lstart,command && codesign -dvvv -- '<exe>'` (or `lsof -p <pid> -d txt`), Windows local findings suggest PowerShell `Get-AuthenticodeSignature`, while Linux local and remote SSH VPS findings preserve `ls -la /proc/<pid>/exe`.
- **Automatic Live Host & Active Alerts Context in `3:CHAT` (`crates/vaegis-core/src/local_chat.rs`, `tui/state.rs`, `tui/mod.rs`, `apps/vaegis-desktop/src-tauri/src/commands.rs`):**
  - Added bounded (`<= 1,600` bytes), redacted, RAM-only `[LIVE HOST & ACTIVE ALERTS SNAPSHOT]` (`format_harness_report_live_summary`) injected transiently per turn in both TUI `3:CHAT` and Desktop `Chat (⌘8)` (updated automatically after each live harness run) so `VAegis-4B-Looped` always sees current `1:LIVE` alerts even without manually pressing `[A]`, while keeping message `0` immutable for KV prefix caching and wiping cleanly on `clear()` / `Drop`.

### Fixed

- **macOS Apple MobileAsset `.graft` False Positive (`network_harness.rs`):** Narrowly allowlisted Apple system asset graft paths under `/System/Volumes/Update/MobileAsset/.../.graft/...` (rejecting path traversal and any extra hidden dot-directories) and suppressed `exec_from_hidden_dot_dir` false positives for verified Apple platform-signed `/System/` binaries (such as `com.apple.MobileAsset.DownloadService.Backported`), while still alerting on adversarial hidden paths like `/tmp/.graft/...`. Also deduplicated `BENIGN_HIDDEN_DIR_SEGMENTS`.
- **Smart Chat RAG Scoping & Relevance Gating (`local_chat.rs`):** Eliminated unrelated CVE/Law RAG drift when triaging local/live host alerts (`SKIPPED(LOCAL_TRIAGE)` when no explicit CVE/CWE/MITRE/compliance intent is requested), stopped polluting RAG queries with synthetic harness rule IDs (`HRN-*`, `LIVE-PROC_LINEAGE`), enforced calibrated cross-encoder (`rrf_score >= 0.35`) and BM25/vector thresholds instead of the always-true `rrf_score > 0.01` floor, and suppressed orphan GraphRAG hops when zero seeds pass relevance gating.

## [1.1.5] - 2026-12-17

### Added

- **Level-2 Air-Gapped Hybrid RAG + Deterministic CSR GraphRAG (`crates/vaegis-core/src/embed_onnx.rs`, `rerank_onnx.rs`, `graph_rag.rs`, `rag_offline.rs`):**
  - **Native CPU ONNX `Qwen/Qwen3-Embedding-0.6B` & `Qwen/Qwen3-Reranker-0.6B` (`Apache-2.0`, `0 GB VRAM`, `NET TX: 0 B`):** Full pure-CPU ONNX Runtime support with `LastToken` + `<|endoftext|>` EOS pooling, 256D Matryoshka MRL truncation, dynamic empty `past_key_values` inputs, Qwen3-Reranker `sigmoid(logit("yes") - logit("no"))` cross-encoder scoring, 256-entry LRU caching, streaming SHA-256 verification, symlink/pickle rejection, and explicit `AutoDevicePolicy::PreferCPU` (eliminating macOS CoreML EP dynamic-shape errors). Also retains `Snowflake/snowflake-arctic-embed-m-v2.0` preset support for Non-CN deployments.
  - **Deterministic Security CSR Knowledge Graph (`graph_edges.bin`, `VAEGGRPH`):** Zero-LLM, air-gapped 1–2 hop graph expansion linking `OSV -> CVE/CISA KEV -> CWE -> MITRE ATT&CK -> VN 2026 Laws (116/2025, 91/2025, 71/2025, 134/2025/QH15, TT09/TT50 NHNN)` with recency-first node prioritization (`kev_date_added` & CVE year DESC, CVSS/EPSS/Ransomware weighting), `top_recent_cves()` fast scan, and Exposure Graph correlation.
  - **Reciprocal Rank Fusion (RRF) + Cross-Encoder Reranking End-to-End:** Wired across `vaegis knowledge status|query|build-graph|reembed` (with `--rerank` / `--rerank-model`), MCP `vaegis_search_compliance` (`rerank` parameter + `reranked` / `HYBRID(ONNX)+GRAPH+RERANK` badge), `vaegis chat` (one-shot & REPL), `vaegis log analyze --triage`, TUI `3:CHAT`, and Desktop `VAegis.app` `Chat (⌘8)` (with RAM-cached embedder & reranker sessions).
  - **Config & Model Discovery (`config.rs`, `paths.rs`):** Added `rerank_model` (`VAEGIS_RERANK_MODEL`) and automatic discovery of `embed_qwen3_0.6b` & `rerank_qwen3_0.6b` ONNX weights under local vaults.

### Fixed

- **Recency-Aware CVE Lookup & Bilingual Query Routing (`graph_rag.rs`, `rag_offline.rs`):** Added bilingual VI/EN recency intent detection (`"CVE mới nhất"`, `"latest CVEs"`, product-scoped recency queries, explicit years `2020..=2035`) and replaced lexicographic `target_id ASC` tie-breaking with recency-first ordering so 2026 CISA KEVs consistently outrank legacy 2008–2012 KEVs.
- **CPU ONNX Prompt Guard Short Security-Lookup Safeguard (`guard_onnx.rs`):** Eliminated false-positive `PromptInjection` flags on benign short security queries (e.g. `"CVE mới nhất"`, `"latest CVEs"`) while strengthening VI/EN prompt-injection and DAN-mode deterministic signals.
- **Desktop Strict CSP Zero Inline Styles (`apps/vaegis-desktop/src/views/ApplianceView.tsx`):** Migrated remaining 3 inline styles to stylesheet utility classes (`INLINE_STYLES_COUNT=0`).

## [1.1.4] - 2026-12-16

### Added

- **MCP Runtime Firewall — Inline L7 AI-Client Guard (`crates/vaegis-core/src/mcp_proxy.rs`, `vaegis mcp-proxy`, Desktop `⌘4`):**
  - **2-Way Stdio JSON-RPC 2.0 Firewall (`NET TX: 0 B`, `0 GB VRAM`):** Wraps any upstream MCP server behind `vaegis mcp-proxy --server-id <id> -- <cmd> <args...>` (supporting both newline-delimited JSON and LSP `Content-Length` framing with bounded message limits and zero `sh -c`). Clearly scoped as an opt-in Inline L7 AI-Client Guard with zero host OS or firewall mutation.
  - **Cryptographic SHA-256 Schema Pinning (`OWASP MCP03` Rug-Pull Defense):** Canonical recursive JSON SHA-256 pinning (`mcp_schema_pins.json`, `0o600`, anti-symlink) blocks silent mid-session tool descriptor mutations with JSON-RPC error `-32003`.
  - **Bidirectional Inspection & Audit Trail:** Enforces allow/deny tool wildcards (`-32001`), blocks path traversal and enforces `--allow-root` jails (`-32001`), blocks outbound secret exfiltration in `tools/call` arguments (`-32002`), blocks Unicode Bidi/zero-width & prompt-injection Tool Poisoning on `tools/list` (`-32004`; CPU ONNX classifier runs exclusively on extracted prose descriptions to prevent JSON-schema false positives), quarantines or hard-blocks Indirect Prompt Injection in `tools/call` outputs (`<vaegis_quarantined_tool_output>`), and logs every security event into the hash-chained `audit_trail.jsonl` (`actor_mode = "mcp_proxy"`). Includes `--snippet` IDE wrapper generator and Desktop `MCP Shield (⌘4)` Schema Pins & Snippet UI.
- **Counter-AOF Behavioral Log Detectors & Cross-Host Fleet Correlation (`log_forensics/detectors.rs`, `fleet.rs`):**
  - **Sub-5s Machine Cadence & Agentic Burst (`MachineCadenceBurst`):** Bounded `O(1)`-RAM per-IP sliding cadence windows and Welford inter-arrival tracking detecting high-velocity sub-5s fuzzing bursts and `2–25s` automated stage cadences typical of autonomous offensive frameworks (ARTEX/PentAGI).
  - **Iterative Payload Mutation & 2-Pass URL Decode (`IterativePayloadMutation`):** Detects `4xx/5xx` error → structurally mutated payload retries on the same base endpoint (upgrading to `Critical` on subsequent `200`/`201`/`302` WAF bypass) plus bounded 2-pass `%`-decoding for double-encoding evasion (`%252e%252e%252f`).
  - **5-Stage Kill-Chain Progression FSM (`KillChainProgression`):** Tracks per-IP compressed multi-stage progression (`Recon -> Auth Probe -> Exploit -> Post-Exploit/LOLBin -> Lateral/Exfil`) with chronological evidence anchors. Verified on Apple Silicon M4 scanning `100.0 MiB` (`753,063` lines) in **`1.77 s`** (`59.1 MB/s`) at **`21.4 MiB` Peak RSS** (`11.2 MiB` footprint), detecting all `7/7` planted Counter-AOF & web classes with `0` false positives and `NET TX: 0 B`.
  - **Cross-Host Fleet Campaign Correlation (`correlate_fleet_nodes`):** Automatically detects `CoordinatedMultiHostIp`, `SharedSuspiciousBinaryHash`, `SharedC2OrDgaDomain`, and `LateralSshPivot` across `run_fleet_harness` nodes, surfaced across `vaegis fleet` (including `--fail-on`), TUI `1:LIVE` Fleet View, and Desktop `Harness & Fleet (⌘5)`.
- **Passive Internal Deception — Canaries, Unicode Watermarks & Offloaded Tarpits (`crates/vaegis-core/src/canary.rs`, `vaegis canary`):**
  - **Read-Only by Default (`--emit`, opt-in `--register`):** Emits synthetic `vaegis_cnry_*` API tokens, decoy `.env` fixtures, decoy HTTP routes, 16-bit-checksummed Unicode Zero-Width deception watermarks (exposing LLM/agent copy-paste exfiltration), and resource-capped Nginx/Caddy AI Tarpit snippets (`limit_conn`, `limit_req`, strict body/timeout caps; strictly internal passive deception — zero hacking-back).
  - **Zero-FP Canary Tripwire (`CanaryTripwire`):** Registered markers in `canaries.json` (`0o600`, anti-symlink) and `--canary` flags automatically trigger `Critical` alerts (`VAEGIS-LOG-CANARY-001`) across `vaegis log analyze`, TUI `[L]`, and Desktop `Log Forensics (⌘9)`.
- **Unified Defense-Side Exposure & Attack-Graph Engine (`crates/vaegis-core/src/exposure_graph.rs`, `vaegis graph`, MCP tool, TUI `[G]`, Desktop `⌘2`):**
  - Unifies SAST, Deps/CISA KEV, IaC, MCP, Host/Fleet, and Log Forensics into a deterministic directed graph (`EntityNode`, `CausalEdge`, `AttackPath`, `ChokePoint`, `IncidentCase`) with cycle-safe shortest-path analysis (`max_depth = 6`) and greedy hitting-set **Top-K Choke-Point** ranking (`paths_broken`, `coverage_pct`, Read-Only HITL remediation).
  - Available via `vaegis graph` (`ascii|md|json|sarif|html`, `--fail-on` `0`/`1`/`2`), MCP tool `vaegis_exposure_graph`, TUI `[G]` modal (`0` extra characters on the 120-column top bar; footer `<= 120` cols), and Desktop `Scanner (⌘2)`.

## [1.1.3] - 2026-12-15

### Added

- **Streaming Large Log Forensics Engine (`crates/vaegis-core/src/log_forensics/`):**
  - **Strictly `O(1)` Bounded-Memory Streaming (`>100 GB` Ready):** Streams plain files, multi-member rotated `.gz` archives (pure-Rust `flate2` + `miniz_oxide`, zero C dependencies, zero temp disk extraction), multi-file sets, `stdin` (`-`), and read-only remote SSH logs (`--ssh`, with `--remote-max-bytes 0` for full remote file streaming and local decompression) using 64-bit byte/line counters, `64 KiB/line` bounded lossy UTF-8 line reading (`memchr`), HashDoS-safe Space-Saving Top-K heavy hitters (`4,096` cap), Drain-lite template clustering (`1,024` cap), and auto-coarsening time-series spike detection (`240` buckets). Verified on Apple Silicon M4 at **`22.4 MiB` Peak RSS** (`12.3 MiB` peak footprint) across a `1.00 GiB` (`9.18M`-line) mixed log (`+0.1 MiB` vs `100 MiB`).
  - **Auto-Detect Parsers & Deterministic Tier-1 Security Detectors:** Automatically identifies and parses Nginx/Apache Combined & Common, Syslog/Auth (RFC3164/RFC5424), JSONL/NDJSON (Suricata `eve.json`, Wazuh `alerts.json`, AWS CloudTrail, generic JSON), and mixed-format / plain-text logs with stack-trace folding; detects SSH brute-force, password spray, suspected compromise (`Critical`), privilege escalation, web attacks (SQLi, Path Traversal/LFI, XSS, SSRF, CmdI/Log4Shell, scanner floods), 5xx/error spikes, secret leaks, Stage-1 EN/VI log poisoning, and streaming Welford online DNS DGA + beaconing.
  - **Adversarial Input Defense:** Early zip-bomb ratio tripwire (`>500x` after `64 MiB` decompressed), `8 KiB` binary header rejection, symlink/directory/FIFO/device rejection with Unix `(dev, ino)` TOCTOU validation, bounded `--filter` regex compilation (`2 MiB` NFA / `4 MiB` DFA), and `O(1)` exact-line evidence slicing (`slice_log_window`).
  - **Tier-2 `ForensicBrief` & Opt-In `VAegis-4B-Looped` Triage:** Compresses GB-scale logs into a redacted, CPU-ONNX-screened, XML-delimiter-safe `<untrusted_artifact>` Markdown brief (`<= 12 KiB` on `Balanced`/`MaxSpeed` 16K context; `<= 3.8 KiB` on `LowRam` 4K context) with exact `[L<line> @<byte_offset>]` anchors.
- **CLI (`vaegis log analyze` & `vaegis log slice`), TUI (`[L]` Modal), and Desktop (`VAegis.app` `⌘9`):**
  - **CLI:** Added `vaegis log analyze` (`--format table|json|jsonl|sarif|md`, `--since`, `--until`, `--filter`, `--top`, `--ssh`, `--remote-max-bytes`, `--triage`, `--ask`, `--auto-llm`, `--strict-guard`, `--fail-on` with consistent `0`/`1`/`2` exit codes, `-o` export), `vaegis log slice`, and `vaegis tui --log-forensics <PATH> [--log-ssh <TARGET>]`.
  - **TUI (`[L]` Log Forensics Modal Workbench):** Non-blocking threaded streaming workbench with `0` extra characters on the 120-column top header, local + remote SSH launcher, `[b]` background scan, `Esc`/`Ctrl+C` cancel, 4-tab Inspector (`Alerts`, `Templates`, `IPs & Paths`, `Spikes & Summary` sparkline), `[e]` `±25L` exact slice overlay, and `[A]` 1-key handoff into `3:CHAT`.
  - **Desktop (`VAegis.app` Tab 9 `Log Forensics ⌘9`):** Dedicated 9th sidebar tab (`LogForensicsView.tsx`, strictly `0` inline styles, zero new Tauri plugins, zero raw log bytes in WebView JS) with native multi-file picker (`pick_log_files`), remote SSH mode (`512 MiB` / `2 GiB` / `Full >100 GB`), live `"vaegis://log-progress"` progress + cancel, clickable CSP-safe spike histogram, `±25L` Evidence Drawer, `MD`/`JSON`/`SARIF`/`HTML` exports, and 1-click **"Ask in 4B Chat"** handoff.

### Security & Fixed

- **Hardened `vaegis guard --file` & Streaming Guard (`crates/vaegis-lite/src/main.rs`):** Enforced a `2 MiB` cap and symlink/non-regular file rejection on single-shot `--file` / `--stdin`, enabled `vaegis guard --file <PATH> --stream` (with `.gz` auto-decoding), and switched `evaluate_guard_stream` from unbounded `reader.lines()` to bounded `64 KiB/line` lossy UTF-8 reading.
- **Prompt-Isolation Tag Breakout Fix (`crates/vaegis-core/src/local_chat.rs`):** Added `sanitize_untrusted_delimiters` neutralizing attacker-planted `</untrusted_artifact>`, `<quarantined_payload>`, `<|im_start|>`, ANSI escape codes, and Unicode Bidi controls before wrapping untrusted content, and expanded `AttachedSecurityContext` snippet budget dynamically (`3.8 KiB` for `LowRam`, `12 KiB` for 16K `Balanced`/`MaxSpeed`).
- **Hardened Local Harness Tail Reader (`crates/vaegis-core/src/network_harness.rs`):** Retrofitted `read_local_file_tail_lines` with symlink/regular-file checks and lossy UTF-8 reading.

## [1.1.2] - 2026-12-14

### Added

- **Air-Gapped Ephemeral Security Chat (`crates/vaegis-core/src/local_chat.rs`, CLI, TUI & Desktop):**
  - **Strictly Ephemeral RAM-Only Sessions:** Conversation history stays exclusively in process RAM and is zeroized on `clear()` and `Drop` (zero chat history files written to disk; audit trail records metadata hashes only).
  - **Domain-Locked Defensive System Prompt:** Anchored at message index `0` for `llama-server` KV prefix caching (`--cache-reuse 256`), constraining `VAegis-4B-Looped` to VAegis usage, AppSec, SOC/Host/Network triage, and Vietnam 2026 compliance (Laws 116/2025, 91/2025, 71/2025, 134/2025/QH15 & NHNN Circulars 09/50) while politely declining off-topic prompts.
  - **5-Layer Guarded Chat Pipeline:** Input/output deterministic `SecretRedactor` → CPU ONNX Prompt Guard (`0 GB VRAM`; defaults to clear warning + `<untrusted_artifact>` isolation wrapper for safe SOC payload inspection, with optional `--strict-guard` / UI toggle to hard-block) → Offline Tantivy BM25 RAG citations → strict loopback (`127.0.0.1`) SSE streaming with `<250 ms` `AtomicBool` cancellation.
  - **CLI (`vaegis chat`):** Interactive streaming REPL (`/file`, `/rag`, `/redact`, `/strict`, `/status`, `/clear`, `/exit`, `Ctrl+C` stop), 1-shot & piped `stdin` review (`git diff | vaegis chat "..."`), opt-in `--auto-llm` cleanup guard, and `--json` output.
  - **TUI (`3:CHAT` & `A` Ask 4B):** Dedicated `3:CHAT` workbench mode with non-blocking threaded streaming, `A` shortcut from `1:LIVE` / `2:STATIC` to attach any finding/alert as redacted context, `Ctrl+L` RAM wipe, and instant `q` quit.
  - **Desktop (`VAegis.app` `Chat ⌘8`):** Full streaming `ChatView` (0 inline styles, strict CSP), integrated opt-in **Start 4B Engine** button, **Stop**, `% Context` meter, RAG / Auto-Redact / Strict Guard toggles, collapsible RAG citations, and 1-click **"Ask in 4B Chat"** buttons in Scanner and Harness.
- **Official Model Provenance & Responsible Defensive Use (`runtime.rs`, `config.rs`, `SECURITY.md`, `NOTICE`):**
  - **Cryptographic GGUF Verification (`OFFICIAL VAEGIS-4B ✓` vs `CUSTOM / UNVERIFIED MODEL`):** Pinned SHA-256 verification for official `vantbhp/VAegis-4B-Looped` GGUF artifacts (`Q4_K_M` & `Q8_0`) with RAM-cached `(path, size, mtime)` lookup and prominent provenance badges across CLI, TUI, and Desktop.
  - **Enterprise Verified-Only Policy (`require_verified_models`):** New `config.toml` / `VAEGIS_REQUIRE_VERIFIED_MODELS` gate that hard-blocks launching unverified third-party or modified GGUF models when enabled.
  - **Non-Agentic Boundary & Trademark Notice:** Documented the strictly Read-Only / non-agentic Community boundary and Apache-2.0 §6 Trademark notice in `SECURITY.md` and `NOTICE`.

### Fixed

- **Multi-Turn Context & Truncation Fix (`runtime.rs`, `local_chat.rs`, `commands.rs`):** Switched local `llama-server` launcher from `--parallel 2` (which split context per slot) to single-slot `--parallel 1` with full `16,384`-token `n_ctx_slot` under `Balanced` / `Max Speed` (`4096` full slot under `Low RAM`), upgraded `DEFAULT_CHAT_MAX_TOKENS` to `2048` with UTF-8/Vietnamese-aware token estimation and server `timings` synchronization, and added `"chat_template_kwargs": { "enable_thinking": false }` so thinking-capable templates stream directly to `delta.content` without mid-sentence truncation.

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
