<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/v-aegis-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/v-aegis-light.webp" />
    <img alt="V-Aegis AI Security" src="assets/brand/v-aegis-transparent.webp" width="220" />
  </picture>
</p>

# VAegis-Sec Community (`vantbhp/vaegis-sec`)

**One air-gapped, counter-agentic security appliance in Rust: replacing a fragile 4-5 container DIY stack.**

Licensed under **Apache-2.0**. Built for zero-egress operation (`NET TX: 0 B`), native CPU ONNX Prompt Injection defense (`0 GB VRAM`), Inline L7 MCP Runtime Firewall (`vaegis mcp-proxy`), Counter-AOF behavioral log & cross-host fleet correlation, Unified Exposure & Choke-Point Attack Graph, passive deception canaries, deterministic evidence verification (`[✓ VER]` / `[? UNV]`), strict supply-chain safety (`CVE-2026-15976` pickle ban), tamper-evident audit logging, and read-only local + Zero-Agent SSH host/network inspection.

## Components

| Component | Path | Role |
| :--- | :--- | :--- |
| **Core Engine** | `crates/vaegis-core` | Hardware profiler, SAST & Shannon-entropy secret redactor, 6-lockfile Deps/SBOM + CISA KEV + MITRE ATT&CK scanner, 32-rule IaC auditor, 6-IDE MCP Shield + Inline L7 MCP Runtime Firewall (`mcp_proxy` with SHA-256 schema pinning), `O(1)`-RAM Streaming Large Log Forensics (`>100 GB` local/`.gz`/SSH) with Counter-AOF cadence/mutation/kill-chain/canary detectors, Passive Canary & Tarpit emitter, Unified Exposure & Choke-Point Attack Graph, native `ort` CPU ONNX Prompt Guard (`0 GB VRAM`), deterministic Evidence Verifier, tamper-evident hash-chained Audit Log, offline Tantivy BM25 + RRF RAG, 1-shot Host/SSH Telemetry + Flows + Multi-Host Fleet Correlation Harness, localhost Axum proxy, SARIF 2.1.0/CycloneDX 1.6/HTML exporters, 3-pane Ratatui TUI. |
| **CLI, MCP & TUI (`vaegis`)** | `crates/vaegis-lite` | `demo`, `setup`, `config`, `doctor --plan`, `pull`, `scan` (`--deps`, `--iac`, `--mcp`), `graph`, `sbom`, `guard`, `log` (`analyze`, `slice`), `canary` (`emit`, `list`, `remove`), `chat`, `llm`, `bench`, `mcp` (`audit`/`install`/5 read-only tools), `mcp-proxy`, `audit`, `inspect` (local, `--ssh`, `--fleet`), `fleet`, `watch` (`--emit-systemd`), `tui`, `up`, `version`, `completions`. |
| **Desktop App (`VAegis.app`)** | `apps/vaegis-desktop` | Standalone Tauri v2 + React Community Desktop app with System Tray Watch (`Appliance`, `Scanner + Exposure Graph`, `Guard`, `MCP Shield + Runtime Firewall`, `Harness & Fleet Correlation`, `Knowledge`, `Models & Vault`, `Security Chat ⌘8`, `Log Forensics + Canaries ⌘9`). |

## Install

### Homebrew (macOS)

```bash
brew tap vantbhp/vaegis-sec
brew install vaegis-sec
brew install --cask vaegis-sec-app

# Unsigned Community Preview: verify SHA256SUMS-desktop first, then clear quarantine:
shasum -a 256 -c SHA256SUMS-desktop --ignore-missing
xattr -dr com.apple.quarantine /Applications/VAegis.app
```

### Linux & macOS Installer (`scripts/install.sh`)

```bash
# Verified online install (Ed25519 SHA256SUMS.sig + SHA-256 check)
./scripts/install.sh --version 1.1.7 --pubkey-pem ./vaegis-release-pub.pem

# Fully air-gapped offline install (0 bytes network traffic)
./scripts/install.sh --from-file ./vaegis-v1.1.7-x86_64-unknown-linux-gnu.tar.gz --sha256 <64-char-hex>
```

### Windows Installer (`scripts/install.ps1`, x64)

```powershell
# Verified online install (TLS 1.3/1.2 + Ed25519 SHA256SUMS.sig + Get-FileHash SHA-256)
.\scripts\install.ps1 -Version 1.1.7 -PubKeyPem .\vaegis-release-pub.pem

# Fully air-gapped offline install
.\scripts\install.ps1 -FromFile .\vaegis-v1.1.7-x86_64-pc-windows-msvc.zip -Sha256 <64-char-hex>
```

> Windows ARM64 prebuilt binaries are not yet published; build from source using `cargo install --locked --features onnx-runtime --path crates/vaegis-lite`.

### Build from Source (Strata-Style, Zero Prebuilt Binaries)

```bash
git clone https://github.com/vantbhp/vaegis-sec.git
cd vaegis-sec

# CLI & TUI (with native CPU ONNX Guard)
cargo test --workspace --locked --features onnx-runtime
cargo install --locked --features onnx-runtime --path crates/vaegis-lite

# Desktop App (requires Rust + Node 22 + pnpm 10)
cd apps/vaegis-desktop
pnpm install --frozen-lockfile
pnpm exec tauri build --bundles dmg
```

## 10-Second Demo (`vaegis demo`)

Experience VAegis offline in seconds without downloading any model weights or touching external networks:

```bash
vaegis demo
```

`vaegis demo` executes a self-contained, read-only walkthrough of secret detection, SAST findings, prompt-guard screening, and evidence verification directly in your terminal.

## Quick Start

```bash
# Hardware fit & static memory plan
vaegis doctor --plan

# Interactive first-run setup wizard (config.toml, 0o600) or offline model pull
vaegis setup
vaegis config show
vaegis config set guard_threshold 0.85
vaegis pull all --offline-dir /path/to/local/models

# Read-only SAST + Deps/CVE + IaC + MCP Shield + SARIF 2.1.0 + HTML report
vaegis scan ./path/to/repo --deps --iac --mcp --sarif report.sarif.json --html report.html

# Unified Exposure & Attack-Graph Engine + Top-K Choke-Point pruning (0 bytes egress)
vaegis graph ./path/to/repo --top-chokes 5 --format ascii

# Inline L7 AI-Client Guard — Air-Gapped MCP Runtime Firewall (SHA-256 schema pinning + 2-way guard)
vaegis mcp-proxy --server-id fs --snippet -- npx -y @modelcontextprotocol/server-filesystem /tmp

# Passive Internal Deception — Canaries, Unicode Zero-Width watermarks & Nginx/Caddy Tarpit configs
vaegis canary emit --kind all --label prod-decoy --register
vaegis canary emit --kind tarpit-nginx --max-conns 8

# CPU ONNX Prompt Injection & Shannon-entropy secret guard (0 GB VRAM, single-shot or --stream)
vaegis guard --file ./untrusted_alert.log --stream --format jsonl

# Streaming Large Log Forensics (>100 GB local, .gz, stdin, or read-only SSH in O(1) RAM)
vaegis log analyze /var/log/nginx/access.log.1.gz --triage --auto-llm
vaegis log analyze /var/log/auth.log --ssh vaegis-ro@your-vps --remote-max-bytes 512M
vaegis log slice /var/log/nginx/access.log --line 918076 --radius 25

# Read-only Host & Network Harness (Local + 1-Shot Zero-Agent SSH Pull + Multi-Host Fleet)
vaegis inspect --json
vaegis inspect --emit-ro-setup > setup_vaegis_ro.sh
vaegis inspect --ssh vaegis-ro@your-vps --json
vaegis fleet import-ssh && vaegis fleet inspect --group prod

# Dedicated 24/7 Headless Watch Server (CPU-only, hardened systemd unit)
vaegis watch --ssh vaegis-ro@your-vps --emit-systemd > vaegis-watch.service

# Interactive 3-Pane TUI ([3] Chat, [A] Ask 4B, [G] Exposure Graph, [L] Log Forensics, [F] Fleet, [v] Flows/Telemetry, [h] Host/SSH, [g] Quarantine, [s] Settings) & Air-Gapped Security Chat
vaegis tui --watch --ssh vaegis-ro@your-vps
vaegis tui --log-forensics /var/log/nginx/access.log.1.gz
vaegis chat --auto-llm
vaegis llm start && vaegis bench --guard --llm
vaegis up --bind 127.0.0.1:8787 --auto-llm
```

## Air-Gapped MCP Server (`vaegis mcp`)

Expose VAegis read-only scanning, prompt guarding, and offline knowledge retrieval over stdio to **Claude Code**, **Cursor**, or **Antigravity** with zero outbound network access (`NET TX: 0 B`):

```json
{
  "mcpServers": {
    "vaegis": { "command": "vaegis", "args": ["mcp"] }
  }
}
```

## CI Gating (`vaegis scan . --fail-on high`)

Fail pull requests deterministically when findings reach a severity threshold (`critical`, `high`, `medium`, `low`):

```bash
vaegis scan . --fail-on high --sarif vaegis-results.sarif
```

## GitHub Action (`uses: vantbhp/vaegis-sec@v1`) & Pre-Commit Hook

### GitHub Actions

```yaml
- name: Run VAegis-Sec Security Scan
  uses: vantbhp/vaegis-sec@v1 # pin to a 40-char commit SHA in production workflows
  with:
    path: "."
    fail-on: "high"
    sarif-file: "vaegis-results.sarif"
```

### Pre-Commit (`.pre-commit-config.yaml`)

```yaml
repos:
  - repo: https://github.com/vantbhp/vaegis-sec
    rev: v1.1.7
    hooks:
      - id: vaegis-scan
      - id: vaegis-guard-prompts
```

## Tamper-Evident Audit Trail (`vaegis audit verify`)

Verify the cryptographic hash chain of locally recorded VAegis scan, guard, and inspect audit logs offline:

```bash
vaegis audit verify
```

## Open-Weight Community Models (Models Only — Zero Datasets)

- **VAegis-4B-Looped (`Apache-2.0`)**: [huggingface.co/vantbhp/VAegis-4B-Looped](https://huggingface.co/vantbhp/VAegis-4B-Looped)
- **VAegis-Guard-Enterprise-NonCN-ONNX (`MIT`, `0 GB VRAM`)**: [huggingface.co/vantbhp/VAegis-Guard-Enterprise-NonCN-ONNX](https://huggingface.co/vantbhp/VAegis-Guard-Enterprise-NonCN-ONNX)

## Security Guarantees & Governance

- **Air-Gapped by Default (`NET TX: 0 B`):** Strictly loopback proxy (`127.0.0.1`), zero telemetry; remote SSH (`--ssh`) and webhook (`--webhook-url`, HTTPS/loopback only) activate only when explicitly passed.
- **Read-Only Always:** Never modifies target repos or executes write/remediation commands on local or remote hosts (zero `bash -c` / `sh -c`; copyable Human-in-the-Loop commands only).
- **Quarantined Untrusted Logs:** Remote and local logs pass through secret redaction and Prompt Injection quarantine (`<quarantined_payload>`) before triage.
- **Supply-Chain Weight Integrity (`CVE-2026-15976`):** Accepts only SHA-256-verified `.safetensors`, `.gguf`, and `.onnx` files; unconditionally rejects `.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`.
- **Governance & Attributions:** See [SECURITY.md](./SECURITY.md), [CONTRIBUTING.md](./CONTRIBUTING.md), [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md), [CHANGELOG.md](./CHANGELOG.md), [NOTICE](./NOTICE), and [THIRD_PARTY_LICENSES.md](./THIRD_PARTY_LICENSES.md).

## License

Apache License 2.0 — see [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
