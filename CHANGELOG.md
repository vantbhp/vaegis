# Changelog

All notable changes to **VAegis Community** (`vantbhp/vaegis`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
