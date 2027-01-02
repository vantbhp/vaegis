# Contributing to VAegis-Sec Community (`vantbhp/vaegis-sec`)

Thank you for contributing to **VAegis-Sec Community** (Apache License 2.0). This repository is maintained with strict supply-chain, offline-first, and read-only security invariants.

## Developer Certificate of Origin (DCO)

Every commit **must** include a `Signed-off-by` trailer certifying that you have the right to submit the contribution under the Apache-2.0 license:

```bash
git commit -s -m "feat(core): add deterministic rule check"
```

## Local Reproducible Build & Verification Checklist

Before opening a pull request, run the full local verification suite:

### 1. Rust Workspace (`crates/vaegis-core`, `crates/vaegis-lite`)

```bash
# Run unit & integration tests with native CPU ONNX runtime enabled
cargo test --workspace --locked --features onnx-runtime

# Zero-warning Clippy lint across all targets
cargo clippy --workspace --all-targets -- -D warnings

# Supply-chain advisory, license, ban, and registry source check
cargo-deny check advisories
cargo-deny check licenses bans sources
```

### 2. Community Desktop (`apps/vaegis-desktop`)

```bash
cd apps/vaegis-desktop

# Locked frontend install, production vulnerability audit, typecheck & build
pnpm install --frozen-lockfile
pnpm audit --prod
pnpm run typecheck
pnpm run build

# Tauri Rust backend tests & cargo-deny checks
cargo test --manifest-path src-tauri/Cargo.toml --locked
cargo-deny check --manifest-path src-tauri/Cargo.toml advisories
cargo-deny check --manifest-path src-tauri/Cargo.toml licenses bans sources
```

## Mandatory Security & Architecture Rules

1. **Zero Inline Styles / Strict CSP (`apps/vaegis-desktop`):** Do not introduce inline `style={{ ... }}` attributes, `unsafe-inline`, `unsafe-eval`, or external CDN asset loads. All styling must live in CSS stylesheets compliant with the Tauri CSP in `src-tauri/tauri.conf.json`.
2. **Zero Secrets & Zero Machine-Local Paths:** Never commit API keys, tokens, private keys, certificates, or local workstation paths. Run `gitleaks detect --config .gitleaks.toml` before pushing.
3. **Read-Only & Air-Gapped Invariants:** Never add telemetry, background network calls, or mutating remediation hooks. All host/SSH inspection commands must remain strictly read-only.
4. **SHA-Pinned GitHub Actions:** Every external `uses:` reference in `.github/workflows/*.yml` and `action.yml` must be pinned to a full 40-character commit SHA.
5. **Apache-2.0 & License Hygiene:** New Rust or JS dependencies must comply with `deny.toml` (no GPL/AGPL/SSPL dependencies) and be reflected in `THIRD_PARTY_LICENSES.md` when dependencies change.

## Pull Request Process

1. Keep pull requests focused and accompanied by unit or regression tests.
2. Confirm all checks above pass locally without bypassing `--locked` or `--frozen-lockfile`.
3. Changes touching `.github/`, `deny.toml`, `scripts/`, `SECURITY.md`, core security modules, or Tauri capabilities require maintainer review per `.github/CODEOWNERS`.
