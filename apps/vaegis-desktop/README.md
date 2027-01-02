# VAegis Desktop — Community Edition (Apache-2.0)

Air-gapped, read-only local security appliance built with **Tauri v2**, **Rust (`vaegis-core`)**, **CPU ONNX Runtime (`ort`, 0 GB VRAM)**, and **React 19 + Vite 8**.

- **Zero runtime egress:** `NET TX: 0 B` — no telemetry, no remote API calls, no auto-updaters.
- **Read-only local scanning:** deterministic SAST with verified code evidence, SARIF 2.1.0 & HTML export.
- **CPU Prompt Guard + Secret Redactor:** SHA-256-verified INT8 ONNX model (`VAegis-Guard-Enterprise-NonCN-ONNX`) on CPU with automatic deterministic regex fallback.
- **Offline Compliance Knowledge:** Tantivy BM25 retrieval covering 2026 Vietnam security laws (`116/2025/QH15`, `91/2025/QH15`, `71/2025/QH15`, `134/2025/QH15`, `09/2020/TT-NHNN`, `50/2024/TT-NHNN`), CWE, and MITRE ATT&CK.
- **Bring your own model folder:** point VAegis directly at existing local `.gguf`, `.onnx`, or `.safetensors` weights (CVE-2026-15976 pickle ban enforced).

---

## Build from Git (Standalone)

### Prerequisites

- **Rust** (stable, 1.85+)
- **Node.js** 22+ and **pnpm** 10+
- **Linux only:** `libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libssl-dev`

### Clone & Build

```bash
git clone https://github.com/vantbhp/vaegis-sec
cd vaegis-sec/apps/vaegis-desktop

pnpm install
pnpm typecheck
pnpm build

# Run Rust unit tests
(cd src-tauri && cargo test)

# Build native desktop bundle (.app / .dmg / .deb / .AppImage / .exe)
pnpm tauri build
# Or via pinned Tauri CLI:
npx --yes @tauri-apps/cli@2.13.0 build --bundles app
```

### Local Development

```bash
npx --yes @tauri-apps/cli@2.13.0 dev
```

---

## macOS Unsigned Build Note

Community builds compiled locally or downloaded unsigned from GitHub Releases are not notarized by Apple. If macOS Gatekeeper warns that `VAegis.app` is from an unidentified developer or damaged, clear the quarantine attribute after moving `VAegis.app` to `/Applications`:

```bash
xattr -dr com.apple.quarantine /Applications/VAegis.app
```

---

## Supply-Chain & Zero-Leak Verification

```bash
# 1. Verify zero production npm CVEs
pnpm audit --prod

# 2. Verify zero Rust security advisories & banned crates
(cd src-tauri && cargo-deny check advisories)

# 3. Verify clean Community dependency graph
(cd src-tauri && cargo tree -e no-dev)
```

---

## Official Pinned Community Weights

| Artifact | HuggingFace Repository | License |
| --- | --- | --- |
| `VAegis-4B-Looped` (Q4_K_M / Q8_0 GGUF) | `vantbhp/VAegis-4B-Looped` | Apache-2.0 |
| `VAegis-Guard-Enterprise-NonCN` (INT8 ONNX) | `vantbhp/VAegis-Guard-Enterprise-NonCN-ONNX` | MIT |

All Community weights are verified with **0 Meta Llama / Primus teacher rows**, and the CPU Prompt Guard is trained with **100% Non-CN data** (0 Qwen / 0 Primus rows).
