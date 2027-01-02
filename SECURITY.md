# Security Policy

## Supported Versions

| Version | Supported | Security Updates |
| :--- | :---: | :--- |
| `1.1.x` | Yes | Active security fixes, advisory triage, and signed patch releases |
| `< 1.1.0` | No | Upgrade to `1.1.x` |

## Reporting a Vulnerability (Coordinated Vulnerability Disclosure)

Please **do not** disclose security vulnerabilities in public GitHub issues, pull requests, or discussions.

Report vulnerabilities privately using one of the following channels:

1. **GitHub Security Advisories (Preferred):** Use the **Report a vulnerability** button under the **Security** tab of `vantbhp/vaegis-sec`.
2. **Email:** Send an encrypted or plain-text report to **`security@v-aegis.com`** with:
   - Affected component (`vaegis-core`, `vaegis-lite`, `vaegis-desktop`, release artifact, or workflow).
   - Affected version or commit SHA.
   - Minimal reproduction steps or proof-of-concept.
   - Potential security impact and any suggested remediation.

### Response SLAs

| Milestone | Target SLA |
| :--- | :--- |
| Initial acknowledgement | Within **48 hours** |
| Triage & severity confirmation (CVSS / CWE) | Within **7 days** |
| Critical vulnerability patch & advisory publication | Within **30 days** |

We follow Coordinated Vulnerability Disclosure (CVD) and credit reporters in advisories unless anonymity is requested.

## EU Cyber Resilience Act (CRA) Art. 13 / 14 Readiness

VAegis Community aligns its release and disclosure processes with EU CRA vulnerability-handling expectations:

- **Deterministic SBOMs:** Every CLI and Desktop release publishes a CycloneDX 1.6 JSON SBOM alongside signed checksums.
- **Supply-Chain Gates:** `cargo-deny` (RustSec advisories, license compliance, banned crates, crates.io-only sources) and `pnpm audit --prod` run in CI and release workflows.
- **Actively Exploited Vulnerability Handling:** Confirmed actively exploited vulnerabilities receive priority triage and coordinated notification in line with EU CRA Art. 14 reporting timelines.

## Verifying Release Artifacts (Ed25519 + Sigstore Cosign + SLSA Provenance)

Every official `vantbhp/vaegis-sec` release publishes signed checksum manifests (`SHA256SUMS` for CLI; `SHA256SUMS-desktop` for Community Desktop) and SLSA build provenance attestations.

### 1. Verify SHA-256 Digest

```bash
# CLI release archives & SBOM
shasum -a 256 -c SHA256SUMS --ignore-missing

# Community Desktop bundles & SBOM
shasum -a 256 -c SHA256SUMS-desktop --ignore-missing
```

### 2. Verify Detached Ed25519 Signature (`SHA256SUMS.sig` / `SHA256SUMS-desktop.sig`)

Official GA Release Signing Public Key (SPKI PEM, SHA-256 `80e4b44376b05db77d3c5235a4a3fa496fdaf45bf4f405ca01445f3b97daa5b9`):

```pem
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAQqweXXN0KAA9QCT9uf8HnCM5t8UY9ccySdzDTTwT8Sg=
-----END PUBLIC KEY-----
```

```bash
openssl pkeyutl -verify -rawin -pubin \
  -inkey vaegis-release-pub.pem \
  -in SHA256SUMS \
  -sigfile SHA256SUMS.sig
```

### 3. Verify Sigstore Cosign Keyless Bundle (`*.sigstore.json`)

For releases **`>= v1.1.8`** (published after the repository rename to `vantbhp/vaegis-sec`):

```bash
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/vantbhp/vaegis-sec/\.github/workflows/release-cli\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS
```

For historical releases **`<= v1.1.7`** (signed under the original `vantbhp/vaegis` OIDC identity before the rename):

```bash
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/vantbhp/vaegis/\.github/workflows/release-cli\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS
```

For Desktop releases, verify `SHA256SUMS-desktop` with `--bundle SHA256SUMS-desktop.sigstore.json` and workflow identity `release-desktop-community.yml` (matching `vantbhp/vaegis` for `<= v1.1.7` and `vantbhp/vaegis-sec` for `>= v1.1.8`).

### 4. Verify GitHub SLSA Build Provenance Attestation

```bash
gh attestation verify vaegis-v1.1.7-aarch64-apple-darwin.tar.gz --repo vantbhp/vaegis-sec
gh attestation verify VAegis-v1.1.7-aarch64-apple-darwin.dmg --repo vantbhp/vaegis-sec
```

## Security Invariants

VAegis Community enforces the following architectural invariants across CLI, TUI, MCP server, and Desktop builds:

- **Air-Gapped by Default (`NET TX: 0 B`):** Zero telemetry, zero background phone-home, and strict loopback binding (`127.0.0.1`) for local proxy and services. Outbound transport activates only when explicitly requested by the user (for example `--ssh`, `--webhook-url` over HTTPS/loopback, or explicit model `pull`).
- **Model Weight Supply-Chain Safety (`CVE-2026-15976`):** Only SHA-256-verified `.safetensors`, `.gguf`, and `.onnx` model artifacts are permitted. Pickle and legacy checkpoint extensions (`.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`, `.pickle`) are unconditionally rejected.
- **Read-Only Inspection Harness & Inline L7 AI-Client Guard Boundary:** Local and Zero-Agent SSH host/network inspections execute read-only allowlisted probes only; VAegis Community never exposes autonomous shell execution, offensive network probing, or LLM function-calling write tools (`bash -c` / `sh -c` execution is forbidden). Local 4B Security Chat operates strictly in ephemeral RAM-only HITL mode (zero chat history written to disk). The opt-in `vaegis mcp-proxy` firewall acts strictly as an **Inline L7 AI-Client Guard** on stdio JSON-RPC (`NET TX: 0 B`, zero host OS or firewall mutation), and `vaegis canary` emits strictly internal passive deception artifacts only (zero outbound counter-attacks or hacking-back).
- **Official Model Provenance (`OFFICIAL VAEGIS-4B ✓` vs `CUSTOM / UNVERIFIED MODEL`):** VAegis verifies local `.gguf` files against the official `vantbhp/VAegis-4B-Looped` SHA-256 digests (`Q4_K_M`: `ef05eb4710c77b33383276e2257e31080af49acb64b3d007e313526668c39bb2`; `Q8_0`: `bdf15a14dd96c18b162e3d96e0bfd2e94a961bf0bf150bd986093891767c89a5`). Third-party or modified GGUF artifacts are explicitly labeled `CUSTOM / UNVERIFIED MODEL` across CLI, TUI, and Desktop. Organizations can enforce official-only weights by setting `require_verified_models = true` in `config.toml` (or `VAEGIS_REQUIRE_VERIFIED_MODELS=true`).
- **Tamper-Evident Audit Logging:** Scan, guard, and inspect operations can emit chained audit records verifiable offline via `vaegis audit verify`.

## Trademark & Responsible Defensive Use

VAegis Community code and the open-weight `VAegis-4B-Looped` model are licensed under Apache-2.0. Pursuant to Apache-2.0 Section 6, this license **does not grant permission to use the trade names, trademarks, service marks, or logos of "VAegis" or "v-aegis.com"** on modified, uncensored/abliterated, or third-party forks, nor to imply endorsement of offensive or unauthorized security tooling. Official VAegis-Sec binaries are verifiable exclusively via the Ed25519 key, Sigstore Cosign OIDC identity (`github.com/vantbhp/vaegis-sec`, or `github.com/vantbhp/vaegis` for historical tags `<= v1.1.7`), and SLSA attestations documented above.
