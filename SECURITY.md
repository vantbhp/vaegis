# Security Policy

## Supported Versions

| Version | Supported | Security Updates |
| :--- | :---: | :--- |
| `1.0.x` | Yes | Active security fixes, advisory triage, and signed patch releases |
| `< 1.0.0` | No | Upgrade to `1.0.x` |

## Reporting a Vulnerability (Coordinated Vulnerability Disclosure)

Please **do not** disclose security vulnerabilities in public GitHub issues, pull requests, or discussions.

Report vulnerabilities privately using one of the following channels:

1. **GitHub Security Advisories (Preferred):** Use the **Report a vulnerability** button under the **Security** tab of `vantbhp/vaegis`.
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

Every official `vantbhp/vaegis` release publishes signed checksum manifests (`SHA256SUMS` for CLI; `SHA256SUMS-desktop` for Community Desktop) and SLSA build provenance attestations.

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

```bash
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/vantbhp/vaegis/\.github/workflows/release-cli\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS
```

For Desktop releases, verify `SHA256SUMS-desktop` with `--bundle SHA256SUMS-desktop.sigstore.json` and workflow identity `release-desktop-community.yml`.

### 4. Verify GitHub SLSA Build Provenance Attestation

```bash
gh attestation verify vaegis-v1.0.0-aarch64-apple-darwin.tar.gz --repo vantbhp/vaegis
gh attestation verify VAegis-v1.0.0-aarch64-apple-darwin.dmg --repo vantbhp/vaegis
```

## Security Invariants

VAegis Community enforces the following architectural invariants across CLI, TUI, MCP server, and Desktop builds:

- **Air-Gapped by Default (`NET TX: 0 B`):** Zero telemetry, zero background phone-home, and strict loopback binding (`127.0.0.1`) for local proxy and services. Outbound transport activates only when explicitly requested by the user (for example `--ssh`, `--webhook-url` over HTTPS/loopback, or explicit model `pull`).
- **Model Weight Supply-Chain Safety (`CVE-2026-15976`):** Only SHA-256-verified `.safetensors`, `.gguf`, and `.onnx` model artifacts are permitted. Pickle and legacy checkpoint extensions (`.bin`, `.pt`, `.pth`, `.ckpt`, `.pkl`, `.pickle`) are unconditionally rejected.
- **Read-Only Inspection Harness:** Local and Zero-Agent SSH host/network inspections execute read-only allowlisted probes only; VAegis never mutates target repositories or runs remediation commands automatically (`bash -c` / `sh -c` execution is forbidden).
- **Tamper-Evident Audit Logging:** Scan, guard, and inspect operations can emit chained audit records verifiable offline via `vaegis audit verify`.
