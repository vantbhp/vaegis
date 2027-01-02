#!/usr/bin/env bash
set -euo pipefail

# VAegis Community CLI Installer (Linux x86_64/arm64 & macOS arm64/x86_64)
# Supports verified online installation (HTTPS + Ed25519 SHA256SUMS.sig + SHA-256)
# and air-gapped offline installation (--from-file --sha256).

DEFAULT_VERSION="${VAEGIS_VERSION:-1.0.0}"
DEFAULT_BASE_URL="${VAEGIS_RELEASE_BASE_URL:-https://github.com/vantbhp/vaegis-sec/releases/download}"
# Embedded GA release signing public key (SPKI PEM, SHA-256: 80e4b44376b05db77d3c5235a4a3fa496fdaf45bf4f405ca01445f3b97daa5b9).
# Can be overridden via --pubkey-pem / VAEGIS_RELEASE_PUBKEY_PEM.
DEFAULT_RELEASE_PUBKEY_PEM="${VAEGIS_RELEASE_PUBKEY_PEM:-$'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAQqweXXN0KAA9QCT9uf8HnCM5t8UY9ccySdzDTTwT8Sg=\n-----END PUBLIC KEY-----'}"

VERSION="$DEFAULT_VERSION"
BASE_URL="$DEFAULT_BASE_URL"
INSTALL_DIR=""
SYSTEM_INSTALL=0
FROM_FILE=""
EXPECTED_SHA256=""
PUBKEY_PEM_PATH=""
ALLOW_UNSIGNED_DEV=0
TMP_DIR=""

cleanup() {
  if [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
}

usage() {
  cat <<'EOF'
VAegis Community CLI Installer (Apache-2.0)

Usage:
  install.sh [OPTIONS]

Online mode (downloads release tarball + Ed25519 SHA256SUMS.sig + SHA-256 verification):
  install.sh [--version <semver>] [--pubkey-pem <file>] [--system | --install-dir <dir>] [--sha256 <hex>] [--base-url <https-url>]

Air-gapped offline mode (zero network access, mandatory SHA-256 verification):
  install.sh --from-file <tarball_or_binary> --sha256 <hex> [--system | --install-dir <dir>]

Options:
  --version <semver>       Release semver without leading 'v' (default: 1.0.0)
  --base-url <https-url>   Release mirror HTTPS base URL (default: https://github.com/vantbhp/vaegis-sec/releases/download)
  --pubkey-pem <path>      Ed25519 SPKI public key PEM to verify SHA256SUMS.sig (or set VAEGIS_RELEASE_PUBKEY_PEM)
  --allow-unsigned-dev     LOCAL DEV ONLY: allow skipping Ed25519 SHA256SUMS.sig verification (refused by default)
  --from-file <path>       Install from local .tar.gz archive or vaegis binary (air-gapped mode)
  --sha256 <hex>           Expected 64-char SHA-256 hex digest (mandatory with --from-file)
  --system                 Install to /usr/local/bin instead of ~/.local/bin
  --install-dir <dir>      Install to a custom directory
  -h, --help               Show this help message
EOF
}

log() {
  printf '[vaegis-install] %s\n' "$*"
}

warn() {
  printf '[vaegis-install][WARN] %s\n' "$*" >&2
}

die() {
  printf '[vaegis-install] ERROR: %s\n' "$*" >&2
  exit 1
}

assert_https_url() {
  local url="$1"
  case "$url" in
    https://*) ;;
    *) die "Refusing non-HTTPS download URL: '$url' (only https:// is permitted)" ;;
  esac
}

normalize_sha256() {
  local raw="$1"
  local normalized
  normalized="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  if [[ ! "$normalized" =~ ^[0-9a-f]{64}$ ]]; then
    die "Invalid SHA-256 digest format (expected 64 hex chars): '$raw'"
  fi
  printf '%s' "$normalized"
}

compute_sha256() {
  local file_path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file_path" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file_path" | awk '{print tolower($1)}'
  else
    die "Neither sha256sum nor shasum is installed; cannot verify SHA-256 integrity."
  fi
}

verify_sha256() {
  local file_path="$1"
  local expected_hex="$2"
  local expected actual
  expected="$(normalize_sha256 "$expected_hex")"
  actual="$(compute_sha256 "$file_path")"

  if [[ "$actual" != "$expected" ]]; then
    die "SHA-256 verification FAILED for '$file_path'! Expected: $expected | Actual: $actual"
  fi
  log "SHA-256 verified OK ($actual)"
}

resolve_pubkey_file() {
  local out_file="$1"
  if [[ -n "$PUBKEY_PEM_PATH" ]]; then
    [[ -f "$PUBKEY_PEM_PATH" ]] || die "Public key file not found: $PUBKEY_PEM_PATH"
    cp "$PUBKEY_PEM_PATH" "$out_file"
    return 0
  fi
  if [[ -n "$DEFAULT_RELEASE_PUBKEY_PEM" ]]; then
    if [[ "$DEFAULT_RELEASE_PUBKEY_PEM" == *"BEGIN PUBLIC KEY"* ]]; then
      printf '%s\n' "$DEFAULT_RELEASE_PUBKEY_PEM" > "$out_file"
      return 0
    elif [[ -f "$DEFAULT_RELEASE_PUBKEY_PEM" ]]; then
      cp "$DEFAULT_RELEASE_PUBKEY_PEM" "$out_file"
      return 0
    else
      die "VAEGIS_RELEASE_PUBKEY_PEM is neither a PEM public key nor an existing file path."
    fi
  fi
  return 1
}

verify_ed25519_sig() {
  local sums_file="$1"
  local sig_file="$2"
  local pubkey_file="$3"

  [[ -f "$sums_file" ]] || die "Missing SHA256SUMS file for signature verification."
  [[ -f "$sig_file" ]] || die "Missing detached Ed25519 signature file: $sig_file"
  [[ -f "$pubkey_file" ]] || die "Missing Ed25519 public key PEM for signature verification."

  local sig_size
  sig_size="$(wc -c < "$sig_file" | tr -d '[:space:]')"
  if [[ "$sig_size" -ne 64 ]]; then
    die "Invalid Ed25519 signature size for '$sig_file': expected 64 bytes, got ${sig_size}."
  fi

  if command -v openssl >/dev/null 2>&1; then
    if openssl pkeyutl -verify -rawin -pubin -inkey "$pubkey_file" -in "$sums_file" -sigfile "$sig_file" >/dev/null 2>&1; then
      log "Ed25519 signature verified OK (openssl pkeyutl -verify -rawin)"
      return 0
    fi
    # Check whether failure was a genuine bad signature vs legacy LibreSSL/OpenSSL lacking -rawin
    local err_out
    err_out="$(openssl pkeyutl -verify -rawin -pubin -inkey "$pubkey_file" -in "$sums_file" -sigfile "$sig_file" 2>&1 || true)"
    if printf '%s' "$err_out" | grep -qiE 'Signature Verification Failure'; then
      die "Ed25519 signature verification FAILED for SHA256SUMS! Refusing potentially tampered release."
    fi
  fi

  if command -v node >/dev/null 2>&1; then
    if node -e '
      const fs = require("node:fs");
      const crypto = require("node:crypto");
      const pub = crypto.createPublicKey(fs.readFileSync(process.argv[1], "utf8"));
      if (pub.asymmetricKeyType !== "ed25519") {
        console.error("Key is not Ed25519");
        process.exit(2);
      }
      const msg = fs.readFileSync(process.argv[2]);
      const sig = fs.readFileSync(process.argv[3]);
      if (!crypto.verify(null, msg, pub, sig)) {
        process.exit(1);
      }
    ' "$pubkey_file" "$sums_file" "$sig_file"; then
      log "Ed25519 signature verified OK (node:crypto)"
      return 0
    else
      die "Ed25519 signature verification FAILED for SHA256SUMS! Refusing potentially tampered release."
    fi
  fi

  die "Unable to verify Ed25519 SHA256SUMS.sig: install OpenSSL 3+ (with Ed25519 -rawin support) or Node.js 18+."
}

detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"

  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64)   printf 'x86_64-unknown-linux-gnu' ;;
        aarch64|arm64)  printf 'aarch64-unknown-linux-gnu' ;;
        *) die "Unsupported Linux architecture: $arch (supported: x86_64, arm64/aarch64)" ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        arm64|aarch64)  printf 'aarch64-apple-darwin' ;;
        x86_64|amd64)   printf 'x86_64-apple-darwin' ;;
        *) die "Unsupported macOS architecture: $arch (supported: arm64, x86_64)" ;;
      esac
      ;;
    *)
      die "Unsupported OS: $os (use scripts/install.ps1 on Windows)"
      ;;
  esac
}

download_file() {
  local url="$1"
  local dest="$2"
  assert_https_url "$url"
  if command -v curl >/dev/null 2>&1; then
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --https-only --secure-protocol=TLSv1_2 -O "$dest" "$url"
  else
    die "Neither curl nor wget is available. For air-gapped systems, use --from-file <tarball> --sha256 <hash>."
  fi
}

extract_expected_sha_from_sums() {
  local sums_file="$1"
  local filename="$2"
  local match
  match="$(awk -v target="$filename" '
    {
      f = $2
      sub(/^\*/, "", f)
      sub(/^.*\//, "", f)
      if (f == target) {
        print tolower($1)
        exit 0
      }
    }
  ' "$sums_file")"

  if [[ -z "$match" ]]; then
    die "Checksum entry for '$filename' not found in SHA256SUMS"
  fi
  printf '%s' "$match"
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version)
        [[ $# -ge 2 ]] || die "--version requires a value"
        VERSION="${2#v}"
        shift 2
        ;;
      --base-url)
        [[ $# -ge 2 ]] || die "--base-url requires a value"
        BASE_URL="${2%/}"
        shift 2
        ;;
      --pubkey-pem)
        [[ $# -ge 2 ]] || die "--pubkey-pem requires a file path"
        PUBKEY_PEM_PATH="$2"
        shift 2
        ;;
      --allow-unsigned-dev)
        ALLOW_UNSIGNED_DEV=1
        shift
        ;;
      --from-file)
        [[ $# -ge 2 ]] || die "--from-file requires a file path"
        FROM_FILE="$2"
        shift 2
        ;;
      --sha256)
        [[ $# -ge 2 ]] || die "--sha256 requires a 64-char hex digest"
        EXPECTED_SHA256="$2"
        shift 2
        ;;
      --system)
        SYSTEM_INSTALL=1
        shift
        ;;
      --install-dir)
        [[ $# -ge 2 ]] || die "--install-dir requires a directory path"
        INSTALL_DIR="$2"
        shift 2
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "Unknown argument: $1 (run with --help for usage)"
        ;;
    esac
  done
}

install_binary() {
  local src_bin="$1"
  local dest_dir="$2"
  local dest_bin="${dest_dir}/vaegis"

  if [[ "$SYSTEM_INSTALL" -eq 1 && ! -w "$dest_dir" ]] 2>/dev/null; then
    if command -v sudo >/dev/null 2>&1; then
      sudo mkdir -p "$dest_dir"
      sudo install -m 0755 "$src_bin" "$dest_bin"
    else
      die "Directory '$dest_dir' is not writable and sudo is not available."
    fi
  else
    mkdir -p "$dest_dir"
    if command -v install >/dev/null 2>&1; then
      install -m 0755 "$src_bin" "$dest_bin"
    else
      cp "$src_bin" "$dest_bin"
      chmod 0755 "$dest_bin"
    fi
  fi

  log "Installed vaegis to $dest_bin"
}

main() {
  parse_args "$@"

  if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
    die "Invalid --version semver format: '$VERSION'"
  fi

  if [[ -z "$INSTALL_DIR" ]]; then
    if [[ "$SYSTEM_INSTALL" -eq 1 ]]; then
      INSTALL_DIR="/usr/local/bin"
    else
      INSTALL_DIR="${HOME}/.local/bin"
    fi
  fi

  TMP_DIR="$(mktemp -d)"
  trap cleanup EXIT

  local payload_path=""
  if [[ -n "$FROM_FILE" ]]; then
    log "Running in AIR-GAPPED offline mode (zero network requests)."
    [[ -f "$FROM_FILE" ]] || die "Local file not found: $FROM_FILE"
    [[ -n "$EXPECTED_SHA256" ]] || die "Air-gapped --from-file mode requires --sha256 <64-hex-digest>."
    verify_sha256 "$FROM_FILE" "$EXPECTED_SHA256"
    payload_path="$FROM_FILE"
  else
    assert_https_url "$BASE_URL"
    local target archive_name release_url archive_url sums_url sig_url sums_file sig_file pubkey_file
    target="$(detect_target)"
    archive_name="vaegis-v${VERSION}-${target}.tar.gz"
    release_url="${BASE_URL}/v${VERSION}"
    archive_url="${release_url}/${archive_name}"
    sums_url="${release_url}/SHA256SUMS"
    sig_url="${release_url}/SHA256SUMS.sig"

    if [[ -z "$EXPECTED_SHA256" ]]; then
      sums_file="${TMP_DIR}/SHA256SUMS"
      sig_file="${TMP_DIR}/SHA256SUMS.sig"
      pubkey_file="${TMP_DIR}/release_verify.pub.pem"
      local has_pubkey=0

      # Pre-flight verification gate BEFORE any network requests (zero traffic on fail-fast)
      if resolve_pubkey_file "$pubkey_file"; then
        has_pubkey=1
      elif [[ "$ALLOW_UNSIGNED_DEV" -eq 1 ]]; then
        warn "--allow-unsigned-dev enabled: skipping Ed25519 SHA256SUMS.sig verification (LOCAL DEV ONLY)."
      else
        die "Refusing unsigned SHA256SUMS in default mode. Provide --pubkey-pem <file> / VAEGIS_RELEASE_PUBKEY_PEM, pin --sha256 <hex>, or pass --allow-unsigned-dev for local development testing only."
      fi

      log "Downloading ${sums_url}"
      download_file "$sums_url" "$sums_file"

      if [[ "$has_pubkey" -eq 1 ]]; then
        log "Downloading ${sig_url}"
        download_file "$sig_url" "$sig_file"
        verify_ed25519_sig "$sums_file" "$sig_file" "$pubkey_file"
      fi

      EXPECTED_SHA256="$(extract_expected_sha_from_sums "$sums_file" "$archive_name")"
    fi

    payload_path="${TMP_DIR}/${archive_name}"
    log "Downloading ${archive_url}"
    download_file "$archive_url" "$payload_path"

    verify_sha256 "$payload_path" "$EXPECTED_SHA256"
  fi

  local bin_source=""
  case "$payload_path" in
    *.tar.gz|*.tgz)
      local extract_dir="${TMP_DIR}/extracted"
      mkdir -p "$extract_dir"
      tar -xzf "$payload_path" -C "$extract_dir"
      bin_source="$(find "$extract_dir" -type f -name 'vaegis' | head -n 1 || true)"
      [[ -n "$bin_source" ]] || die "Archive '$payload_path' does not contain a 'vaegis' binary."
      ;;
    *)
      bin_source="$payload_path"
      ;;
  esac

  install_binary "$bin_source" "$INSTALL_DIR"

  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*)
      ;;
    *)
      log "NOTE: '${INSTALL_DIR}' is not in your PATH."
      log "Add it to your shell profile: export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac

  if [[ -x "${INSTALL_DIR}/vaegis" ]]; then
    log "Verifying installed binary:"
    "${INSTALL_DIR}/vaegis" version || true
  fi
}

main "$@"
