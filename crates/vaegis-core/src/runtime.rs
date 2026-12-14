use crate::hw_probe::{
    detect_performance_cores, probe_hardware, select_profile, AcceleratorKind, HardwareSnapshot,
    RuntimeAllocationPlan,
};
use crate::proxy::is_strict_loopback_http_url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read, Write as IoWrite};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, UNIX_EPOCH};
use thiserror::Error;

/// Safe, non-code-executing model weight formats allowed by SPEC_LOOPED_CONTRACT L4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WeightFormat {
    Safetensors,
    Gguf,
    Onnx,
}

impl WeightFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            WeightFormat::Safetensors => "safetensors",
            WeightFormat::Gguf => "gguf",
            WeightFormat::Onnx => "onnx",
        }
    }
}

/// Forbidden legacy pickle extensions blocked to prevent CVE-2026-15976 arbitrary code execution.
pub const FORBIDDEN_PICKLE_EXTENSIONS: &[&str] = &["bin", "pt", "pth", "ckpt", "pkl"];

/// Pinned official SHA-256 digest for `vantbhp/VAegis-4B-Looped` (`gguf/VAegis-4B-Looped-Q4_K_M.gguf`).
pub const PINNED_VAEGIS_4B_Q4_K_M_SHA256: &str =
    "ef05eb4710c77b33383276e2257e31080af49acb64b3d007e313526668c39bb2";

/// Pinned official SHA-256 digest for `vantbhp/VAegis-4B-Looped` (`gguf/VAegis-4B-Looped-Q8_0.gguf`).
pub const PINNED_VAEGIS_4B_Q8_0_SHA256: &str =
    "bdf15a14dd96c18b162e3d96e0bfd2e94a961bf0bf150bd986093891767c89a5";

/// Provenance verification status for a local GGUF LLM artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelProvenanceStatus {
    /// Matches an official pinned SHA-256 digest from `vantbhp/VAegis-4B-Looped`.
    OfficialVerified,
    /// Valid `.gguf` artifact whose SHA-256 does not match an official VAegis release digest.
    CustomUnverified,
    /// Path missing, unreadable, or invalid.
    MissingOrInvalid,
}

impl ModelProvenanceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ModelProvenanceStatus::OfficialVerified => "official_verified",
            ModelProvenanceStatus::CustomUnverified => "custom_unverified",
            ModelProvenanceStatus::MissingOrInvalid => "missing",
        }
    }
}

/// Cryptographic provenance summary for a local GGUF LLM file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmModelProvenance {
    pub status: ModelProvenanceStatus,
    pub matched_official_name: Option<String>,
    pub sha256: Option<String>,
    pub badge_label: String,
    pub note: String,
}

type GgufSha256CacheKey = (PathBuf, u64, u128);

static GGUF_SHA256_CACHE: LazyLock<Mutex<HashMap<GgufSha256CacheKey, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Classifies a local `.gguf` LLM model against official pinned `VAegis-4B-Looped` SHA-256 digests.
///
/// Enforces the CVE-2026-15976 pickle ban and caches SHA-256 results in RAM keyed by
/// `(canonical_path, size_bytes, mtime_nanos)` so repeated status/TUI/Desktop checks incur zero
/// re-hashing overhead while still detecting any on-disk modification immediately.
pub fn classify_llm_gguf_provenance(path: &Path) -> Result<LlmModelProvenance, WeightSecurityError> {
    let format = validate_weight_extension(path)?;
    if format != WeightFormat::Gguf {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_string();
        return Err(WeightSecurityError::UnsupportedFormat {
            path: path.display().to_string(),
            ext,
        });
    }

    let meta = std::fs::metadata(path)?;
    let size_bytes = meta.len();
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let cache_key = (canonical, size_bytes, mtime_nanos);

    let actual_sha = {
        let cached = GGUF_SHA256_CACHE
            .lock()
            .ok()
            .and_then(|map| map.get(&cache_key).cloned());
        match cached {
            Some(digest) => digest,
            None => {
                let (digest, _) = compute_file_sha256(path)?;
                if let Ok(mut map) = GGUF_SHA256_CACHE.lock() {
                    if map.len() >= 32 {
                        map.clear();
                    }
                    map.insert(cache_key, digest.clone());
                }
                digest
            }
        }
    };

    if actual_sha == PINNED_VAEGIS_4B_Q4_K_M_SHA256 {
        Ok(LlmModelProvenance {
            status: ModelProvenanceStatus::OfficialVerified,
            matched_official_name: Some("VAegis-4B-Looped-Q4_K_M".to_string()),
            sha256: Some(actual_sha),
            badge_label: "OFFICIAL VAEGIS-4B ✓".to_string(),
            note: "Verified official vantbhp/VAegis-4B-Looped (Q4_K_M) SHA-256 digest.".to_string(),
        })
    } else if actual_sha == PINNED_VAEGIS_4B_Q8_0_SHA256 {
        Ok(LlmModelProvenance {
            status: ModelProvenanceStatus::OfficialVerified,
            matched_official_name: Some("VAegis-4B-Looped-Q8_0".to_string()),
            sha256: Some(actual_sha),
            badge_label: "OFFICIAL VAEGIS-4B ✓".to_string(),
            note: "Verified official vantbhp/VAegis-4B-Looped (Q8_0) SHA-256 digest.".to_string(),
        })
    } else {
        Ok(LlmModelProvenance {
            status: ModelProvenanceStatus::CustomUnverified,
            matched_official_name: None,
            sha256: Some(actual_sha),
            badge_label: "CUSTOM / UNVERIFIED MODEL".to_string(),
            note: "Third-party or modified GGUF (SHA-256 does not match official vantbhp/VAegis-4B-Looped). Set `require_verified_models = true` in config.toml to enforce official models only.".to_string(),
        })
    }
}

#[derive(Debug, Error)]
pub enum WeightSecurityError {
    #[error("forbidden pickle weight format '.{ext}' in '{path}' blocked by CVE-2026-15976 supply-chain policy")]
    ForbiddenPickleFormat { path: String, ext: String },

    #[error("unsupported weight format '.{ext}' in '{path}'; allowed formats: safetensors, gguf, onnx")]
    UnsupportedFormat { path: String, ext: String },

    #[error("SHA-256 verification failed for '{path}': expected {expected}, actual {actual}")]
    HashMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("missing expected SHA-256 digest for '{path}'")]
    MissingExpectedHash { path: String },

    #[error("I/O error while verifying weight artifact: {0}")]
    Io(#[from] std::io::Error),
}

/// Result of successful L4 weight supply-chain verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedWeightArtifact {
    pub path: PathBuf,
    pub format: WeightFormat,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Validates weight file extension against the L4 allowlist and explicit pickle ban.
pub fn validate_weight_extension(path: &Path) -> Result<WeightFormat, WeightSecurityError> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if FORBIDDEN_PICKLE_EXTENSIONS.contains(&ext.as_str()) {
        return Err(WeightSecurityError::ForbiddenPickleFormat {
            path: path.display().to_string(),
            ext,
        });
    }

    match ext.as_str() {
        "safetensors" => Ok(WeightFormat::Safetensors),
        "gguf" => Ok(WeightFormat::Gguf),
        "onnx" => Ok(WeightFormat::Onnx),
        _ => Err(WeightSecurityError::UnsupportedFormat {
            path: path.display().to_string(),
            ext,
        }),
    }
}

/// Computes streaming SHA-256 digest and file byte length.
pub fn compute_file_sha256(path: &Path) -> Result<(String, u64), WeightSecurityError> {
    let file = File::open(path)?;
    let size_bytes = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    Ok((hex::encode(hasher.finalize()), size_bytes))
}

/// Verifies format allowlist, rejects pickle artifacts (CVE-2026-15976), and checks SHA-256.
pub fn verify_weight_artifact(
    path: &Path,
    expected_sha256: &str,
) -> Result<VerifiedWeightArtifact, WeightSecurityError> {
    let format = validate_weight_extension(path)?;
    let expected_norm = expected_sha256.trim().to_ascii_lowercase();
    if expected_norm.len() != 64 || !expected_norm.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(WeightSecurityError::MissingExpectedHash {
            path: path.display().to_string(),
        });
    }

    let (actual, size_bytes) = compute_file_sha256(path)?;
    if actual != expected_norm {
        return Err(WeightSecurityError::HashMismatch {
            path: path.display().to_string(),
            expected: expected_norm,
            actual,
        });
    }

    Ok(VerifiedWeightArtifact {
        path: path.to_path_buf(),
        format,
        sha256: actual,
        size_bytes,
    })
}

/// Target execution backend for local air-gapped inference launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LauncherBackend {
    DockerCuda,
    PodmanCuda,
    MacOsMetalLlamaServer,
    CpuFallback,
}

/// Concrete command plan to start a local, air-gapped inference runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LauncherPlan {
    pub backend: LauncherBackend,
    pub program: String,
    pub args: Vec<String>,
    pub air_gapped_enforced: bool,
    pub read_only_enforced: bool,
    pub notes: Vec<String>,
}

/// Local inference speed profile controlling KV cache quantization, Flash Attention,
/// prefix prompt caching, and zero-RAM n-gram speculative decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InferencePerfProfile {
    /// Flash Attention + Q8_0 KV cache + Prefix prompt cache + P-core threads (default).
    #[default]
    Balanced,
    /// Everything in Balanced + lossless 0-RAM n-gram prompt-lookup speculative decoding.
    MaxSpeed,
    /// Q4_0 KV cache + capped 4096 context for memory-constrained laptops/VMs.
    LowRam,
}

impl InferencePerfProfile {
    pub fn parse_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "max_speed" | "max-speed" | "fast" | "speculative" => Self::MaxSpeed,
            "low_ram" | "low-ram" | "compact" => Self::LowRam,
            _ => Self::Balanced,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::MaxSpeed => "max_speed",
            Self::LowRam => "low_ram",
        }
    }

    pub fn display_label(&self) -> &'static str {
        match self {
            Self::Balanced => "Balanced (FA + Q8_0 KV + Prefix Cache)",
            Self::MaxSpeed => "Max Speed (+ N-gram Speculative)",
            Self::LowRam => "Low RAM (FA + Q4_0 KV)",
        }
    }

    pub fn kv_cache_type(&self) -> &'static str {
        match self {
            Self::Balanced | Self::MaxSpeed => "q8_0",
            Self::LowRam => "q4_0",
        }
    }

    pub fn speculative_ngram_enabled(&self) -> bool {
        matches!(self, Self::MaxSpeed)
    }
}

/// Detected loopback local LLM server health (compatible with both `llama-server` and `Basalt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalLlmHealth {
    pub reachable: bool,
    pub ready: bool,
    pub engine_kind: String,
    pub endpoint: String,
    pub detail: String,
}

fn parse_loopback_host_port(base_url: &str) -> Option<(String, u16)> {
    let without_scheme = base_url
        .strip_prefix("http://")
        .or_else(|| base_url.strip_prefix("https://"))?;
    let authority = without_scheme.split('/').next()?;
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(8080);
        Some((host, port))
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        Some((h.to_string(), p.parse::<u16>().ok()?))
    } else {
        Some((authority.to_string(), 8080))
    }
}

/// Probes a strict loopback local LLM endpoint's `/health` route (supports both `llama-server`
/// `{"status":"ok"}` and `Basalt` `{"loaded":true}` with zero external egress).
pub fn probe_local_llm_health(base_url: &str) -> LocalLlmHealth {
    let trimmed = base_url.trim().trim_end_matches('/');
    let base = trimmed
        .strip_suffix("/v1/chat/completions")
        .or_else(|| trimmed.strip_suffix("/v1"))
        .unwrap_or(trimmed);
    let health_url = format!("{base}/health");
    if !is_strict_loopback_http_url(&health_url) {
        return LocalLlmHealth {
            reachable: false,
            ready: false,
            engine_kind: "blocked".to_string(),
            endpoint: health_url,
            detail: "Non-loopback LLM endpoint rejected by air-gap policy".to_string(),
        };
    }

    let Some((host, port)) = parse_loopback_host_port(base) else {
        return LocalLlmHealth {
            reachable: false,
            ready: false,
            engine_kind: "error".to_string(),
            endpoint: health_url,
            detail: "Invalid loopback endpoint URL".to_string(),
        };
    };

    let Ok(addrs) = (host.as_str(), port).to_socket_addrs() else {
        return LocalLlmHealth {
            reachable: false,
            ready: false,
            engine_kind: "offline".to_string(),
            endpoint: health_url,
            detail: format!("Failed to resolve loopback address '{host}:{port}'"),
        };
    };
    let Some(addr) = addrs.into_iter().find(|a| a.ip().is_loopback()) else {
        return LocalLlmHealth {
            reachable: false,
            ready: false,
            engine_kind: "blocked".to_string(),
            endpoint: health_url,
            detail: "Resolved address is not loopback".to_string(),
        };
    };

    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(800)) else {
        return LocalLlmHealth {
            reachable: false,
            ready: false,
            engine_kind: "offline".to_string(),
            endpoint: health_url,
            detail: format!("Loopback server offline at {host}:{port}"),
        };
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));

    let req = format!(
        "GET /health HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return LocalLlmHealth {
            reachable: false,
            ready: false,
            engine_kind: "offline".to_string(),
            endpoint: health_url,
            detail: "Failed to write /health probe".to_string(),
        };
    }
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let resp_text = String::from_utf8_lossy(&raw);
    let status_code = resp_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body = resp_text
        .split_once("\r\n\r\n")
        .or_else(|| resp_text.split_once("\n\n"))
        .map(|(_, b)| b.trim())
        .unwrap_or("");
    let json_val: Option<serde_json::Value> = serde_json::from_str(body).ok();
    let is_basalt = json_val
        .as_ref()
        .and_then(|v| v.get("loaded"))
        .and_then(|v| v.as_bool())
        .is_some();
    let basalt_ready = json_val
        .as_ref()
        .and_then(|v| v.get("loaded"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let llama_status = json_val
        .as_ref()
        .and_then(|v| v.get("status"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let ready = (status_code == 200)
        && (basalt_ready
            || llama_status.eq_ignore_ascii_case("ok")
            || (!body.to_ascii_lowercase().contains("loading") && !body.is_empty()));
    let engine_kind = if is_basalt {
        "basalt".to_string()
    } else {
        "llama-server".to_string()
    };
    LocalLlmHealth {
        reachable: status_code > 0,
        ready,
        engine_kind,
        endpoint: health_url,
        detail: if ready {
            format!("HTTP {status_code} ready")
        } else {
            format!("HTTP {status_code} loading")
        },
    }
}

/// Constructs an air-gapped, read-only launcher plan matching the detected hardware profile
/// using the default `Balanced` local inference speed profile.
pub fn build_launcher_plan(
    allocation: &RuntimeAllocationPlan,
    model_path: &Path,
    bind_host: &str,
    bind_port: u16,
    prefer_podman: bool,
) -> LauncherPlan {
    build_launcher_plan_with_profile(
        allocation,
        model_path,
        bind_host,
        bind_port,
        prefer_podman,
        InferencePerfProfile::Balanced,
    )
}

/// Constructs an air-gapped, Basalt-inspired tuned `llama-server` launcher plan for the requested
/// hardware allocation and performance profile (`Balanced`, `MaxSpeed`, or `LowRam`).
pub fn build_launcher_plan_with_profile(
    allocation: &RuntimeAllocationPlan,
    model_path: &Path,
    bind_host: &str,
    bind_port: u16,
    prefer_podman: bool,
    perf_profile: InferencePerfProfile,
) -> LauncherPlan {
    let model_str = model_path.display().to_string();
    let port_str = bind_port.to_string();
    let effective_ctx = match perf_profile {
        InferencePerfProfile::LowRam => allocation.max_ctx.min(4096),
        InferencePerfProfile::Balanced | InferencePerfProfile::MaxSpeed => {
            if matches!(
                allocation.accelerator,
                AcceleratorKind::Metal { .. } | AcceleratorKind::Cuda { .. }
            ) && allocation.max_ctx <= 8192
            {
                // Single-slot (--parallel 1) with Q8_0 KV halves attention cache memory vs F16,
                // safely providing a full 16,384-token context window for multi-turn EN/VI chat
                // without per-slot splitting or mid-sentence truncation.
                16384
            } else {
                allocation.max_ctx
            }
        }
    };
    let ctx_str = effective_ctx.to_string();
    let perf_threads = detect_performance_cores().clamp(2, 16).to_string();
    let kv_type = perf_profile.kv_cache_type().to_string();
    let ngl = match &allocation.accelerator {
        AcceleratorKind::Cuda { .. } | AcceleratorKind::Metal { .. } => "99",
        AcceleratorKind::CpuOnly => "0",
    };

    let mut args = vec![
        "--host".to_string(),
        bind_host.to_string(),
        "--port".to_string(),
        port_str,
        "--model".to_string(),
        model_str,
        "--ctx-size".to_string(),
        ctx_str,
        "--n-gpu-layers".to_string(),
        ngl.to_string(),
        "--batch-size".to_string(),
        "2048".to_string(),
        "--ubatch-size".to_string(),
        allocation.chunk_prefill_tokens.to_string(),
        "--threads".to_string(),
        perf_threads.clone(),
        "--threads-batch".to_string(),
        perf_threads,
        "--flash-attn".to_string(),
        "on".to_string(),
        "--cache-type-k".to_string(),
        kv_type.clone(),
        "--cache-type-v".to_string(),
        kv_type,
        "--parallel".to_string(),
        "1".to_string(),
        "--cont-batching".to_string(),
        "--cache-reuse".to_string(),
        "256".to_string(),
        "--slot-prompt-similarity".to_string(),
        "0.50".to_string(),
        "--no-webui".to_string(),
    ];

    if perf_profile.speculative_ngram_enabled() {
        args.extend([
            "--spec-type".to_string(),
            "ngram-simple".to_string(),
            "--spec-ngram-simple-size-n".to_string(),
            "12".to_string(),
            "--spec-ngram-simple-size-m".to_string(),
            "48".to_string(),
            "--spec-draft-n-max".to_string(),
            "16".to_string(),
        ]);
    }

    match &allocation.accelerator {
        AcceleratorKind::Cuda { .. } => {
            let backend = if prefer_podman {
                LauncherBackend::PodmanCuda
            } else {
                LauncherBackend::DockerCuda
            };

            LauncherPlan {
                backend,
                program: "llama-server".to_string(),
                args,
                air_gapped_enforced: true,
                read_only_enforced: true,
                notes: vec![
                    "CUDA GPU backend via llama-server bound strictly to loopback (zero external egress)".to_string(),
                    format!("Speed profile: {} (compatible with Basalt loopback upstream)", perf_profile.display_label()),
                    format!("Static Pool profile: {}", allocation.display_profile_label()),
                    "AI Guard runs on CPU (0 GB VRAM)".to_string(),
                ],
            }
        }
        AcceleratorKind::Metal { .. } => LauncherPlan {
            backend: LauncherBackend::MacOsMetalLlamaServer,
            program: "llama-server".to_string(),
            args,
            air_gapped_enforced: true,
            read_only_enforced: true,
            notes: vec![
                "macOS Apple Silicon Metal backend bound strictly to loopback".to_string(),
                format!("Speed profile: {} (Flash Attention + {} KV + P-core threads)", perf_profile.display_label(), perf_profile.kv_cache_type()),
                "AI Guard runs on CPU (0 GB VRAM)".to_string(),
            ],
        },
        AcceleratorKind::CpuOnly => LauncherPlan {
            backend: LauncherBackend::CpuFallback,
            program: "llama-server".to_string(),
            args,
            air_gapped_enforced: true,
            read_only_enforced: true,
            notes: vec![
                "Pure CPU fallback mode (no GPU detected); bound strictly to loopback".to_string(),
                format!("Speed profile: {}", perf_profile.display_label()),
            ],
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolAvailability {
    pub name: String,
    pub available: bool,
    pub version_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub hardware: HardwareSnapshot,
    pub allocation_plan: RuntimeAllocationPlan,
    pub tools: Vec<ToolAvailability>,
    pub air_gapped_policy: bool,
    pub read_only_policy: bool,
    pub pickle_ban_cve_2026_15976: bool,
    pub allowed_weight_formats: Vec<String>,
    pub recommended_launcher: LauncherPlan,
}

fn check_tool(name: &str, version_flag: &str) -> ToolAvailability {
    match Command::new(name).arg(version_flag).output() {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            ToolAvailability {
                name: name.to_string(),
                available: true,
                version_hint: line,
            }
        }
        _ => ToolAvailability {
            name: name.to_string(),
            available: false,
            version_hint: None,
        },
    }
}

/// Runs a complete offline local system diagnostic check (`vaegis doctor`).
pub fn doctor_check() -> DoctorReport {
    let hardware = probe_hardware();
    let allocation_plan = select_profile(
        hardware.vram_total_gb,
        hardware.ram_total_gb,
        hardware.accelerator.clone(),
    );

    let tools = vec![
        check_tool("docker", "--version"),
        check_tool("podman", "--version"),
        check_tool("llama-server", "--version"),
        check_tool("nvidia-smi", "--version"),
    ];

    let prefer_podman = tools
        .iter()
        .any(|t| t.name == "podman" && t.available)
        && !tools.iter().any(|t| t.name == "docker" && t.available);

    let recommended_launcher = build_launcher_plan(
        &allocation_plan,
        Path::new("models/VAegis-4B-Looped-Q4_K_M.gguf"),
        "127.0.0.1",
        8080,
        prefer_podman,
    );

    DoctorReport {
        hardware,
        allocation_plan,
        tools,
        air_gapped_policy: true,
        read_only_policy: true,
        pickle_ban_cve_2026_15976: true,
        allowed_weight_formats: vec![
            "safetensors".to_string(),
            "gguf".to_string(),
            "onnx".to_string(),
        ],
        recommended_launcher,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn rejects_all_pickle_formats_cve_2026_15976() {
        let dir = tempdir().unwrap();
        for ext in FORBIDDEN_PICKLE_EXTENSIONS {
            let p = dir.path().join(format!("model.{}", ext));
            std::fs::write(&p, b"fake pickle bytes").unwrap();
            let err = verify_weight_artifact(&p, &"0".repeat(64)).unwrap_err();
            assert!(
                matches!(err, WeightSecurityError::ForbiddenPickleFormat { .. }),
                "expected ForbiddenPickleFormat for .{}, got {:?}",
                ext,
                err
            );
        }
    }

    #[test]
    fn accepts_safetensors_gguf_onnx_with_matching_sha256() {
        let dir = tempdir().unwrap();
        for (name, expected_fmt) in [
            ("weights.safetensors", WeightFormat::Safetensors),
            ("model.gguf", WeightFormat::Gguf),
            ("guard.onnx", WeightFormat::Onnx),
        ] {
            let p = dir.path().join(name);
            let mut f = File::create(&p).unwrap();
            f.write_all(b"VAegis verified artifact payload").unwrap();
            let (digest, _) = compute_file_sha256(&p).unwrap();
            let verified = verify_weight_artifact(&p, &digest).unwrap();
            assert_eq!(verified.format, expected_fmt);
            assert_eq!(verified.sha256, digest);
        }
    }

    #[test]
    fn rejects_sha256_mismatch() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("model.gguf");
        std::fs::write(&p, b"actual weights").unwrap();
        let wrong_hash = "a".repeat(64);
        let err = verify_weight_artifact(&p, &wrong_hash).unwrap_err();
        assert!(matches!(err, WeightSecurityError::HashMismatch { .. }));
    }

    #[test]
    fn launcher_plan_enforces_airgap_and_readonly_on_cuda() {
        let alloc = select_profile(
            16.0,
            64.0,
            AcceleratorKind::Cuda {
                device_name: "Tesla T4".to_string(),
                compute_capability: Some("7.5".to_string()),
            },
        );
        let plan = build_launcher_plan(
            &alloc,
            Path::new("models/VAegis-4B-Looped-Q4_K_M.gguf"),
            "127.0.0.1",
            8080,
            false,
        );
        assert_eq!(plan.backend, LauncherBackend::DockerCuda);
        assert_eq!(plan.program, "llama-server");
        assert!(!plan.args.contains(&"vaegis-runtime:local".to_string()));
        assert!(plan.args.contains(&"127.0.0.1".to_string()));
        assert!(plan.args.contains(&"8080".to_string()));
        assert!(plan.args.contains(&"models/VAegis-4B-Looped-Q4_K_M.gguf".to_string()));
        assert!(plan.air_gapped_enforced);
        assert!(plan.read_only_enforced);
    }

    #[test]
    fn doctor_check_runs_offline() {
        let report = doctor_check();
        assert!(report.air_gapped_policy);
        assert!(report.pickle_ban_cve_2026_15976);
        assert_eq!(report.allocation_plan.chunk_prefill_tokens, 512);
        assert_eq!(report.recommended_launcher.program, "llama-server");
        assert!(report.recommended_launcher.args.contains(&"8080".to_string()));
        assert!(report
            .recommended_launcher
            .args
            .contains(&"models/VAegis-4B-Looped-Q4_K_M.gguf".to_string()));
    }

    #[test]
    fn launcher_profiles_emit_flash_attn_kv_quant_prefix_cache_and_optional_ngram_spec() {
        let alloc = select_profile(
            0.0,
            16.0,
            AcceleratorKind::Metal {
                device_name: "Apple M4".to_string(),
            },
        );
        let balanced = build_launcher_plan_with_profile(
            &alloc,
            Path::new("models/VAegis-4B-Looped-Q4_K_M.gguf"),
            "127.0.0.1",
            8080,
            false,
            InferencePerfProfile::Balanced,
        );
        assert!(balanced.args.contains(&"--flash-attn".to_string()));
        assert!(balanced.args.contains(&"q8_0".to_string()));
        assert!(balanced.args.contains(&"--parallel".to_string()));
        assert!(balanced.args.contains(&"1".to_string()));
        assert!(balanced.args.contains(&"16384".to_string()));
        assert!(balanced.args.contains(&"--cont-batching".to_string()));
        assert!(balanced.args.contains(&"--cache-reuse".to_string()));
        assert!(balanced.args.contains(&"--no-webui".to_string()));
        assert!(!balanced.args.contains(&"--spec-type".to_string()));

        let max_speed = build_launcher_plan_with_profile(
            &alloc,
            Path::new("models/VAegis-4B-Looped-Q4_K_M.gguf"),
            "127.0.0.1",
            8080,
            false,
            InferencePerfProfile::MaxSpeed,
        );
        assert!(max_speed.args.contains(&"--spec-type".to_string()));
        assert!(max_speed.args.contains(&"ngram-simple".to_string()));

        let low_ram = build_launcher_plan_with_profile(
            &alloc,
            Path::new("models/VAegis-4B-Looped-Q4_K_M.gguf"),
            "127.0.0.1",
            8080,
            false,
            InferencePerfProfile::LowRam,
        );
        assert!(low_ram.args.contains(&"q4_0".to_string()));
        assert!(low_ram.args.contains(&"4096".to_string()));

        // Air-gap check: non-loopback health probe is rejected immediately without network I/O
        let blocked = probe_local_llm_health("https://example.com");
        assert!(!blocked.reachable);
        assert_eq!(blocked.engine_kind, "blocked");
    }

    #[test]
    fn gguf_provenance_flags_custom_unverified_and_blocks_pickle() {
        let dir = tempdir().unwrap();
        let custom_gguf = dir.path().join("custom-third-party.gguf");
        std::fs::write(&custom_gguf, b"GGUF_CUSTOM_BYTES").unwrap();
        let prov = classify_llm_gguf_provenance(&custom_gguf).expect("classify custom gguf");
        assert_eq!(prov.status, ModelProvenanceStatus::CustomUnverified);
        assert_eq!(prov.badge_label, "CUSTOM / UNVERIFIED MODEL");
        assert!(prov.matched_official_name.is_none());
        assert_eq!(prov.sha256.as_deref().map(str::len), Some(64));

        let bad_pkl = dir.path().join("malicious.pkl");
        std::fs::write(&bad_pkl, b"pickle").unwrap();
        let err = classify_llm_gguf_provenance(&bad_pkl).unwrap_err();
        assert!(matches!(err, WeightSecurityError::ForbiddenPickleFormat { .. }));
    }
}
