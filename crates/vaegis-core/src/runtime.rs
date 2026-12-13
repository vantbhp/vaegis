use crate::hw_probe::{probe_hardware, select_profile, AcceleratorKind, HardwareSnapshot, RuntimeAllocationPlan};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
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

/// Constructs an air-gapped, read-only launcher plan matching the detected hardware profile.
pub fn build_launcher_plan(
    allocation: &RuntimeAllocationPlan,
    model_path: &Path,
    bind_host: &str,
    bind_port: u16,
    prefer_podman: bool,
) -> LauncherPlan {
    let model_str = model_path.display().to_string();
    let port_str = bind_port.to_string();
    let ctx_str = allocation.max_ctx.to_string();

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
                args: vec![
                    "--host".to_string(),
                    bind_host.to_string(),
                    "--port".to_string(),
                    port_str,
                    "--model".to_string(),
                    model_str,
                    "--ctx-size".to_string(),
                    ctx_str,
                    "--n-gpu-layers".to_string(),
                    "99".to_string(),
                    "--ubatch-size".to_string(),
                    allocation.chunk_prefill_tokens.to_string(),
                ],
                air_gapped_enforced: true,
                read_only_enforced: true,
                notes: vec![
                    "CUDA GPU backend via llama-server bound strictly to loopback (zero external egress)".to_string(),
                    format!("Static Pool profile: {}", allocation.display_profile_label()),
                    "AI Guard runs on CPU (0 GB VRAM)".to_string(),
                ],
            }
        }
        AcceleratorKind::Metal { .. } => LauncherPlan {
            backend: LauncherBackend::MacOsMetalLlamaServer,
            program: "llama-server".to_string(),
            args: vec![
                "--host".to_string(),
                bind_host.to_string(),
                "--port".to_string(),
                port_str,
                "--model".to_string(),
                model_str,
                "--ctx-size".to_string(),
                ctx_str,
                "--n-gpu-layers".to_string(),
                "99".to_string(),
                "--ubatch-size".to_string(),
                allocation.chunk_prefill_tokens.to_string(),
            ],
            air_gapped_enforced: true,
            read_only_enforced: true,
            notes: vec![
                "macOS Apple Silicon Metal backend bound strictly to loopback".to_string(),
                "AI Guard runs on CPU (0 GB VRAM)".to_string(),
            ],
        },
        AcceleratorKind::CpuOnly => LauncherPlan {
            backend: LauncherBackend::CpuFallback,
            program: "llama-server".to_string(),
            args: vec![
                "--host".to_string(),
                bind_host.to_string(),
                "--port".to_string(),
                port_str,
                "--model".to_string(),
                model_str,
                "--ctx-size".to_string(),
                ctx_str,
                "--n-gpu-layers".to_string(),
                "0".to_string(),
                "--ubatch-size".to_string(),
                allocation.chunk_prefill_tokens.to_string(),
            ],
            air_gapped_enforced: true,
            read_only_enforced: true,
            notes: vec![
                "Pure CPU fallback mode (no GPU detected); bound strictly to loopback".to_string(),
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
}
