use serde::{Deserialize, Serialize};
use std::process::Command;
use sysinfo::System;

/// Detected hardware accelerator type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AcceleratorKind {
    Cuda {
        device_name: String,
        compute_capability: Option<String>,
    },
    Metal {
        device_name: String,
    },
    CpuOnly,
}

/// Static VRAM/RAM Pool profile per SPEC_LOOPED_CONTRACT.md Section 3.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HardwareProfile {
    #[serde(rename = "Tier-CPU")]
    TierCpu,
    #[serde(rename = "Tier-16G")]
    Tier16G,
    #[serde(rename = "Tier-24G")]
    Tier24G,
    #[serde(rename = "Tier-48G+")]
    Tier48GPlus,
}

impl HardwareProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            HardwareProfile::TierCpu => "Tier-CPU",
            HardwareProfile::Tier16G => "Tier-16G",
            HardwareProfile::Tier24G => "Tier-24G",
            HardwareProfile::Tier48GPlus => "Tier-48G+",
        }
    }
}

/// Precision / execution kernel branch selected for detected hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrecisionBranch {
    /// Turing sm_75 (e.g. T4 16GB): FP16 only, allow_tf32=False, no bf16/fp8.
    Fp16NoTf32,
    /// Ada/Hopper/Blackwell sm_89+: BF16 / FP8 + 2D Kronecker Hadamard.
    Bf16Fp8,
    /// Apple Silicon Metal via local llama-server GGUF.
    MetalGguf,
    /// Pure CPU fallback when no GPU accelerator is available.
    CpuFallback,
}

/// Pre-allocated Static Pool parameters computed deterministically from hardware capacity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeAllocationPlan {
    pub profile: HardwareProfile,
    /// Human-readable pool profile label clarifying Apple Silicon 16 GB unified memory vs pure CPU.
    #[serde(default)]
    pub profile_label: String,
    pub accelerator: AcceleratorKind,
    pub max_batch: u32,
    pub max_k: u8,
    pub max_ctx: u32,
    pub chunk_prefill_tokens: u32,
    pub embed_rerank_device: String,
    pub embed_model_hint: String,
    pub precision_branch: PrecisionBranch,
    pub peak_vram_target_pct: u8,
}

impl RuntimeAllocationPlan {
    /// Returns the human-friendly Static Pool label (distinguishing Apple Silicon 16 GB Unified
    /// Metal offload from pure CPU fallback).
    pub fn display_profile_label(&self) -> &str {
        if !self.profile_label.is_empty() {
            return &self.profile_label;
        }
        match (self.profile, &self.accelerator) {
            (HardwareProfile::TierCpu, AcceleratorKind::Metal { .. }) => {
                "Tier-16G-Unified (Metal 4B Q4, embed=cpu)"
            }
            _ => self.profile.as_str(),
        }
    }
}

/// Live system hardware snapshot collected via `sysinfo` and local OS probes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareSnapshot {
    pub os: String,
    pub arch: String,
    pub cpu_cores: usize,
    pub cpu_brand: String,
    pub cpu_usage_pct: f32,
    pub ram_total_gb: f32,
    pub ram_used_gb: f32,
    pub vram_total_gb: f32,
    pub vram_used_gb: f32,
    pub accelerator: AcceleratorKind,
}

/// Detects the optimal CPU performance-core thread count for local inference (ONNX CPU & llama.cpp).
///
/// On Apple Silicon (M1–M4), queries `sysctl -n hw.perflevel0.physicalcpu` so GEMM kernels pin to
/// P-cores rather than spilling onto slower efficiency cores. Falls back deterministically to a
/// bounded physical-core heuristic (`2..=8`) on Linux/Windows.
pub fn detect_performance_cores() -> usize {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("sysctl")
            .args(["-n", "hw.perflevel0.physicalcpu"])
            .output()
        {
            if out.status.success() {
                if let Ok(parsed) = String::from_utf8_lossy(&out.stdout).trim().parse::<usize>() {
                    if parsed >= 2 {
                        return parsed.min(16);
                    }
                }
            }
        }
    }
    let logical = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    if logical <= 4 {
        logical.max(1)
    } else {
        (logical / 2).clamp(2, 8)
    }
}

impl HardwareSnapshot {
    /// Recommended P-core thread count for local ONNX Guard & llama-server batch/decode threads.
    pub fn recommended_perf_threads(&self) -> usize {
        detect_performance_cores().min(self.cpu_cores.max(1))
    }
}

fn determine_precision_branch(accelerator: &AcceleratorKind) -> PrecisionBranch {
    match accelerator {
        AcceleratorKind::Cuda {
            compute_capability, ..
        } => {
            if let Some(cc) = compute_capability {
                let parsed: Option<f32> = cc.trim().parse().ok();
                if let Some(val) = parsed {
                    if val < 8.0 {
                        return PrecisionBranch::Fp16NoTf32;
                    }
                    return PrecisionBranch::Bf16Fp8;
                }
            }
            PrecisionBranch::Bf16Fp8
        }
        AcceleratorKind::Metal { .. } => PrecisionBranch::MetalGguf,
        AcceleratorKind::CpuOnly => PrecisionBranch::CpuFallback,
    }
}

/// Pure, deterministic hardware profile selector implementing SPEC_LOOPED_CONTRACT.md Section 3.2.
///
/// Rules:
/// - `Tier-CPU`: `CpuOnly`, or `vram_gb < 12.0`, or Apple Silicon unified RAM <= 16 GB.
/// - `Tier-16G`: `12.0 <= vram_gb < 20.0` (forces `embed_rerank_device = "cpu"` for 0.6B).
/// - `Tier-24G`: `20.0 <= vram_gb < 44.0` (`embed_rerank_device = "gpu"`).
/// - `Tier-48G+`: `vram_gb >= 44.0` (`embed_rerank_device = "gpu"`, Nemotron/FP8 class).
/// - `chunk_prefill_tokens` is always `512`.
pub fn select_profile(
    vram_gb: f32,
    ram_gb: f32,
    accelerator: AcceleratorKind,
) -> RuntimeAllocationPlan {
    let precision_branch = determine_precision_branch(&accelerator);

    let effective_vram = match &accelerator {
        AcceleratorKind::CpuOnly => 0.0,
        AcceleratorKind::Metal { .. } if ram_gb <= 16.0 => 0.0,
        _ => vram_gb.max(0.0),
    };

    if effective_vram >= 44.0 {
        RuntimeAllocationPlan {
            profile: HardwareProfile::Tier48GPlus,
            profile_label: HardwareProfile::Tier48GPlus.as_str().to_string(),
            accelerator,
            max_batch: 8,
            max_k: 4,
            max_ctx: 32768,
            chunk_prefill_tokens: 512,
            embed_rerank_device: "gpu".to_string(),
            embed_model_hint: "Nemotron-3.5-Embed-1B / Rerank-8B (FP8)".to_string(),
            precision_branch,
            peak_vram_target_pct: 88,
        }
    } else if effective_vram >= 20.0 {
        RuntimeAllocationPlan {
            profile: HardwareProfile::Tier24G,
            profile_label: HardwareProfile::Tier24G.as_str().to_string(),
            accelerator,
            max_batch: 4,
            max_k: 4,
            max_ctx: 16384,
            chunk_prefill_tokens: 512,
            embed_rerank_device: "gpu".to_string(),
            embed_model_hint: "Embed/Rerank 2B or 0.6B (GPU)".to_string(),
            precision_branch,
            peak_vram_target_pct: 90,
        }
    } else if effective_vram >= 12.0 {
        RuntimeAllocationPlan {
            profile: HardwareProfile::Tier16G,
            profile_label: HardwareProfile::Tier16G.as_str().to_string(),
            accelerator,
            max_batch: 2,
            max_k: 3,
            max_ctx: 8192,
            chunk_prefill_tokens: 512,
            embed_rerank_device: "cpu".to_string(),
            embed_model_hint: "Embed/Rerank 0.6B (forced CPU on <=16GB VRAM)".to_string(),
            precision_branch,
            peak_vram_target_pct: 90,
        }
    } else {
        let is_metal_unified = matches!(&accelerator, AcceleratorKind::Metal { .. });
        let profile_label = if is_metal_unified {
            "Tier-16G-Unified (Metal 4B Q4, embed=cpu)".to_string()
        } else {
            HardwareProfile::TierCpu.as_str().to_string()
        };
        let embed_model_hint = if is_metal_unified {
            "Embed/Rerank 0.6B (CPU; Metal 4B Q4 GPU offload)".to_string()
        } else {
            "Embed/Rerank 0.6B (CPU)".to_string()
        };
        RuntimeAllocationPlan {
            profile: HardwareProfile::TierCpu,
            profile_label,
            accelerator,
            max_batch: 1,
            max_k: 2,
            max_ctx: 4096,
            chunk_prefill_tokens: 512,
            embed_rerank_device: "cpu".to_string(),
            embed_model_hint,
            precision_branch,
            peak_vram_target_pct: 75,
        }
    }
}

fn probe_nvidia_smi() -> Option<(AcceleratorKind, f32, f32)> {
    let output = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,memory.total,memory.used,compute_cap",
            "--format=csv,noheader,nounits",
        ])
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout.lines().find(|l| !l.trim().is_empty())?;
    let parts: Vec<&str> = first_line.split(',').map(|s| s.trim()).collect();
    if parts.len() < 3 {
        return None;
    }

    let name = parts[0].to_string();
    let total_mib: f32 = parts[1].parse().ok()?;
    let used_mib: f32 = parts[2].parse().unwrap_or(0.0);
    let compute_cap = parts.get(3).map(|s| s.to_string()).filter(|s| !s.is_empty());

    Some((
        AcceleratorKind::Cuda {
            device_name: name,
            compute_capability: compute_cap,
        },
        total_mib / 1024.0,
        used_mib / 1024.0,
    ))
}

#[cfg(target_os = "macos")]
fn probe_macos_metal(ram_total_gb: f32) -> Option<(AcceleratorKind, f32, f32)> {
    let arch = std::env::consts::ARCH;
    if arch == "aarch64" {
        let chip_name = Command::new("sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Apple Silicon Metal GPU".to_string());

        // Apple Silicon shares unified memory; conservative 70% GPU-addressable budget.
        let unified_gpu_budget = (ram_total_gb * 0.70).max(0.0);
        return Some((
            AcceleratorKind::Metal {
                device_name: chip_name,
            },
            unified_gpu_budget,
            0.0,
        ));
    }
    None
}

#[cfg(not(target_os = "macos"))]
fn probe_macos_metal(_ram_total_gb: f32) -> Option<(AcceleratorKind, f32, f32)> {
    None
}

/// Hardware fit pill rating for local VAegis-4B-Looped + Guard INT8 execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FitPill {
    Fits4B,
    Tight,
    WontFit,
}

impl FitPill {
    pub fn label(&self) -> &'static str {
        match self {
            FitPill::Fits4B => "Fits 4B",
            FitPill::Tight => "Tight",
            FitPill::WontFit => "Won't fit",
        }
    }
}

/// Strata-style dry-run hardware / VRAM fit plan for `vaegis doctor --plan` and `vaegis setup`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareFitPlan {
    pub fit_pill: FitPill,
    pub fit_label: String,
    pub recommended_quant: String,
    pub guard_cpu_ram_gb: f32,
    pub guard_vram_gb: f32,
    pub llm_estimated_mem_gb: f32,
    pub effective_pool_gb: f32,
    pub summary: String,
}

/// Computes a deterministic Fit Pill summary (`Fits 4B` / `Tight` / `Won't fit`) from hardware & allocation.
pub fn compute_fit_plan(hw: &HardwareSnapshot, alloc: &RuntimeAllocationPlan) -> HardwareFitPlan {
    let guard_cpu_ram_gb = 0.45_f32;
    let guard_vram_gb = 0.0_f32;

    let (fit_pill, recommended_quant, llm_estimated_mem_gb, effective_pool_gb, summary) =
        match &hw.accelerator {
            AcceleratorKind::Cuda { device_name, .. } => {
                let pool = hw.vram_total_gb;
                if pool >= 10.0 {
                    (
                        FitPill::Fits4B,
                        "q8_0".to_string(),
                        4.8,
                        pool,
                        format!(
                            "CUDA {} ({:.1} GB VRAM) comfortably fits VAegis-4B-Looped Q8_0 + CPU Guard (0 GB VRAM).",
                            device_name, pool
                        ),
                    )
                } else if pool >= 6.0 {
                    (
                        FitPill::Fits4B,
                        "q4_k_m".to_string(),
                        3.2,
                        pool,
                        format!(
                            "CUDA {} ({:.1} GB VRAM) fits VAegis-4B-Looped Q4_K_M + CPU Guard (0 GB VRAM).",
                            device_name, pool
                        ),
                    )
                } else if pool >= 4.0 || hw.ram_total_gb >= 8.0 {
                    (
                        FitPill::Tight,
                        "q4_k_m".to_string(),
                        3.2,
                        pool.max(hw.ram_total_gb),
                        format!(
                            "CUDA {} ({:.1} GB VRAM / {:.1} GB RAM) is tight; use Q4_K_M with max_ctx={}.",
                            device_name, pool, hw.ram_total_gb, alloc.max_ctx
                        ),
                    )
                } else {
                    (
                        FitPill::WontFit,
                        "guard_only".to_string(),
                        0.0,
                        hw.ram_total_gb,
                        "Insufficient VRAM/RAM (<8 GB) for 4B LLM; run CPU Prompt Guard INT8 + Deterministic Scanner.".to_string(),
                    )
                }
            }
            AcceleratorKind::Metal { device_name } => {
                let pool = hw.ram_total_gb;
                if pool >= 24.0 {
                    (
                        FitPill::Fits4B,
                        "q8_0".to_string(),
                        4.8,
                        pool,
                        format!(
                            "Apple Silicon {} ({:.1} GB unified RAM) comfortably fits VAegis-4B-Looped Q8_0 (Metal) + CPU Guard.",
                            device_name, pool
                        ),
                    )
                } else if pool >= 12.0 {
                    (
                        FitPill::Fits4B,
                        "q4_k_m".to_string(),
                        3.2,
                        pool,
                        format!(
                            "Apple Silicon {} ({:.1} GB unified RAM) fits VAegis-4B-Looped Q4_K_M (Metal) + CPU Guard.",
                            device_name, pool
                        ),
                    )
                } else if pool >= 8.0 {
                    (
                        FitPill::Tight,
                        "q4_k_m".to_string(),
                        3.2,
                        pool,
                        format!(
                            "Apple Silicon {} ({:.1} GB unified RAM) is tight; use Q4_K_M with max_ctx={}.",
                            device_name, pool, alloc.max_ctx
                        ),
                    )
                } else {
                    (
                        FitPill::WontFit,
                        "guard_only".to_string(),
                        0.0,
                        pool,
                        "Insufficient unified RAM (<8 GB) for 4B LLM; run CPU Prompt Guard INT8 + Deterministic Scanner.".to_string(),
                    )
                }
            }
            AcceleratorKind::CpuOnly => {
                let pool = hw.ram_total_gb;
                if pool >= 12.0 {
                    (
                        FitPill::Fits4B,
                        "q4_k_m".to_string(),
                        3.2,
                        pool,
                        format!(
                            "CPU-only host ({:.1} GB RAM) fits VAegis-4B-Looped Q4_K_M on CPU + CPU Guard INT8.",
                            pool
                        ),
                    )
                } else if pool >= 8.0 {
                    (
                        FitPill::Tight,
                        "q4_k_m".to_string(),
                        3.2,
                        pool,
                        format!(
                            "CPU-only host ({:.1} GB RAM) is tight; Q4_K_M runs with max_ctx={}, or use Guard INT8 only.",
                            pool, alloc.max_ctx
                        ),
                    )
                } else {
                    (
                        FitPill::WontFit,
                        "guard_only".to_string(),
                        0.0,
                        pool,
                        "Insufficient RAM (<8 GB) for 4B LLM; run CPU Prompt Guard INT8 + Deterministic Scanner.".to_string(),
                    )
                }
            }
        };

    HardwareFitPlan {
        fit_pill,
        fit_label: fit_pill.label().to_string(),
        recommended_quant,
        guard_cpu_ram_gb,
        guard_vram_gb,
        llm_estimated_mem_gb,
        effective_pool_gb,
        summary,
    }
}

/// Probes real local system CPU, RAM, and GPU accelerator without any network access.
pub fn probe_hardware() -> HardwareSnapshot {
    let (ram_total_gb, ram_used_gb, cpu_cores, cpu_brand, cpu_usage_pct) =
        match System::new_all() {
            Ok(mut sys) => {
                sys.refresh_memory();
                sys.refresh_cpu_usage();

                let bytes_per_gib = 1024.0_f64 * 1024.0 * 1024.0;
                let ram_total_gb = (sys.total_memory() as f64 / bytes_per_gib) as f32;
                let ram_used_gb = (sys.used_memory() as f64 / bytes_per_gib) as f32;
                let cpu_cores = sys.cpus().len().max(1);
                let cpu_brand = sys
                    .cpus()
                    .first()
                    .map(|c| c.brand().trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Unknown CPU".to_string());
                let cpu_usage_pct = sys.global_cpu_usage();
                (
                    ram_total_gb,
                    ram_used_gb,
                    cpu_cores,
                    cpu_brand,
                    cpu_usage_pct,
                )
            }
            Err(_) => (
                0.0,
                0.0,
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1),
                "Unknown CPU".to_string(),
                0.0,
            ),
        };

    let (accelerator, vram_total_gb, vram_used_gb) = probe_nvidia_smi()
        .or_else(|| probe_macos_metal(ram_total_gb))
        .unwrap_or((AcceleratorKind::CpuOnly, 0.0, 0.0));

    HardwareSnapshot {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cpu_cores,
        cpu_brand,
        cpu_usage_pct,
        ram_total_gb,
        ram_used_gb,
        vram_total_gb,
        vram_used_gb,
        accelerator,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_profile_tier_cpu() {
        let plan = select_profile(0.0, 16.0, AcceleratorKind::CpuOnly);
        assert_eq!(plan.profile, HardwareProfile::TierCpu);
        assert_eq!(plan.max_batch, 1);
        assert_eq!(plan.max_k, 2);
        assert_eq!(plan.max_ctx, 4096);
        assert_eq!(plan.chunk_prefill_tokens, 512);
        assert_eq!(plan.embed_rerank_device, "cpu");
        assert_eq!(plan.precision_branch, PrecisionBranch::CpuFallback);
    }

    #[test]
    fn select_profile_tier_16g_t4_forces_cpu_embed_and_fp16() {
        let plan = select_profile(
            16.0,
            64.0,
            AcceleratorKind::Cuda {
                device_name: "Tesla T4".to_string(),
                compute_capability: Some("7.5".to_string()),
            },
        );
        assert_eq!(plan.profile, HardwareProfile::Tier16G);
        assert_eq!(plan.max_batch, 2);
        assert_eq!(plan.max_k, 3);
        assert_eq!(plan.max_ctx, 8192);
        assert_eq!(plan.chunk_prefill_tokens, 512);
        assert_eq!(plan.embed_rerank_device, "cpu");
        assert_eq!(plan.precision_branch, PrecisionBranch::Fp16NoTf32);
    }

    #[test]
    fn select_profile_tier_24g_rtx_4090() {
        let plan = select_profile(
            24.0,
            64.0,
            AcceleratorKind::Cuda {
                device_name: "RTX 4090".to_string(),
                compute_capability: Some("8.9".to_string()),
            },
        );
        assert_eq!(plan.profile, HardwareProfile::Tier24G);
        assert_eq!(plan.max_batch, 4);
        assert_eq!(plan.max_k, 4);
        assert_eq!(plan.max_ctx, 16384);
        assert_eq!(plan.chunk_prefill_tokens, 512);
        assert_eq!(plan.embed_rerank_device, "gpu");
        assert_eq!(plan.precision_branch, PrecisionBranch::Bf16Fp8);
    }

    #[test]
    fn select_profile_tier_48g_plus_h100() {
        let plan = select_profile(
            80.0,
            256.0,
            AcceleratorKind::Cuda {
                device_name: "NVIDIA H100".to_string(),
                compute_capability: Some("9.0".to_string()),
            },
        );
        assert_eq!(plan.profile, HardwareProfile::Tier48GPlus);
        assert_eq!(plan.max_batch, 8);
        assert_eq!(plan.max_k, 4);
        assert_eq!(plan.max_ctx, 32768);
        assert_eq!(plan.chunk_prefill_tokens, 512);
        assert_eq!(plan.embed_rerank_device, "gpu");
        assert_eq!(plan.precision_branch, PrecisionBranch::Bf16Fp8);
    }

    #[test]
    fn select_profile_mac_16gb_unified_maps_to_tier_cpu_with_clear_label() {
        let plan = select_profile(
            11.2,
            16.0,
            AcceleratorKind::Metal {
                device_name: "Apple M4".to_string(),
            },
        );
        assert_eq!(plan.profile, HardwareProfile::TierCpu);
        assert_eq!(
            plan.display_profile_label(),
            "Tier-16G-Unified (Metal 4B Q4, embed=cpu)"
        );
        assert_eq!(plan.embed_rerank_device, "cpu");
        assert_eq!(plan.precision_branch, PrecisionBranch::MetalGguf);
    }
}
