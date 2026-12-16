//! Non-blocking background worker thread for the VAegis TUI.
//!
//! Responsibilities:
//! - Periodically refreshes local `sysinfo` CPU/RAM telemetry every 2 seconds.
//! - Runs read-only static rescans (`R`) without freezing the terminal UI.
//! - Optionally polls live host/network harness checks when `LiveWatchConfig` is attached.
//! - Shuts down cleanly on `Drop` via `WorkerCommand::Shutdown`.

use crate::canary::active_canary_markers;
use crate::fleet::{run_fleet_harness, FleetHostEntry, FleetReport};
use crate::guard_deterministic::{DeterministicScanner, ScanOptions};
use crate::guard_onnx::{
    AiGuardConfig, AiGuardEngine, GuardEngineMode, PINNED_GUARD_ONNX_SHA256,
    PINNED_GUARD_TOKENIZER_SHA256,
};
use crate::local_chat::{
    stream_guarded_chat_turn, ChatTurnOptions, ChatTurnResult, EphemeralChatSession,
};
use crate::log_forensics::{
    analyze_log_files, slice_log_window, LogAnalyzeOptions, LogForensicReport, LogForensicsError,
    LogProgress, LogSliceWindow, SshLogStreamConfig,
};
use crate::models::{ScanSummary, Tier};
use crate::network_harness::{run_harness, HarnessConfig, HarnessReport};
use crate::paths::{default_platform_paths, discover_local_models};
use crate::rag_offline::{default_vn_compliance_docs, OfflineRagIndex};
use crate::runtime::probe_local_llm_health;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use sysinfo::System;

const TELEMETRY_INTERVAL: Duration = Duration::from_secs(2);
const POLL_SLICE: Duration = Duration::from_millis(200);

/// Optional live host/network polling configuration attached to the TUI worker.
#[derive(Debug, Clone)]
pub struct LiveWatchConfig {
    pub harness_config: HarnessConfig,
    pub poll_interval_secs: u64,
}

impl LiveWatchConfig {
    pub fn new(harness_config: HarnessConfig, poll_interval_secs: u64) -> Self {
        Self {
            harness_config,
            poll_interval_secs: poll_interval_secs.max(2),
        }
    }
}

/// Commands dispatched from the TUI event loop to the background worker.
#[derive(Debug)]
pub enum WorkerCommand {
    TriggerRescan {
        scan_path: PathBuf,
        tier: Tier,
        options: ScanOptions,
    },
    TriggerLivePoll {
        config: HarnessConfig,
    },
    TriggerFleetPoll {
        hosts: Vec<FleetHostEntry>,
        concurrency: usize,
        timeout_secs: u64,
        known_hosts: Option<PathBuf>,
    },
    UpdateLiveWatch(Option<LiveWatchConfig>),
    ReloadGuardEngine {
        model_path: Option<PathBuf>,
        models_dir: Option<PathBuf>,
        threshold: f32,
    },
    CheckLlmHealth {
        endpoint: String,
        model_path: Option<PathBuf>,
        models_dir: Option<PathBuf>,
    },
    SendChatTurn {
        session: EphemeralChatSession,
        user_input: String,
        options: ChatTurnOptions,
        cancel: Arc<AtomicBool>,
    },
    AnalyzeLargeLog {
        sources: Vec<String>,
        options: LogAnalyzeOptions,
        guard_model_path: Option<PathBuf>,
        cancel: Arc<AtomicBool>,
    },
    SliceLogWindow {
        source: String,
        line_number: u64,
        byte_offset: Option<u64>,
        radius: usize,
        ssh: Option<SshLogStreamConfig>,
        guard_model_path: Option<PathBuf>,
    },
    RefreshTelemetry,
    Shutdown,
}

/// Asynchronous events emitted by the background worker back to the TUI event loop.
#[derive(Debug)]
pub enum WorkerEvent {
    TelemetryUpdate {
        cpu_pct: f32,
        ram_used_gb: f32,
        ram_total_gb: f32,
    },
    RescanComplete {
        summary: Box<ScanSummary>,
    },
    RescanFailed {
        error: String,
    },
    LivePollComplete {
        report: Box<HarnessReport>,
    },
    LivePollFailed {
        error: String,
    },
    FleetPollComplete {
        report: Box<FleetReport>,
    },
    GuardEngineReloaded {
        mode: GuardEngineMode,
        sha256_verified: bool,
        latency_ms: Option<f32>,
        fallback_reason: Option<String>,
        status_note: String,
    },
    LlmHealthChecked {
        online: bool,
        detail: String,
        model_provenance_badge: String,
        model_is_official: Option<bool>,
    },
    ChatChunk {
        delta: String,
        ttft_ms: Option<f64>,
        decode_tok_per_sec: Option<f64>,
    },
    ChatComplete {
        result: Box<ChatTurnResult>,
        updated_session: Box<EphemeralChatSession>,
    },
    ChatError {
        error: String,
    },
    LogAnalysisProgress {
        progress: LogProgress,
    },
    LogAnalysisComplete {
        report: Box<LogForensicReport>,
    },
    LogAnalysisFailed {
        error: String,
        cancelled: bool,
    },
    LogSliceLoaded {
        window: Box<LogSliceWindow>,
    },
    LogSliceFailed {
        error: String,
    },
}

/// Handle to the background TUI worker thread. Cleanly shuts down and joins on `Drop`.
pub struct TuiWorker {
    cmd_tx: Sender<WorkerCommand>,
    evt_rx: Receiver<WorkerEvent>,
    handle: Option<JoinHandle<()>>,
}

impl TuiWorker {
    /// Spawns the lightweight background worker thread.
    pub fn spawn(live_watch: Option<LiveWatchConfig>) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (evt_tx, evt_rx) = mpsc::channel::<WorkerEvent>();

        let handle = thread::Builder::new()
            .name("vaegis-tui-worker".to_string())
            .spawn(move || worker_loop(cmd_rx, evt_tx, live_watch))
            .ok();

        Self {
            cmd_tx,
            evt_rx,
            handle,
        }
    }

    /// Sends a command to the background worker without blocking.
    pub fn send(&self, cmd: WorkerCommand) -> bool {
        self.cmd_tx.send(cmd).is_ok()
    }

    /// Non-blocking drain of the next available `WorkerEvent`.
    pub fn try_recv(&self) -> Option<WorkerEvent> {
        self.evt_rx.try_recv().ok()
    }

    /// Signals the worker thread to exit without blocking interactive TUI shutdown on in-flight
    /// SSH/Fleet/ONNX calls. Takes the `JoinHandle` so `Drop` also exits immediately.
    pub fn signal_shutdown_detached(&mut self) {
        let _ = self.cmd_tx.send(WorkerCommand::Shutdown);
        let _ = self.handle.take();
    }

    /// Explicitly stops and joins the worker thread (used by deterministic tests).
    pub fn shutdown(&mut self) {
        let _ = self.cmd_tx.send(WorkerCommand::Shutdown);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for TuiWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn sample_sysinfo(sys: &mut Option<System>) -> Option<WorkerEvent> {
    let s = match sys.as_mut() {
        Some(existing) => existing,
        None => {
            *sys = System::new_all().ok();
            sys.as_mut()?
        }
    };
    s.refresh_memory();
    s.refresh_cpu_usage();
    let bytes_per_gib = 1024.0_f64 * 1024.0 * 1024.0;
    let ram_total_gb = (s.total_memory() as f64 / bytes_per_gib) as f32;
    let ram_used_gb = (s.used_memory() as f64 / bytes_per_gib) as f32;
    let cpu_pct = s.global_cpu_usage();
    Some(WorkerEvent::TelemetryUpdate {
        cpu_pct,
        ram_used_gb,
        ram_total_gb,
    })
}

fn worker_loop(
    cmd_rx: Receiver<WorkerCommand>,
    evt_tx: Sender<WorkerEvent>,
    mut live_watch: Option<LiveWatchConfig>,
) {
    let mut sys: Option<System> = None;
    let mut last_telemetry = Instant::now();
    let mut last_live_poll = Instant::now();
    let mut last_guard_engine: Option<Arc<AiGuardEngine>> = None;
    let mut cached_rag_index: Option<Arc<OfflineRagIndex>> = None;

    loop {
        match cmd_rx.recv_timeout(POLL_SLICE) {
            Ok(WorkerCommand::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(WorkerCommand::RefreshTelemetry) => {
                if let Some(evt) = sample_sysinfo(&mut sys) {
                    if evt_tx.send(evt).is_err() {
                        break;
                    }
                }
                last_telemetry = Instant::now();
            }
            Ok(WorkerCommand::TriggerRescan {
                scan_path,
                tier,
                options,
            }) => {
                let scanner = DeterministicScanner::new();
                let outcome =
                    match scanner.scan_directory_with_options(&scan_path, tier, &options) {
                        Ok(summary) => WorkerEvent::RescanComplete {
                            summary: Box::new(summary),
                        },
                        Err(err) => WorkerEvent::RescanFailed {
                            error: err.to_string(),
                        },
                    };
                if evt_tx.send(outcome).is_err() {
                    break;
                }
            }
            Ok(WorkerCommand::TriggerLivePoll { config }) => {
                let outcome = match run_harness(&config) {
                    Ok(report) => WorkerEvent::LivePollComplete {
                        report: Box::new(report),
                    },
                    Err(err) => WorkerEvent::LivePollFailed {
                        error: err.to_string(),
                    },
                };
                if evt_tx.send(outcome).is_err() {
                    break;
                }
                last_live_poll = Instant::now();
            }
            Ok(WorkerCommand::TriggerFleetPoll {
                hosts,
                concurrency,
                timeout_secs,
                known_hosts,
            }) => {
                let report = run_fleet_harness(
                    &hosts,
                    concurrency,
                    timeout_secs,
                    known_hosts.as_deref(),
                );
                if evt_tx
                    .send(WorkerEvent::FleetPollComplete {
                        report: Box::new(report),
                    })
                    .is_err()
                {
                    break;
                }
            }
            Ok(WorkerCommand::UpdateLiveWatch(new_watch)) => {
                live_watch = new_watch;
                last_live_poll = Instant::now();
            }
            Ok(WorkerCommand::ReloadGuardEngine {
                model_path,
                models_dir,
                threshold,
            }) => {
                let (outcome, loaded_engine) = reload_guard_engine(model_path, models_dir, threshold);
                last_guard_engine = loaded_engine;
                if evt_tx.send(outcome).is_err() {
                    break;
                }
            }
            Ok(WorkerCommand::CheckLlmHealth {
                endpoint,
                model_path,
                models_dir,
            }) => {
                let tx = evt_tx.clone();
                let _ = thread::Builder::new()
                    .name("vaegis-tui-llm-health".to_string())
                    .spawn(move || {
                        let health = probe_local_llm_health(&endpoint);
                        let detail = if health.ready {
                            format!("{} ({})", health.engine_kind, health.detail)
                        } else {
                            health.detail
                        };
                        let resolved_gguf = model_path
                            .filter(|p| p.is_file())
                            .or_else(|| {
                                models_dir
                                    .as_deref()
                                    .and_then(|d| discover_local_models(d).preferred_llm_gguf)
                            });
                        let (badge, is_official) = match resolved_gguf
                            .as_deref()
                            .and_then(|p| crate::runtime::classify_llm_gguf_provenance(p).ok())
                        {
                            Some(prov) => (
                                prov.badge_label,
                                Some(
                                    prov.status
                                        == crate::runtime::ModelProvenanceStatus::OfficialVerified,
                                ),
                            ),
                            None => ("NO GGUF".to_string(), None),
                        };
                        let _ = tx.send(WorkerEvent::LlmHealthChecked {
                            online: health.ready,
                            detail,
                            model_provenance_badge: badge,
                            model_is_official: is_official,
                        });
                    });
            }
            Ok(WorkerCommand::SendChatTurn {
                mut session,
                user_input,
                options,
                cancel,
            }) => {
                if options.use_rag && cached_rag_index.is_none() {
                    if let Ok(index) = OfflineRagIndex::build_in_ram(default_vn_compliance_docs()) {
                        cached_rag_index = Some(Arc::new(index));
                    }
                }
                let guard_arc = last_guard_engine.clone();
                let rag_arc = if options.use_rag {
                    cached_rag_index.clone()
                } else {
                    None
                };
                let tx = evt_tx.clone();
                let spawn_res = thread::Builder::new()
                    .name("vaegis-tui-chat-stream".to_string())
                    .spawn(move || {
                        let chunk_tx = tx.clone();
                        let outcome = stream_guarded_chat_turn(
                            &mut session,
                            &user_input,
                            &options,
                            guard_arc.as_deref(),
                            rag_arc.as_deref(),
                            &cancel,
                            move |chunk| {
                                if !chunk.done {
                                    let _ = chunk_tx.send(WorkerEvent::ChatChunk {
                                        delta: chunk.delta,
                                        ttft_ms: chunk.ttft_ms,
                                        decode_tok_per_sec: chunk.decode_tok_per_sec,
                                    });
                                }
                            },
                        );
                        match outcome {
                            Ok(result) => {
                                let _ = tx.send(WorkerEvent::ChatComplete {
                                    result: Box::new(result),
                                    updated_session: Box::new(session),
                                });
                            }
                            Err(error) => {
                                let _ = tx.send(WorkerEvent::ChatError { error });
                            }
                        }
                    });
                if let Err(err) = spawn_res {
                    if evt_tx
                        .send(WorkerEvent::ChatError {
                            error: format!("Failed to spawn chat stream worker: {err}"),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            }
            Ok(WorkerCommand::AnalyzeLargeLog {
                sources,
                mut options,
                guard_model_path,
                cancel,
            }) => {
                let guard_arc = last_guard_engine.clone();
                let tx = evt_tx.clone();
                let spawn_res = thread::Builder::new()
                    .name("vaegis-tui-log-scan".to_string())
                    .spawn(move || {
                        let paths = default_platform_paths();
                        if let Ok(markers) = active_canary_markers(&paths.canary_registry_path()) {
                            for marker in markers {
                                if !options.canary_markers.contains(&marker) {
                                    options.canary_markers.push(marker);
                                }
                            }
                        }
                        let fallback_engine = if guard_arc.is_none() {
                            resolve_optional_guard_engine(guard_model_path)
                        } else {
                            None
                        };
                        let effective_guard = guard_arc.as_deref().or(fallback_engine.as_ref());
                        let prog_tx = tx.clone();
                        let mut last_progress_sent: Option<Instant> = None;
                        let throttle = Duration::from_millis(100);
                        let outcome = analyze_log_files(
                            &sources,
                            &options,
                            effective_guard,
                            &cancel,
                            move |progress| {
                                let is_final = progress
                                    .percent
                                    .is_some_and(|pct| pct >= 100.0 - f64::EPSILON);
                                let should_send = is_final
                                    || last_progress_sent
                                        .map(|prev| prev.elapsed() >= throttle)
                                        .unwrap_or(true);
                                if should_send {
                                    last_progress_sent = Some(Instant::now());
                                    let _ = prog_tx
                                        .send(WorkerEvent::LogAnalysisProgress { progress });
                                }
                            },
                        );
                        match outcome {
                            Ok(report) => {
                                let _ = tx.send(WorkerEvent::LogAnalysisComplete {
                                    report: Box::new(report),
                                });
                            }
                            Err(LogForensicsError::Cancelled { lines_processed }) => {
                                let _ = tx.send(WorkerEvent::LogAnalysisFailed {
                                    error: format!(
                                        "Cancelled after {lines_processed} lines"
                                    ),
                                    cancelled: true,
                                });
                            }
                            Err(err) => {
                                let _ = tx.send(WorkerEvent::LogAnalysisFailed {
                                    error: err.to_string(),
                                    cancelled: false,
                                });
                            }
                        }
                    });
                if let Err(err) = spawn_res {
                    if evt_tx
                        .send(WorkerEvent::LogAnalysisFailed {
                            error: format!("Failed to spawn log scan worker: {err}"),
                            cancelled: false,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            }
            Ok(WorkerCommand::SliceLogWindow {
                source,
                line_number,
                byte_offset,
                radius,
                ssh,
                guard_model_path,
            }) => {
                let guard_arc = last_guard_engine.clone();
                let tx = evt_tx.clone();
                let spawn_res = thread::Builder::new()
                    .name("vaegis-tui-log-slice".to_string())
                    .spawn(move || {
                        let fallback_engine = if guard_arc.is_none() {
                            resolve_optional_guard_engine(guard_model_path)
                        } else {
                            None
                        };
                        let effective_guard = guard_arc.as_deref().or(fallback_engine.as_ref());
                        match slice_log_window(
                            &source,
                            line_number,
                            byte_offset,
                            radius,
                            true,
                            effective_guard,
                            ssh.as_ref(),
                        ) {
                            Ok(window) => {
                                let _ = tx.send(WorkerEvent::LogSliceLoaded {
                                    window: Box::new(window),
                                });
                            }
                            Err(err) => {
                                let _ = tx.send(WorkerEvent::LogSliceFailed {
                                    error: err.to_string(),
                                });
                            }
                        }
                    });
                if let Err(err) = spawn_res {
                    if evt_tx
                        .send(WorkerEvent::LogSliceFailed {
                            error: format!("Failed to spawn log slice worker: {err}"),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
        }

        if last_telemetry.elapsed() >= TELEMETRY_INTERVAL {
            if let Some(evt) = sample_sysinfo(&mut sys) {
                if evt_tx.send(evt).is_err() {
                    break;
                }
            }
            last_telemetry = Instant::now();
        }

        if let Some(ref watch) = live_watch {
            let interval = Duration::from_secs(watch.poll_interval_secs.max(2));
            if last_live_poll.elapsed() >= interval {
                let outcome = match run_harness(&watch.harness_config) {
                    Ok(report) => WorkerEvent::LivePollComplete {
                        report: Box::new(report),
                    },
                    Err(err) => WorkerEvent::LivePollFailed {
                        error: err.to_string(),
                    },
                };
                if evt_tx.send(outcome).is_err() {
                    break;
                }
                last_live_poll = Instant::now();
            }
        }
    }
}

fn resolve_optional_guard_engine(model_path: Option<PathBuf>) -> Option<AiGuardEngine> {
    let path = model_path.filter(|p| p.is_file())?;
    let cfg = AiGuardConfig {
        model_path: Some(path),
        expected_sha256: Some(PINNED_GUARD_ONNX_SHA256.to_string()),
        expected_tokenizer_sha256: Some(PINNED_GUARD_TOKENIZER_SHA256.to_string()),
        ..Default::default()
    };
    AiGuardEngine::new(cfg).ok()
}

fn reload_guard_engine(
    model_path: Option<PathBuf>,
    models_dir: Option<PathBuf>,
    threshold: f32,
) -> (WorkerEvent, Option<Arc<AiGuardEngine>>) {
    let effective_path = model_path
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| {
            models_dir
                .as_deref()
                .and_then(|dir| discover_local_models(dir).preferred_guard_onnx)
        });

    let Some(path) = effective_path else {
        let reason = "no ONNX guard model configured or discovered".to_string();
        return (
            WorkerEvent::GuardEngineReloaded {
                mode: GuardEngineMode::DeterministicRegex,
                sha256_verified: false,
                latency_ms: None,
                fallback_reason: Some(reason),
                status_note: format!(
                    "Guard reloaded: REGEX fallback (threshold {:.2}; no ONNX model found)",
                    threshold
                ),
            },
            None,
        );
    };

    let cfg = AiGuardConfig {
        model_path: Some(path.clone()),
        expected_sha256: Some(PINNED_GUARD_ONNX_SHA256.to_string()),
        expected_tokenizer_sha256: Some(PINNED_GUARD_TOKENIZER_SHA256.to_string()),
        threshold,
        ..Default::default()
    };

    match AiGuardEngine::new(cfg) {
        Ok(engine) => {
            engine.warmup();
            let probe_start = Instant::now();
            let _ = engine.evaluate_uncached("vaegis health probe");
            let latency_ms = probe_start.elapsed().as_secs_f32() * 1000.0;
            let mode = engine.mode();
            let sha256_verified = engine.is_model_sha256_verified();
            let fallback_reason = engine.fallback_reason().map(str::to_string);
            let status_note = if mode == GuardEngineMode::OnnxCpu {
                format!(
                    "Guard hot-reloaded: ONNX CPU (SHA-256 verified, {:.1} ms, thr {:.2})",
                    latency_ms, threshold
                )
            } else {
                format!(
                    "Guard reloaded: REGEX fallback ({}; thr {:.2})",
                    fallback_reason.as_deref().unwrap_or("runtime fallback"),
                    threshold
                )
            };
            (
                WorkerEvent::GuardEngineReloaded {
                    mode,
                    sha256_verified,
                    latency_ms: Some(latency_ms),
                    fallback_reason,
                    status_note,
                },
                Some(Arc::new(engine)),
            )
        }
        Err(err) => {
            // Security invariant: NEVER silently ignore WeightSecurity / SHA-256 tamper failures.
            let reason = format!("SECURITY BLOCKED: {err}");
            (
                WorkerEvent::GuardEngineReloaded {
                    mode: GuardEngineMode::DeterministicRegex,
                    sha256_verified: false,
                    latency_ms: None,
                    fallback_reason: Some(reason),
                    status_note: format!("Guard reload BLOCKED (fail-closed): {err}"),
                },
                None,
            )
        }
    }
}
