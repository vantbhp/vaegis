//! Non-blocking background worker thread for the VAegis TUI.
//!
//! Responsibilities:
//! - Periodically refreshes local `sysinfo` CPU/RAM telemetry every 2 seconds.
//! - Runs read-only static rescans (`R`) without freezing the terminal UI.
//! - Optionally polls live host/network harness checks when `LiveWatchConfig` is attached.
//! - Shuts down cleanly on `Drop` via `WorkerCommand::Shutdown`.

use crate::fleet::{run_fleet_harness, FleetHostEntry, FleetReport};
use crate::guard_deterministic::{DeterministicScanner, ScanOptions};
use crate::models::{ScanSummary, Tier};
use crate::network_harness::{run_harness, HarnessConfig, HarnessReport};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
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

    /// Explicitly stops and joins the worker thread.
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
