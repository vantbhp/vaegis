use crate::commands::{run_host_harness_impl, set_minimize_to_tray_setting};
use crate::vault::{load_desktop_settings, local_audit_trail_path};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Manager};
use tokio::sync::watch;
use vaegis_core::{append_audit_entry, sha256_hex, AlertTier, AuditEventInput};

pub const TRAY_ICON_ID: &str = "vaegis-tray";
const MENU_OPEN_ID: &str = "tray-open-vaegis";
const MENU_TOGGLE_WATCH_ID: &str = "tray-toggle-watch";
const MENU_QUIT_ID: &str = "tray-quit-vaegis";
const DEFAULT_TOOLTIP: &str = "VAegis — Air-Gapped Security Appliance (NET TX: 0 B)";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayWatchStatusDto {
    pub enabled: bool,
    pub interval_secs: u64,
    pub target_host_id: Option<String>,
    pub target_label: String,
    pub minimize_to_tray: bool,
    pub cycle_count: u64,
    pub last_run_utc: Option<String>,
    pub last_alert_count: usize,
    pub last_urgent_count: usize,
    pub last_status_note: String,
}

struct TrayWatchRuntime {
    enabled: bool,
    interval_secs: u64,
    target_host_id: Option<String>,
    minimize_to_tray: bool,
    cycle_count: u64,
    last_run_utc: Option<String>,
    last_alert_count: usize,
    last_urgent_count: usize,
    last_status_note: String,
    stop_tx: Option<watch::Sender<bool>>,
    app_handle: Option<AppHandle>,
}

impl Default for TrayWatchRuntime {
    fn default() -> Self {
        let minimize_to_tray = load_desktop_settings().minimize_to_tray;
        Self {
            enabled: false,
            interval_secs: 60,
            target_host_id: None,
            minimize_to_tray,
            cycle_count: 0,
            last_run_utc: None,
            last_alert_count: 0,
            last_urgent_count: 0,
            last_status_note: "Idle — Read-Only Appliance Ready (NET TX: 0 B)".to_string(),
            stop_tx: None,
            app_handle: None,
        }
    }
}

static TRAY_STATE: OnceLock<Mutex<TrayWatchRuntime>> = OnceLock::new();

fn state_lock() -> &'static Mutex<TrayWatchRuntime> {
    TRAY_STATE.get_or_init(|| Mutex::new(TrayWatchRuntime::default()))
}

fn resolve_target_label(target_host_id: Option<&str>) -> String {
    let Some(host_id) = target_host_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return "Local Host".to_string();
    };
    let settings = load_desktop_settings();
    settings
        .saved_hosts
        .into_iter()
        .find(|h| h.id == host_id)
        .map(|h| format!("{} ({})", h.label, h.ssh_target))
        .unwrap_or_else(|| "Local Host".to_string())
}

fn snapshot_status(rt: &TrayWatchRuntime) -> TrayWatchStatusDto {
    TrayWatchStatusDto {
        enabled: rt.enabled,
        interval_secs: rt.interval_secs,
        target_host_id: rt.target_host_id.clone(),
        target_label: resolve_target_label(rt.target_host_id.as_deref()),
        minimize_to_tray: rt.minimize_to_tray,
        cycle_count: rt.cycle_count,
        last_run_utc: rt.last_run_utc.clone(),
        last_alert_count: rt.last_alert_count,
        last_urgent_count: rt.last_urgent_count,
        last_status_note: rt.last_status_note.clone(),
    }
}

pub fn get_tray_watch_status_impl() -> TrayWatchStatusDto {
    let guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
    snapshot_status(&guard)
}

pub fn should_minimize_to_tray() -> bool {
    let guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
    guard.minimize_to_tray
}

fn update_tray_tooltip(app: Option<&AppHandle>, tooltip: &str) {
    if let Some(handle) = app {
        if let Some(tray) = handle.tray_by_id(TRAY_ICON_ID) {
            let _ = tray.set_tooltip(Some(tooltip));
        }
    }
}

fn sanitize_notification_text(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(240)
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

/// Lightweight OS-native desktop notification helper (zero external Tauri plugins).
pub fn send_native_notification(title: &str, body: &str) {
    let safe_title = sanitize_notification_text(title);
    let safe_body = sanitize_notification_text(body);

    #[cfg(target_os = "macos")]
    {
        let script = format!("display notification \"{safe_body}\" with title \"{safe_title}\"");
        let _ = std::process::Command::new("osascript")
            .args(["-e", &script])
            .output();
    }

    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("notify-send")
            .args(["--app-name=VAegis", &safe_title, &safe_body])
            .output();
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (safe_title, safe_body);
    }
}

fn execute_single_watch_cycle(target_host_id: Option<String>) -> Result<(usize, usize, String, u64), String> {
    let settings = load_desktop_settings();
    let matched_host = target_host_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|id| settings.saved_hosts.into_iter().find(|h| h.id == id));

    let report = if let Some(host) = matched_host {
        run_host_harness_impl(
            "ssh_ro".to_string(),
            Some(host.ssh_target),
            host.log_file,
            None,
            None,
            None,
            Some(host.strict_host_key),
            None,
        )?
    } else {
        run_host_harness_impl(
            "local".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )?
    };

    let mut suspect_or_urgent = 0usize;
    let mut urgent_only = 0usize;
    for finding in &report.findings {
        match finding.tier {
            AlertTier::L3Urgent => {
                suspect_or_urgent += 1;
                urgent_only += 1;
            }
            AlertTier::L2Suspect => {
                suspect_or_urgent += 1;
            }
            AlertTier::L1Noise => {}
        }
    }

    if let Some(audit_path) = local_audit_trail_path() {
        let _ = append_audit_entry(
            &audit_path,
            &AuditEventInput {
                actor_mode: "watch".to_string(),
                action: "tray_watch_cycle".to_string(),
                target_sha256: sha256_hex(report.target.as_bytes()),
                verdict_summary: format!(
                    "{} watch: {} total findings ({} L2/L3, {} quarantined)",
                    report.mode,
                    report.findings.len(),
                    suspect_or_urgent,
                    report.prompt_injection_quarantined_count
                ),
                redaction_count: report.secrets_redacted_count,
                net_tx_bytes: report.telemetry_egress_bytes,
            },
        );
    }

    Ok((
        suspect_or_urgent,
        urgent_only,
        report.target,
        report.telemetry_egress_bytes,
    ))
}

fn spawn_watch_loop(interval_secs: u64, target_host_id: Option<String>) -> watch::Sender<bool> {
    let (tx, mut rx) = watch::channel(false);
    let interval = Duration::from_secs(interval_secs.clamp(15, 3600));

    tauri::async_runtime::spawn(async move {
        loop {
            if *rx.borrow() {
                break;
            }

            let target_clone = target_host_id.clone();
            let cycle_res =
                tauri::async_runtime::spawn_blocking(move || execute_single_watch_cycle(target_clone))
                    .await;

            let now_str = Timestamp::now().to_string();
            let mut notify_payload: Option<(String, String)> = None;
            let mut tooltip_update: Option<(Option<AppHandle>, String)> = None;

            {
                let mut guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
                if !guard.enabled {
                    break;
                }
                guard.cycle_count = guard.cycle_count.saturating_add(1);
                guard.last_run_utc = Some(now_str);

                match cycle_res {
                    Ok(Ok((l2_l3_count, l3_count, target_name, egress_bytes))) => {
                        guard.last_alert_count = l2_l3_count;
                        guard.last_urgent_count = l3_count;
                        guard.last_status_note = if l2_l3_count > 0 {
                            format!(
                                "Cycle #{} ({target_name}): {l2_l3_count} L2/L3 alert(s) detected",
                                guard.cycle_count
                            )
                        } else {
                            format!(
                                "Cycle #{} ({target_name}): Clean (NET TX: {egress_bytes} B)",
                                guard.cycle_count
                            )
                        };
                        let tooltip = if l2_l3_count > 0 {
                            format!(
                                "VAegis Watch — {l2_l3_count} L2/L3 Alert(s) on {target_name} (NET TX: {egress_bytes} B)"
                            )
                        } else {
                            format!(
                                "VAegis Watch Active — Cycle #{} Clean (NET TX: {egress_bytes} B)",
                                guard.cycle_count
                            )
                        };
                        tooltip_update = Some((guard.app_handle.clone(), tooltip));
                        if l2_l3_count > 0 {
                            notify_payload = Some((
                                "VAegis Security Alert".to_string(),
                                format!(
                                    "{l2_l3_count} L2/L3 finding(s) ({l3_count} urgent) on {target_name}. Open VAegis Harness for read-only evidence."
                                ),
                            ));
                        }
                    }
                    Ok(Err(err)) => {
                        guard.last_status_note =
                            format!("Cycle #{} warning: {err}", guard.cycle_count);
                        tooltip_update = Some((
                            guard.app_handle.clone(),
                            format!("VAegis Watch — Cycle #{} error", guard.cycle_count),
                        ));
                    }
                    Err(join_err) => {
                        guard.last_status_note =
                            format!("Cycle #{} task error: {join_err}", guard.cycle_count);
                    }
                }
            }

            if let Some((handle, tip)) = tooltip_update {
                update_tray_tooltip(handle.as_ref(), &tip);
            }
            if let Some((title, body)) = notify_payload {
                let _ = tauri::async_runtime::spawn_blocking(move || {
                    send_native_notification(&title, &body);
                })
                .await;
            }

            tokio::select! {
                _ = tokio::time::sleep(interval) => {},
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    tx
}

pub fn set_background_watch_impl(
    enabled: bool,
    interval_secs: Option<u64>,
    target_host_id: Option<String>,
    minimize_to_tray: Option<bool>,
) -> Result<TrayWatchStatusDto, String> {
    if let Some(min_tray) = minimize_to_tray {
        let _ = set_minimize_to_tray_setting(min_tray);
    }

    let (status_dto, app_handle, tooltip) = {
        let mut guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
        if let Some(secs) = interval_secs {
            guard.interval_secs = secs.clamp(15, 3600);
        }
        if let Some(host_id) = target_host_id {
            let trimmed = host_id.trim();
            guard.target_host_id = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if let Some(min_tray) = minimize_to_tray {
            guard.minimize_to_tray = min_tray;
        }

        // Stop any existing background loop cleanly before reconfiguring.
        if let Some(prev_tx) = guard.stop_tx.take() {
            let _ = prev_tx.send(true);
        }

        guard.enabled = enabled;
        if enabled {
            let secs = guard.interval_secs;
            let host = guard.target_host_id.clone();
            guard.last_status_note = format!(
                "Background Watch active every {secs}s ({})",
                resolve_target_label(host.as_deref())
            );
            guard.stop_tx = Some(spawn_watch_loop(secs, host));
            let tip = format!("VAegis — Background Watch Active ({secs}s · NET TX: 0 B)");
            (snapshot_status(&guard), guard.app_handle.clone(), tip)
        } else {
            guard.last_status_note =
                "Background Watch paused — Air-Gapped Appliance Ready (NET TX: 0 B)".to_string();
            (
                snapshot_status(&guard),
                guard.app_handle.clone(),
                DEFAULT_TOOLTIP.to_string(),
            )
        }
    };

    update_tray_tooltip(app_handle.as_ref(), &tooltip);
    Ok(status_dto)
}

pub fn toggle_background_watch_from_tray() {
    let currently_enabled = {
        let guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
        guard.enabled
    };
    let _ = set_background_watch_impl(!currently_enabled, None, None, None);
}

pub fn stop_background_watch_on_exit() {
    let mut guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
    guard.enabled = false;
    if let Some(tx) = guard.stop_tx.take() {
        let _ = tx.send(true);
    }
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

pub fn setup_tray(app: &App) -> tauri::Result<()> {
    {
        let mut guard = state_lock().lock().unwrap_or_else(|p| p.into_inner());
        guard.app_handle = Some(app.handle().clone());
        guard.minimize_to_tray = load_desktop_settings().minimize_to_tray;
    }

    let open_item = MenuItemBuilder::with_id(MENU_OPEN_ID, "Open VAegis").build(app)?;
    let toggle_watch_item =
        MenuItemBuilder::with_id(MENU_TOGGLE_WATCH_ID, "Toggle Background Watch").build(app)?;
    let quit_item = MenuItemBuilder::with_id(MENU_QUIT_ID, "Quit VAegis").build(app)?;

    let menu = MenuBuilder::new(app)
        .item(&open_item)
        .item(&toggle_watch_item)
        .separator()
        .item(&quit_item)
        .build()?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ICON_ID)
        .menu(&menu)
        .tooltip(DEFAULT_TOOLTIP)
        .show_menu_on_left_click(false)
        .on_menu_event(|app_handle, event| match event.id().as_ref() {
            MENU_OPEN_ID => show_main_window(app_handle),
            MENU_TOGGLE_WATCH_ID => toggle_background_watch_from_tray(),
            MENU_QUIT_ID => {
                stop_background_watch_on_exit();
                app_handle.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder.build(app)?;
    Ok(())
}
