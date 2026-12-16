pub mod commands;
pub mod tray;
pub mod vault;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            vault::init_desktop_settings_on_startup();
            if let Err(err) = tray::setup_tray(app) {
                eprintln!("[vaegis-desktop] warning: tray icon setup failed: {err}");
            }
            #[cfg(target_os = "macos")]
            {
                use tauri::{Manager, TitleBarStyle};
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.set_title_bar_style(TitleBarStyle::Overlay);
                    let _ = window.set_focus();
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if tray::should_minimize_to_tray() {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    tray::stop_background_watch_on_exit();
                    commands::cancel_active_log_analysis();
                    commands::shutdown_managed_local_llm();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_system_telemetry,
            commands::set_vault_root_override,
            commands::scan_directory,
            commands::run_demo_scan,
            commands::pick_scan_directory,
            commands::run_guard_check,
            commands::search_offline_rag,
            commands::get_rag_status,
            commands::export_scan_report,
            commands::export_harness_report,
            commands::load_arena_benchmarks,
            commands::get_aibom_and_licenses,
            commands::verify_vault_artifacts,
            commands::verify_local_audit_log,
            commands::read_audit_trail,
            commands::read_file_context_cmd,
            commands::list_baseline_entries,
            commands::mute_finding_with_ttl,
            commands::unmute_baseline_entry,
            commands::discover_and_audit_ide_mcp,
            commands::preview_install_vaegis_mcp_cmd,
            commands::apply_install_vaegis_mcp_cmd,
            commands::pick_model_file,
            commands::import_local_model_cmd,
            commands::explain_finding_local_llm,
            commands::get_local_llm_status,
            commands::start_local_llm,
            commands::stop_local_llm,
            commands::set_perf_profile,
            commands::run_local_benchmark,
            commands::get_tray_watch_status,
            commands::set_background_watch,
            commands::run_host_harness,
            commands::test_ssh_connection,
            commands::pick_log_file,
            commands::get_harness_templates,
            commands::get_saved_hosts,
            commands::save_host_profile,
            commands::delete_host_profile,
            commands::get_fleet_hosts,
            commands::save_fleet_host,
            commands::delete_fleet_host,
            commands::import_ssh_config_hosts,
            commands::run_fleet_harness_cmd,
            commands::get_suppressions,
            commands::toggle_suppression,
            commands::send_local_chat_message,
            commands::cancel_local_chat,
            commands::reset_local_chat_session,
            commands::get_local_chat_session_status,
            commands::pick_log_files,
            commands::analyze_log_files,
            commands::cancel_log_analysis,
            commands::slice_log_window,
            commands::export_log_report,
            commands::get_mcp_proxy_shield_info,
            commands::list_canary_entries,
            commands::emit_canary_pack,
            commands::delete_canary_entry,
            commands::build_workspace_exposure_graph,
        ])
        .build(tauri::generate_context!())
        .expect("error while building VAegis Community Desktop")
        .run(|_app_handle, event| {
            if let tauri::RunEvent::Exit = event {
                tray::stop_background_watch_on_exit();
                commands::cancel_active_log_analysis();
                commands::shutdown_managed_local_llm();
            }
        });
}
