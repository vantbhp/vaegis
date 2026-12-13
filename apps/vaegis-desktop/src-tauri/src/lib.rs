pub mod commands;
pub mod vault;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            vault::init_desktop_settings_on_startup();
            #[cfg(target_os = "macos")]
            {
                use tauri::{Manager, TitleBarStyle};
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.set_title_bar_style(TitleBarStyle::Overlay);
                    let _ = window.set_focus();
                }
            }
            #[cfg(not(target_os = "macos"))]
            let _ = app;
            Ok(())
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
            commands::run_host_harness,
            commands::test_ssh_connection,
            commands::pick_log_file,
            commands::get_harness_templates,
            commands::get_saved_hosts,
            commands::save_host_profile,
            commands::delete_host_profile,
            commands::get_suppressions,
            commands::toggle_suppression,
        ])
        .run(tauri::generate_context!())
        .expect("error while running VAegis Community Desktop");
}
