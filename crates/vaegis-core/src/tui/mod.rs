use crate::config::{save_config, VaegisConfig};
use crate::guard_deterministic::{DeterministicScanner, ScanOptions};
use crate::guard_onnx::GuardEngineMode;
use crate::models::{
    Severity, TelemetrySnapshot, Tier, UiState, VerificationStatus, VerifiedAlert,
};
use crate::proxy::export_sarif;
use anyhow::{bail, Result};
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Clear, List, ListItem, ListState, Paragraph, Scrollbar, ScrollbarOrientation,
    ScrollbarState, Wrap,
};
use ratatui::{Frame, Terminal};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

// Basalt + Strata semantic accent palette (light & dark terminal safe)
const COLOR_EMERALD: Color = Color::Rgb(16, 185, 129);
const COLOR_AMBER: Color = Color::Rgb(217, 119, 6);
const COLOR_SLATE_MUTED: Color = Color::Rgb(100, 116, 139);
const COLOR_BORDER_DIM: Color = Color::DarkGray;
const COLOR_BORDER_ACTIVE: Color = Color::Cyan;
const COLOR_HEADER_BG: Color = Color::Rgb(15, 23, 42);
const COLOR_HEADER_FG: Color = Color::Rgb(241, 245, 249);
const MIN_TERMINAL_WIDTH: u16 = 60;
const MIN_TERMINAL_HEIGHT: u16 = 11;
const GUARD_THRESHOLD_PRESETS: [f32; 4] = [0.50, 0.65, 0.85, 0.95];
const SETTINGS_ROW_COUNT: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivePane {
    AlertFeed,
    AlertDetail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickFilter {
    All,
    CritHigh,
    Verified,
    Unverified,
}

impl QuickFilter {
    pub fn label(&self) -> &'static str {
        match self {
            QuickFilter::All => "1:All",
            QuickFilter::CritHigh => "2:Crit+High",
            QuickFilter::Verified => "3:Verified",
            QuickFilter::Unverified => "4:Unverified",
        }
    }
}

fn encode_base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Builds an OSC 52 terminal clipboard escape sequence for the given text.
pub fn format_osc52_clipboard(text: &str) -> String {
    format!("\x1b]52;c;{}\x07", encode_base64_std(text.as_bytes()))
}

/// Interactive and headless-testable Ratatui application state for VAegis.
pub struct TuiApp {
    pub tier: Tier,
    pub ui_state: UiState,
    pub alerts: Vec<VerifiedAlert>,
    pub selected_index: usize,
    pub list_state: ListState,
    pub detail_scroll: u16,
    pub active_pane: ActivePane,
    pub telemetry: TelemetrySnapshot,
    pub guard_mode: GuardEngineMode,
    pub guard_fallback_reason: Option<String>,
    pub no_color: bool,
    pub quick_filter: QuickFilter,
    pub filter_query: String,
    pub filter_input_active: bool,
    pub show_help_overlay: bool,
    pub show_settings: bool,
    pub settings_index: usize,
    pub config: VaegisConfig,
    pub config_path: Option<PathBuf>,
    pub audit_log_path: Option<PathBuf>,
    pub default_models_dir: Option<PathBuf>,
    pub settings_dirty: bool,
    pub status_message: Option<String>,
    pub should_quit: bool,
    pub last_copied_patch: Option<String>,
    pub export_requested: bool,
    pub rescan_requested: bool,
    pub scan_path: Option<PathBuf>,
    pub export_path: Option<PathBuf>,
    scan_options_dirty: bool,
    pending_osc52: Option<String>,
    last_feed_area: Rect,
    last_detail_area: Rect,
    last_detail_max_scroll: u16,
}

impl TuiApp {
    pub fn new(tier: Tier, alerts: Vec<VerifiedAlert>, telemetry: TelemetrySnapshot) -> Self {
        let ui_state = if alerts.is_empty() {
            UiState::Empty
        } else {
            UiState::Populated
        };
        let mut list_state = ListState::default();
        if !alerts.is_empty() {
            list_state.select(Some(0));
        }
        Self {
            tier,
            ui_state,
            alerts,
            selected_index: 0,
            list_state,
            detail_scroll: 0,
            active_pane: ActivePane::AlertFeed,
            telemetry,
            guard_mode: GuardEngineMode::DeterministicRegex,
            guard_fallback_reason: None,
            no_color: std::env::var_os("NO_COLOR").is_some(),
            quick_filter: QuickFilter::All,
            filter_query: String::new(),
            filter_input_active: false,
            show_help_overlay: false,
            show_settings: false,
            settings_index: 0,
            config: VaegisConfig::default(),
            config_path: None,
            audit_log_path: None,
            default_models_dir: None,
            settings_dirty: false,
            status_message: None,
            should_quit: false,
            last_copied_patch: None,
            export_requested: false,
            rescan_requested: false,
            scan_path: None,
            export_path: None,
            scan_options_dirty: false,
            pending_osc52: None,
            last_feed_area: Rect::default(),
            last_detail_area: Rect::default(),
            last_detail_max_scroll: 0,
        }
    }

    pub fn with_state(mut self, state: UiState) -> Self {
        self.ui_state = state;
        self
    }

    pub fn with_guard_mode(mut self, mode: GuardEngineMode) -> Self {
        self.guard_mode = mode;
        self
    }

    pub fn with_guard_fallback_reason(mut self, reason: Option<String>) -> Self {
        self.guard_fallback_reason = reason;
        self
    }

    pub fn with_no_color(mut self, no_color: bool) -> Self {
        self.no_color = no_color;
        self.config.no_color = no_color;
        self
    }

    pub fn with_config(
        mut self,
        config: VaegisConfig,
        config_path: Option<PathBuf>,
        audit_log_path: Option<PathBuf>,
    ) -> Self {
        self.no_color = config.no_color;
        self.config = config;
        self.config_path = config_path;
        self.audit_log_path = audit_log_path;
        self
    }

    pub fn with_models_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.default_models_dir = Some(path.into());
        self
    }

    pub fn with_scan_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.scan_path = Some(path.into());
        self
    }

    pub fn with_export_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.export_path = Some(path.into());
        self
    }

    pub fn take_pending_osc52(&mut self) -> Option<String> {
        self.pending_osc52.take()
    }

    fn sync_list_state(&mut self) {
        let len = self.filtered_alert_indices().len();
        if len == 0 {
            self.selected_index = 0;
            self.list_state.select(None);
        } else {
            if self.selected_index >= len {
                self.selected_index = len - 1;
            }
            self.list_state.select(Some(self.selected_index));
        }
    }

    fn select_alert_index(&mut self, idx: usize) {
        let len = self.filtered_alert_indices().len();
        if len == 0 {
            self.selected_index = 0;
            self.detail_scroll = 0;
            self.list_state.select(None);
            return;
        }
        let clamped = idx.min(len - 1);
        if clamped != self.selected_index {
            self.detail_scroll = 0;
        }
        self.selected_index = clamped;
        self.list_state.select(Some(clamped));
    }

    /// Executes a pending read-only rescan against `self.scan_path` if configured.
    pub fn execute_pending_rescan(&mut self) {
        if !self.rescan_requested {
            return;
        }
        self.rescan_requested = false;
        let Some(ref target) = self.scan_path else {
            self.status_message = Some(
                "No scan target configured (launch with --scan <PATH> to enable rescan)"
                    .to_string(),
            );
            return;
        };

        let scanner = DeterministicScanner::new();
        let options = ScanOptions {
            respect_gitignore: self.config.respect_gitignore,
            exclude_globs: self.config.exclude_globs.clone(),
            skip_tests: self.config.skip_tests,
        };
        match scanner.scan_directory_with_options(target, self.tier, &options) {
            Ok(summary) => {
                let alert_count = summary.active_verified_count();
                let files = summary.scanned_files;
                self.alerts = summary.alerts;
                self.telemetry.filtered_benign_count = summary.filtered_benign_count;
                self.selected_index = 0;
                self.detail_scroll = 0;
                self.sync_list_state();
                self.ui_state = if self.alerts.is_empty() {
                    UiState::Empty
                } else {
                    UiState::Populated
                };
                self.status_message = Some(format!(
                    "Rescan complete: {} verified alerts across {} files (read-only)",
                    alert_count, files
                ));
            }
            Err(err) => {
                self.status_message = Some(format!("Rescan failed: {}", err));
            }
        }
    }

    /// Writes verified alerts as SARIF 2.1.0 JSON to `self.export_path` (or `vaegis-report.sarif.json`).
    pub fn execute_pending_export(&mut self) {
        if !self.export_requested {
            return;
        }
        self.export_requested = false;
        let dest = self
            .export_path
            .clone()
            .unwrap_or_else(|| PathBuf::from("vaegis-report.sarif.json"));
        let sarif = export_sarif(&self.alerts);
        match serde_json::to_string_pretty(&sarif)
            .map_err(anyhow::Error::from)
            .and_then(|json| {
                fs::write(&dest, format!("{}\n", json)).map_err(anyhow::Error::from)
            }) {
            Ok(()) => {
                self.status_message = Some(format!(
                    "Exported SARIF 2.1.0 report ({} alerts) -> {}",
                    self.active_verified_count(),
                    dest.display()
                ));
            }
            Err(err) => {
                self.status_message = Some(format!(
                    "SARIF export failed for {}: {}",
                    dest.display(),
                    err
                ));
            }
        }
    }

    pub fn active_verified_count(&self) -> usize {
        self.alerts
            .iter()
            .filter(|a| a.verification_status.is_verified() && !a.false_positive)
            .count()
    }

    pub fn unverified_count(&self) -> usize {
        self.alerts
            .iter()
            .filter(|a| !a.verification_status.is_verified() && !a.false_positive)
            .count()
    }

    /// Indices into `self.alerts` matching the active `quick_filter` and live `/` `filter_query`.
    pub fn filtered_alert_indices(&self) -> Vec<usize> {
        let needle = self.filter_query.trim().to_ascii_lowercase();
        self.alerts
            .iter()
            .enumerate()
            .filter(|(_, a)| {
                let quick_ok = match self.quick_filter {
                    QuickFilter::All => true,
                    QuickFilter::CritHigh => {
                        matches!(a.severity, Severity::Critical | Severity::High)
                    }
                    QuickFilter::Verified => a.verification_status.is_verified(),
                    QuickFilter::Unverified => !a.verification_status.is_verified(),
                };
                if !quick_ok {
                    return false;
                }
                if needle.is_empty() {
                    return true;
                }
                a.title.to_ascii_lowercase().contains(&needle)
                    || a.cwe_id.to_ascii_lowercase().contains(&needle)
                    || a.evidence.file_path.to_ascii_lowercase().contains(&needle)
                    || a.id.to_ascii_lowercase().contains(&needle)
                    || a.cve_id
                        .as_deref()
                        .map(|c| c.to_ascii_lowercase().contains(&needle))
                        .unwrap_or(false)
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn clamp_selection(&mut self) {
        let prev = self.selected_index;
        self.sync_list_state();
        if self.selected_index != prev {
            self.detail_scroll = 0;
        }
    }

    pub fn selected_alert(&self) -> Option<&VerifiedAlert> {
        let indices = self.filtered_alert_indices();
        let real_idx = *indices.get(self.selected_index)?;
        self.alerts.get(real_idx)
    }

    fn selected_alert_mut(&mut self) -> Option<&mut VerifiedAlert> {
        let indices = self.filtered_alert_indices();
        let real_idx = *indices.get(self.selected_index)?;
        self.alerts.get_mut(real_idx)
    }

    /// Processes a full `KeyEvent` including `Ctrl+C` quit handling.
    pub fn handle_key_event(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            self.should_quit = true;
            return;
        }
        self.handle_key(key.code);
    }

    /// Processes mouse wheel scrolling and pane/row left-click selection.
    pub fn handle_mouse(&mut self, mouse: MouseEvent) {
        if self.show_help_overlay || self.show_settings || self.ui_state != UiState::Populated {
            return;
        }
        let col = mouse.column;
        let row = mouse.row;
        let in_rect = |r: Rect| {
            r.width > 0
                && r.height > 0
                && col >= r.x
                && col < r.x.saturating_add(r.width)
                && row >= r.y
                && row < r.y.saturating_add(r.height)
        };

        match mouse.kind {
            MouseEventKind::ScrollDown => {
                let scroll_detail = if in_rect(self.last_detail_area) {
                    true
                } else if in_rect(self.last_feed_area) {
                    false
                } else {
                    self.active_pane == ActivePane::AlertDetail
                };
                if scroll_detail {
                    self.detail_scroll = self
                        .detail_scroll
                        .saturating_add(3)
                        .min(self.last_detail_max_scroll.max(self.detail_scroll.saturating_add(3)));
                } else {
                    let len = self.filtered_alert_indices().len();
                    if len > 0 {
                        let next = (self.selected_index + 1).min(len - 1);
                        self.select_alert_index(next);
                    }
                }
            }
            MouseEventKind::ScrollUp => {
                let scroll_detail = if in_rect(self.last_detail_area) {
                    true
                } else if in_rect(self.last_feed_area) {
                    false
                } else {
                    self.active_pane == ActivePane::AlertDetail
                };
                if scroll_detail {
                    self.detail_scroll = self.detail_scroll.saturating_sub(3);
                } else {
                    let prev = self.selected_index.saturating_sub(1);
                    self.select_alert_index(prev);
                }
            }
            MouseEventKind::Down(MouseButton::Left) => {
                if in_rect(self.last_feed_area) {
                    self.active_pane = ActivePane::AlertFeed;
                    let inner_top = self.last_feed_area.y.saturating_add(1);
                    let inner_bottom = self
                        .last_feed_area
                        .y
                        .saturating_add(self.last_feed_area.height.saturating_sub(1));
                    if row >= inner_top && row < inner_bottom {
                        let clicked_row =
                            self.list_state.offset() + (row - inner_top) as usize;
                        let len = self.filtered_alert_indices().len();
                        if clicked_row < len {
                            self.select_alert_index(clicked_row);
                        }
                    }
                } else if in_rect(self.last_detail_area) {
                    self.active_pane = ActivePane::AlertDetail;
                }
            }
            _ => {}
        }
    }

    /// Processes TUI keybindings:
    /// - `/` live filter input mode (`Enter` apply, `Esc` clear)
    /// - `1..4` quick filters (`All`, `Crit+High`, `Verified`, `Unverified`)
    /// - `?` compact keybinding help overlay
    /// - `j/k/Up/Down/PageUp/PageDown/g/G` routed to `active_pane`
    /// - `Esc` clears active filter or closes help overlay (never immediately quits; `q`/`Ctrl+C` quit)
    pub fn handle_key(&mut self, code: KeyCode) {
        // 1. Live `/` filter input mode
        if self.filter_input_active {
            match code {
                KeyCode::Esc => {
                    self.filter_query.clear();
                    self.filter_input_active = false;
                    self.selected_index = 0;
                    self.detail_scroll = 0;
                    self.sync_list_state();
                    self.status_message = Some("Filter cleared".to_string());
                }
                KeyCode::Enter => {
                    self.filter_input_active = false;
                    self.clamp_selection();
                    let count = self.filtered_alert_indices().len();
                    self.status_message = Some(format!(
                        "Filter '{}' active ({} matching alerts)",
                        self.filter_query, count
                    ));
                }
                KeyCode::Backspace => {
                    self.filter_query.pop();
                    self.clamp_selection();
                }
                KeyCode::Char(c) => {
                    self.filter_query.push(c);
                    self.clamp_selection();
                }
                _ => {}
            }
            return;
        }

        // 2. Help overlay active
        if self.show_help_overlay {
            match code {
                KeyCode::Char('?') | KeyCode::Esc | KeyCode::Enter => {
                    self.show_help_overlay = false;
                }
                KeyCode::Char('s') => {
                    self.show_help_overlay = false;
                    self.show_settings = true;
                }
                KeyCode::Char('q') => {
                    self.should_quit = true;
                }
                _ => {}
            }
            return;
        }

        // 2b. Interactive Settings modal active
        if self.show_settings {
            match code {
                KeyCode::Esc | KeyCode::Char('s') => {
                    self.show_settings = false;
                }
                KeyCode::Char('q') => {
                    self.should_quit = true;
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    self.settings_index = (self.settings_index + 1) % SETTINGS_ROW_COUNT;
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.settings_index = if self.settings_index == 0 {
                        SETTINGS_ROW_COUNT - 1
                    } else {
                        self.settings_index - 1
                    };
                }
                KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Right | KeyCode::Char('l') => {
                    self.cycle_selected_setting(true);
                }
                KeyCode::Left | KeyCode::Char('h') => {
                    self.cycle_selected_setting(false);
                }
                KeyCode::Char('w') => {
                    self.save_settings_to_disk();
                }
                _ => {}
            }
            return;
        }

        // 3. Standard navigation & triage keys
        match code {
            KeyCode::Char('q') => {
                self.should_quit = true;
            }
            KeyCode::Esc => {
                if !self.filter_query.is_empty() {
                    self.filter_query.clear();
                    self.selected_index = 0;
                    self.detail_scroll = 0;
                    self.sync_list_state();
                    self.status_message = Some("Filter cleared".to_string());
                } else if self.quick_filter != QuickFilter::All {
                    self.quick_filter = QuickFilter::All;
                    self.selected_index = 0;
                    self.detail_scroll = 0;
                    self.sync_list_state();
                    self.status_message = Some("Quick filter reset: All alerts".to_string());
                } else {
                    self.status_message =
                        Some("Press [q] or Ctrl+C to quit VAegis TUI".to_string());
                }
            }
            KeyCode::Char('?') => {
                self.show_help_overlay = true;
                self.show_settings = false;
            }
            KeyCode::Char('s') => {
                self.show_settings = true;
                self.show_help_overlay = false;
            }
            KeyCode::Char('/') => {
                self.filter_input_active = true;
                self.status_message =
                    Some("Live filter mode: type query, [Enter] apply, [Esc] clear".to_string());
            }
            KeyCode::Char('1') => {
                self.quick_filter = QuickFilter::All;
                self.selected_index = 0;
                self.detail_scroll = 0;
                self.sync_list_state();
                self.status_message = Some("Quick filter: All alerts".to_string());
            }
            KeyCode::Char('2') => {
                self.quick_filter = QuickFilter::CritHigh;
                self.selected_index = 0;
                self.detail_scroll = 0;
                self.sync_list_state();
                self.status_message = Some("Quick filter: Critical + High".to_string());
            }
            KeyCode::Char('3') => {
                self.quick_filter = QuickFilter::Verified;
                self.selected_index = 0;
                self.detail_scroll = 0;
                self.sync_list_state();
                self.status_message = Some("Quick filter: Verified evidence only".to_string());
            }
            KeyCode::Char('4') => {
                self.quick_filter = QuickFilter::Unverified;
                self.selected_index = 0;
                self.detail_scroll = 0;
                self.sync_list_state();
                self.status_message = Some("Quick filter: Unverified findings only".to_string());
            }
            KeyCode::Char('j') | KeyCode::Down => match self.active_pane {
                ActivePane::AlertFeed => {
                    let len = self.filtered_alert_indices().len();
                    if len > 0 {
                        let next = (self.selected_index + 1) % len;
                        self.select_alert_index(next);
                    }
                }
                ActivePane::AlertDetail => {
                    self.detail_scroll = self.detail_scroll.saturating_add(1);
                }
            },
            KeyCode::Char('k') | KeyCode::Up => match self.active_pane {
                ActivePane::AlertFeed => {
                    let len = self.filtered_alert_indices().len();
                    if len > 0 {
                        let prev = if self.selected_index == 0 {
                            len - 1
                        } else {
                            self.selected_index - 1
                        };
                        self.select_alert_index(prev);
                    }
                }
                ActivePane::AlertDetail => {
                    self.detail_scroll = self.detail_scroll.saturating_sub(1);
                }
            },
            KeyCode::PageDown => match self.active_pane {
                ActivePane::AlertFeed => {
                    let len = self.filtered_alert_indices().len();
                    if len > 0 {
                        let next = (self.selected_index + 10).min(len - 1);
                        self.select_alert_index(next);
                    }
                }
                ActivePane::AlertDetail => {
                    self.detail_scroll = self.detail_scroll.saturating_add(10);
                }
            },
            KeyCode::PageUp => match self.active_pane {
                ActivePane::AlertFeed => {
                    let prev = self.selected_index.saturating_sub(10);
                    self.select_alert_index(prev);
                }
                ActivePane::AlertDetail => {
                    self.detail_scroll = self.detail_scroll.saturating_sub(10);
                }
            },
            KeyCode::Char('g') | KeyCode::Home => match self.active_pane {
                ActivePane::AlertFeed => {
                    self.select_alert_index(0);
                }
                ActivePane::AlertDetail => {
                    self.detail_scroll = 0;
                }
            },
            KeyCode::Char('G') | KeyCode::End => match self.active_pane {
                ActivePane::AlertFeed => {
                    let len = self.filtered_alert_indices().len();
                    if len > 0 {
                        self.select_alert_index(len - 1);
                    }
                }
                ActivePane::AlertDetail => {
                    self.detail_scroll = self.last_detail_max_scroll;
                }
            },
            KeyCode::Tab => {
                self.active_pane = match self.active_pane {
                    ActivePane::AlertFeed => ActivePane::AlertDetail,
                    ActivePane::AlertDetail => ActivePane::AlertFeed,
                };
            }
            KeyCode::Char('c') => {
                if let Some(alert) = self.selected_alert().cloned() {
                    let diff = alert.remediation.unified_diff.clone();
                    self.pending_osc52 = Some(format_osc52_clipboard(&diff));
                    self.last_copied_patch = Some(diff);
                    self.status_message = Some(format!(
                        "Copied Read-Only patch for {} via OSC 52 clipboard (not applied to disk)",
                        alert.id
                    ));
                } else {
                    self.status_message = Some("No alert selected to copy".to_string());
                }
            }
            KeyCode::Char('f') => {
                if let Some(alert) = self.selected_alert_mut() {
                    alert.false_positive = !alert.false_positive;
                    let label = if alert.false_positive {
                        "marked False Positive"
                    } else {
                        "restored to Active"
                    };
                    let id = alert.id.clone();
                    self.status_message = Some(format!("{} {}", id, label));
                }
            }
            KeyCode::Char('r') => {
                self.rescan_requested = true;
                if self.scan_path.is_some() {
                    self.status_message = Some("Rescan requested (read-only)...".to_string());
                } else {
                    self.status_message = Some(
                        "No scan target configured (launch with --scan <PATH> to enable rescan)"
                            .to_string(),
                    );
                }
            }
            KeyCode::Char('e') => {
                self.export_requested = true;
                let dest = self
                    .export_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "vaegis-report.sarif.json".to_string());
                self.status_message = Some(format!("Exporting SARIF 2.1.0 to {}...", dest));
            }
            _ => {}
        }
    }

    fn cycle_selected_setting(&mut self, forward: bool) {
        match self.settings_index {
            0 => {
                let current_idx = GUARD_THRESHOLD_PRESETS
                    .iter()
                    .position(|&v| (v - self.config.guard_threshold).abs() < 0.01);
                let next_idx = match (current_idx, forward) {
                    (Some(i), true) => (i + 1) % GUARD_THRESHOLD_PRESETS.len(),
                    (Some(i), false) => {
                        if i == 0 {
                            GUARD_THRESHOLD_PRESETS.len() - 1
                        } else {
                            i - 1
                        }
                    }
                    (None, true) => GUARD_THRESHOLD_PRESETS
                        .iter()
                        .position(|&v| v > self.config.guard_threshold)
                        .unwrap_or(0),
                    (None, false) => GUARD_THRESHOLD_PRESETS
                        .iter()
                        .rposition(|&v| v < self.config.guard_threshold)
                        .unwrap_or(GUARD_THRESHOLD_PRESETS.len() - 1),
                };
                self.config.guard_threshold = GUARD_THRESHOLD_PRESETS[next_idx];
                self.settings_dirty = true;
                self.status_message = Some(if self.config.locale == "vi" {
                    format!(
                        "Ngưỡng Guard: {:.2} (nhấn [w] để lưu config.toml)",
                        self.config.guard_threshold
                    )
                } else {
                    format!(
                        "Guard threshold set to {:.2} (press [w] to save config.toml)",
                        self.config.guard_threshold
                    )
                });
            }
            1 => {
                self.config.skip_tests = !self.config.skip_tests;
                self.settings_dirty = true;
                self.scan_options_dirty = true;
                let state = if self.config.skip_tests { "ON" } else { "OFF" };
                self.status_message = Some(if self.config.locale == "vi" {
                    format!("Bỏ qua file test (#[cfg(test)]): {state} (nhấn [w] để lưu & quét lại)")
                } else {
                    format!("Skip tests (#[cfg(test)]): {state} (press [w] to save & rescan)")
                });
            }
            2 => {
                self.config.respect_gitignore = !self.config.respect_gitignore;
                self.settings_dirty = true;
                self.scan_options_dirty = true;
                let state = if self.config.respect_gitignore {
                    "ON"
                } else {
                    "OFF"
                };
                self.status_message = Some(if self.config.locale == "vi" {
                    format!("Tuân thủ .gitignore / .vaegisignore: {state}")
                } else {
                    format!("Respect .gitignore / .vaegisignore: {state}")
                });
            }
            3 => {
                self.config.ssh_strict_host_key = !self.config.ssh_strict_host_key;
                self.settings_dirty = true;
                let state = if self.config.ssh_strict_host_key {
                    "ON"
                } else {
                    "OFF"
                };
                self.status_message = Some(if self.config.locale == "vi" {
                    format!("Khóa máy chủ SSH nghiêm ngặt: {state}")
                } else {
                    format!("SSH Strict Host Key: {state}")
                });
            }
            4 => {
                self.config.no_color = !self.config.no_color;
                self.no_color = self.config.no_color;
                self.settings_dirty = true;
                let mode = if self.no_color {
                    "Monochrome (NO_COLOR)"
                } else {
                    "Auto"
                };
                self.status_message = Some(if self.config.locale == "vi" {
                    format!("Chế độ màu: {mode}")
                } else {
                    format!("Color mode: {mode}")
                });
            }
            5 => {
                self.config.locale = if self.config.locale == "vi" {
                    "en".to_string()
                } else {
                    "vi".to_string()
                };
                self.settings_dirty = true;
                self.status_message = Some(if self.config.locale == "vi" {
                    "Đã chuyển ngôn ngữ sang Tiếng Việt (vi) — nhấn [w] để lưu".to_string()
                } else {
                    "Switched language to English (en) — press [w] to save".to_string()
                });
            }
            _ => {}
        }
    }

    fn save_settings_to_disk(&mut self) {
        let Some(ref path) = self.config_path else {
            self.status_message = Some(if self.config.locale == "vi" {
                "Chưa có đường dẫn config.toml để lưu".to_string()
            } else {
                "No config path configured; cannot save config.toml".to_string()
            });
            return;
        };

        match save_config(path, &self.config) {
            Ok(()) => {
                self.settings_dirty = false;
                if self.scan_options_dirty && self.scan_path.is_some() {
                    self.rescan_requested = true;
                }
                self.scan_options_dirty = false;
                self.status_message = Some(format!("Saved settings to {}", path.display()));
            }
            Err(err) => {
                self.status_message = Some(format!(
                    "Failed to save settings to {}: {}",
                    path.display(),
                    err
                ));
            }
        }
    }

    fn style_fg(&self, color: Color) -> Style {
        if self.no_color {
            Style::default()
        } else {
            Style::default().fg(color)
        }
    }

    fn style_fg_bold(&self, color: Color) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(color).add_modifier(Modifier::BOLD)
        }
    }

    fn style_header(&self, color: Color, bold: bool) -> Style {
        if self.no_color {
            let mut s = Style::default().add_modifier(Modifier::REVERSED);
            if bold {
                s = s.add_modifier(Modifier::BOLD);
            }
            s
        } else {
            let mut s = Style::default().fg(color).bg(COLOR_HEADER_BG);
            if bold {
                s = s.add_modifier(Modifier::BOLD);
            }
            s
        }
    }

    fn style_emphasis(&self) -> Style {
        // Light & dark terminal safe: never paints Color::White onto an unpainted background.
        if self.no_color {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Reset).add_modifier(Modifier::BOLD)
        }
    }

    fn severity_color(sev: Severity) -> Color {
        match sev {
            Severity::Critical => Color::Red,
            Severity::High => Color::LightRed,
            Severity::Medium => COLOR_AMBER,
            Severity::Low => Color::Cyan,
            Severity::Info => COLOR_SLATE_MUTED,
        }
    }

    fn verification_badge(status: &VerificationStatus) -> (&'static str, Color) {
        match status {
            VerificationStatus::Verified => ("[✓ VER]", COLOR_EMERALD),
            VerificationStatus::UnverifiedHallucination(_) => ("[? UNV]", COLOR_AMBER),
        }
    }

    pub fn render(&mut self, frame: &mut Frame) {
        let area = frame.area();
        self.last_feed_area = Rect::default();
        self.last_detail_area = Rect::default();

        // Minimum terminal size guard
        if area.width < MIN_TERMINAL_WIDTH || area.height < MIN_TERMINAL_HEIGHT {
            let msg = Paragraph::new(vec![
                Line::from(Span::styled(
                    format!("Resize terminal (>= {}x{})", MIN_TERMINAL_WIDTH, MIN_TERMINAL_HEIGHT),
                    self.style_emphasis(),
                )),
                Line::from(format!("Current size: {}x{}", area.width, area.height)),
                Line::from("Press [q] to quit."),
            ])
            .block(
                Block::default()
                    .title(" VAEGIS [READ-ONLY] ")
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(COLOR_BORDER_ACTIVE)),
            )
            .wrap(Wrap { trim: false });
            frame.render_widget(msg, area);
            return;
        }

        self.sync_list_state();

        let root_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Min(8),
                Constraint::Length(2),
            ])
            .split(area);

        self.render_header(frame, root_chunks[0]);

        match &self.ui_state.clone() {
            UiState::Loading(msg) => {
                let loading = Paragraph::new(vec![
                    Line::from(""),
                    Line::from(Span::styled(
                        format!("  Loading: {}", msg),
                        self.style_fg_bold(Color::Cyan),
                    )),
                    Line::from("  Air-gapped read-only pipeline initializing (0 bytes external egress)..."),
                ])
                .block(
                    Block::default()
                        .title(" STATUS: LOADING ")
                        .borders(Borders::ALL)
                        .border_style(self.style_fg(Color::Cyan)),
                )
                .wrap(Wrap { trim: false });
                frame.render_widget(loading, root_chunks[1]);
            }
            UiState::Empty => {
                let empty = Paragraph::new(vec![
                    Line::from(""),
                    Line::from(Span::styled(
                        "  0 Verified Alerts",
                        self.style_fg_bold(COLOR_EMERALD),
                    )),
                    Line::from("  Target workspace passed deterministic Layer-1 & Guard checks."),
                    Line::from("  Press [r] to rescan, [?] for help, or [q] to quit."),
                ])
                .block(
                    Block::default()
                        .title(" ALERT FEED (EMPTY) ")
                        .borders(Borders::ALL)
                        .border_style(self.style_fg(COLOR_EMERALD)),
                )
                .wrap(Wrap { trim: false });
                frame.render_widget(empty, root_chunks[1]);
            }
            UiState::Error(err_msg) => {
                let err_box = Paragraph::new(vec![
                    Line::from(""),
                    Line::from(Span::styled(
                        format!("  Error: {}", err_msg),
                        self.style_fg_bold(Color::Red),
                    )),
                    Line::from("  Verify target path permissions or snapshot integrity, then press [r] to retry."),
                ])
                .block(
                    Block::default()
                        .title(" STATUS: ERROR ")
                        .borders(Borders::ALL)
                        .border_style(self.style_fg(Color::Red)),
                )
                .wrap(Wrap { trim: false });
                frame.render_widget(err_box, root_chunks[1]);
            }
            UiState::Populated => {
                if area.width >= 110 {
                    self.render_wide_layout(frame, root_chunks[1]);
                } else {
                    self.render_compact_layout(frame, root_chunks[1]);
                }
            }
        }

        self.render_footer(frame, root_chunks[2]);

        if self.show_settings {
            self.render_settings_overlay(frame, area);
        } else if self.show_help_overlay {
            self.render_help_overlay(frame, area);
        }
    }

    /// Compact 1-line top status bar (Basalt + Strata style):
    /// `VAEGIS [READ-ONLY] │ AIR-GAP: 0 B │ GUARD: <ONNX CPU / REGEX> │ VERIFIED: N  UNVERIFIED: M`
    fn render_header(&self, frame: &mut Frame, area: Rect) {
        let verified = self.active_verified_count();
        let unverified = self.unverified_count();
        let guard_label = match (self.guard_mode, &self.guard_fallback_reason) {
            (GuardEngineMode::DeterministicRegex, Some(_)) => "REGEX (fallback)",
            _ => self.guard_mode.short_label(),
        };
        let engine = self.tier.display_engine_banner(self.telemetry.loop_k);

        let core_text = format!(
            "VAEGIS [READ-ONLY] │ AIR-GAP: {} B │ GUARD: {} │ VERIFIED: {}  UNVERIFIED: {}",
            self.telemetry.net_tx_bytes, guard_label, verified, unverified
        );

        let bar_bg = if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default().bg(COLOR_HEADER_BG)
        };

        let mut spans = vec![
            Span::styled("VAEGIS [READ-ONLY]", self.style_header(COLOR_HEADER_FG, true)),
            Span::styled(" │ ", self.style_header(COLOR_BORDER_DIM, false)),
            Span::styled(
                format!("AIR-GAP: {} B", self.telemetry.net_tx_bytes),
                self.style_header(COLOR_EMERALD, true),
            ),
            Span::styled(" │ ", self.style_header(COLOR_BORDER_DIM, false)),
            Span::styled(
                format!("GUARD: {}", guard_label),
                self.style_header(
                    if self.guard_fallback_reason.is_some()
                        && self.guard_mode == GuardEngineMode::DeterministicRegex
                    {
                        COLOR_AMBER
                    } else {
                        Color::Cyan
                    },
                    false,
                ),
            ),
            Span::styled(" │ ", self.style_header(COLOR_BORDER_DIM, false)),
            Span::styled(
                format!("VERIFIED: {}", verified),
                self.style_header(COLOR_EMERALD, true),
            ),
            Span::styled("  ", bar_bg),
            Span::styled(
                format!("UNVERIFIED: {}", unverified),
                self.style_header(
                    if unverified > 0 {
                        COLOR_AMBER
                    } else {
                        COLOR_SLATE_MUTED
                    },
                    true,
                ),
            ),
        ];

        let right_text = format!(" │ {}", engine);
        let used_chars = core_text.chars().count();
        let right_chars = right_text.chars().count();
        if used_chars + right_chars <= area.width as usize {
            let pad = (area.width as usize).saturating_sub(used_chars + right_chars);
            if pad > 0 {
                spans.push(Span::styled(" ".repeat(pad), bar_bg));
            }
            spans.push(Span::styled(
                right_text,
                self.style_header(COLOR_SLATE_MUTED, false),
            ));
        }

        let header = Paragraph::new(Line::from(spans)).style(bar_bg);
        frame.render_widget(header, area);
    }

    fn render_wide_layout(&mut self, frame: &mut Frame, area: Rect) {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(36), Constraint::Percentage(64)])
            .split(area);

        // Left pane: Alert Feed on top, compact 2-line telemetry strip (4 rows w/ borders) at bottom
        let left_rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(6), Constraint::Length(4)])
            .split(cols[0]);

        self.render_alert_feed(frame, left_rows[0]);
        self.render_telemetry_strip(frame, left_rows[1]);
        self.render_alert_detail(frame, cols[1]);
    }

    fn render_compact_layout(&mut self, frame: &mut Frame, area: Rect) {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(6), Constraint::Length(4)])
            .split(area);

        match self.active_pane {
            ActivePane::AlertFeed => self.render_alert_feed(frame, rows[0]),
            ActivePane::AlertDetail => self.render_alert_detail(frame, rows[0]),
        }
        self.render_telemetry_strip(frame, rows[1]);
    }

    fn render_alert_feed(&mut self, frame: &mut Frame, area: Rect) {
        self.last_feed_area = area;
        let border_color = if self.active_pane == ActivePane::AlertFeed {
            COLOR_BORDER_ACTIVE
        } else {
            COLOR_BORDER_DIM
        };

        let indices = self.filtered_alert_indices();
        let filter_suffix = if self.filter_input_active {
            format!(" /{}_", self.filter_query)
        } else if !self.filter_query.is_empty() {
            format!(" /{}", self.filter_query)
        } else {
            String::new()
        };
        let title = format!(
            " ALERT FEED [{}]{} ({}/{}) ",
            self.quick_filter.label(),
            filter_suffix,
            indices.len(),
            self.alerts.len()
        );

        let items: Vec<ListItem> = if indices.is_empty() {
            vec![ListItem::new(Line::from(Span::styled(
                "  No alerts match current filter (press 1 or Esc)",
                self.style_fg(COLOR_SLATE_MUTED),
            )))]
        } else {
            indices
                .iter()
                .enumerate()
                .filter_map(|(pos, &real_idx)| {
                    let a = self.alerts.get(real_idx)?;
                    let marker = if pos == self.selected_index { ">" } else { " " };
                    let (ver_label, ver_color) = Self::verification_badge(&a.verification_status);
                    let fp_tag = if a.false_positive { " [FP]" } else { "" };
                    let sev_style = self.style_fg_bold(Self::severity_color(a.severity));
                    let ver_style = self.style_fg_bold(ver_color);
                    let title_style = if pos == self.selected_index {
                        self.style_emphasis()
                    } else {
                        Style::default()
                    };

                    Some(ListItem::new(Line::from(vec![
                        Span::raw(format!("{} ", marker)),
                        Span::styled(format!("{} ", ver_label), ver_style),
                        Span::styled(format!("[{}] ", a.severity.as_str()), sev_style),
                        Span::styled(format!("{}{}", a.title, fp_tag), title_style),
                    ])))
                })
                .collect()
        };

        let list = List::new(items)
            .block(
                Block::default()
                    .title(title)
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(border_color)),
            )
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD));
        frame.render_stateful_widget(list, area, &mut self.list_state);
    }

    /// Compact 2-line telemetry strip (`CPU / RAM / VRAM / NET TX: 0 B`) at bottom of left pane.
    fn render_telemetry_strip(&self, frame: &mut Frame, area: Rect) {
        let t = &self.telemetry;
        let line1 = Line::from(vec![
            Span::styled(
                format!("CPU {:>4.1}%", t.cpu_pct),
                self.style_fg(Color::Cyan),
            ),
            Span::styled(" / ", self.style_fg(COLOR_BORDER_DIM)),
            Span::styled(
                format!("RAM {:.1}/{:.1}G", t.ram_used_gb, t.ram_total_gb),
                self.style_fg(COLOR_EMERALD),
            ),
            Span::styled(" / ", self.style_fg(COLOR_BORDER_DIM)),
            Span::styled(
                format!("VRAM {:.1}/{:.1}G", t.vram_used_gb, t.vram_total_gb),
                self.style_fg(COLOR_AMBER),
            ),
        ]);
        let mut line2_spans = vec![
            Span::styled(
                format!("NET TX: {} B", t.net_tx_bytes),
                self.style_fg_bold(COLOR_EMERALD),
            ),
            Span::styled(" │ ", self.style_fg(COLOR_BORDER_DIM)),
            Span::styled(
                format!("k={} │ DB: {}", t.loop_k, t.local_db_version),
                self.style_fg(COLOR_SLATE_MUTED),
            ),
        ];
        if let Some(ref reason) = self.guard_fallback_reason {
            if self.guard_mode == GuardEngineMode::DeterministicRegex {
                let compact_reason: String = reason.chars().take(28).collect();
                line2_spans.push(Span::styled(" │ ", self.style_fg(COLOR_BORDER_DIM)));
                line2_spans.push(Span::styled(
                    format!("Fallback: {}", compact_reason),
                    self.style_fg(COLOR_AMBER),
                ));
            }
        }
        let line2 = Line::from(line2_spans);

        let strip = Paragraph::new(vec![line1, line2]).block(
            Block::default()
                .title(" TELEMETRY ")
                .borders(Borders::ALL)
                .border_style(self.style_fg(COLOR_BORDER_DIM)),
        );
        frame.render_widget(strip, area);
    }

    fn render_alert_detail(&mut self, frame: &mut Frame, area: Rect) {
        self.last_detail_area = area;
        let border_color = if self.active_pane == ActivePane::AlertDetail {
            COLOR_BORDER_ACTIVE
        } else {
            COLOR_BORDER_DIM
        };

        let block = Block::default()
            .title(" ALERT DETAIL ")
            .borders(Borders::ALL)
            .border_style(self.style_fg(border_color));

        let Some(alert) = self.selected_alert().cloned() else {
            self.last_detail_max_scroll = 0;
            let empty = Paragraph::new("Select an alert from ALERT FEED.").block(block);
            frame.render_widget(empty, area);
            return;
        };

        let (ver_label, ver_color) = Self::verification_badge(&alert.verification_status);
        let mut lines = Vec::new();

        // Title + Severity + Real Verification Badge
        let sev_badge_style = if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .bg(Self::severity_color(alert.severity))
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD)
        };
        let mut badge_spans = vec![
            Span::styled(format!(" {} ", alert.severity.as_str()), sev_badge_style),
            Span::raw(" "),
            Span::styled(ver_label, self.style_fg_bold(ver_color)),
            Span::raw(" "),
            Span::styled(alert.title.clone(), self.style_emphasis()),
        ];
        if alert.false_positive {
            badge_spans.push(Span::styled(
                " [FALSE POSITIVE]",
                self.style_fg(COLOR_AMBER),
            ));
        }
        lines.push(Line::from(badge_spans));

        let mitre = alert.mitre_attack.as_deref().unwrap_or("N/A");
        let cve = alert.cve_id.as_deref().unwrap_or("-");
        let vn_tags: String = alert
            .compliance_tags
            .iter()
            .map(|t| format!("[{}]", t.code()))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push(Line::from(vec![
            Span::styled(
                format!("CWE: {}  │  CVE: {}  │  MITRE: {}  │  ", alert.cwe_id, cve, mitre),
                self.style_fg(COLOR_SLATE_MUTED),
            ),
            Span::styled(vn_tags, self.style_fg(Color::Cyan)),
        ]));
        lines.push(Line::from(""));

        // Evidence header reflecting REAL `alert.verification_status` (no hardcoded "[✓ Verified]")
        lines.push(Line::from(vec![
            Span::styled("Evidence ", self.style_emphasis()),
            Span::styled(ver_label, self.style_fg_bold(ver_color)),
            Span::styled(
                format!(
                    "  {}:{}-{}",
                    alert.evidence.file_path, alert.evidence.line_start, alert.evidence.line_end
                ),
                self.style_fg(COLOR_SLATE_MUTED),
            ),
        ]));
        if let VerificationStatus::UnverifiedHallucination(reason) = &alert.verification_status {
            lines.push(Line::from(Span::styled(
                format!("  Warning: unverified finding ({})", reason),
                self.style_fg(COLOR_AMBER),
            )));
        }
        for (offset, code_line) in alert.evidence.code_lines.iter().enumerate() {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  {:>4} | ", alert.evidence.line_start + offset),
                    self.style_fg(COLOR_BORDER_DIM),
                ),
                // Light & dark terminal safe (no Color::Yellow on unpainted default bg)
                Span::styled(code_line.clone(), self.style_fg(Color::Cyan)),
            ]));
        }
        lines.push(Line::from(""));

        // Why it matters
        lines.push(Line::from(Span::styled(
            "Why it matters",
            self.style_emphasis(),
        )));
        lines.push(Line::from(format!("  {}", alert.why_it_matters)));
        lines.push(Line::from(""));

        // Read-Only Remediation Diff
        lines.push(Line::from(Span::styled(
            format!("Read-Only Remediation (Diff) — {}", alert.remediation.title),
            self.style_emphasis(),
        )));
        for removed in &alert.remediation.removed_lines {
            lines.push(Line::from(Span::styled(
                format!("  - {}", removed),
                self.style_fg(Color::Red),
            )));
        }
        for added in &alert.remediation.added_lines {
            lines.push(Line::from(Span::styled(
                format!("  + {}", added),
                self.style_fg(COLOR_EMERALD),
            )));
        }

        let inner_height = area.height.saturating_sub(2).max(1) as usize;
        let total_lines = lines.len();
        let max_scroll = total_lines.saturating_sub(inner_height) as u16;
        self.last_detail_max_scroll = max_scroll;
        if self.detail_scroll > max_scroll {
            self.detail_scroll = max_scroll;
        }

        let detail = Paragraph::new(lines)
            .block(block)
            .scroll((self.detail_scroll, 0))
            .wrap(Wrap { trim: false });
        frame.render_widget(detail, area);

        if total_lines > inner_height {
            let mut scrollbar_state = ScrollbarState::new(total_lines)
                .position(self.detail_scroll as usize);
            let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .style(self.style_fg(COLOR_SLATE_MUTED));
            frame.render_stateful_widget(scrollbar, area, &mut scrollbar_state);
        }
    }

    fn render_footer(&self, frame: &mut Frame, area: Rect) {
        let width = area.width as usize;
        let nav_bar = if width >= 137 {
            "[j/k] Nav [/] Filter [1-4] Quick [c] Copy [f] FP [r] Rescan [e] SARIF [s] Settings [Tab] Pane [?] Help [q] Quit | 0 bytes sent externally"
        } else if width >= 112 {
            "[j/k] Nav [/] Filter [1-4] Quick [c] Copy [f] FP [r] Rescan [e] SARIF [s] Settings [Tab] Pane [?] Help [q] Quit"
        } else if width >= 100 {
            "[j/k] Nav [/] Filter [1-4] Quick [c] Copy [f] FP [r] Rescan [e] SARIF [s] Settings [?] Help [q] Quit"
        } else if width >= 74 {
            "[j/k] Nav [/] Filter [1-4] Quick [s] Settings [Tab] Pane [?] Help [q] Quit"
        } else {
            "[j/k] Nav [/] Filter [s] Settings [?] Help [q] Quit"
        };

        let is_vi = self.config.locale == "vi";
        let status = if self.filter_input_active {
            if is_vi {
                format!("Lọc: /{}_  (Enter=áp dụng, Esc=xóa)", self.filter_query)
            } else {
                format!("Filter: /{}_  (Enter=apply, Esc=clear)", self.filter_query)
            }
        } else if let Some(ref msg) = self.status_message {
            if is_vi {
                format!("Trạng thái: {}", msg)
            } else {
                format!("Status: {}", msg)
            }
        } else if let Some(ref reason) = self.guard_fallback_reason {
            if self.guard_mode == GuardEngineMode::DeterministicRegex {
                if is_vi {
                    format!("Sẵn sàng — Chỉ đọc | Guard dự phòng: {}", reason)
                } else {
                    format!("Ready — Read-Only | Guard fallback: {}", reason)
                }
            } else if is_vi {
                "Sẵn sàng — Chế độ Chỉ đọc | Air-Gapped".to_string()
            } else {
                "Ready — Read-Only mode | Air-Gapped".to_string()
            }
        } else if is_vi {
            "Sẵn sàng — Chế độ Chỉ đọc | Air-Gapped".to_string()
        } else {
            "Ready — Read-Only mode | Air-Gapped".to_string()
        };

        let footer = Paragraph::new(vec![
            Line::from(Span::styled(nav_bar, self.style_fg(COLOR_BORDER_DIM))),
            Line::from(Span::styled(status, self.style_fg(Color::Cyan))),
        ]);
        frame.render_widget(footer, area);
    }

    fn render_settings_overlay(&self, frame: &mut Frame, area: Rect) {
        let popup_w = area.width.min(78);
        let popup_h = area.height.min(18);
        let popup_x = area.x + area.width.saturating_sub(popup_w) / 2;
        let popup_y = area.y + area.height.saturating_sub(popup_h) / 2;
        let popup_area = Rect::new(popup_x, popup_y, popup_w, popup_h);

        let is_vi = self.config.locale == "vi";
        let on_off = |b: bool| if b { "ON " } else { "OFF" };
        let color_val = if self.no_color {
            "Monochrome"
        } else {
            "Auto"
        };
        let lang_val = if is_vi { "vi (Tiếng Việt)" } else { "en (English)" };

        let rows: [(&str, String); SETTINGS_ROW_COUNT] = [
            (
                if is_vi {
                    "Ngưỡng CPU Guard"
                } else {
                    "Guard Threshold"
                },
                format!("< {:.2} >", self.config.guard_threshold),
            ),
            (
                if is_vi {
                    "Bỏ qua Tests (#[cfg(test)])"
                } else {
                    "Skip Tests (#[cfg(test)])"
                },
                format!("[{}]", on_off(self.config.skip_tests)),
            ),
            (
                if is_vi {
                    "Tuân thủ .gitignore/.vaegisignore"
                } else {
                    "Respect .gitignore / .vaegisignore"
                },
                format!("[{}]", on_off(self.config.respect_gitignore)),
            ),
            (
                "SSH Strict Host Key",
                format!("[{}]", on_off(self.config.ssh_strict_host_key)),
            ),
            (
                if is_vi {
                    "Chế độ màu (NO_COLOR)"
                } else {
                    "Color Mode (NO_COLOR)"
                },
                format!("[{color_val}]"),
            ),
            (
                if is_vi {
                    "Ngôn ngữ (EN / VI)"
                } else {
                    "Language (EN / VI)"
                },
                format!("[{lang_val}]"),
            ),
        ];

        let mut lines: Vec<Line> = Vec::with_capacity(14);
        for (idx, (label, value)) in rows.iter().enumerate() {
            let selected = idx == self.settings_index;
            let prefix = if selected { " > " } else { "   " };
            let row_style = if selected {
                if self.no_color {
                    Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
                } else {
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                }
            } else if self.no_color {
                Style::default()
            } else {
                Style::default().fg(COLOR_HEADER_FG).bg(COLOR_HEADER_BG)
            };
            let padded = format!("{prefix}{label:<36} {value}");
            lines.push(Line::from(Span::styled(padded, row_style)));
        }

        let max_path_len = popup_w.saturating_sub(18) as usize;
        let truncate_path = |s: String| -> String {
            if s.chars().count() > max_path_len && max_path_len > 4 {
                let tail: String = s
                    .chars()
                    .rev()
                    .take(max_path_len.saturating_sub(3))
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                format!("...{tail}")
            } else {
                s
            }
        };

        let cfg_display = truncate_path(
            self.config_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "(not configured)".to_string()),
        );
        let models_display = truncate_path(
            self.config
                .models_dir
                .clone()
                .or_else(|| {
                    self.default_models_dir
                        .as_ref()
                        .map(|p| p.display().to_string())
                })
                .unwrap_or_else(|| "(platform default)".to_string()),
        );
        let audit_display = truncate_path(
            self.audit_log_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "(platform default)".to_string()),
        );

        let info_style = if self.no_color {
            Style::default()
        } else {
            Style::default().fg(COLOR_SLATE_MUTED).bg(COLOR_HEADER_BG)
        };
        let hint_style = if self.no_color {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(COLOR_EMERALD)
                .bg(COLOR_HEADER_BG)
                .add_modifier(Modifier::BOLD)
        };

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("  Config Path : {cfg_display}"),
            info_style,
        )));
        lines.push(Line::from(Span::styled(
            format!("  Models Dir  : {models_display}"),
            info_style,
        )));
        lines.push(Line::from(Span::styled(
            format!("  Audit Log   : {audit_display}"),
            info_style,
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  [↑/↓] Select  [Enter/Space] Toggle  [w] Save config.toml  [Esc] Close",
            hint_style,
        )));

        let dirty_suffix = if self.settings_dirty {
            " *unsaved"
        } else {
            ""
        };
        let title = if is_vi {
            format!(" CÀI ĐẶT VAEGIS{dirty_suffix} [s / Esc để đóng] ")
        } else {
            format!(" VAEGIS SETTINGS{dirty_suffix} [s / Esc to close] ")
        };

        let overlay_style = if self.no_color {
            Style::default()
        } else {
            Style::default().fg(COLOR_HEADER_FG).bg(COLOR_HEADER_BG)
        };
        let block_style = if self.no_color {
            Style::default()
        } else {
            Style::default().bg(COLOR_HEADER_BG)
        };

        let overlay = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(title)
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(Color::Cyan))
                    .style(block_style),
            )
            .style(overlay_style);

        frame.render_widget(Clear, popup_area);
        frame.render_widget(overlay, popup_area);
    }

    fn render_help_overlay(&self, frame: &mut Frame, area: Rect) {
        let popup_w = area.width.min(66);
        let popup_h = area.height.min(17);
        let popup_x = area.x + area.width.saturating_sub(popup_w) / 2;
        let popup_y = area.y + area.height.saturating_sub(popup_h) / 2;
        let popup_area = Rect::new(popup_x, popup_y, popup_w, popup_h);

        let lines = vec![
            Line::from("  j / k / ↑ / ↓   Scroll active pane (Feed or Detail)"),
            Line::from("  PgUp / PgDn     Jump 10 rows/lines in active pane"),
            Line::from("  g / G           Jump to top / bottom of active pane"),
            Line::from("  /               Live filter (title, CWE, CVE, file path)"),
            Line::from("  1 / 2 / 3 / 4   Quick filter: All / Crit+High / Ver / Unv"),
            Line::from("  Tab / Click     Switch focus (Alert Feed <-> Alert Detail)"),
            Line::from("  c               Copy read-only patch (OSC 52 clipboard)"),
            Line::from("  f               Toggle False Positive marker"),
            Line::from("  r               Rescan configured --scan target (read-only)"),
            Line::from("  e               Export verified alerts to SARIF 2.1.0 JSON"),
            Line::from("  s               Open interactive Settings panel (config.toml)"),
            Line::from("  Esc             Close help/settings or clear active filter"),
            Line::from("  q / Ctrl+C      Quit VAegis TUI"),
        ];

        let overlay_style = if self.no_color {
            Style::default()
        } else {
            Style::default().fg(COLOR_HEADER_FG).bg(COLOR_HEADER_BG)
        };
        let block_style = if self.no_color {
            Style::default()
        } else {
            Style::default().bg(COLOR_HEADER_BG)
        };

        let overlay = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" KEYBINDINGS [? / Esc to close] ")
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(Color::Cyan))
                    .style(block_style),
            )
            .style(overlay_style);

        frame.render_widget(Clear, popup_area);
        frame.render_widget(overlay, popup_area);
    }

    /// Headless render helper backed by `ratatui::backend::TestBackend` for deterministic testing.
    pub fn render_to_string(&mut self, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).expect("test backend");
        terminal.draw(|f| self.render(f)).expect("draw frame");
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }
}

fn restore_terminal_state() {
    let _ = disable_raw_mode();
    let mut stdout = io::stdout();
    let _ = execute!(stdout, LeaveAlternateScreen, DisableMouseCapture);
}

/// Runs the interactive terminal UI until the user exits with `q` or `Ctrl+C`.
pub fn run_interactive_tui(mut app: TuiApp) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!(
            "Interactive TUI requires an attached TTY (stdin/stdout is not a terminal). Use `vaegis scan <PATH> --json` or `--sarif` for non-interactive pipelines."
        );
    }

    // Install panic hook restoring raw mode, alternate screen, and mouse capture cleanly.
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal_state();
        prev_hook(info);
    }));

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let started_at = Instant::now();
    let base_uptime = app.telemetry.uptime_secs;

    let res = (|| -> Result<()> {
        while !app.should_quit {
            app.telemetry.uptime_secs =
                base_uptime.saturating_add(started_at.elapsed().as_secs());
            terminal.draw(|f| app.render(f))?;
            if event::poll(Duration::from_millis(200))? {
                match event::read()? {
                    Event::Key(key) if key.kind == KeyEventKind::Press => {
                        app.handle_key_event(key);
                        if app.rescan_requested {
                            app.execute_pending_rescan();
                        }
                        if app.export_requested {
                            app.execute_pending_export();
                        }
                        if let Some(osc52) = app.take_pending_osc52() {
                            let mut out = io::stdout();
                            let _ = out.write_all(osc52.as_bytes());
                            let _ = out.flush();
                        }
                    }
                    Event::Mouse(mouse) => {
                        app.handle_mouse(mouse);
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    })();

    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard_deterministic::DeterministicScanner;

    fn sample_alerts() -> Vec<VerifiedAlert> {
        let scanner = DeterministicScanner::new();
        let (alerts, _) = scanner.scan_snippet(
            "src/payments.py",
            "q = f\"SELECT * FROM ledger WHERE id = {acct}\"\nw = torch.load(\"m.ckpt\")\n",
        );
        alerts
    }

    fn sample_mixed_verification_alerts() -> Vec<VerifiedAlert> {
        let mut alerts = sample_alerts();
        if let Some(second) = alerts.get_mut(1) {
            second.verification_status =
                VerificationStatus::UnverifiedHallucination("line mismatch on disk".to_string());
            second.evidence.verified = false;
        }
        alerts
    }

    fn sample_telemetry() -> TelemetrySnapshot {
        TelemetrySnapshot {
            cpu_pct: 24.5,
            ram_used_gb: 6.2,
            ram_total_gb: 32.0,
            vram_used_gb: 8.4,
            vram_total_gb: 16.0,
            loop_k: 2,
            net_tx_bytes: 0,
            local_db_version: "offline-2026.12".to_string(),
            filtered_benign_count: 14,
            uptime_secs: 3665,
        }
    }

    #[test]
    fn renders_compact_status_bar_real_verification_badges_and_four_states() {
        let alerts = sample_mixed_verification_alerts();
        let telemetry = sample_telemetry();

        // 1. Populated wide (140x40) with ONNX CPU guard mode + mixed VER/UNV alerts
        let mut app_wide = TuiApp::new(Tier::Enterprise, alerts.clone(), telemetry.clone())
            .with_guard_mode(GuardEngineMode::OnnxCpu);
        let out_wide = app_wide.render_to_string(140, 40);
        assert!(out_wide.contains("VAEGIS [READ-ONLY]"));
        assert!(out_wide.contains("AIR-GAP: 0 B"));
        assert!(out_wide.contains("GUARD: ONNX CPU"));
        assert!(out_wide.contains("VERIFIED: 1  UNVERIFIED: 1"));
        assert!(out_wide.contains("VAegis-Enterprise-30B-Looped"));
        assert!(!out_wide.to_lowercase().contains("qwen"));
        assert!(out_wide.contains("ALERT FEED"));
        assert!(out_wide.contains("TELEMETRY"));
        assert!(out_wide.contains("ALERT DETAIL"));
        assert!(out_wide.contains("[✓ VER]"));
        assert!(out_wide.contains("[? UNV]"));
        assert!(!out_wide.contains("[✓ Verified]"));
        assert!(out_wide.contains("NET TX: 0 B"));
        assert!(out_wide.contains("0 bytes sent externally"));

        // Selecting the unverified alert MUST show [? UNV] in Alert Detail (never hardcoded Verified!)
        app_wide.handle_key(KeyCode::Char('j'));
        let out_unv = app_wide.render_to_string(140, 40);
        assert!(out_unv.contains("Warning: unverified finding (line mismatch on disk)"));
        assert!(out_unv.contains("Evidence [? UNV]"));

        // 2. Populated compact (90x24 < 110 cols)
        let out_compact = app_wide.render_to_string(90, 24);
        assert!(out_compact.contains("TELEMETRY"));
        assert!(out_compact.contains("ALERT FEED"));

        // 3. Loading state
        let mut app_loading = TuiApp::new(Tier::Community, vec![], telemetry.clone())
            .with_state(UiState::Loading("Scanning repository...".to_string()));
        let out_loading = app_loading.render_to_string(140, 40);
        assert!(out_loading.contains("STATUS: LOADING"));
        assert!(out_loading.contains("Scanning repository..."));

        // 4. Empty state
        let mut app_empty = TuiApp::new(Tier::Community, vec![], telemetry.clone());
        let out_empty = app_empty.render_to_string(90, 24);
        assert!(out_empty.contains("0 Verified Alerts"));

        // 5. Error state
        let mut app_err = TuiApp::new(Tier::Community, vec![], telemetry)
            .with_state(UiState::Error("Snapshot missing".to_string()));
        let out_err = app_err.render_to_string(140, 40);
        assert!(out_err.contains("STATUS: ERROR"));
        assert!(out_err.contains("Snapshot missing"));
    }

    #[test]
    fn quick_filters_live_search_and_help_overlay_work_cleanly() {
        let mut app = TuiApp::new(
            Tier::Community,
            sample_mixed_verification_alerts(),
            sample_telemetry(),
        );
        assert_eq!(app.filtered_alert_indices().len(), 2);

        // Quick filter 3: Verified only
        app.handle_key(KeyCode::Char('3'));
        assert_eq!(app.quick_filter, QuickFilter::Verified);
        assert_eq!(app.filtered_alert_indices().len(), 1);
        assert!(app.selected_alert().unwrap().verification_status.is_verified());

        // Quick filter 4: Unverified only
        app.handle_key(KeyCode::Char('4'));
        assert_eq!(app.quick_filter, QuickFilter::Unverified);
        assert_eq!(app.filtered_alert_indices().len(), 1);
        assert!(!app.selected_alert().unwrap().verification_status.is_verified());

        // Quick filter 1: All
        app.handle_key(KeyCode::Char('1'));
        assert_eq!(app.filtered_alert_indices().len(), 2);

        // Live `/` filter for "pickle"
        app.handle_key(KeyCode::Char('/'));
        assert!(app.filter_input_active);
        for ch in "pickle".chars() {
            app.handle_key(KeyCode::Char(ch));
        }
        app.handle_key(KeyCode::Enter);
        assert!(!app.filter_input_active);
        assert_eq!(app.filtered_alert_indices().len(), 1);
        assert!(app.selected_alert().unwrap().title.to_lowercase().contains("pickle"));

        // Clear live filter with `/` then `Esc`
        app.handle_key(KeyCode::Char('/'));
        app.handle_key(KeyCode::Esc);
        assert!(app.filter_query.is_empty());
        assert_eq!(app.filtered_alert_indices().len(), 2);

        // `?` opens compact keybinding help overlay, `Esc` closes it
        app.handle_key(KeyCode::Char('?'));
        assert!(app.show_help_overlay);
        let help_frame = app.render_to_string(120, 32);
        assert!(help_frame.contains("KEYBINDINGS"));
        assert!(help_frame.contains("Quick filter"));
        app.handle_key(KeyCode::Esc);
        assert!(!app.show_help_overlay);
        assert!(!app.should_quit);
    }

    #[test]
    fn keybindings_navigate_toggle_fp_copy_patch_and_quit() {
        let mut app = TuiApp::new(Tier::Community, sample_alerts(), sample_telemetry());
        assert_eq!(app.selected_index, 0);

        app.handle_key(KeyCode::Char('j'));
        assert_eq!(app.selected_index, 1);

        app.handle_key(KeyCode::Char('k'));
        assert_eq!(app.selected_index, 0);

        app.handle_key(KeyCode::Char('c'));
        assert!(app.last_copied_patch.is_some());

        app.handle_key(KeyCode::Char('f'));
        assert!(app.alerts[0].false_positive);

        app.handle_key(KeyCode::Tab);
        assert_eq!(app.active_pane, ActivePane::AlertDetail);

        app.handle_key(KeyCode::Char('e'));
        assert!(app.export_requested);

        app.handle_key(KeyCode::Char('r'));
        assert!(app.rescan_requested);

        app.handle_key(KeyCode::Char('q'));
        assert!(app.should_quit);
    }

    #[test]
    fn footer_shows_idle_hint_and_actions_execute_rescan_export_and_osc52() {
        let dir = tempfile::tempdir().unwrap();
        let vuln_file = dir.path().join("app.py");
        fs::write(&vuln_file, "q = f\"SELECT * FROM users WHERE id = '{uid}'\"\n").unwrap();
        let sarif_out = dir.path().join("vaegis-report.sarif.json");

        let mut app = TuiApp::new(Tier::Community, vec![], sample_telemetry())
            .with_scan_path(dir.path())
            .with_export_path(&sarif_out);

        let rendered = app.render_to_string(140, 40);
        assert!(rendered.contains("Ready — Read-Only mode | Air-Gapped"));
        assert_eq!(
            rendered.matches("[j/k] Nav").count(),
            1,
            "footer keybindings bar must not be duplicated"
        );

        app.handle_key(KeyCode::Char('r'));
        app.execute_pending_rescan();
        assert_eq!(app.alerts.len(), 1);
        assert_eq!(app.ui_state, UiState::Populated);

        app.handle_key(KeyCode::Char('c'));
        let osc52 = app.take_pending_osc52().expect("osc52 sequence queued");
        assert!(osc52.starts_with("\x1b]52;c;"));
        assert!(osc52.ends_with('\x07'));

        app.handle_key(KeyCode::Char('e'));
        app.execute_pending_export();
        let written = fs::read_to_string(&sarif_out).unwrap();
        assert!(written.ends_with('\n'));
        let parsed: serde_json::Value = serde_json::from_str(&written).unwrap();
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"][0]["results"].as_array().unwrap().len(), 1);

        let mut no_target = TuiApp::new(Tier::Community, vec![], sample_telemetry());
        no_target.handle_key(KeyCode::Char('r'));
        no_target.execute_pending_rescan();
        assert!(no_target
            .status_message
            .as_deref()
            .unwrap_or("")
            .contains("--scan"));
    }

    #[test]
    fn base64_encoder_matches_rfc4648_vectors() {
        assert_eq!(encode_base64_std(b""), "");
        assert_eq!(encode_base64_std(b"M"), "TQ==");
        assert_eq!(encode_base64_std(b"Ma"), "TWE=");
        assert_eq!(encode_base64_std(b"Man"), "TWFu");
    }

    #[test]
    fn tui_scroll_routing_no_color_esc_filter_clear_min_size_and_fallback_surface() {
        let mut app = TuiApp::new(Tier::Community, sample_alerts(), sample_telemetry())
            .with_no_color(true)
            .with_guard_fallback_reason(Some("model not installed".to_string()));

        // 1. Initial ListState selection is synced to Some(0)
        assert_eq!(app.list_state.selected(), Some(0));

        // 2. Minimum terminal size guard triggers below 60x11
        let tiny = app.render_to_string(50, 9);
        assert!(tiny.contains("Resize terminal (>= 60x11)"));

        // 3. NO_COLOR mode emits zero ANSI fg/bg colors in rendered cells
        let backend = TestBackend::new(120, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| app.render(f)).unwrap();
        let buf = terminal.backend().buffer();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                assert_eq!(buf[(x, y)].fg, Color::Reset, "NO_COLOR must keep fg=Reset");
                assert_eq!(buf[(x, y)].bg, Color::Reset, "NO_COLOR must keep bg=Reset");
            }
        }

        // 4. Narrow valid terminal (65x15) never clips `[?] Help [q] Quit` and shows fallback
        let narrow = app.render_to_string(65, 15);
        assert!(narrow.contains("[?] Help [q] Quit"));
        assert!(narrow.contains("REGEX (fallback)"));

        // 5. Esc clears active filter first instead of quitting; Ctrl+C quits
        app.handle_key(KeyCode::Char('/'));
        for ch in "pickle".chars() {
            app.handle_key(KeyCode::Char(ch));
        }
        app.handle_key(KeyCode::Enter);
        assert_eq!(app.filter_query, "pickle");
        app.handle_key(KeyCode::Esc);
        assert!(app.filter_query.is_empty(), "Esc must clear active filter");
        assert!(!app.should_quit, "Esc must not immediately quit");
        app.handle_key(KeyCode::Esc);
        assert!(!app.should_quit, "Esc on clean state must not quit");

        // 6. Detail pane scrolling via j/k/PageDown/g/G and reset on feed selection change
        app.handle_key(KeyCode::Tab);
        assert_eq!(app.active_pane, ActivePane::AlertDetail);
        app.handle_key(KeyCode::Char('j'));
        assert_eq!(app.detail_scroll, 1);
        app.handle_key(KeyCode::PageDown);
        assert_eq!(app.detail_scroll, 11);
        app.handle_key(KeyCode::Char('g'));
        assert_eq!(app.detail_scroll, 0);
        app.handle_key(KeyCode::Char('j'));
        assert_eq!(app.detail_scroll, 1);

        // Switching back to feed and moving to next alert resets detail_scroll to 0
        app.handle_key(KeyCode::Tab);
        app.handle_key(KeyCode::Char('j'));
        assert_eq!(app.selected_index, 1);
        assert_eq!(app.list_state.selected(), Some(1));
        assert_eq!(app.detail_scroll, 0);

        // Ctrl+C sets should_quit
        app.handle_key_event(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.should_quit);
    }

    #[test]
    fn settings_overlay_cycles_threshold_toggles_no_color_saves_config_and_closes_on_esc() {
        use crate::config::load_effective_config_with_env;

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let audit_path = dir.path().join("audit_trail.jsonl");
        let models_dir = dir.path().join("models");

        let mut app = TuiApp::new(Tier::Community, sample_alerts(), sample_telemetry())
            .with_config(
                VaegisConfig::default(),
                Some(cfg_path.clone()),
                Some(audit_path.clone()),
            )
            .with_models_dir(&models_dir);

        // Footer shows [s] Settings cleanly on 100 and 120 col terminals
        let frame_100 = app.render_to_string(100, 30);
        assert!(frame_100.contains("[s] Settings"));
        assert!(frame_100.contains("[?] Help [q] Quit"));
        let frame_120 = app.render_to_string(120, 30);
        assert!(frame_120.contains("[s] Settings"));

        // Press `s` to open Settings overlay
        app.handle_key(KeyCode::Char('s'));
        assert!(app.show_settings);
        assert!(!app.show_help_overlay);
        let settings_frame = app.render_to_string(120, 30);
        assert!(settings_frame.contains("VAEGIS SETTINGS"));
        assert!(settings_frame.contains("Guard Threshold"));
        assert!(settings_frame.contains("Skip Tests"));
        assert!(settings_frame.contains("Config Path"));
        assert!(settings_frame.contains("Models Dir"));
        assert!(settings_frame.contains("Audit Log"));
        assert!(settings_frame.contains("[w] Save config.toml"));

        // Row 0: Enter cycles Guard Threshold from 0.65 -> 0.85
        assert!((app.config.guard_threshold - 0.65).abs() < 1e-6);
        app.handle_key(KeyCode::Enter);
        assert!((app.config.guard_threshold - 0.85).abs() < 1e-6);
        assert!(app.settings_dirty);

        // Move down 4 rows (`j` x 4) to Row 4: Color Mode (NO_COLOR) and toggle in real time
        for _ in 0..4 {
            app.handle_key(KeyCode::Char('j'));
        }
        assert_eq!(app.settings_index, 4);
        assert!(!app.no_color);
        app.handle_key(KeyCode::Char(' '));
        assert!(app.no_color, "NO_COLOR must apply immediately in real time");
        assert!(app.config.no_color);

        // Move down 1 row to Row 5: Language (EN -> VI)
        app.handle_key(KeyCode::Char('j'));
        assert_eq!(app.settings_index, 5);
        app.handle_key(KeyCode::Enter);
        assert_eq!(app.config.locale, "vi");
        let vi_frame = app.render_to_string(120, 30);
        assert!(vi_frame.contains("CÀI ĐẶT VAEGIS"));

        // Press `w` to atomically save config.toml (0o600)
        app.handle_key(KeyCode::Char('w'));
        assert!(!app.settings_dirty);
        assert!(cfg_path.is_file());
        assert!(app
            .status_message
            .as_deref()
            .unwrap_or("")
            .contains("Saved settings to"));

        let loaded = load_effective_config_with_env(&cfg_path, None, |_| None).unwrap();
        assert!((loaded.config.guard_threshold - 0.85).abs() < 1e-6);
        assert!(loaded.config.no_color);
        assert_eq!(loaded.config.locale, "vi");

        // Press `Esc` closes Settings cleanly without quitting
        app.handle_key(KeyCode::Esc);
        assert!(!app.show_settings);
        assert!(!app.should_quit);
    }

    #[test]
    fn settings_skip_tests_toggle_triggers_rescan_on_save_when_scan_path_configured() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let repo_dir = dir.path().join("repo");
        fs::create_dir_all(&repo_dir).unwrap();
        let test_py = repo_dir.join("test_auth.py");
        let sqli = ["q = f\"", "SEL", "ECT * FROM users WHERE id = {uid}\"\n"].concat();
        fs::write(&test_py, sqli).unwrap();

        let mut app = TuiApp::new(Tier::Community, vec![], sample_telemetry())
            .with_scan_path(&repo_dir)
            .with_config(VaegisConfig::default(), Some(cfg_path), None);

        // Default skip_tests = true skips test_auth.py
        app.handle_key(KeyCode::Char('r'));
        app.execute_pending_rescan();
        assert_eq!(app.alerts.len(), 0);

        // Open Settings -> row 1 (Skip Tests) -> toggle OFF -> save (`w`)
        app.handle_key(KeyCode::Char('s'));
        app.handle_key(KeyCode::Char('j'));
        assert_eq!(app.settings_index, 1);
        app.handle_key(KeyCode::Enter);
        assert!(!app.config.skip_tests);

        app.handle_key(KeyCode::Char('w'));
        assert!(app.rescan_requested, "saving changed skip_tests must trigger rescan");
        app.execute_pending_rescan();
        assert_eq!(
            app.alerts.len(),
            1,
            "rescan with skip_tests=false must now scan test_auth.py"
        );
    }
}
