//! 3-Pane `k9s`/`lazygit` rendering engine for the VAegis TUI Workbench.
//!
//! Layout (`width >= 110`):
//! - Header (1 line): `VAEGIS [READ-ONLY] │ MODE: [1:LIVE / 2:STATIC] │ AIR-GAP: 0 B │ GUARD: ... │ [FROZEN: +N]`
//! - Left Column (28%): Event/Finding Feed + Compact Live Telemetry Strip
//! - Right-Top (45% height): Trust & Reasoning Pane
//! - Right-Bottom (55% height): Evidence & Remediation Diff Inspector (`±25L` expandable)
//!
//! Compact Layout (`width < 110`):
//! - Cycles active pane cleanly (`Feed` / `Reasoning` / `Evidence`) + Telemetry Strip without clipping.

use crate::fleet::FleetHostStatus;
use crate::guard_onnx::GuardEngineMode;
use crate::local_chat::ChatRole;
use crate::models::{AlertSourceKind, Severity, UiState, VerificationStatus};
use crate::network_harness::{HarnessReport, HostTelemetryResult};
use crate::tui::state::{
    ActiveModal, ActivePane, LiveSubView, TuiApp, TuiItem, TuiMode, CONTEXT_EXPAND_RADIUS,
};
use ratatui::backend::TestBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, List, ListItem, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Wrap,
};
use ratatui::{Frame, Terminal};

// Basalt + Strata semantic accent palette (light & dark terminal safe, NO_COLOR compliant)
pub(crate) const COLOR_EMERALD: Color = Color::Rgb(16, 185, 129);
pub(crate) const COLOR_AMBER: Color = Color::Rgb(217, 119, 6);
pub(crate) const COLOR_SLATE_MUTED: Color = Color::Rgb(100, 116, 139);
pub(crate) const COLOR_BORDER_DIM: Color = Color::DarkGray;
pub(crate) const COLOR_BORDER_ACTIVE: Color = Color::Cyan;
pub(crate) const COLOR_HEADER_BG: Color = Color::Rgb(15, 23, 42);
pub(crate) const COLOR_HEADER_FG: Color = Color::Rgb(241, 245, 249);
pub(crate) const COLOR_MAGENTA: Color = Color::Rgb(192, 132, 252);

const MIN_TERMINAL_WIDTH: u16 = 60;
const MIN_TERMINAL_HEIGHT: u16 = 11;

impl TuiApp {
    pub(crate) fn style_fg(&self, color: Color) -> Style {
        if self.no_color {
            Style::default()
        } else {
            Style::default().fg(color)
        }
    }

    pub(crate) fn style_fg_bold(&self, color: Color) -> Style {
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

    fn source_color(kind: AlertSourceKind) -> Color {
        match kind {
            AlertSourceKind::DependencyCve => COLOR_MAGENTA,
            AlertSourceKind::IacConfig => COLOR_AMBER,
            AlertSourceKind::McpAgent => Color::LightMagenta,
            AlertSourceKind::LiveHarness => COLOR_EMERALD,
            AlertSourceKind::LogForensics => Color::LightYellow,
            AlertSourceKind::CanaryTripwire => Color::Red,
            AlertSourceKind::ExposureGraph => Color::LightCyan,
            AlertSourceKind::StaticSast => Color::Cyan,
        }
    }

    fn verification_badge(status: &VerificationStatus) -> (&'static str, Color) {
        match status {
            VerificationStatus::Verified => ("[✓ EXACT]", COLOR_EMERALD),
            VerificationStatus::UnverifiedHallucination(_) => ("[? UNV]", COLOR_AMBER),
        }
    }

    /// Renders one complete frame of the VAegis 3-Pane Combat Workbench.
    pub fn render(&mut self, frame: &mut Frame) {
        let area = frame.area();
        self.last_feed_area = Rect::default();
        self.last_reasoning_area = Rect::default();
        self.last_evidence_area = Rect::default();

        if area.width < MIN_TERMINAL_WIDTH || area.height < MIN_TERMINAL_HEIGHT {
            let msg = Paragraph::new(vec![
                Line::from(Span::styled(
                    format!(
                        "Resize terminal (>= {}x{})",
                        MIN_TERMINAL_WIDTH, MIN_TERMINAL_HEIGHT
                    ),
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

        if self.mode == TuiMode::Chat {
            self.render_chat_workbench(frame, root_chunks[1]);
        } else {
            match &self.ui_state.clone() {
                UiState::Loading(msg) => {
                    let loading = Paragraph::new(vec![
                        Line::from(""),
                        Line::from(Span::styled(
                            format!("  Loading: {}", msg),
                            self.style_fg_bold(Color::Cyan),
                        )),
                        Line::from(
                            "  Air-gapped read-only pipeline initializing (0 bytes external egress)...",
                        ),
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
                        Line::from(
                            "  Press [R] to rescan, [1/2/3] Live/Static/Chat, [d] Doctor, [?] Help, or [q] to quit.",
                        ),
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
                        Line::from(
                            "  Verify target path permissions or snapshot integrity, then press [R] to retry.",
                        ),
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
        }

        self.render_footer(frame, root_chunks[2]);

        if self.active_modal != ActiveModal::None {
            self.render_active_modal(frame, area);
        }
    }

    /// 1-line header bar:
    /// `VAEGIS [READ-ONLY] │ MODE: [1:LIVE(n) / 2:STATIC(m) / 3:CHAT] │ AIR-GAP: 0 B │ GUARD: ... │ [FROZEN: +N]`
    fn render_header(&self, frame: &mut Frame, area: Rect) {
        let verified = self.active_verified_count();
        let unverified = self.unverified_count();
        let guard_label = match (self.guard_mode, &self.guard_fallback_reason) {
            (GuardEngineMode::DeterministicRegex, Some(_)) => "REGEX (fallback)",
            _ => self.guard_mode.short_label(),
        };
        let engine = self.tier.display_engine_banner(self.telemetry.loop_k);

        let bar_bg = if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default().bg(COLOR_HEADER_BG)
        };

        let live_tab = format!("1:LIVE({})", self.live_items.len());
        let static_tab = format!("2:STATIC({})", self.static_items.len());
        let chat_tab = "3:CHAT";
        let live_style = if self.mode == TuiMode::Live {
            self.style_header(COLOR_EMERALD, true)
        } else {
            self.style_header(COLOR_SLATE_MUTED, false)
        };
        let static_style = if self.mode == TuiMode::Static {
            self.style_header(Color::Cyan, true)
        } else {
            self.style_header(COLOR_SLATE_MUTED, false)
        };
        let chat_style = if self.mode == TuiMode::Chat {
            self.style_header(COLOR_MAGENTA, true)
        } else {
            self.style_header(COLOR_SLATE_MUTED, false)
        };

        let mut spans = vec![
            Span::styled("VAEGIS [READ-ONLY]", self.style_header(COLOR_HEADER_FG, true)),
            Span::styled(" │ ", self.style_header(COLOR_BORDER_DIM, false)),
            Span::styled("MODE: [", self.style_header(COLOR_SLATE_MUTED, false)),
            Span::styled(live_tab.clone(), live_style),
            Span::styled(" / ", self.style_header(COLOR_BORDER_DIM, false)),
            Span::styled(static_tab.clone(), static_style),
            Span::styled(" / ", self.style_header(COLOR_BORDER_DIM, false)),
            Span::styled(chat_tab, chat_style),
            Span::styled("]", self.style_header(COLOR_SLATE_MUTED, false)),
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
        ];

        let mut core_len = "VAEGIS [READ-ONLY] │ MODE: [".chars().count()
            + live_tab.chars().count()
            + " / ".chars().count()
            + static_tab.chars().count()
            + " / ".chars().count()
            + chat_tab.chars().count()
            + "] │ AIR-GAP: ".chars().count()
            + self.telemetry.net_tx_bytes.to_string().len()
            + " B │ GUARD: ".chars().count()
            + guard_label.chars().count();

        if self.feed_frozen {
            let frozen_str = format!("[FROZEN: +{}]", self.frozen_queue.len());
            spans.push(Span::styled(" │ ", self.style_header(COLOR_BORDER_DIM, false)));
            spans.push(Span::styled(
                frozen_str.clone(),
                self.style_header(COLOR_AMBER, true),
            ));
            core_len += 3 + frozen_str.chars().count();
        } else {
            let ver_str = format!("VER:{} UNV:{}", verified, unverified);
            if core_len + 3 + ver_str.chars().count() <= area.width as usize {
                spans.push(Span::styled(" │ ", self.style_header(COLOR_BORDER_DIM, false)));
                spans.push(Span::styled(
                    format!("VER:{}", verified),
                    self.style_header(COLOR_EMERALD, true),
                ));
                spans.push(Span::styled(" ", bar_bg));
                spans.push(Span::styled(
                    format!("UNV:{}", unverified),
                    self.style_header(
                        if unverified > 0 {
                            COLOR_AMBER
                        } else {
                            COLOR_SLATE_MUTED
                        },
                        true,
                    ),
                ));
                core_len += 3 + ver_str.chars().count();
            }
        }

        let right_text = format!(" │ {}", engine);
        let right_chars = right_text.chars().count();
        if core_len + right_chars <= area.width as usize {
            let pad = (area.width as usize).saturating_sub(core_len + right_chars);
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

    /// 3-pane `k9s`/`lazygit` split layout for wide terminals (`width >= 110`).
    fn render_wide_layout(&mut self, frame: &mut Frame, area: Rect) {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(28), Constraint::Percentage(72)])
            .split(area);

        let left_rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(6), Constraint::Length(4)])
            .split(cols[0]);

        let right_rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(cols[1]);

        self.render_alert_feed(frame, left_rows[0]);
        self.render_telemetry_strip(frame, left_rows[1]);
        self.render_reasoning_pane(frame, right_rows[0]);
        self.render_evidence_pane(frame, right_rows[1]);
    }

    /// Compact layout (`width < 110`): cycles active pane cleanly (`Feed` / `Reasoning` / `Evidence`).
    fn render_compact_layout(&mut self, frame: &mut Frame, area: Rect) {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(6), Constraint::Length(4)])
            .split(area);

        match self.active_pane {
            ActivePane::AlertFeed => self.render_alert_feed(frame, rows[0]),
            ActivePane::ReasoningPane => self.render_reasoning_pane(frame, rows[0]),
            ActivePane::EvidencePane => self.render_evidence_pane(frame, rows[0]),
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

        let indices = self.filtered_item_indices();
        let total = self.active_items().len();
        let filter_suffix = if self.filter_input_active {
            format!(" /{}_", self.filter_query)
        } else if !self.filter_query.is_empty() {
            format!(" /{}", self.filter_query)
        } else {
            String::new()
        };
        let frozen_suffix = if self.feed_frozen {
            format!(" [FROZEN:+{}]", self.frozen_queue.len())
        } else {
            String::new()
        };
        let title = format!(
            " FEED [{}]{}{} ({}/{}) ",
            self.mode.label(),
            filter_suffix,
            frozen_suffix,
            indices.len(),
            total
        );

        let items: Vec<ListItem> = if indices.is_empty() {
            if total == 0 && self.mode == TuiMode::Live {
                if let Some(ref rep) = self.latest_harness_report {
                    let socks = rep.sockets.as_ref().map(|s| s.total_observed).unwrap_or(0);
                    let procs = rep.processes.as_ref().map(|p| p.total_observed).unwrap_or(0);
                    let watch_str = match &self.live_watch_config {
                        Some(w) => format!("ON ({}s)", w.poll_interval_secs),
                        None => "OFF".to_string(),
                    };
                    vec![
                        ListItem::new(Line::from(Span::styled(
                            format!("  ✓ 0 active alerts on {}", rep.target),
                            self.style_fg_bold(COLOR_EMERALD),
                        ))),
                        ListItem::new(Line::from(Span::styled(
                            format!("  Sockets: {socks} │ Procs: {procs} │ Watch: {watch_str}"),
                            self.style_fg(Color::Cyan),
                        ))),
                        ListItem::new(Line::from(Span::styled(
                            "  [h] Host/SSH & Watch  [R] Poll now  [t] Trace",
                            self.style_fg(COLOR_SLATE_MUTED),
                        ))),
                    ]
                } else {
                    vec![ListItem::new(Line::from(Span::styled(
                        "  No live snapshot yet ([h] Host/SSH & Watch | [R] Poll)",
                        self.style_fg(COLOR_SLATE_MUTED),
                    )))]
                }
            } else {
                let hint = if total == 0 && self.mode == TuiMode::Static {
                    "  No static findings (press [1] Live or [R] Rescan)"
                } else {
                    "  No items match filter (press [f] or [Esc])"
                };
                vec![ListItem::new(Line::from(Span::styled(
                    hint,
                    self.style_fg(COLOR_SLATE_MUTED),
                )))]
            }
        } else {
            let active = self.active_items();
            indices
                .iter()
                .enumerate()
                .filter_map(|(pos, &real_idx)| {
                    let item = active.get(real_idx)?;
                    let marker = if pos == self.selected_index { ">" } else { " " };
                    let (ver_label, ver_color) =
                        Self::verification_badge(&item.verification_status);
                    let sev_style = self.style_fg_bold(Self::severity_color(item.severity));
                    let src_style = self.style_fg_bold(Self::source_color(item.source_kind));
                    let ver_style = self.style_fg(ver_color);
                    let title_style = if pos == self.selected_index {
                        self.style_emphasis()
                    } else {
                        Style::default()
                    };

                    let mut spans = vec![
                        Span::raw(format!("{marker} ")),
                        Span::styled(format!("[{}] ", item.severity_short_badge()), sev_style),
                        Span::styled(format!("[{}] ", item.source_kind.badge()), src_style),
                    ];
                    if item.quarantine.is_some() {
                        spans.push(Span::styled(
                            "[QUARANTINED] ",
                            self.style_fg_bold(COLOR_AMBER),
                        ));
                    }
                    spans.push(Span::styled(format!("{ver_label} "), ver_style));
                    if item.muted_in_baseline {
                        spans.push(Span::styled("[MUTED] ", self.style_fg(COLOR_SLATE_MUTED)));
                    } else if item.false_positive {
                        spans.push(Span::styled("[FP] ", self.style_fg(COLOR_AMBER)));
                    }
                    spans.push(Span::styled(item.title.clone(), title_style));
                    Some(ListItem::new(Line::from(spans)))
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

    /// Formats uptime seconds into compact `Xd Xh Xm` text.
    fn format_uptime_compact(secs: u64) -> String {
        let days = secs / 86_400;
        let hours = (secs % 86_400) / 3_600;
        let mins = (secs % 3_600) / 60;
        if days > 0 {
            format!("{days}d {hours}h")
        } else if hours > 0 {
            format!("{hours}h {mins}m")
        } else {
            format!("{mins}m")
        }
    }

    /// Formats byte counters into human-readable `B / KB / MB / GB`.
    fn format_bytes_compact(bytes: u64) -> String {
        const KB: f64 = 1024.0;
        const MB: f64 = KB * 1024.0;
        const GB: f64 = MB * 1024.0;
        let b = bytes as f64;
        if b >= GB {
            format!("{:.1}G", b / GB)
        } else if b >= MB {
            format!("{:.1}M", b / MB)
        } else if b >= KB {
            format!("{:.0}K", b / KB)
        } else {
            format!("{bytes}B")
        }
    }

    fn push_live_vitals_and_tabs(
        &self,
        rep: &HarnessReport,
        lines: &mut Vec<Line<'static>>,
    ) {
        let watch_badge = match &self.live_watch_config {
            Some(w) => format!("WATCH: ON ({}s)", w.poll_interval_secs),
            None => "WATCH: OFF ([h])".to_string(),
        };
        let tx_label = if rep.mode == "ssh_ro" {
            format!("SSH TX: {} B | EGRESS: {} B", rep.ssh_tx_bytes, rep.telemetry_egress_bytes)
        } else {
            format!("TX: {} B", rep.net_tx_bytes)
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("[HOST: {} ({})] ", rep.target, rep.mode),
                self.style_fg_bold(Color::Cyan),
            ),
            Span::styled(
                format!("[{watch_badge}] "),
                self.style_fg_bold(if self.live_watch_config.is_some() {
                    COLOR_EMERALD
                } else {
                    COLOR_SLATE_MUTED
                }),
            ),
            Span::styled(
                format!("[READ-ONLY | {tx_label} | {:.0} ms]", rep.elapsed_ms),
                self.style_fg(COLOR_EMERALD),
            ),
        ]));

        if let Some(ref tel) = rep.host_telemetry {
            let root_disk = tel
                .disks
                .first()
                .map(|d| format!("DISK {}:{:.0}%", d.mount_point, d.used_pct))
                .unwrap_or_else(|| "DISK:n/a".to_string());
            let net_str = match (self.live_net_rx_kbps, self.live_net_tx_kbps) {
                (Some(rx), Some(tx)) => format!("NET ↓{rx:.1} ↑{tx:.1} KB/s"),
                _ => format!(
                    "NET ↓{} ↑{}",
                    Self::format_bytes_compact(tel.net_rx_bytes_total),
                    Self::format_bytes_compact(tel.net_tx_bytes_total)
                ),
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!(
                        "CPU {:>4.1}% ({}c, load {:.2}/{:.2}/{:.2}) ",
                        tel.cpu_pct, tel.cpu_cores, tel.load_1m, tel.load_5m, tel.load_15m
                    ),
                    self.style_fg(Color::Cyan),
                ),
                Span::styled("│ ", self.style_fg(COLOR_BORDER_DIM)),
                Span::styled(
                    format!(
                        "RAM {:.1}/{:.1}G ({:.0}%) ",
                        tel.mem_used_gb, tel.mem_total_gb, tel.mem_used_pct
                    ),
                    self.style_fg(if tel.mem_used_pct >= 85.0 {
                        COLOR_AMBER
                    } else {
                        COLOR_EMERALD
                    }),
                ),
                Span::styled("│ ", self.style_fg(COLOR_BORDER_DIM)),
                Span::styled(format!("{root_disk} "), self.style_fg(Color::Cyan)),
                Span::styled("│ ", self.style_fg(COLOR_BORDER_DIM)),
                Span::styled(format!("{net_str} "), self.style_fg(COLOR_EMERALD)),
                Span::styled("│ ", self.style_fg(COLOR_BORDER_DIM)),
                Span::styled(
                    format!("UP {}", Self::format_uptime_compact(tel.uptime_secs)),
                    self.style_fg(COLOR_SLATE_MUTED),
                ),
            ]));
        }

        // Sub-view switcher bar ([v] cycles regardless of whether alerts exist)
        let tab_span = |view: LiveSubView, label: &'static str| -> Span<'static> {
            if self.live_sub_view == view {
                Span::styled(format!("[{label}]"), self.style_fg_bold(Color::Cyan))
            } else {
                Span::styled(label.to_string(), self.style_fg(COLOR_SLATE_MUTED))
            }
        };
        let new_badge = if !self.new_flow_keys.is_empty() {
            format!(" (+{} NEW)", self.new_flow_keys.len())
        } else {
            String::new()
        };
        lines.push(Line::from(vec![
            Span::styled("Views [v]: ", self.style_fg(COLOR_SLATE_MUTED)),
            tab_span(LiveSubView::Alerts, "Alerts"),
            Span::styled(" │ ", self.style_fg(COLOR_BORDER_DIM)),
            tab_span(LiveSubView::FleetMatrix, "Fleet [F]"),
            Span::styled(" │ ", self.style_fg(COLOR_BORDER_DIM)),
            tab_span(LiveSubView::FlowsTelemetry, "Flows & Telemetry"),
            Span::styled(new_badge, self.style_fg_bold(COLOR_AMBER)),
            Span::styled(" │ ", self.style_fg(COLOR_BORDER_DIM)),
            tab_span(LiveSubView::AccessAndPatches, "Access IPs & Patches"),
            Span::styled(" │ ", self.style_fg(COLOR_BORDER_DIM)),
            tab_span(LiveSubView::ProcessesAndLogs, "Processes & Logs"),
        ]));
    }

    fn push_telemetry_details(&self, tel: &HostTelemetryResult, lines: &mut Vec<Line<'static>>) {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "HOST TELEMETRY: {} ({} {} {}) │ Swap {:.1}/{:.1}G │ Collected {}",
                tel.hostname,
                tel.os_label,
                tel.kernel_release,
                tel.arch,
                tel.swap_used_gb,
                tel.swap_total_gb,
                tel.collected_at
            ),
            self.style_fg_bold(Color::Cyan),
        )));
        if !tel.disks.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("{:<22} {:<24} {:<18} {}", "MOUNT", "FILESYSTEM", "USED / TOTAL", "USE%"),
                self.style_emphasis(),
            )));
            for d in tel.disks.iter().take(6) {
                let d_style = if d.used_pct >= 85.0 {
                    self.style_fg_bold(Color::Red)
                } else if d.used_pct >= 75.0 {
                    self.style_fg_bold(COLOR_AMBER)
                } else {
                    Style::default()
                };
                lines.push(Line::from(Span::styled(
                    format!(
                        "{:<22} {:<24} {:>5.1} / {:<9.1}G {:>4.0}%",
                        d.mount_point.chars().take(21).collect::<String>(),
                        d.filesystem.chars().take(23).collect::<String>(),
                        d.used_gb,
                        d.total_gb,
                        d.used_pct
                    ),
                    d_style,
                )));
            }
        }
        if !tel.net_interfaces.is_empty() {
            let iface_summary: Vec<String> = tel
                .net_interfaces
                .iter()
                .take(4)
                .map(|n| {
                    format!(
                        "{}: ↓{} ↑{}",
                        n.interface,
                        Self::format_bytes_compact(n.rx_bytes),
                        Self::format_bytes_compact(n.tx_bytes)
                    )
                })
                .collect();
            lines.push(Line::from(Span::styled(
                format!("Interfaces: {}", iface_summary.join("  │  ")),
                self.style_fg(COLOR_EMERALD),
            )));
        }
    }

    fn push_network_flows_table(&self, rep: &HarnessReport, lines: &mut Vec<Line<'static>>) {
        lines.push(Line::from(""));
        if let Some(ref flows_res) = rep.network_flows {
            lines.push(Line::from(Span::styled(
                format!(
                    "ACTIVE NETWORK FLOWS ({} flows │ {} outbound-pub │ {} inbound-pub │ {} listen │ {} new)",
                    flows_res.total_flows,
                    flows_res.outbound_public_count,
                    flows_res.inbound_public_count,
                    flows_res.listening_count,
                    self.new_flow_keys.len()
                ),
                self.style_fg_bold(Color::Cyan),
            )));
            lines.push(Line::from(Span::styled(
                format!(
                    "{:<9} {:<6} {:<16} {:<24} {:<15} {:<5} {}",
                    "DIR", "PROTO", "PROC/PID", "REMOTE / SVC", "SCOPE", "CONN", "STATE/FLAG"
                ),
                self.style_emphasis(),
            )));
            if flows_res.flows.is_empty() {
                lines.push(Line::from(Span::styled(
                    "  (no active network flows observed)",
                    self.style_fg(COLOR_SLATE_MUTED),
                )));
            } else {
                for f in flows_res.flows.iter().take(40) {
                    let is_new = self.new_flow_keys.contains(&f.flow_key);
                    let proc_col = match f.pid {
                        Some(pid) => format!("{}/{}", f.proc_name, pid),
                        None => f.proc_name.clone(),
                    };
                    let remote_col = if f.direction == "LISTEN" {
                        format!(
                            "listen:{}",
                            f.service_port
                                .map(|p| p.to_string())
                                .unwrap_or_else(|| f.local_endpoint.clone())
                        )
                    } else if let Some(p) = f.service_port {
                        format!("{}:{}", f.remote_ip, p)
                    } else {
                        f.remote_ip.clone()
                    };
                    let mut flags = f.state.clone();
                    if is_new {
                        flags.push_str(" [+NEW]");
                    }
                    if !f.suspicious_reasons.is_empty() {
                        flags.push_str(&format!(" !{}", f.suspicious_reasons.join(",")));
                    }
                    let row_style = if !f.suspicious_reasons.is_empty() {
                        self.style_fg_bold(Color::Red)
                    } else if is_new {
                        self.style_fg_bold(COLOR_AMBER)
                    } else if f.remote_scope == "PUBLIC_INTERNET" {
                        self.style_fg(Color::Cyan)
                    } else {
                        Style::default()
                    };
                    lines.push(Line::from(Span::styled(
                        format!(
                            "{:<9} {:<6} {:<16} {:<24} {:<15} {:<5} {}",
                            f.direction.chars().take(8).collect::<String>(),
                            f.proto.chars().take(5).collect::<String>(),
                            proc_col.chars().take(15).collect::<String>(),
                            remote_col.chars().take(23).collect::<String>(),
                            f.remote_scope.chars().take(14).collect::<String>(),
                            f.conn_count,
                            flags.chars().take(28).collect::<String>()
                        ),
                        row_style,
                    )));
                }
            }
        } else {
            lines.push(Line::from(Span::styled(
                "  Flow aggregator pending — press [R] or [h] to run live inspect.",
                self.style_fg(COLOR_SLATE_MUTED),
            )));
        }
    }

    fn push_processes_table(&self, rep: &HarnessReport, lines: &mut Vec<Line<'static>>) {
        lines.push(Line::from(Span::styled(
            format!(
                "{:<7} {:<10} {:>5} {:>5} {:>7} {:<15} {}",
                "PID", "USER", "CPU%", "MEM%", "RSS", "PROCESS", "COMMAND"
            ),
            self.style_emphasis(),
        )));
        if let Some(ref proc_res) = rep.processes {
            if proc_res.processes.is_empty() {
                lines.push(Line::from(Span::styled(
                    "  (no process snapshot captured)",
                    self.style_fg(COLOR_SLATE_MUTED),
                )));
            } else {
                for p in proc_res.processes.iter().take(40) {
                    let rss_str = if p.rss_kb >= 1024 {
                        format!("{}M", p.rss_kb / 1024)
                    } else if p.rss_kb > 0 {
                        format!("{}K", p.rss_kb)
                    } else {
                        "-".to_string()
                    };
                    let row_style = if !p.suspicious_reasons.is_empty() {
                        self.style_fg_bold(COLOR_AMBER)
                    } else if p.cpu_pct >= 50.0 {
                        self.style_fg(Color::Cyan)
                    } else {
                        Style::default()
                    };
                    lines.push(Line::from(Span::styled(
                        format!(
                            "{:<7} {:<10} {:>5.1} {:>5.1} {:>7} {:<15} {}",
                            p.pid,
                            p.user.chars().take(9).collect::<String>(),
                            p.cpu_pct,
                            p.mem_pct,
                            rss_str,
                            p.name.chars().take(14).collect::<String>(),
                            p.cmdline.chars().take(58).collect::<String>()
                        ),
                        row_style,
                    )));
                }
            }
        } else {
            lines.push(Line::from(Span::styled(
                "  Process collector not attached — press [R] or [h] to poll.",
                self.style_fg(COLOR_SLATE_MUTED),
            )));
        }
    }

    fn push_live_log_stream(&self, rep: &HarnessReport, lines: &mut Vec<Line<'static>>) {
        if let Some(ref log_res) = rep.log_slice {
            lines.push(Line::from(Span::styled(
                format!(
                    "LIVE LOG STREAM: {} ({} lines | {} redacted | {} quarantined)",
                    log_res.source,
                    log_res.returned_lines,
                    log_res.secrets_redacted,
                    log_res.quarantined_count
                ),
                self.style_fg_bold(Color::Cyan),
            )));
            for ln in log_res.lines.iter().rev().take(35) {
                let (tag, style) = if ln.prompt_injection_detected {
                    ("[QUARANTINED]", self.style_fg_bold(COLOR_AMBER))
                } else if ln.redaction_count > 0 {
                    ("[REDACTED]", self.style_fg(Color::Cyan))
                } else {
                    ("[CLEAN]", Style::default())
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{:>4} {:<13} ", ln.line_number, tag),
                        if ln.prompt_injection_detected {
                            self.style_fg_bold(COLOR_AMBER)
                        } else {
                            self.style_fg(COLOR_SLATE_MUTED)
                        },
                    ),
                    Span::styled(ln.content.chars().take(110).collect::<String>(), style),
                ]));
            }
        } else {
            lines.push(Line::from(Span::styled(
                "  No live log stream attached yet (auto-tails journalctl/syslog on SSH hosts, or launch with --log-file).",
                self.style_fg(COLOR_SLATE_MUTED),
            )));
        }
    }

    /// Compact 2-line telemetry strip (`CPU / RAM / VRAM / NET TX: 0 B`, or Remote SSH Telemetry in LIVE mode).
    fn render_telemetry_strip(&self, frame: &mut Frame, area: Rect) {
        if self.mode == TuiMode::Live {
            if let Some(ref rep) = self.latest_harness_report {
                if rep.mode == "ssh_ro" {
                    if let Some(ref tel) = rep.host_telemetry {
                        let root_disk = tel
                            .disks
                            .first()
                            .map(|d| format!("DSK {:.0}%", d.used_pct))
                            .unwrap_or_else(|| "DSK -".to_string());
                        let line1 = Line::from(vec![
                            Span::styled(
                                format!("CPU {:>4.1}%", tel.cpu_pct),
                                self.style_fg(Color::Cyan),
                            ),
                            Span::styled(" / ", self.style_fg(COLOR_BORDER_DIM)),
                            Span::styled(
                                format!("RAM {:.1}/{:.0}G", tel.mem_used_gb, tel.mem_total_gb),
                                self.style_fg(COLOR_EMERALD),
                            ),
                            Span::styled(" / ", self.style_fg(COLOR_BORDER_DIM)),
                            Span::styled(root_disk, self.style_fg(COLOR_AMBER)),
                        ]);
                        let net_part = match (self.live_net_rx_kbps, self.live_net_tx_kbps) {
                            (Some(rx), Some(tx)) => format!("↓{rx:.0} ↑{tx:.0}K/s"),
                            _ => format!(
                                "↓{} ↑{}",
                                Self::format_bytes_compact(tel.net_rx_bytes_total),
                                Self::format_bytes_compact(tel.net_tx_bytes_total)
                            ),
                        };
                        let line2 = Line::from(vec![
                            Span::styled(net_part, self.style_fg_bold(COLOR_EMERALD)),
                            Span::styled(" │ ", self.style_fg(COLOR_BORDER_DIM)),
                            Span::styled(
                                format!(
                                    "LD {:.2} │ UP {}",
                                    tel.load_1m,
                                    Self::format_uptime_compact(tel.uptime_secs)
                                ),
                                self.style_fg(COLOR_SLATE_MUTED),
                            ),
                        ]);
                        let strip = Paragraph::new(vec![line1, line2]).block(
                            Block::default()
                                .title(format!(" SSH TELEMETRY ({}) ", tel.hostname))
                                .borders(Borders::ALL)
                                .border_style(self.style_fg(Color::Cyan)),
                        );
                        frame.render_widget(strip, area);
                        return;
                    }
                }
            }
        }
        let t = &self.telemetry;
        let line1 = Line::from(vec![
            Span::styled(format!("CPU {:>4.1}%", t.cpu_pct), self.style_fg(Color::Cyan)),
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
                let compact_reason: String = reason.chars().take(24).collect();
                line2_spans.push(Span::styled(" │ ", self.style_fg(COLOR_BORDER_DIM)));
                line2_spans.push(Span::styled(
                    format!("Fallback: {}", compact_reason),
                    self.style_fg(COLOR_AMBER),
                ));
            }
        }
        let strip = Paragraph::new(vec![line1, Line::from(line2_spans)]).block(
            Block::default()
                .title(" TELEMETRY ")
                .borders(Borders::ALL)
                .border_style(self.style_fg(COLOR_BORDER_DIM)),
        );
        frame.render_widget(strip, area);
    }

    /// Right-Top (~45% height): Trust & Reasoning Pane.
    fn render_reasoning_pane(&mut self, frame: &mut Frame, area: Rect) {
        self.last_reasoning_area = area;
        let border_color = if self.active_pane == ActivePane::ReasoningPane {
            COLOR_BORDER_ACTIVE
        } else {
            COLOR_BORDER_DIM
        };
        let is_fleet_view =
            self.mode == TuiMode::Live && self.live_sub_view == LiveSubView::FleetMatrix;
        let force_live_panel = is_fleet_view
            || (self.mode == TuiMode::Live
                && self.latest_harness_report.is_some()
                && (self.live_sub_view != LiveSubView::Alerts || self.selected_item().is_none()));

        let block_title = if is_fleet_view {
            " MULTI-HOST SSH FLEET MATRIX [j/k: Select | Enter: Drill-Down | R: Poll | I: Import ~/.ssh/config] "
        } else if force_live_panel {
            match self.live_sub_view {
                LiveSubView::Alerts => {
                    " HOST & NETWORK SNAPSHOT — FLOWS & SOCKETS [v: View | F: Fleet | h: Host/SSH | R: Poll] "
                }
                LiveSubView::FleetMatrix => {
                    " MULTI-HOST SSH FLEET MATRIX [j/k: Select | Enter: Drill-Down | R: Poll | I: Import ~/.ssh/config] "
                }
                LiveSubView::FlowsTelemetry => {
                    " HOST TELEMETRY & ACTIVE NETWORK FLOWS [v: View | F: Fleet | h: Host/SSH | R: Poll] "
                }
                LiveSubView::AccessAndPatches => {
                    " ACCESS IP INTELLIGENCE (PEERS + SSH AUTH) [v: View | F: Fleet | h: Host/SSH] "
                }
                LiveSubView::ProcessesAndLogs => {
                    " TOP RUNNING PROCESSES (%CPU / %MEM / RSS) [v: View | F: Fleet | h: Host/SSH] "
                }
            }
        } else if self.mode == TuiMode::Live {
            " TRUST & REASONING [v: Views | F: Fleet | Tab: Pane | h: Host/SSH] "
        } else {
            " TRUST & REASONING [Tab] "
        };
        let block = Block::default()
            .title(block_title)
            .borders(Borders::ALL)
            .border_style(self.style_fg(border_color));

        if is_fleet_view {
            let mut lines = Vec::new();
            if let Some(ref fleet) = self.latest_fleet_report {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!(
                            "[FLEET: {} hosts | {} online | {} alert | {} offline] ",
                            fleet.total_hosts,
                            fleet.online_count,
                            fleet.degraded_count,
                            fleet.offline_count
                        ),
                        self.style_fg_bold(Color::Cyan),
                    ),
                    Span::styled(
                        format!(
                            "[Findings: {} ({} urgent) | Sec-Patch: {} | SSH TX: {} B | EGRESS: 0 B | {:.1}s]",
                            fleet.total_findings,
                            fleet.urgent_findings,
                            fleet.total_security_updates,
                            fleet.total_ssh_tx_bytes,
                            fleet.elapsed_ms / 1000.0
                        ),
                        self.style_fg(COLOR_EMERALD),
                    ),
                ]));
                if !fleet.correlations.is_empty() {
                    let has_crit = fleet
                        .correlations
                        .iter()
                        .any(|c| c.severity == Severity::Critical);
                    let banner_color = if has_crit { Color::Red } else { COLOR_AMBER };
                    lines.push(Line::from(vec![
                        Span::styled(
                            format!(
                                "[CORRELATIONS: {} cross-host campaign(s)] ",
                                fleet.correlations.len()
                            ),
                            self.style_fg_bold(banner_color),
                        ),
                        Span::styled(
                            "Press [G] Exposure Graph for full pivot paths & choke points",
                            self.style_fg(COLOR_AMBER),
                        ),
                    ]));
                    for corr in fleet.correlations.iter().take(3) {
                        let sev_c = Self::severity_color(corr.severity);
                        lines.push(Line::from(vec![
                            Span::styled(
                                format!("  ! [{}] ", corr.kind.as_str()),
                                self.style_fg_bold(sev_c),
                            ),
                            Span::styled(corr.indicator.clone(), self.style_emphasis()),
                            Span::styled(
                                format!(
                                    " │ {} host(s) │ MITRE: {}",
                                    corr.affected_hosts.len(),
                                    corr.mitre_attack
                                ),
                                self.style_fg(COLOR_AMBER),
                            ),
                        ]));
                    }
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    format!(
                        "{:<2} {:<8} {:<18} {:<8} {:>5} {:>5} {:>5} {:>5} {:>5} {:>6} {}",
                        "", "STATUS", "HOST", "GROUP", "CPU%", "RAM%", "DSK%", "FLOW", "SEC", "ALERT", "TIME"
                    ),
                    self.style_emphasis(),
                )));
                for (idx, node) in fleet.nodes.iter().enumerate() {
                    let marker = if idx == self.fleet_selected_idx { ">" } else { " " };
                    let (st_lbl, base_style) = match node.status {
                        FleetHostStatus::Online => ("ONLINE", self.style_fg(COLOR_EMERALD)),
                        FleetHostStatus::Degraded => ("ALERT", self.style_fg_bold(COLOR_AMBER)),
                        FleetHostStatus::Offline => ("OFFLINE", self.style_fg_bold(Color::Red)),
                    };
                    let row_style = if idx == self.fleet_selected_idx {
                        base_style.add_modifier(Modifier::REVERSED)
                    } else {
                        base_style
                    };
                    let (cpu, ram, dsk, flows, sec, alerts) = if let Some(ref hr) = node.report {
                        let cpu_s = hr
                            .host_telemetry
                            .as_ref()
                            .map(|t| format!("{:.0}%", t.cpu_pct))
                            .unwrap_or_else(|| "-".to_string());
                        let ram_s = hr
                            .host_telemetry
                            .as_ref()
                            .map(|t| format!("{:.0}%", t.mem_used_pct))
                            .unwrap_or_else(|| "-".to_string());
                        let dsk_s = hr
                            .host_telemetry
                            .as_ref()
                            .and_then(|t| t.disks.first())
                            .map(|d| format!("{:.0}%", d.used_pct))
                            .unwrap_or_else(|| "-".to_string());
                        let flow_n = hr
                            .network_flows
                            .as_ref()
                            .map(|f| f.total_flows.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        let sec_n = hr
                            .os_packages
                            .as_ref()
                            .map(|o| o.security_updates_count.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        (cpu_s, ram_s, dsk_s, flow_n, sec_n, hr.findings.len().to_string())
                    } else {
                        (
                            "-".to_string(),
                            "-".to_string(),
                            "-".to_string(),
                            "-".to_string(),
                            "-".to_string(),
                            "-".to_string(),
                        )
                    };
                    lines.push(Line::from(Span::styled(
                        format!(
                            "{:<2} {:<8} {:<18} {:<8} {:>5} {:>5} {:>5} {:>5} {:>5} {:>6} {:.1}s",
                            marker,
                            st_lbl,
                            node.host.label.chars().take(17).collect::<String>(),
                            node.host.group.chars().take(7).collect::<String>(),
                            cpu,
                            ram,
                            dsk,
                            flows,
                            sec,
                            alerts,
                            node.elapsed_ms / 1000.0
                        ),
                        row_style,
                    )));
                }
            } else if !self.fleet_hosts.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!(
                        "Loaded {} host(s) from fleet.toml — polling in parallel or press [R] to refresh...",
                        self.fleet_hosts.len()
                    ),
                    self.style_fg(Color::Cyan),
                )));
                for (idx, h) in self.fleet_hosts.iter().enumerate() {
                    let marker = if idx == self.fleet_selected_idx { ">" } else { " " };
                    lines.push(Line::from(format!(
                        "{marker} {:<20} {:<10} target={} enabled={}",
                        h.label, h.group, h.ssh_target, h.enabled
                    )));
                }
            } else {
                lines.push(Line::from(Span::styled(
                    "No fleet hosts configured yet in fleet.toml.",
                    self.style_fg_bold(COLOR_AMBER),
                )));
                lines.push(Line::from(""));
                lines.push(Line::from("  Press [I] now to import aliases from ~/.ssh/config (read-only)"));
                lines.push(Line::from("  Or run: vaegis fleet import-ssh && vaegis inspect --fleet"));
            }
            let para = Paragraph::new(lines).block(block).wrap(Wrap { trim: false });
            frame.render_widget(para, area);
            return;
        }

        if force_live_panel {
            if let Some(ref rep) = self.latest_harness_report.clone() {
                let mut lines = Vec::new();
                self.push_live_vitals_and_tabs(rep, &mut lines);

                match self.live_sub_view {
                    LiveSubView::FleetMatrix => {}
                    LiveSubView::FlowsTelemetry => {
                        if let Some(ref tel) = rep.host_telemetry {
                            self.push_telemetry_details(tel, &mut lines);
                        }
                        self.push_network_flows_table(rep, &mut lines);
                    }
                    LiveSubView::AccessAndPatches => {
                        if let Some(ref ip_res) = rep.ip_access {
                            lines.push(Line::from(""));
                            lines.push(Line::from(Span::styled(
                                format!(
                                    "ACCESS IPs ({} unique | {} public | {} active peers | SSH auth {} ok / {} fail)",
                                    ip_res.total_unique_ips,
                                    ip_res.public_ips_count,
                                    ip_res.active_peer_ips_count,
                                    ip_res.accepted_auth_total,
                                    ip_res.failed_auth_total
                                ),
                                self.style_fg_bold(Color::Cyan),
                            )));
                            lines.push(Line::from(Span::styled(
                                format!(
                                    "{:<17} {:<15} {:<5} {:<12} {:<8} {}",
                                    "IP", "SCOPE", "SOCK", "PORTS", "OK/FAIL", "SIGNALS / USERS"
                                ),
                                self.style_emphasis(),
                            )));
                            if ip_res.entries.is_empty() {
                                lines.push(Line::from(Span::styled(
                                    "  (no external peer IPs or auth entries observed)",
                                    self.style_fg(COLOR_SLATE_MUTED),
                                )));
                            } else {
                                for e in ip_res.entries.iter().take(40) {
                                    let ports = e
                                        .local_ports
                                        .iter()
                                        .take(3)
                                        .map(|p| p.to_string())
                                        .collect::<Vec<_>>()
                                        .join(",");
                                    let detail = if !e.risk_signals.is_empty() {
                                        e.risk_signals.join(", ")
                                    } else if !e.users_targeted.is_empty() {
                                        e.users_targeted.join(",")
                                    } else {
                                        e.processes.join(",")
                                    };
                                    let style = if !e.risk_signals.is_empty() {
                                        self.style_fg_bold(COLOR_AMBER)
                                    } else if e.scope == "PUBLIC_INTERNET" {
                                        self.style_fg(Color::Cyan)
                                    } else {
                                        Style::default()
                                    };
                                    lines.push(Line::from(Span::styled(
                                        format!(
                                            "{:<17} {:<15} {:<5} {:<12} {:<8} {}",
                                            e.ip.chars().take(16).collect::<String>(),
                                            e.scope.chars().take(14).collect::<String>(),
                                            e.active_sockets,
                                            if ports.is_empty() { "-".to_string() } else { ports },
                                            format!("{}/{}", e.accepted_logins, e.failed_auth_count),
                                            detail.chars().take(38).collect::<String>()
                                        ),
                                        style,
                                    )));
                                }
                            }
                        } else {
                            lines.push(Line::from(Span::styled(
                                "  Access IP collector not attached — press [R] to poll.",
                                self.style_fg(COLOR_SLATE_MUTED),
                            )));
                        }
                    }
                    LiveSubView::ProcessesAndLogs => {
                        lines.push(Line::from(""));
                        self.push_processes_table(rep, &mut lines);
                    }
                    LiveSubView::Alerts => {
                        let sock_total = rep.sockets.as_ref().map(|s| s.total_observed).unwrap_or(0);
                        let sock_susp = rep.sockets.as_ref().map(|s| s.suspicious_count).unwrap_or(0);
                        let proc_total = rep.processes.as_ref().map(|p| p.total_observed).unwrap_or(0);
                        if let Some(ref os_res) = rep.os_packages {
                            let reboot_tag = if os_res.reboot_required { "REBOOT REQ" } else { "reboot:no" };
                            lines.push(Line::from(Span::styled(
                                format!(
                                    "OS: {} ({}) │ Updates: {} ({} security) │ {} │ Sockets: {} ({} susp) │ Procs: {}",
                                    os_res.os_pretty_name,
                                    os_res.kernel_release,
                                    os_res.total_upgradable,
                                    os_res.security_updates_count,
                                    reboot_tag,
                                    sock_total,
                                    sock_susp,
                                    proc_total
                                ),
                                if os_res.security_updates_count > 0 || os_res.reboot_required {
                                    self.style_fg_bold(COLOR_AMBER)
                                } else {
                                    self.style_fg(COLOR_SLATE_MUTED)
                                },
                            )));
                        } else {
                            lines.push(Line::from(Span::styled(
                                format!(
                                    "Observed: {} socket(s) ({} suspicious) │ {} process(es) │ Inspected: {}",
                                    sock_total, sock_susp, proc_total, rep.inspected_at
                                ),
                                self.style_fg(COLOR_SLATE_MUTED),
                            )));
                        }

                        if let Some(ref ip_res) = rep.ip_access {
                            if !ip_res.entries.is_empty() {
                                lines.push(Line::from(""));
                                lines.push(Line::from(Span::styled(
                                    format!(
                                        "ACCESS IPs ({} unique | {} public | SSH auth {} ok / {} fail)",
                                        ip_res.total_unique_ips,
                                        ip_res.public_ips_count,
                                        ip_res.accepted_auth_total,
                                        ip_res.failed_auth_total
                                    ),
                                    self.style_fg_bold(Color::Cyan),
                                )));
                                for e in ip_res.entries.iter().take(8) {
                                    let detail = if !e.risk_signals.is_empty() {
                                        e.risk_signals.join(", ")
                                    } else if !e.users_targeted.is_empty() {
                                        e.users_targeted.join(",")
                                    } else {
                                        e.processes.join(",")
                                    };
                                    lines.push(Line::from(Span::styled(
                                        format!(
                                            "  {:<17} {:<15} sock:{:<3} auth:{}/{} {}",
                                            e.ip.chars().take(16).collect::<String>(),
                                            e.scope.chars().take(14).collect::<String>(),
                                            e.active_sockets,
                                            e.accepted_logins,
                                            e.failed_auth_count,
                                            detail.chars().take(34).collect::<String>()
                                        ),
                                        if !e.risk_signals.is_empty() {
                                            self.style_fg_bold(COLOR_AMBER)
                                        } else {
                                            Style::default()
                                        },
                                    )));
                                }
                            }
                        }

                        lines.push(Line::from(""));
                        lines.push(Line::from(Span::styled(
                            format!(
                                "{:<6} {:<24} {:<24} {:<11} {}",
                                "PROTO", "LOCAL", "REMOTE", "STATE", "PID/PROC"
                            ),
                            self.style_emphasis(),
                        )));
                        if let Some(ref net) = rep.sockets {
                            if net.sockets.is_empty() {
                                lines.push(Line::from(Span::styled(
                                    "  (no listening or established sockets observed)",
                                    self.style_fg(COLOR_SLATE_MUTED),
                                )));
                            } else {
                                for s in net.sockets.iter().take(40) {
                                    let proc_col = match s.pid {
                                        Some(pid) => format!("{}/{}", pid, s.proc_name),
                                        None => s.proc_name.clone(),
                                    };
                                    let row_style = if !s.suspicious_reasons.is_empty() {
                                        self.style_fg_bold(COLOR_AMBER)
                                    } else {
                                        Style::default()
                                    };
                                    lines.push(Line::from(Span::styled(
                                        format!(
                                            "{:<6} {:<24} {:<24} {:<11} {}",
                                            s.proto,
                                            s.local_addr.chars().take(23).collect::<String>(),
                                            s.remote_addr.chars().take(23).collect::<String>(),
                                            s.state.chars().take(10).collect::<String>(),
                                            proc_col
                                        ),
                                        row_style,
                                    )));
                                }
                            }
                        }
                    }
                }

                let inner_height = area.height.saturating_sub(2).max(1) as usize;
                let total_lines = lines.len();
                let max_scroll = total_lines.saturating_sub(inner_height) as u16;
                self.last_reasoning_max_scroll = max_scroll;
                if self.reasoning_scroll > max_scroll {
                    self.reasoning_scroll = max_scroll;
                }
                let para = Paragraph::new(lines)
                    .block(block)
                    .scroll((self.reasoning_scroll, 0))
                    .wrap(Wrap { trim: false });
                frame.render_widget(para, area);
                if total_lines > inner_height {
                    let mut sb_state =
                        ScrollbarState::new(total_lines).position(self.reasoning_scroll as usize);
                    let sb = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                        .style(self.style_fg(COLOR_SLATE_MUTED));
                    frame.render_stateful_widget(sb, area, &mut sb_state);
                }
                return;
            }
        }

        let Some(item) = self.selected_item().cloned() else {
            self.last_reasoning_max_scroll = 0;
            let empty = Paragraph::new(
                "Select an item from FEED to inspect Trust & Reasoning (or press [h] for Host/SSH Watch).",
            )
            .block(block);
            frame.render_widget(empty, area);
            return;
        };

        let mut lines = Vec::new();
        if self.mode == TuiMode::Live {
            if let Some(ref rep) = self.latest_harness_report {
                self.push_live_vitals_and_tabs(rep, &mut lines);
            }
        }
        let guard_engine_label = self.guard_mode.short_label();
        let (guard_badge, guard_color) = if let Some(ref q) = item.quarantine {
            (
                format!(
                    "[GUARD: {} | QUARANTINED {:.2}>={:.2} — [g] Inspect]",
                    q.engine_mode, q.risk_score, q.threshold
                ),
                COLOR_AMBER,
            )
        } else {
            (format!("[GUARD: {} | PASS]", guard_engine_label), COLOR_EMERALD)
        };

        let (verifier_badge, verifier_color) = match &item.verification_status {
            VerificationStatus::Verified => ("[VERIFIER: EXACT MATCH]".to_string(), COLOR_EMERALD),
            VerificationStatus::UnverifiedHallucination(reason) => {
                (format!("[VERIFIER: UNVERIFIED ({reason})]"), COLOR_AMBER)
            }
        };

        lines.push(Line::from(vec![
            Span::styled(guard_badge, self.style_fg_bold(guard_color)),
            Span::raw("  "),
            Span::styled(verifier_badge, self.style_fg_bold(verifier_color)),
        ]));

        // Title + Severity + Source badge
        let sev_badge_style = if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .bg(Self::severity_color(item.severity))
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD)
        };
        let mut title_spans = vec![
            Span::styled(format!(" {} ", item.severity.as_str()), sev_badge_style),
            Span::raw(" "),
            Span::styled(
                format!("[{}]", item.source_kind.badge()),
                self.style_fg_bold(Self::source_color(item.source_kind)),
            ),
            Span::raw(" "),
            Span::styled(item.title.clone(), self.style_emphasis()),
            Span::styled(format!("  ({})", item.id), self.style_fg(COLOR_SLATE_MUTED)),
        ];
        if item.muted_in_baseline {
            title_spans.push(Span::styled(
                " [MUTED]",
                self.style_fg_bold(COLOR_SLATE_MUTED),
            ));
        } else if item.false_positive {
            title_spans.push(Span::styled(" [FALSE POSITIVE]", self.style_fg(COLOR_AMBER)));
        }
        lines.push(Line::from(title_spans));

        // CWE / CVE / MITRE / VN Compliance tags
        let mitre = item.mitre_attack.as_deref().unwrap_or("N/A");
        let cve = item.cve_id.as_deref().unwrap_or("-");
        let vn_tags: String = item
            .compliance_tags
            .iter()
            .map(|t| format!("[{}]", t.code()))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push(Line::from(vec![
            Span::styled(
                format!("CWE: {}  │  CVE: {}  │  MITRE: {}  │  ", item.cwe_id, cve, mitre),
                self.style_fg(COLOR_SLATE_MUTED),
            ),
            Span::styled(vn_tags, self.style_fg(Color::Cyan)),
        ]));

        // Package / Fixed-In info for DependencyCve
        if item.source_kind == AlertSourceKind::DependencyCve || item.package_name.is_some() {
            let pkg = item.package_name.as_deref().unwrap_or("unknown");
            let ver = item.package_version.as_deref().unwrap_or("*");
            let fixed = item.fixed_in.as_deref().unwrap_or("see advisory");
            lines.push(Line::from(vec![
                Span::styled("Dependency: ", self.style_fg(COLOR_SLATE_MUTED)),
                Span::styled(format!("{pkg}@{ver}"), self.style_fg_bold(COLOR_MAGENTA)),
                Span::styled("  │  Fixed In: ", self.style_fg(COLOR_SLATE_MUTED)),
                Span::styled(fixed.to_string(), self.style_fg_bold(COLOR_EMERALD)),
            ]));
        }

        // Live Host Anchor details
        if item.pid.is_some() || item.ip_or_socket.is_some() || item.domain.is_some() {
            let mut anchor_parts = Vec::new();
            if let Some(pid) = item.pid {
                anchor_parts.push(format!("PID={pid}"));
            }
            if let Some(ref ip) = item.ip_or_socket {
                anchor_parts.push(format!("Socket={ip}"));
            }
            if let Some(ref dom) = item.domain {
                anchor_parts.push(format!("Domain={dom}"));
            }
            lines.push(Line::from(vec![
                Span::styled("Live Anchor: ", self.style_fg(COLOR_SLATE_MUTED)),
                Span::styled(anchor_parts.join(" │ "), self.style_fg(Color::Cyan)),
            ]));
        }

        // Why it matters
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("Why it matters", self.style_emphasis())));
        lines.push(Line::from(format!("  {}", item.why_it_matters)));

        // Tool Chain + Redaction summary
        let trace_steps = if !item.tool_trace.is_empty() {
            &item.tool_trace
        } else {
            &self.tool_trace
        };
        let trace_summary = if trace_steps.is_empty() {
            "Deterministic local scanner + Exact-Line Verifier".to_string()
        } else {
            let names: Vec<&str> = trace_steps.iter().map(|s| s.tool.as_str()).collect();
            let ms: u64 = trace_steps.iter().map(|s| s.latency_ms).sum();
            format!(
                "{} ({} steps, {} ms) — [t] Tool Trace",
                names.join(" -> "),
                trace_steps.len(),
                ms
            )
        };
        let item_redactions: usize = item.redaction_hits.iter().map(|h| h.count).sum();
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("Tool Chain : ", self.style_fg(COLOR_SLATE_MUTED)),
            Span::styled(trace_summary, self.style_fg(Color::Cyan)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Redactions : ", self.style_fg(COLOR_SLATE_MUTED)),
            Span::styled(
                format!(
                    "{} in item / {} session — [r] Redaction Summary",
                    item_redactions,
                    self.total_session_redaction_count()
                ),
                self.style_fg(COLOR_EMERALD),
            ),
        ]));

        let inner_height = area.height.saturating_sub(2).max(1) as usize;
        let total_lines = lines.len();
        let max_scroll = total_lines.saturating_sub(inner_height) as u16;
        self.last_reasoning_max_scroll = max_scroll;
        if self.reasoning_scroll > max_scroll {
            self.reasoning_scroll = max_scroll;
        }

        let para = Paragraph::new(lines)
            .block(block)
            .scroll((self.reasoning_scroll, 0))
            .wrap(Wrap { trim: false });
        frame.render_widget(para, area);

        if total_lines > inner_height {
            let mut sb_state =
                ScrollbarState::new(total_lines).position(self.reasoning_scroll as usize);
            let sb = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .style(self.style_fg(COLOR_SLATE_MUTED));
            frame.render_stateful_widget(sb, area, &mut sb_state);
        }
    }

    /// Right-Bottom (~55% height): Evidence & Remediation Diff Inspector.
    fn render_evidence_pane(&mut self, frame: &mut Frame, area: Rect) {
        self.last_evidence_area = area;
        let border_color = if self.active_pane == ActivePane::EvidencePane {
            COLOR_BORDER_ACTIVE
        } else {
            COLOR_BORDER_DIM
        };
        let is_expanded = self
            .selected_item()
            .and_then(|item| {
                self.expanded_context
                    .as_ref()
                    .map(|ctx| ctx.item_id == item.id)
            })
            .unwrap_or(false);
        let is_fleet_bottom =
            self.mode == TuiMode::Live && self.live_sub_view == LiveSubView::FleetMatrix;
        let force_live_bottom = is_fleet_bottom
            || (self.mode == TuiMode::Live
                && self.latest_harness_report.is_some()
                && (self.live_sub_view != LiveSubView::Alerts || self.selected_item().is_none()));

        let pane_title = if is_fleet_bottom {
            " SELECTED FLEET HOST DETAIL [Enter: Drill-Down into Full Workbench | R: Poll Fleet] "
                .to_string()
        } else if force_live_bottom {
            match self.live_sub_view {
                LiveSubView::Alerts => {
                    " OS PATCHES, RUNNING PROCESSES & TOOL TRACE [v: View | F: Fleet | h: Host/SSH | t: Trace] ".to_string()
                }
                LiveSubView::FleetMatrix => {
                    " SELECTED FLEET HOST DETAIL [Enter: Drill-Down | R: Poll Fleet] ".to_string()
                }
                LiveSubView::FlowsTelemetry => {
                    " ACTIVE SOCKETS & LIVE LOG STREAM [v: View | F: Fleet | t: Trace] ".to_string()
                }
                LiveSubView::AccessAndPatches => {
                    " OUTDATED OS PACKAGES & SECURITY PATCHES [v: View | F: Fleet | h: Host/SSH] ".to_string()
                }
                LiveSubView::ProcessesAndLogs => {
                    " SANITIZED LIVE LOG STREAM (REDACT + GUARD) [v: View | F: Fleet | g: Quarantine] ".to_string()
                }
            }
        } else if is_expanded {
            format!(
                " EVIDENCE & REMEDIATION [±{}L EXPANDED — e to collapse] ",
                CONTEXT_EXPAND_RADIUS
            )
        } else {
            " EVIDENCE & REMEDIATION [e: ±25L | c: Copy | m: Mute] ".to_string()
        };

        let block = Block::default()
            .title(pane_title)
            .borders(Borders::ALL)
            .border_style(self.style_fg(border_color));

        if is_fleet_bottom {
            let mut lines = Vec::new();
            if let Some(ref fleet) = self.latest_fleet_report {
                if let Some(node) = fleet.nodes.get(self.fleet_selected_idx) {
                    lines.push(Line::from(Span::styled(
                        format!(
                            "Host: {} ({}) │ Group: {} │ Status: {} │ Elapsed: {:.1}s",
                            node.host.label,
                            node.host.ssh_target,
                            node.host.group,
                            node.status.as_str(),
                            node.elapsed_ms / 1000.0
                        ),
                        self.style_fg_bold(Color::Cyan),
                    )));
                    if let Some(ref err) = node.error {
                        lines.push(Line::from(""));
                        lines.push(Line::from(Span::styled(
                            format!("OFFLINE REASON: {err}"),
                            self.style_fg_bold(Color::Red),
                        )));
                    } else if let Some(ref hr) = node.report {
                        if let Some(ref tel) = hr.host_telemetry {
                            self.push_telemetry_details(tel, &mut lines);
                        }
                        lines.push(Line::from(""));
                        if hr.findings.is_empty() {
                            lines.push(Line::from(Span::styled(
                                "0 security findings — press [Enter] to inspect Flows, Access IPs, OS Patches & Logs.",
                                self.style_fg(COLOR_EMERALD),
                            )));
                        } else {
                            lines.push(Line::from(Span::styled(
                                format!("Findings on {} ({}):", node.host.label, hr.findings.len()),
                                self.style_fg_bold(COLOR_AMBER),
                            )));
                            for f in hr.findings.iter().take(12) {
                                lines.push(Line::from(format!(
                                    "  [{} | {}] {}",
                                    f.severity.as_str(),
                                    f.tier.as_str(),
                                    f.title
                                )));
                            }
                        }
                    }
                }
            } else {
                lines.push(Line::from(Span::styled(
                    "Select a fleet host above and press [Enter] to drill down (or [I] to import ~/.ssh/config).",
                    self.style_fg(COLOR_SLATE_MUTED),
                )));
            }
            let para = Paragraph::new(lines).block(block).wrap(Wrap { trim: false });
            frame.render_widget(para, area);
            return;
        }

        if force_live_bottom {
            if let Some(ref rep) = self.latest_harness_report.clone() {
                let mut lines = Vec::new();
                match self.live_sub_view {
                    LiveSubView::FleetMatrix => {}
                    LiveSubView::FlowsTelemetry => {
                        lines.push(Line::from(Span::styled(
                            format!(
                                "{:<6} {:<24} {:<24} {:<11} {}",
                                "PROTO", "LOCAL", "REMOTE", "STATE", "PID/PROC"
                            ),
                            self.style_emphasis(),
                        )));
                        if let Some(ref net) = rep.sockets {
                            for s in net.sockets.iter().take(25) {
                                let proc_col = match s.pid {
                                    Some(pid) => format!("{}/{}", pid, s.proc_name),
                                    None => s.proc_name.clone(),
                                };
                                lines.push(Line::from(Span::styled(
                                    format!(
                                        "{:<6} {:<24} {:<24} {:<11} {}",
                                        s.proto,
                                        s.local_addr.chars().take(23).collect::<String>(),
                                        s.remote_addr.chars().take(23).collect::<String>(),
                                        s.state.chars().take(10).collect::<String>(),
                                        proc_col
                                    ),
                                    if !s.suspicious_reasons.is_empty() {
                                        self.style_fg_bold(COLOR_AMBER)
                                    } else {
                                        Style::default()
                                    },
                                )));
                            }
                        }
                        lines.push(Line::from(""));
                        self.push_live_log_stream(rep, &mut lines);
                    }
                    LiveSubView::AccessAndPatches => {
                        if let Some(ref os_res) = rep.os_packages {
                            lines.push(Line::from(Span::styled(
                                format!(
                                    "OS: {} ({}) │ PM: {} │ Upgradable: {} ({} security, {} critical-exposed) │ Reboot: {}",
                                    os_res.os_pretty_name,
                                    os_res.kernel_release,
                                    os_res.package_manager,
                                    os_res.total_upgradable,
                                    os_res.security_updates_count,
                                    os_res.critical_exposed_count,
                                    if os_res.reboot_required { "REQUIRED" } else { "no" }
                                ),
                                self.style_fg_bold(if os_res.security_updates_count > 0 || os_res.reboot_required {
                                    COLOR_AMBER
                                } else {
                                    COLOR_EMERALD
                                }),
                            )));
                            if os_res.updates.is_empty() {
                                lines.push(Line::from(Span::styled(
                                    "  No pending package upgrades in local package manager cache (0 updates).",
                                    self.style_fg(COLOR_EMERALD),
                                )));
                            } else {
                                lines.push(Line::from(Span::styled(
                                    format!(
                                        "{:<15} {:<24} {}",
                                        "TAG", "PACKAGE", "INSTALLED -> CANDIDATE"
                                    ),
                                    self.style_emphasis(),
                                )));
                                for u in os_res.updates.iter().take(40) {
                                    let (tag, style) = match (u.is_security_update, u.is_critical_exposed) {
                                        (true, true) => ("[SEC|EXPOSED]", self.style_fg_bold(Color::Red)),
                                        (true, false) => ("[SECURITY]", self.style_fg_bold(COLOR_AMBER)),
                                        (false, true) => ("[EXPOSED]", self.style_fg(Color::Cyan)),
                                        (false, false) => ("[update]", Style::default()),
                                    };
                                    lines.push(Line::from(Span::styled(
                                        format!(
                                            "{:<15} {:<24} {} -> {}",
                                            tag,
                                            u.package.chars().take(23).collect::<String>(),
                                            u.installed_version,
                                            u.candidate_version
                                        ),
                                        style,
                                    )));
                                }
                            }
                            for note in &os_res.notes {
                                lines.push(Line::from(Span::styled(
                                    format!("  Note: {note}"),
                                    self.style_fg(COLOR_SLATE_MUTED),
                                )));
                            }
                        } else {
                            lines.push(Line::from(Span::styled(
                                "  OS Package collector not attached — press [R] to poll.",
                                self.style_fg(COLOR_SLATE_MUTED),
                            )));
                        }
                    }
                    LiveSubView::ProcessesAndLogs => {
                        self.push_live_log_stream(rep, &mut lines);
                    }
                    LiveSubView::Alerts => {
                        if let Some(ref os_res) = rep.os_packages {
                            if !os_res.updates.is_empty() {
                                lines.push(Line::from(Span::styled(
                                    format!(
                                        "OUTDATED OS PACKAGES ({} total | {} security | reboot={})",
                                        os_res.total_upgradable,
                                        os_res.security_updates_count,
                                        if os_res.reboot_required { "REQUIRED" } else { "no" }
                                    ),
                                    self.style_fg_bold(if os_res.security_updates_count > 0 {
                                        COLOR_AMBER
                                    } else {
                                        Color::Cyan
                                    }),
                                )));
                                lines.push(Line::from(Span::styled(
                                    format!(
                                        "{:<15} {:<24} {}",
                                        "TAG", "PACKAGE", "INSTALLED -> CANDIDATE"
                                    ),
                                    self.style_emphasis(),
                                )));
                                for u in os_res.updates.iter().take(15) {
                                    let (tag, style) = match (u.is_security_update, u.is_critical_exposed) {
                                        (true, true) => ("[SEC|EXPOSED]", self.style_fg_bold(Color::Red)),
                                        (true, false) => ("[SECURITY]", self.style_fg_bold(COLOR_AMBER)),
                                        (false, true) => ("[EXPOSED]", self.style_fg(Color::Cyan)),
                                        (false, false) => ("[update]", Style::default()),
                                    };
                                    lines.push(Line::from(Span::styled(
                                        format!(
                                            "{:<15} {:<24} {} -> {}",
                                            tag,
                                            u.package.chars().take(23).collect::<String>(),
                                            u.installed_version,
                                            u.candidate_version
                                        ),
                                        style,
                                    )));
                                }
                                lines.push(Line::from(""));
                            }
                        }
                        self.push_processes_table(rep, &mut lines);
                        if let Some(ref dns) = rep.dns_analysis {
                            lines.push(Line::from(""));
                            lines.push(Line::from(Span::styled(
                                format!(
                                    "DNS Analysis: {} queries │ {} DGA suspects │ {} C2 beacons",
                                    dns.total_queries, dns.dga_suspects, dns.beaconing_suspects
                                ),
                                self.style_fg(Color::Cyan),
                            )));
                        }
                    }
                }

                if !rep.tool_trace.is_empty() {
                    let total_ms: u64 = rep.tool_trace.iter().map(|s| s.latency_ms).sum();
                    lines.push(Line::from(Span::styled(
                        format!(
                            "Tool Trace: {} read-only step(s), {} ms total — press [t] to inspect",
                            rep.tool_trace.len(),
                            total_ms
                        ),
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
                let para = Paragraph::new(lines)
                    .block(block)
                    .scroll((self.detail_scroll, 0))
                    .wrap(Wrap { trim: false });
                frame.render_widget(para, area);
                if total_lines > inner_height {
                    let mut sb_state =
                        ScrollbarState::new(total_lines).position(self.detail_scroll as usize);
                    let sb = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                        .style(self.style_fg(COLOR_SLATE_MUTED));
                    frame.render_stateful_widget(sb, area, &mut sb_state);
                }
                return;
            }
        }

        let Some(item) = self.selected_item().cloned() else {
            self.last_detail_max_scroll = 0;
            let empty = Paragraph::new("Select an item from FEED to inspect Evidence & Remediation.")
                .block(block);
            frame.render_widget(empty, area);
            return;
        };

        let (ver_label, ver_color) = Self::verification_badge(&item.verification_status);
        let mut lines = Vec::new();

        lines.push(Line::from(vec![
            Span::styled("Evidence ", self.style_emphasis()),
            Span::styled(ver_label, self.style_fg_bold(ver_color)),
            Span::styled(
                format!("  {}:{}-{}", item.file_path, item.line_start, item.line_end),
                self.style_fg(COLOR_SLATE_MUTED),
            ),
        ]));

        if let VerificationStatus::UnverifiedHallucination(reason) = &item.verification_status {
            lines.push(Line::from(Span::styled(
                format!("  Warning: unverified finding ({})", reason),
                self.style_fg(COLOR_AMBER),
            )));
        }

        // Expanded ±25-line context OR compact line-anchored evidence with exact_quote highlight
        if let Some(ref ctx_state) = self.expanded_context {
            if ctx_state.item_id == item.id {
                match &ctx_state.result {
                    Ok(win) => {
                        lines.push(Line::from(Span::styled(
                            format!(
                                "  [Context L{}-L{} of {} | {} secret(s) redacted | Read-Only]",
                                win.window_start,
                                win.window_end,
                                win.total_lines,
                                win.total_redactions
                            ),
                            self.style_fg(COLOR_EMERALD),
                        )));
                        for cl in &win.lines {
                            let prefix = if cl.is_highlighted { ">>" } else { "  " };
                            let num_style = if cl.is_highlighted {
                                self.style_fg_bold(COLOR_AMBER)
                            } else {
                                self.style_fg(COLOR_BORDER_DIM)
                            };
                            let code_style = if cl.is_highlighted {
                                self.style_fg_bold(Color::Cyan)
                            } else {
                                Style::default()
                            };
                            lines.push(Line::from(vec![
                                Span::styled(
                                    format!("{prefix}{:>4} | ", cl.line_number),
                                    num_style,
                                ),
                                Span::styled(cl.content.clone(), code_style),
                            ]));
                        }
                    }
                    Err(err) => {
                        lines.push(Line::from(Span::styled(
                            format!("  [±25L Context unavailable: {err}]"),
                            self.style_fg(COLOR_AMBER),
                        )));
                        self.push_anchored_evidence_lines(&item, &mut lines);
                    }
                }
            } else {
                self.push_anchored_evidence_lines(&item, &mut lines);
            }
        } else {
            self.push_anchored_evidence_lines(&item, &mut lines);
        }

        lines.push(Line::from(""));

        // HITL Containment Playbook (if present)
        if let Some(ref cmd) = item.suggested_containment_cmd {
            lines.push(Line::from(Span::styled(
                "HITL Containment Playbook (READ-ONLY — [c] Copy, NEVER auto-executed)",
                self.style_emphasis(),
            )));
            for cline in cmd.lines() {
                lines.push(Line::from(Span::styled(
                    format!("  $ {}", cline),
                    self.style_fg(COLOR_AMBER),
                )));
            }
            lines.push(Line::from(""));
        }

        // Read-Only Remediation Diff (if present)
        if !item.removed_lines.is_empty()
            || !item.added_lines.is_empty()
            || !item.unified_diff.trim().is_empty()
        {
            lines.push(Line::from(Span::styled(
                format!("Read-Only Remediation (Diff) — {}", item.remediation_title),
                self.style_emphasis(),
            )));
            if !item.removed_lines.is_empty() || !item.added_lines.is_empty() {
                for removed in &item.removed_lines {
                    lines.push(Line::from(Span::styled(
                        format!("  - {}", removed),
                        self.style_fg(Color::Red),
                    )));
                }
                for added in &item.added_lines {
                    lines.push(Line::from(Span::styled(
                        format!("  + {}", added),
                        self.style_fg(COLOR_EMERALD),
                    )));
                }
            } else {
                for dline in item.unified_diff.lines() {
                    let style = if dline.starts_with('-') {
                        self.style_fg(Color::Red)
                    } else if dline.starts_with('+') {
                        self.style_fg(COLOR_EMERALD)
                    } else {
                        self.style_fg(COLOR_SLATE_MUTED)
                    };
                    lines.push(Line::from(Span::styled(format!("  {dline}"), style)));
                }
            }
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
            let mut sb_state =
                ScrollbarState::new(total_lines).position(self.detail_scroll as usize);
            let sb = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .style(self.style_fg(COLOR_SLATE_MUTED));
            frame.render_stateful_widget(sb, area, &mut sb_state);
        }
    }

    fn push_anchored_evidence_lines(&self, item: &TuiItem, lines: &mut Vec<Line<'static>>) {
        let quote_needle = item.exact_quote.as_deref().map(str::trim).unwrap_or("");
        for (offset, code_line) in item.code_lines.iter().enumerate() {
            let is_quote_match =
                !quote_needle.is_empty() && code_line.contains(quote_needle);
            let marker = if is_quote_match { ">>" } else { "  " };
            let code_style = if is_quote_match {
                self.style_fg_bold(Color::Cyan)
            } else {
                self.style_fg(Color::Cyan)
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{marker}{:>4} | ", item.line_start + offset),
                    if is_quote_match {
                        self.style_fg_bold(COLOR_AMBER)
                    } else {
                        self.style_fg(COLOR_BORDER_DIM)
                    },
                ),
                Span::styled(code_line.clone(), code_style),
            ]));
        }
    }

    /// Air-Gapped Security Chat workbench (`3:CHAT`) — strictly loopback & ephemeral RAM-only.
    fn render_chat_workbench(&mut self, frame: &mut Frame, area: Rect) {
        // 1. Build status bar strip first so we know whether it needs 1 or 2 rows without clipping.
        let ctx_usage = self.chat.session.current_context_usage();
        let (engine_label, engine_color) = match self.chat.llm_online {
            Some(true) => ("ONLINE", COLOR_EMERALD),
            Some(false) => ("OFFLINE", COLOR_AMBER),
            None => ("PROBING", Color::Cyan),
        };
        let guard_short = match self.guard_mode {
            GuardEngineMode::OnnxCpu => "ONNX",
            GuardEngineMode::DeterministicRegex => "REGEX",
        };
        let ctx_color = if ctx_usage.percent_used >= 85 {
            COLOR_AMBER
        } else {
            Color::Cyan
        };
        let rag_status_text = if self.chat.use_rag {
            let mode = if self.chat.rag_mode_label.trim().is_empty() {
                "AUTO"
            } else {
                self.chat.rag_mode_label.trim()
            };
            format!("{mode} ({}d)", self.chat.rag_doc_count)
        } else {
            "OFF".to_string()
        };
        let status_line = Line::from(vec![
            Span::styled(" 4B ENGINE: ", self.style_fg(COLOR_SLATE_MUTED)),
            Span::styled(engine_label, self.style_fg_bold(engine_color)),
            Span::styled(" · CTX: ", self.style_fg(COLOR_SLATE_MUTED)),
            Span::styled(
                format!(
                    "{}/{} ({}%)",
                    ctx_usage.used_tokens, ctx_usage.limit_tokens, ctx_usage.percent_used
                ),
                self.style_fg_bold(ctx_color),
            ),
            Span::styled(" · GUARD: ", self.style_fg(COLOR_SLATE_MUTED)),
            Span::styled(guard_short, self.style_fg_bold(Color::Cyan)),
            Span::styled(" · RAG: ", self.style_fg(COLOR_SLATE_MUTED)),
            Span::styled(
                rag_status_text,
                self.style_fg_bold(if self.chat.use_rag {
                    COLOR_EMERALD
                } else {
                    COLOR_SLATE_MUTED
                }),
            ),
            Span::styled(" · REDACT: ", self.style_fg(COLOR_SLATE_MUTED)),
            Span::styled(
                if self.chat.redact_secrets { "ON" } else { "OFF" },
                self.style_fg_bold(if self.chat.redact_secrets {
                    COLOR_EMERALD
                } else {
                    COLOR_AMBER
                }),
            ),
            Span::styled(" · STRICT: ", self.style_fg(COLOR_SLATE_MUTED)),
            Span::styled(
                if self.chat.strict_guard { "ON" } else { "OFF" },
                self.style_fg_bold(if self.chat.strict_guard {
                    COLOR_AMBER
                } else {
                    COLOR_SLATE_MUTED
                }),
            ),
            Span::styled(" · ", self.style_fg(COLOR_BORDER_DIM)),
            Span::styled("RAM-ONLY", self.style_fg_bold(COLOR_MAGENTA)),
            Span::styled(" · ", self.style_fg(COLOR_BORDER_DIM)),
            Span::styled(
                format!("NET TX: {} B", self.telemetry.net_tx_bytes),
                self.style_fg_bold(COLOR_EMERALD),
            ),
        ]);
        let status_width = status_line.width();
        let avail_width = area.width.max(1) as usize;
        let status_height: u16 = if status_width <= avail_width {
            1
        } else {
            (status_width + 16).div_ceil(avail_width).clamp(2, 3) as u16
        };
        let has_attached = self.chat.session.attached_context().is_some();
        let attached_height: u16 = if has_attached {
            if area.width >= 100 { 1 } else { 2 }
        } else {
            0
        };
        let input_height: u16 = if area.height >= 16 { 4 } else { 3 };

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(status_height),
                Constraint::Length(attached_height),
                Constraint::Min(4),
                Constraint::Length(input_height),
            ])
            .split(area);

        let status_strip = Paragraph::new(status_line).wrap(Wrap { trim: false });
        frame.render_widget(status_strip, chunks[0]);

        // 2. Optional slim Attached Context banner
        if let Some(ctx) = self.chat.session.attached_context() {
            let mut meta_parts: Vec<String> = Vec::new();
            if let Some(ref rid) = ctx.reference_id {
                if !rid.trim().is_empty() {
                    meta_parts.push(rid.clone());
                }
            }
            if let Some(ref anchor) = ctx.file_or_anchor {
                if !anchor.trim().is_empty() {
                    meta_parts.push(anchor.clone());
                }
            }
            let meta_suffix = if meta_parts.is_empty() {
                String::new()
            } else {
                format!(" ({})", meta_parts.join(" · "))
            };
            let banner_line = Line::from(vec![
                Span::styled(" [ATTACHED] ", self.style_fg_bold(COLOR_AMBER)),
                Span::styled(
                    format!("[{}] ", ctx.source_kind),
                    self.style_fg_bold(Color::Cyan),
                ),
                Span::styled(ctx.title.clone(), self.style_emphasis()),
                Span::styled(meta_suffix, self.style_fg(COLOR_SLATE_MUTED)),
                Span::styled("  (Ctrl+X detach)", self.style_fg(COLOR_EMERALD)),
            ]);
            let banner = Paragraph::new(banner_line).wrap(Wrap { trim: false });
            frame.render_widget(banner, chunks[1]);
        }

        // 3. Main scrollable transcript pane
        let transcript_border = if !self.chat.input_focused {
            COLOR_BORDER_ACTIVE
        } else {
            COLOR_BORDER_DIM
        };
        let prov_title_tag = match self.chat.model_is_official {
            Some(true) => " · OFFICIAL VAEGIS-4B ✓",
            Some(false) => " · CUSTOM / UNVERIFIED MODEL",
            None => "",
        };
        let transcript_title = if self.chat.is_streaming {
            format!(" 3:CHAT — VAEGIS-4B SECURITY CHAT [STREAMING...]{prov_title_tag} ")
        } else {
            format!(" 3:CHAT — VAEGIS-4B SECURITY CHAT (RAM-ONLY){prov_title_tag} ")
        };
        let transcript_block = Block::default()
            .title(transcript_title)
            .borders(Borders::ALL)
            .border_style(self.style_fg(transcript_border));

        let mut lines: Vec<Line<'static>> = Vec::new();
        if self.chat.display_entries.is_empty() && !self.chat.is_streaming {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "  VAegis-4B-Looped — Air-Gapped Defensive Security & Compliance Chat",
                self.style_fg_bold(Color::Cyan),
            )));
            lines.push(Line::from(Span::styled(
                "  Ephemeral RAM-only session (0 bytes written to disk, 0 bytes non-loopback egress).",
                self.style_fg(COLOR_EMERALD),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "  Domain Scope:",
                self.style_emphasis(),
            )));
            lines.push(Line::from(
                "  • SAST / CWE / CVE / SBOM / IaC / MCP Agent vulnerability triage & minimal unified diffs",
            ));
            lines.push(Line::from(
                "  • Host / SSH / network forensics, defensive incident containment, crypto & auth hardening",
            ));
            lines.push(Line::from(
                "  • Vietnam 2026 compliance: 116/2025/QH15, 91/2025/QH15, 71/2025/QH15, 134/2025/QH15, TT09 & TT50",
            ));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "  Workflow Tip: Press [1] or [2], select any finding, and press [A] (\"Ask 4B\") to attach redacted context.",
                self.style_fg(Color::Cyan),
            )));
            lines.push(Line::from(Span::styled(
                "  Controls: [Enter] Send · [Esc] Cancel/Scroll · [Ctrl+L] Wipe RAM · [Ctrl+R] RAG · [Ctrl+P] Redact · [Ctrl+G] Strict",
                self.style_fg(COLOR_SLATE_MUTED),
            )));
            if self.chat.llm_online != Some(true) {
                lines.push(Line::from(""));
                lines.push(Line::from(vec![
                    Span::styled("  [4B LOCAL SERVER] ", self.style_fg_bold(COLOR_AMBER)),
                    Span::styled(
                        format!(
                            "{} — run `vaegis llm start` (or press [R] when unfocused to re-check)",
                            self.chat.llm_status_note
                        ),
                        self.style_fg(COLOR_AMBER),
                    ),
                ]));
            }
        } else {
            for entry in &self.chat.display_entries {
                match entry.role {
                    ChatRole::User => {
                        let mut first = true;
                        for raw_line in entry.content.lines() {
                            if first {
                                lines.push(Line::from(vec![
                                    Span::styled(" YOU ▸ ", self.style_fg_bold(Color::Cyan)),
                                    Span::styled(raw_line.to_string(), self.style_emphasis()),
                                ]));
                                first = false;
                            } else {
                                lines.push(Line::from(format!("       {raw_line}")));
                            }
                        }
                        if first {
                            lines.push(Line::from(Span::styled(
                                " YOU ▸ ",
                                self.style_fg_bold(Color::Cyan),
                            )));
                        }
                    }
                    ChatRole::Assistant | ChatRole::System => {
                        lines.push(Line::from(Span::styled(
                            " VAEGIS-4B ▸",
                            self.style_fg_bold(COLOR_EMERALD),
                        )));
                        if let Some(ref warn) = entry.guard_warning {
                            let (badge, color) = if entry.guard_blocked {
                                (" [GUARD BLOCKED] ", Color::Red)
                            } else {
                                (" [GUARD WARNING] ", COLOR_AMBER)
                            };
                            lines.push(Line::from(vec![
                                Span::styled(badge, self.style_fg_bold(color)),
                                Span::styled(warn.clone(), self.style_fg(color)),
                            ]));
                        }
                        for raw_line in entry.content.lines() {
                            lines.push(Line::from(format!("  {raw_line}")));
                        }
                        if !entry.citations.is_empty() {
                            for (idx, c) in entry.citations.iter().enumerate() {
                                let mut cite_spans: Vec<Span<'static>> = Vec::new();
                                if idx == 0 {
                                    cite_spans
                                        .push(Span::styled("  RAG: ", self.style_fg_bold(Color::Cyan)));
                                } else {
                                    cite_spans.push(Span::raw("       "));
                                }
                                let (hop_badge, hop_color) = match c.hop {
                                    0 => ("[SEED]".to_string(), COLOR_EMERALD),
                                    1 => ("[G1]".to_string(), COLOR_MAGENTA),
                                    h => (format!("[G{h}]"), COLOR_AMBER),
                                };
                                cite_spans.push(Span::styled(
                                    hop_badge,
                                    self.style_fg_bold(hop_color),
                                ));
                                if c.is_kev {
                                    cite_spans.push(Span::styled(
                                        " [KEV]",
                                        self.style_fg_bold(Color::Red),
                                    ));
                                }
                                cite_spans.push(Span::styled(
                                    format!(" [{}] {}", c.id, c.title),
                                    self.style_fg(COLOR_SLATE_MUTED),
                                ));
                                if let Some(ref hop_path) = c.hop_path {
                                    let trimmed = hop_path.trim();
                                    if !trimmed.is_empty() {
                                        cite_spans.push(Span::styled(
                                            format!(" · {trimmed}"),
                                            self.style_fg(Color::Cyan),
                                        ));
                                    }
                                } else if c.hop > 0 {
                                    if let Some(ref rel) = c.relation {
                                        let trimmed = rel.trim();
                                        if !trimmed.is_empty() {
                                            cite_spans.push(Span::styled(
                                                format!(" · {trimmed}"),
                                                self.style_fg(Color::Cyan),
                                            ));
                                        }
                                    }
                                }
                                lines.push(Line::from(cite_spans));
                            }
                        }
                        if let Some(ref metrics) = entry.metrics_line {
                            lines.push(Line::from(Span::styled(
                                format!("  {metrics}"),
                                self.style_fg(COLOR_SLATE_MUTED),
                            )));
                        }
                    }
                }
                lines.push(Line::from(""));
            }

            if self.chat.is_streaming {
                let mut hdr = vec![Span::styled(
                    " VAEGIS-4B ▸ ",
                    self.style_fg_bold(COLOR_EMERALD),
                )];
                let live_meta = match (self.chat.streaming_ttft_ms, self.chat.streaming_tps) {
                    (Some(ttft), Some(tps)) => {
                        format!("[STREAMING · TTFT {:.0}ms · {:.1} tok/s]", ttft, tps)
                    }
                    (Some(ttft), None) => format!("[STREAMING · TTFT {:.0}ms]", ttft),
                    _ => "[STREAMING...]".to_string(),
                };
                hdr.push(Span::styled(live_meta, self.style_fg(COLOR_AMBER)));
                lines.push(Line::from(hdr));

                if self.chat.streaming_buffer.is_empty() {
                    lines.push(Line::from(Span::styled(
                        "  (prefilling prompt on local loopback 4B...)▌",
                        self.style_fg(COLOR_SLATE_MUTED),
                    )));
                } else {
                    let stream_lines: Vec<&str> = self.chat.streaming_buffer.split('\n').collect();
                    let last_idx = stream_lines.len().saturating_sub(1);
                    for (idx, sline) in stream_lines.iter().enumerate() {
                        if idx == last_idx {
                            lines.push(Line::from(vec![
                                Span::raw(format!("  {sline}")),
                                Span::styled("▌", self.style_fg_bold(Color::Cyan)),
                            ]));
                        } else {
                            lines.push(Line::from(format!("  {sline}")));
                        }
                    }
                }
            }
        }

        let inner_width = chunks[2].width.saturating_sub(2).max(1) as usize;
        let inner_height = chunks[2].height.saturating_sub(2).max(1) as usize;
        let total_visual_lines: usize = lines
            .iter()
            .map(|line| {
                let w = line.width();
                if w == 0 {
                    1
                } else {
                    w.div_ceil(inner_width)
                }
            })
            .sum();
        let max_scroll = total_visual_lines.saturating_sub(inner_height) as u16;
        self.chat.last_max_scroll = max_scroll;
        if self.chat.follow_tail || self.chat.scroll_offset > max_scroll {
            self.chat.scroll_offset = max_scroll;
        }

        let transcript = Paragraph::new(lines)
            .block(transcript_block)
            .scroll((self.chat.scroll_offset, 0))
            .wrap(Wrap { trim: false });
        frame.render_widget(transcript, chunks[2]);

        if total_visual_lines > inner_height {
            let mut sb_state = ScrollbarState::new(total_visual_lines)
                .position(self.chat.scroll_offset as usize);
            let sb = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .style(self.style_fg(COLOR_SLATE_MUTED));
            frame.render_stateful_widget(sb, chunks[2], &mut sb_state);
        }

        // 4. Bottom input composer box
        let input_border = if self.chat.input_focused {
            COLOR_BORDER_ACTIVE
        } else {
            COLOR_BORDER_DIM
        };
        let input_title = if self.chat.input_focused {
            " [INPUT — Enter: Send | Esc: Cancel/Scroll | Ctrl+L: Wipe RAM | Ctrl+R: RAG | Ctrl+G: Strict] "
        } else {
            " [INPUT (scroll mode) — i/Enter: Focus | j/k: Scroll | 1/2: Live/Static | q: Quit] "
        };
        let input_line = if self.chat.input_buffer.is_empty() && !self.chat.input_focused {
            Line::from(Span::styled(
                " Press [i] or [Enter] to focus input and ask VAegis-4B...",
                self.style_fg(COLOR_SLATE_MUTED),
            ))
        } else {
            let cursor = if self.chat.input_focused { "_" } else { "" };
            Line::from(vec![
                Span::styled(" > ", self.style_fg_bold(Color::Cyan)),
                Span::styled(
                    format!("{}{}", self.chat.input_buffer, cursor),
                    self.style_emphasis(),
                ),
            ])
        };
        let input_box = Paragraph::new(input_line)
            .block(
                Block::default()
                    .title(input_title)
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(input_border)),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(input_box, chunks[3]);
    }

    /// Formats line counters into compact `N / X.XK / X.XM` text.
    fn format_lines_compact(lines: u64) -> String {
        if lines >= 1_000_000 {
            format!("{:.1}M", lines as f64 / 1_000_000.0)
        } else if lines >= 1_000 {
            format!("{:.1}K", lines as f64 / 1_000.0)
        } else {
            lines.to_string()
        }
    }

    fn render_footer(&self, frame: &mut Frame, area: Rect) {
        let width = area.width as usize;
        let nav_bar = if self.mode == TuiMode::Chat {
            if width >= 132 {
                "[1/2/3] [L] Logs [G] Graph [Enter] Send [Esc] Scroll [i] Focus [Ctrl+L] Wipe [Ctrl+R] RAG [Ctrl+P] Redact [Ctrl+G] Strict [?] Help [q] Quit"
            } else if width >= 92 {
                "[1/2/3] [L] Logs [G] Graph [Enter] Send [Esc] Scroll [Ctrl+L] Wipe [?] Help [q] Quit"
            } else {
                "[1/2/3] [i] Type [Esc] Scroll [Ctrl+L] Wipe [?] Help [q] Quit"
            }
        } else if width >= 156 {
            "[1/2/3] Mode [A] Ask 4B [L] Logs [G] Graph [F] Fleet [h] Host/SSH [v] View [Tab] Pane [Space] Freeze [/f] Filter [g] Guard [e] ±25L [r] Redact [t] Trace [c] Copy [m] Mute [x] Export [d] Doctor [s] Settings [?] Help [q] Quit"
        } else if width >= 120 {
            "[1/2/3] [A] 4B [L] Logs [G] Graph [F] Fleet [h] Host [v] View [/f] Filter [g] Guard [x] Exp [d] Doc [?] Help [q] Quit"
        } else if width >= 96 {
            "[1/2/3] [A] 4B [L] Logs [G] Graph [F] Fleet [h] Host [/f] Filter [g] Guard [?] Help [q] Quit"
        } else if width >= 74 {
            "[1/2/3] [A] 4B [L] Logs [G] Graph [F] Fleet [g] Guard [?] Help [q] Quit"
        } else {
            "[1/2/3] [A] 4B [L] Logs [G] Graph [?] Help [q] Quit"
        };

        let is_vi = self.config.locale == "vi";
        let status = if self.filter_input_active {
            if is_vi {
                format!(
                    "Lọc cấu trúc: /{}_  (sev:crit guard:quarantined src:deps | Enter=áp dụng, Esc=xóa)",
                    self.filter_query
                )
            } else {
                format!(
                    "Filter: /{}_  (sev:crit guard:quarantined src:deps ip:... rule:... | Enter=apply, Esc=clear)",
                    self.filter_query
                )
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

        let mut status_spans = Vec::new();
        if self.log_forensics.scanning && self.log_forensics.backgrounded {
            let badge = match self.log_forensics.progress.as_ref() {
                Some(p) if p.percent.is_some() => format!(
                    "[LOG SCAN {:.0}%] ",
                    p.percent.unwrap_or(0.0).clamp(0.0, 100.0)
                ),
                Some(p) => format!(
                    "[LOG SCAN {} lines] ",
                    Self::format_lines_compact(p.lines_processed)
                ),
                None => "[LOG SCAN ...] ".to_string(),
            };
            status_spans.push(Span::styled(badge, self.style_fg_bold(COLOR_AMBER)));
        }
        status_spans.push(Span::styled(status, self.style_fg(Color::Cyan)));

        let footer = Paragraph::new(vec![
            Line::from(Span::styled(nav_bar, self.style_fg(COLOR_BORDER_DIM))),
            Line::from(status_spans),
        ]);
        frame.render_widget(footer, area);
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
