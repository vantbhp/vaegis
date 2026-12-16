//! Modal popup overlays for the VAegis 3-Pane Combat Workbench TUI.
//!
//! All overlays render over `Clear`, respect `NO_COLOR`, and never execute commands or modify code.

use crate::baseline::canonical_rule_id;
use crate::exposure_graph::ExposureGraphReport;
use crate::guard_onnx::GuardEngineMode;
use crate::hw_probe::FitPill;
use crate::log_forensics::{
    format_bytes_human, LogAlertCategory, LogForensicReport, TimeBucketMetric,
};
use crate::models::{QuarantineDetail, Severity};
use crate::runtime::InferencePerfProfile;
use crate::tui::render::{
    COLOR_AMBER, COLOR_BORDER_DIM, COLOR_EMERALD, COLOR_HEADER_BG, COLOR_HEADER_FG,
    COLOR_SLATE_MUTED,
};
use crate::tui::state::{
    ActiveModal, ExportFormat, LogForensicsTab, TuiApp, BASELINE_TTL_PRESETS, FILTER_PRESETS,
    LIVE_WATCH_INTERVAL_PRESETS, SETTINGS_ROW_COUNT,
};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;
use std::path::Path;

fn centered_rect(area: Rect, max_w: u16, max_h: u16) -> Rect {
    let w = area.width.min(max_w);
    let h = area.height.min(max_h);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

fn centered_percent_rect(area: Rect, pct_w: u16, pct_h: u16) -> Rect {
    let w = ((u32::from(area.width) * u32::from(pct_w)) / 100)
        .max(56.min(u32::from(area.width)))
        .min(u32::from(area.width)) as u16;
    let h = ((u32::from(area.height) * u32::from(pct_h)) / 100)
        .max(16.min(u32::from(area.height)))
        .min(u32::from(area.height)) as u16;
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

fn log_severity_color(sev: Severity) -> Color {
    match sev {
        Severity::Critical => Color::Red,
        Severity::High => Color::LightRed,
        Severity::Medium => COLOR_AMBER,
        Severity::Low => Color::Cyan,
        Severity::Info => COLOR_SLATE_MUTED,
    }
}

fn log_severity_badge(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "CRIT",
        Severity::High => "HIGH",
        Severity::Medium => "MED ",
        Severity::Low => "LOW ",
        Severity::Info => "INFO",
    }
}

fn counter_aof_category_badge(category: LogAlertCategory) -> Option<(&'static str, Color)> {
    match category {
        LogAlertCategory::CanaryTripwire => Some(("CANARY", Color::Rgb(185, 28, 28))),
        LogAlertCategory::KillChainProgression => Some(("KILLCHAIN", Color::Red)),
        LogAlertCategory::IterativePayloadMutation => Some(("MUTATION", Color::LightRed)),
        LogAlertCategory::MachineCadenceBurst => Some(("CADENCE", COLOR_AMBER)),
        _ => None,
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else if max_chars <= 1 {
        text.chars().take(max_chars).collect()
    } else {
        let mut out: String = text.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}

fn sparkline_char(value: u64, max_val: u64) -> char {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if max_val == 0 || value == 0 {
        return BARS[0];
    }
    let idx = (((value as f64 / max_val as f64) * 7.0).round() as usize).min(7);
    BARS[idx]
}

impl TuiApp {
    pub(crate) fn render_active_modal(&self, frame: &mut Frame, area: Rect) {
        match &self.active_modal {
            ActiveModal::None => {}
            ActiveModal::Help => self.render_help_overlay(frame, area),
            ActiveModal::Settings => self.render_settings_overlay(frame, area),
            ActiveModal::LogForensics => self.render_log_forensics_overlay(frame, area),
            ActiveModal::ExposureGraph => self.render_exposure_graph_overlay(frame, area),
            ActiveModal::HostWatchControl {
                ssh_target,
                watch_enabled,
                interval_index,
                focus_field,
                error,
            } => self.render_host_watch_overlay(
                frame,
                area,
                ssh_target,
                *watch_enabled,
                *interval_index,
                *focus_field,
                error.as_deref(),
            ),
            ActiveModal::QuarantineInspector {
                selected_idx,
                scroll,
            } => self.render_quarantine_overlay(frame, area, *selected_idx, *scroll),
            ActiveModal::RedactionSummary { scroll } => {
                self.render_redaction_overlay(frame, area, *scroll)
            }
            ActiveModal::ToolTraceReplay { scroll } => {
                self.render_tool_trace_overlay(frame, area, *scroll)
            }
            ActiveModal::DoctorOverlay { scroll } => {
                self.render_doctor_overlay(frame, area, *scroll)
            }
            ActiveModal::MuteBaseline {
                ttl_index,
                reason,
                focus_reason,
            } => self.render_mute_overlay(frame, area, *ttl_index, reason, *focus_reason),
            ActiveModal::ExportPicker { selected } => {
                self.render_export_overlay(frame, area, *selected)
            }
            ActiveModal::FilterPicker { selected } => {
                self.render_filter_picker_overlay(frame, area, *selected)
            }
        }
    }

    fn modal_styles(&self) -> (Style, Style) {
        if self.no_color {
            (Style::default(), Style::default())
        } else {
            (
                Style::default().fg(COLOR_HEADER_FG).bg(COLOR_HEADER_BG),
                Style::default().bg(COLOR_HEADER_BG),
            )
        }
    }

    fn modal_span_style(&self, fg: Color, bold: bool) -> Style {
        if self.no_color {
            if bold {
                Style::default().add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            }
        } else {
            let mut s = Style::default().fg(fg).bg(COLOR_HEADER_BG);
            if bold {
                s = s.add_modifier(Modifier::BOLD);
            }
            s
        }
    }

    fn modal_selected_style(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        }
    }

    /// `[g]` Prompt-Injection Quarantine Inspector popup.
    fn render_quarantine_overlay(
        &self,
        frame: &mut Frame,
        area: Rect,
        selected_idx: usize,
        scroll: u16,
    ) {
        let popup_area = centered_rect(area, 86, 22);
        let (overlay_style, block_style) = self.modal_styles();

        let selected_item = self.selected_item();
        let active_detail: Option<(QuarantineDetail, String)> = selected_item
            .and_then(|item| {
                item.quarantine
                    .clone()
                    .map(|q| (q, format!("Selected item: {}", item.id)))
            })
            .or_else(|| {
                self.quarantine_details.get(selected_idx).map(|q| {
                    (
                        q.clone(),
                        format!(
                            "Session Quarantine {}/{} (use [ / ] to cycle)",
                            selected_idx + 1,
                            self.quarantine_details.len()
                        ),
                    )
                })
            });

        let mut lines: Vec<Line> = Vec::new();
        if let Some((detail, source_note)) = active_detail {
            let preserved_str = if detail.alert_preserved { "YES" } else { "NO" };
            let preserved_color = if detail.alert_preserved {
                COLOR_EMERALD
            } else {
                Color::Red
            };
            lines.push(Line::from(Span::styled(
                format!("  {source_note}"),
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )));
            lines.push(Line::from(vec![
                Span::styled("  Engine Mode    : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(detail.engine_mode.clone(), self.modal_span_style(Color::Cyan, true)),
                Span::styled("  │  Category: ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(detail.category.clone(), self.modal_span_style(COLOR_AMBER, true)),
            ]));
            lines.push(Line::from(vec![
                Span::styled("  Risk Score     : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!("{:.2} >= threshold {:.2}", detail.risk_score, detail.threshold),
                    self.modal_span_style(Color::Red, true),
                ),
            ]));
            lines.push(Line::from(vec![
                Span::styled(
                    "  Alert Preserved: ",
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                ),
                Span::styled(
                    format!("{preserved_str} (Payload quarantined — security alert never dropped)"),
                    self.modal_span_style(preserved_color, true),
                ),
            ]));
            let signals_text = if detail.matched_signals.is_empty() {
                "(none)".to_string()
            } else {
                detail.matched_signals.join(", ")
            };
            lines.push(Line::from(vec![
                Span::styled(
                    "  Matched Signals: ",
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                ),
                Span::styled(signals_text, self.modal_span_style(COLOR_AMBER, false)),
            ]));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "  Quarantined Payload (isolated, non-executable):",
                self.modal_span_style(COLOR_HEADER_FG, true),
            )));
            for pline in detail.quarantined_payload.lines() {
                lines.push(Line::from(Span::styled(
                    format!("    {pline}"),
                    self.modal_span_style(COLOR_AMBER, false),
                )));
            }
        } else {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "  GUARD STATUS: PASS — No prompt-injection payload quarantined.",
                self.modal_span_style(COLOR_EMERALD, true),
            )));
            lines.push(Line::from(Span::styled(
                format!(
                    "  Active Guard Engine: {} (threshold {:.2}, 0 GB VRAM)",
                    self.guard_mode.short_label(),
                    self.config.guard_threshold
                ),
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )));
            lines.push(Line::from(Span::styled(
                "  Alert Preserved: YES (All suspicious payloads are quarantined, never silently dropped).",
                self.modal_span_style(COLOR_EMERALD, false),
            )));
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  [j/k] Scroll  [[ / ]] Cycle quarantined items  [g / Esc] Close",
            self.modal_span_style(COLOR_EMERALD, true),
        )));

        let overlay = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" QUARANTINE INSPECTOR [g / Esc to close] ")
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(COLOR_AMBER))
                    .style(block_style),
            )
            .style(overlay_style)
            .scroll((scroll, 0))
            .wrap(Wrap { trim: false });

        frame.render_widget(Clear, popup_area);
        frame.render_widget(overlay, popup_area);
    }

    /// `[r]` Redaction Summary popup aggregating selected-item and session-wide masked secrets.
    fn render_redaction_overlay(&self, frame: &mut Frame, area: Rect, scroll: u16) {
        let popup_area = centered_rect(area, 82, 20);
        let (overlay_style, block_style) = self.modal_styles();

        let mut lines: Vec<Line> = Vec::new();
        lines.push(Line::from(Span::styled(
            "  Zero-Leak In-Memory Secret Scrubbing (0 raw secrets rendered or exported)",
            self.modal_span_style(COLOR_EMERALD, true),
        )));
        lines.push(Line::from(""));

        if let Some(item) = self.selected_item() {
            lines.push(Line::from(Span::styled(
                format!("  Selected Item ({}):", item.id),
                self.modal_span_style(Color::Cyan, true),
            )));
            if item.redaction_hits.is_empty() {
                lines.push(Line::from(Span::styled(
                    "    No secrets detected in this finding's excerpt.",
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                )));
            } else {
                for hit in &item.redaction_hits {
                    lines.push(Line::from(vec![
                        Span::styled(
                            format!("    • {:<22} ", hit.pattern_name),
                            self.modal_span_style(COLOR_AMBER, true),
                        ),
                        Span::styled(
                            format!("x{:<3} ", hit.count),
                            self.modal_span_style(COLOR_HEADER_FG, true),
                        ),
                        Span::styled(
                            hit.masked_preview.clone(),
                            self.modal_span_style(COLOR_SLATE_MUTED, false),
                        ),
                    ]));
                }
            }
            lines.push(Line::from(""));
        }

        let session_hits = self.aggregated_session_redactions();
        let total: usize = session_hits.iter().map(|h| h.count).sum();
        lines.push(Line::from(Span::styled(
            format!("  Session Aggregate ({total} redactions across all items):"),
            self.modal_span_style(Color::Cyan, true),
        )));
        if session_hits.is_empty() {
            lines.push(Line::from(Span::styled(
                "    0 secrets redacted in current session.",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )));
        } else {
            for hit in &session_hits {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("    • {:<22} ", hit.pattern_name),
                        self.modal_span_style(COLOR_EMERALD, true),
                    ),
                    Span::styled(
                        format!("x{:<3} ", hit.count),
                        self.modal_span_style(COLOR_HEADER_FG, true),
                    ),
                    Span::styled(
                        hit.masked_preview.clone(),
                        self.modal_span_style(COLOR_SLATE_MUTED, false),
                    ),
                ]));
            }
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  [j/k] Scroll  [r / Esc] Close",
            self.modal_span_style(COLOR_EMERALD, true),
        )));

        let overlay = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" REDACTION SUMMARY [r / Esc to close] ")
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(Color::Cyan))
                    .style(block_style),
            )
            .style(overlay_style)
            .scroll((scroll, 0))
            .wrap(Wrap { trim: false });

        frame.render_widget(Clear, popup_area);
        frame.render_widget(overlay, popup_area);
    }

    /// `[t]` Tool Trace Replay popup rendering each `ToolTraceStep`.
    fn render_tool_trace_overlay(&self, frame: &mut Frame, area: Rect, scroll: u16) {
        let popup_area = centered_rect(area, 88, 22);
        let (overlay_style, block_style) = self.modal_styles();

        let steps = self
            .selected_item()
            .filter(|i| !i.tool_trace.is_empty())
            .map(|i| i.tool_trace.as_slice())
            .unwrap_or(self.tool_trace.as_slice());

        let total_ms: u64 = steps.iter().map(|s| s.latency_ms).sum();
        let mut lines: Vec<Line> = Vec::new();
        lines.push(Line::from(Span::styled(
            format!(
                "  Read-Only Investigation Trace: {} step(s), {} ms total (0 shell-injection templates)",
                steps.len(),
                total_ms
            ),
            self.modal_span_style(Color::Cyan, true),
        )));
        lines.push(Line::from(""));

        if steps.is_empty() {
            lines.push(Line::from(Span::styled(
                "  No live harness tool steps recorded in this session.",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )));
            lines.push(Line::from(Span::styled(
                "  Static findings run via deterministic local scanner + evidence verifier.",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )));
        } else {
            for (idx, step) in steps.iter().enumerate() {
                let status_color = if step.status.eq_ignore_ascii_case("ok")
                    || step.status.eq_ignore_ascii_case("success")
                {
                    COLOR_EMERALD
                } else {
                    COLOR_AMBER
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("  #{:<2} ", idx + 1),
                        self.modal_span_style(COLOR_SLATE_MUTED, true),
                    ),
                    Span::styled(step.tool.clone(), self.modal_span_style(Color::Cyan, true)),
                    Span::styled(
                        format!(" ({}) ", step.args_summary),
                        self.modal_span_style(COLOR_HEADER_FG, false),
                    ),
                    Span::styled(
                        format!("[{}] ", step.status),
                        self.modal_span_style(status_color, true),
                    ),
                    Span::styled(
                        format!("{} ms", step.latency_ms),
                        self.modal_span_style(COLOR_SLATE_MUTED, false),
                    ),
                ]));
                for out_line in step.redacted_output.lines().take(3) {
                    lines.push(Line::from(Span::styled(
                        format!("      {}", out_line),
                        self.modal_span_style(COLOR_SLATE_MUTED, false),
                    )));
                }
            }
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  [j/k] Scroll  [t / Esc] Close",
            self.modal_span_style(COLOR_EMERALD, true),
        )));

        let overlay = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" TOOL TRACE REPLAY [t / Esc to close] ")
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(Color::Cyan))
                    .style(block_style),
            )
            .style(overlay_style)
            .scroll((scroll, 0))
            .wrap(Wrap { trim: false });

        frame.render_widget(Clear, popup_area);
        frame.render_widget(overlay, popup_area);
    }

    /// `[d]` Doctor Overlay popup (`doctor_check` + `compute_fit_plan` + `verify_audit_chain`).
    fn render_doctor_overlay(&self, frame: &mut Frame, area: Rect, scroll: u16) {
        let popup_area = centered_rect(area, 88, 23);
        let (overlay_style, block_style) = self.modal_styles();

        let mut lines: Vec<Line> = Vec::new();
        if let Some(ref data) = self.doctor_overlay {
            let hw = &data.doctor.hardware;
            let fit = &data.fit_plan;
            let fit_color = match fit.fit_pill {
                FitPill::Fits4B => COLOR_EMERALD,
                FitPill::Tight => COLOR_AMBER,
                FitPill::WontFit => Color::Red,
            };

            lines.push(Line::from(vec![
                Span::styled("  Hardware Fit : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!("[{}]", fit.fit_label),
                    self.modal_span_style(fit_color, true),
                ),
                Span::styled(
                    format!(
                        "  Quant: {}  │  Profile: {}",
                        fit.recommended_quant,
                        data.doctor.allocation_plan.display_profile_label()
                    ),
                    self.modal_span_style(COLOR_HEADER_FG, false),
                ),
            ]));
            lines.push(Line::from(Span::styled(
                format!(
                    "  Host / Mem   : {}/{} ({} cores) │ RAM {:.1}/{:.1} GB │ VRAM {:.1}/{:.1} GB",
                    hw.os,
                    hw.arch,
                    hw.cpu_cores,
                    hw.ram_used_gb,
                    hw.ram_total_gb,
                    hw.vram_used_gb,
                    hw.vram_total_gb
                ),
                self.modal_span_style(COLOR_HEADER_FG, false),
            )));
            lines.push(Line::from(Span::styled(
                format!("  Fit Summary  : {}", fit.summary),
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )));

            let latency_str = data
                .guard_latency_ms
                .map(|ms| format!("{:.1} ms", ms))
                .unwrap_or_else(|| "n/a".to_string());
            let sha_str = if data.guard_sha256_verified {
                "SHA-256 VERIFIED"
            } else {
                "REGEX FALLBACK (no ONNX weights)"
            };
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled("  AI Guard     : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    data.guard_mode.short_label(),
                    self.modal_span_style(Color::Cyan, true),
                ),
                Span::styled(
                    format!("  │  Latency: {latency_str}  │  0 GB VRAM  │  {sha_str}"),
                    self.modal_span_style(COLOR_HEADER_FG, false),
                ),
            ]));

            let (chain_text, chain_color) = match (&data.audit_chain, &data.audit_chain_error) {
                (Some(v), _) if v.valid => (
                    format!(
                        "VALID ({} entries, head={}...)",
                        v.total_entries,
                        v.head_hash.chars().take(12).collect::<String>()
                    ),
                    COLOR_EMERALD,
                ),
                (Some(v), _) => (
                    format!(
                        "BROKEN at seq {:?} ({})",
                        v.broken_at_seq,
                        v.error_detail.as_deref().unwrap_or("hash mismatch")
                    ),
                    Color::Red,
                ),
                (None, Some(note)) => (note.clone(), COLOR_AMBER),
                (None, None) => ("Not verified".to_string(), COLOR_SLATE_MUTED),
            };
            lines.push(Line::from(vec![
                Span::styled("  Audit Chain  : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(chain_text, self.modal_span_style(chain_color, true)),
            ]));

            let kev = crate::deps_audit::check_kev_catalog_freshness(None);
            let kev_color = if kev.stale { COLOR_AMBER } else { COLOR_EMERALD };
            lines.push(Line::from(vec![
                Span::styled("  KEV Catalog  : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!(
                        "{} (date={}, age={}d, {})",
                        kev.source,
                        kev.catalog_date,
                        kev.age_days,
                        if kev.stale { "STALE >30d" } else { "FRESH" }
                    ),
                    self.modal_span_style(kev_color, true),
                ),
            ]));

            let bs_color = if self.blind_spots.is_empty() {
                COLOR_EMERALD
            } else {
                COLOR_AMBER
            };
            lines.push(Line::from(vec![
                Span::styled("  Blind Spots  : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    if self.blind_spots.is_empty() {
                        "0 uninspected paths".to_string()
                    } else {
                        format!("{} path(s) skipped/unparsed", self.blind_spots.len())
                    },
                    self.modal_span_style(bs_color, true),
                ),
            ]));
            for bs in self.blind_spots.iter().take(4) {
                lines.push(Line::from(Span::styled(
                    format!("      [{}] {} — {}", bs.stage, bs.path, bs.reason),
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                )));
            }

            lines.push(Line::from(vec![
                Span::styled("  Policies     : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!(
                        "Air-Gap={} │ Read-Only={} │ Pickle-Ban(CVE-2026-15976)={}",
                        if data.doctor.air_gapped_policy { "ON" } else { "OFF" },
                        if data.doctor.read_only_policy { "ON" } else { "OFF" },
                        if data.doctor.pickle_ban_cve_2026_15976 { "ON" } else { "OFF" }
                    ),
                    self.modal_span_style(COLOR_EMERALD, false),
                ),
            ]));

            lines.push(Line::from(""));
            let tools_summary: String = data
                .doctor
                .tools
                .iter()
                .map(|t| {
                    let badge = if t.available { "✓" } else { "✗" };
                    format!("{badge} {}", t.name)
                })
                .collect::<Vec<_>>()
                .join("   ");
            lines.push(Line::from(Span::styled(
                format!("  Local Tools  : {tools_summary}"),
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )));
        } else {
            lines.push(Line::from("  Doctor diagnostics not loaded."));
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  [j/k] Scroll  [d / Esc] Close",
            self.modal_span_style(COLOR_EMERALD, true),
        )));

        let overlay = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" VAEGIS DOCTOR & HARDWARE FIT [d / Esc to close] ")
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(COLOR_EMERALD))
                    .style(block_style),
            )
            .style(overlay_style)
            .scroll((scroll, 0))
            .wrap(Wrap { trim: false });

        frame.render_widget(Clear, popup_area);
        frame.render_widget(overlay, popup_area);
    }

    /// `[m]` Mute to Baseline (TTL) modal.
    fn render_mute_overlay(
        &self,
        frame: &mut Frame,
        area: Rect,
        ttl_index: usize,
        reason: &str,
        focus_reason: bool,
    ) {
        let popup_area = centered_rect(area, 80, 16);
        let (overlay_style, block_style) = self.modal_styles();

        let (item_id, rule_id, file_path) = self
            .selected_item()
            .map(|i| (i.id.clone(), canonical_rule_id(&i.id), i.file_path.clone()))
            .unwrap_or_else(|| ("(none)".to_string(), "-".to_string(), "-".to_string()));

        let mut ttl_spans = vec![Span::styled(
            if !focus_reason {
                " > TTL : "
            } else {
                "   TTL : "
            },
            self.modal_span_style(COLOR_HEADER_FG, !focus_reason),
        )];
        for (idx, preset) in BASELINE_TTL_PRESETS.iter().enumerate() {
            let active = idx == ttl_index;
            let style = if active {
                self.modal_selected_style()
            } else {
                self.modal_span_style(COLOR_SLATE_MUTED, false)
            };
            ttl_spans.push(Span::styled(
                format!(" [{}] {} ", idx + 1, preset.label()),
                style,
            ));
            ttl_spans.push(Span::styled(" ", overlay_style));
        }

        let cursor = if focus_reason { "_" } else { "" };
        let reason_line = Line::from(vec![
            Span::styled(
                if focus_reason {
                    " > Reason: "
                } else {
                    "   Reason: "
                },
                self.modal_span_style(COLOR_HEADER_FG, focus_reason),
            ),
            Span::styled(
                format!("{reason}{cursor}"),
                self.modal_span_style(Color::Cyan, focus_reason),
            ),
        ]);

        let lines = vec![
            Line::from(Span::styled(
                format!("  Target : {item_id}  (rule: {rule_id})"),
                self.modal_span_style(Color::Cyan, true),
            )),
            Line::from(Span::styled(
                format!("  File   : {file_path}"),
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )),
            Line::from(""),
            Line::from(ttl_spans),
            Line::from(""),
            reason_line,
            Line::from(""),
            Line::from(Span::styled(
                "  Persists line-independent SHA-256 fingerprint to baseline.json + audit_trail.jsonl (actor=tui)",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "  [1-4 / ←→] Pick TTL  [Tab / Type] Reason  [Enter] Confirm Mute  [Esc] Cancel",
                self.modal_span_style(COLOR_EMERALD, true),
            )),
        ];

        let overlay = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" MUTE TO BASELINE (TTL) [Esc to cancel] ")
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(COLOR_AMBER))
                    .style(block_style),
            )
            .style(overlay_style)
            .wrap(Wrap { trim: false });

        frame.render_widget(Clear, popup_area);
        frame.render_widget(overlay, popup_area);
    }

    /// `[x]` 1-Key Export modal (`[1] .md`, `[2] .sarif.json`, `[3] .html`).
    fn render_export_overlay(&self, frame: &mut Frame, area: Rect, selected: usize) {
        let popup_area = centered_rect(area, 68, 12);
        let (overlay_style, block_style) = self.modal_styles();

        let mut lines = vec![
            Line::from(Span::styled(
                "  Select export format (100% offline, read-only report):",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )),
            Line::from(""),
        ];

        for (idx, fmt) in ExportFormat::ALL.iter().enumerate() {
            let is_sel = idx == selected;
            let prefix = if is_sel { " > " } else { "   " };
            let style = if is_sel {
                self.modal_selected_style()
            } else {
                overlay_style
            };
            lines.push(Line::from(Span::styled(
                format!("{prefix}[{}] {}", idx + 1, fmt.label()),
                style,
            )));
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  [1/2/3] Export immediately  [j/k + Enter] Select  [Esc] Cancel",
            self.modal_span_style(COLOR_EMERALD, true),
        )));

        let overlay = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" 1-KEY EXPORT [x / Esc to close] ")
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(Color::Cyan))
                    .style(block_style),
            )
            .style(overlay_style);

        frame.render_widget(Clear, popup_area);
        frame.render_widget(overlay, popup_area);
    }

    /// `[f]` Structured Filter Picker popup.
    fn render_filter_picker_overlay(&self, frame: &mut Frame, area: Rect, selected: usize) {
        let popup_area = centered_rect(area, 76, 17);
        let (overlay_style, block_style) = self.modal_styles();

        let mut lines = vec![
            Line::from(Span::styled(
                "  Structured Filter Presets (or press [/] for custom tokens):",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )),
            Line::from(""),
        ];

        for (idx, (label, token)) in FILTER_PRESETS.iter().enumerate() {
            let is_sel = idx == selected;
            let prefix = if is_sel { " > " } else { "   " };
            let style = if is_sel {
                self.modal_selected_style()
            } else {
                overlay_style
            };
            let tok_display = if token.is_empty() { "(all)" } else { token };
            lines.push(Line::from(Span::styled(
                format!("{prefix}[{}] {:<38} {}", idx + 1, label, tok_display),
                style,
            )));
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  Tokens: sev:crit guard:quarantined src:deps|iac|mcp|live|sast ip:... rule:...",
            self.modal_span_style(COLOR_SLATE_MUTED, false),
        )));
        lines.push(Line::from(Span::styled(
            "  [1-9 / Enter] Apply  [/] Custom search  [f / Esc] Close",
            self.modal_span_style(COLOR_EMERALD, true),
        )));

        let overlay = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" FILTER PICKER [f / Esc to close] ")
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(Color::Cyan))
                    .style(block_style),
            )
            .style(overlay_style);

        frame.render_widget(Clear, popup_area);
        frame.render_widget(overlay, popup_area);
    }

    /// `[s]` Interactive Settings panel (`config.toml` + Model Picker + Perf Profile + live ONNX Guard).
    fn render_settings_overlay(&self, frame: &mut Frame, area: Rect) {
        let popup_area = centered_rect(area, 86, 24);
        let (overlay_style, block_style) = self.modal_styles();

        let is_vi = self.config.locale == "vi";
        let on_off = |b: bool| if b { "ON " } else { "OFF" };
        let color_val = if self.no_color { "Monochrome" } else { "Auto" };
        let lang_val = if is_vi {
            "vi (Tiếng Việt)"
        } else {
            "en (English)"
        };
        let perf_label = match InferencePerfProfile::parse_str(&self.config.perf_profile) {
            InferencePerfProfile::Balanced => "Balanced (FA+Q8 KV)",
            InferencePerfProfile::MaxSpeed => "Max Speed (+Ngram Spec)",
            InferencePerfProfile::LowRam => "Low RAM (Q4 KV)",
        };

        let inner_w = popup_area.width.saturating_sub(2) as usize;
        let label_col_w: usize = 33;
        let max_val_len = inner_w.saturating_sub(3 + label_col_w + 1).max(16);

        let truncate_tail = |s: &str, max_len: usize| -> String {
            let count = s.chars().count();
            if count > max_len && max_len > 4 {
                let tail: String = s
                    .chars()
                    .rev()
                    .take(max_len.saturating_sub(3))
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                format!("...{tail}")
            } else {
                s.to_string()
            }
        };

        let format_model_choice = |opt: Option<&str>, max_len: usize| -> String {
            match opt.map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => {
                    let display = Path::new(raw)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .filter(|n| !n.is_empty())
                        .unwrap_or(raw);
                    truncate_tail(display, max_len)
                }
                None => "(auto/none)".to_string(),
            }
        };

        let models_dir_val = if self.settings_text_editing && self.settings_index == 7 {
            format!(
                "[{}_]",
                truncate_tail(&self.settings_text_buffer, max_val_len.saturating_sub(3))
            )
        } else {
            let raw_dir = self
                .config
                .models_dir
                .clone()
                .or_else(|| {
                    self.default_models_dir
                        .as_ref()
                        .map(|p| p.display().to_string())
                })
                .unwrap_or_else(|| "(platform default)".to_string());
            truncate_tail(&raw_dir, max_val_len)
        };

        let guard_badge = if self.guard_mode == GuardEngineMode::OnnxCpu {
            "[ONNX ✓]"
        } else {
            "[REGEX fallback]"
        };

        let guard_model_val = if self.settings_text_editing && self.settings_index == 8 {
            format!(
                "[{}_]",
                truncate_tail(&self.settings_text_buffer, max_val_len.saturating_sub(3))
            )
        } else {
            let badge_w = guard_badge.chars().count() + 1;
            let name_budget = max_val_len.saturating_sub(badge_w + 4).max(10);
            let chosen = format_model_choice(self.config.guard_model.as_deref(), name_budget);
            format!("< {chosen} > {guard_badge}")
        };

        let llm_model_val = if self.settings_text_editing && self.settings_index == 9 {
            format!(
                "[{}_]",
                truncate_tail(&self.settings_text_buffer, max_val_len.saturating_sub(3))
            )
        } else {
            let suffix = if self.discovered_llm_candidates.is_empty() {
                String::new()
            } else {
                format!(" ({} found)", self.discovered_llm_candidates.len())
            };
            let name_budget = max_val_len
                .saturating_sub(suffix.chars().count() + 4)
                .max(10);
            let chosen = format_model_choice(self.config.llm_model.as_deref(), name_budget);
            format!("< {chosen} >{suffix}")
        };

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
            (
                if is_vi {
                    "Hồ sơ tốc độ (Perf Profile)"
                } else {
                    "Perf Profile"
                },
                format!("< {perf_label} >"),
            ),
            (
                if is_vi {
                    "Thư mục Models / Vault"
                } else {
                    "Models / Vault Dir"
                },
                models_dir_val,
            ),
            (
                if is_vi {
                    "Mô hình Guard ONNX"
                } else {
                    "Guard ONNX Model"
                },
                guard_model_val,
            ),
            (
                if is_vi {
                    "LLM 4B Cục bộ (GGUF)"
                } else {
                    "Local 4B LLM (GGUF)"
                },
                llm_model_val,
            ),
        ];

        let mut lines: Vec<Line> = Vec::with_capacity(20);
        for (idx, (label, value)) in rows.iter().enumerate() {
            let selected = idx == self.settings_index;
            let prefix = if selected {
                if self.settings_text_editing {
                    " * "
                } else {
                    " > "
                }
            } else {
                "   "
            };
            let row_style = if selected {
                self.modal_selected_style()
            } else {
                overlay_style
            };
            let padded = format!("{prefix}{label:<width$} {value}", width = label_col_w);
            lines.push(Line::from(Span::styled(padded, row_style)));
        }

        let inner_height = popup_area.height.saturating_sub(2) as usize;
        let max_path_len = popup_area.width.saturating_sub(18) as usize;
        let cfg_display = truncate_tail(
            &self
                .config_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "(not configured)".to_string()),
            max_path_len,
        );
        let audit_display = truncate_tail(
            &self
                .audit_log_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "(platform default)".to_string()),
            max_path_len,
        );
        let guard_runtime_line = match (self.guard_mode, self.guard_latency_ms) {
            (GuardEngineMode::OnnxCpu, Some(ms)) => format!(
                "ONNX CPU (SHA-256 {}, {:.1} ms) │ Discovered: {} ONNX, {} GGUF",
                if self.guard_sha256_verified { "✓" } else { "?" },
                ms,
                self.discovered_guard_candidates.len(),
                self.discovered_llm_candidates.len()
            ),
            (GuardEngineMode::OnnxCpu, None) => format!(
                "ONNX CPU (SHA-256 {}) │ Discovered: {} ONNX, {} GGUF",
                if self.guard_sha256_verified { "✓" } else { "?" },
                self.discovered_guard_candidates.len(),
                self.discovered_llm_candidates.len()
            ),
            (GuardEngineMode::DeterministicRegex, _) => {
                let reason = self
                    .guard_fallback_reason
                    .as_deref()
                    .unwrap_or("no ONNX model active");
                format!(
                    "REGEX fallback ({}) │ Discovered: {} ONNX, {} GGUF",
                    truncate_tail(reason, 28),
                    self.discovered_guard_candidates.len(),
                    self.discovered_llm_candidates.len()
                )
            }
        };

        let info_style = self.modal_span_style(COLOR_SLATE_MUTED, false);
        let hint_style = self.modal_span_style(COLOR_EMERALD, true);
        let edit_hint_style = self.modal_span_style(COLOR_AMBER, true);

        if inner_height >= 17 {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("  Config Path : {cfg_display}"),
                info_style,
            )));
            lines.push(Line::from(Span::styled(
                format!("  Guard Live  : {}", truncate_tail(&guard_runtime_line, max_path_len)),
                info_style,
            )));
            lines.push(Line::from(Span::styled(
                format!("  Audit Log   : {audit_display}"),
                info_style,
            )));
            lines.push(Line::from(""));
        } else if inner_height >= 14 {
            lines.push(Line::from(Span::styled(
                format!("  Config Path : {cfg_display}"),
                info_style,
            )));
            lines.push(Line::from(Span::styled(
                format!("  Guard Live  : {}", truncate_tail(&guard_runtime_line, max_path_len)),
                info_style,
            )));
        }

        if self.settings_text_editing {
            lines.push(Line::from(Span::styled(
                "  EDIT MODE: Type path  [Backspace] Delete  [Enter] Apply  [Esc] Cancel edit",
                edit_hint_style,
            )));
        } else {
            lines.push(Line::from(Span::styled(
                "  [↑/↓] Row  [←/→] Cycle  [Enter] Toggle/Edit Path  [a] Auto-Discover Vault",
                hint_style,
            )));
            if inner_height >= 12 {
                lines.push(Line::from(Span::styled(
                    "  [w] Save config.toml & Hot-Reload ONNX Guard  [s / Esc] Close",
                    hint_style,
                )));
            }
        }

        let dirty_suffix = if self.settings_dirty { " *unsaved" } else { "" };
        let edit_suffix = if self.settings_text_editing {
            " [EDIT]"
        } else {
            ""
        };
        let title = if is_vi {
            format!(" CÀI ĐẶT VAEGIS{dirty_suffix}{edit_suffix} [s / Esc để đóng] ")
        } else {
            format!(" VAEGIS SETTINGS{dirty_suffix}{edit_suffix} [s / Esc to close] ")
        };

        let overlay = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(title)
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(if self.settings_text_editing {
                        COLOR_AMBER
                    } else {
                        Color::Cyan
                    }))
                    .style(block_style),
            )
            .style(overlay_style);

        frame.render_widget(Clear, popup_area);
        frame.render_widget(overlay, popup_area);
    }

    /// `[h]` Host / SSH Target & Live Watch controller modal.
    #[allow(clippy::too_many_arguments)]
    fn render_host_watch_overlay(
        &self,
        frame: &mut Frame,
        area: Rect,
        ssh_target: &str,
        watch_enabled: bool,
        interval_index: usize,
        focus_field: usize,
        error: Option<&str>,
    ) {
        let popup_area = centered_rect(area, 82, 19);
        let (overlay_style, block_style) = self.modal_styles();

        let interval = LIVE_WATCH_INTERVAL_PRESETS
            .get(interval_index)
            .copied()
            .unwrap_or(30);
        let current_target = self
            .latest_harness_report
            .as_ref()
            .map(|r| format!("{} ({})", r.target, r.mode))
            .unwrap_or_else(|| "local host (not polled yet)".to_string());
        let sock_n = self
            .latest_harness_report
            .as_ref()
            .and_then(|r| r.sockets.as_ref())
            .map(|s| s.total_observed)
            .unwrap_or(0);
        let proc_n = self
            .latest_harness_report
            .as_ref()
            .and_then(|r| r.processes.as_ref())
            .map(|p| p.total_observed)
            .unwrap_or(0);

        let target_display = if ssh_target.is_empty() {
            "(local host — type user@vps for Zero-Agent SSH Pull)".to_string()
        } else {
            ssh_target.to_string()
        };
        let target_cursor = if focus_field == 0 { "_" } else { "" };
        let row_style = |idx: usize| {
            if focus_field == idx {
                self.modal_selected_style()
            } else {
                self.modal_span_style(COLOR_HEADER_FG, false)
            }
        };

        let mut lines = vec![
            Line::from(Span::styled(
                format!("  Active Snapshot : {current_target} │ Sockets: {sock_n} │ Procs: {proc_n}"),
                self.modal_span_style(Color::Cyan, true),
            )),
            Line::from(Span::styled(
                "  Read-Only Zero-Agent SSH Pull — never installs agents or modifies remote hosts.",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )),
            Line::from(""),
            Line::from(vec![
                Span::styled(
                    if focus_field == 0 { "  > " } else { "    " },
                    self.modal_span_style(Color::Cyan, true),
                ),
                Span::styled("Host / SSH Target : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(format!("{target_display}{target_cursor}"), row_style(0)),
            ]),
            Line::from(vec![
                Span::styled(
                    if focus_field == 1 { "  > " } else { "    " },
                    self.modal_span_style(Color::Cyan, true),
                ),
                Span::styled("Background Watch  : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    if watch_enabled {
                        "[ON — continuous polling]"
                    } else {
                        "[OFF — one-shot poll on Enter]"
                    },
                    if focus_field == 1 {
                        self.modal_selected_style()
                    } else if watch_enabled {
                        self.modal_span_style(COLOR_EMERALD, true)
                    } else {
                        self.modal_span_style(COLOR_SLATE_MUTED, false)
                    },
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    if focus_field == 2 { "  > " } else { "    " },
                    self.modal_span_style(Color::Cyan, true),
                ),
                Span::styled("Poll Interval     : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(format!("every {}s (15 / 30 / 60 / 120)", interval), row_style(2)),
            ]),
        ];

        if let Some(err) = error {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("  Validation error: {err}"),
                self.modal_span_style(Color::Red, true),
            )));
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  Tip: Clear SSH Target (Backspace) to return to Local Host (NET TX: 0 B).",
            self.modal_span_style(COLOR_SLATE_MUTED, false),
        )));
        lines.push(Line::from(Span::styled(
            "  [Tab/↑↓] Switch Field  [Space/←→] Toggle  [Enter] Apply & Poll Now  [Esc] Cancel",
            self.modal_span_style(COLOR_EMERALD, true),
        )));

        let overlay = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" HOST / SSH TARGET & LIVE WATCH [h / Esc to close] ")
                    .borders(Borders::ALL)
                    .border_style(self.style_fg(Color::Cyan))
                    .style(block_style),
            )
            .style(overlay_style)
            .wrap(Wrap { trim: false });

        frame.render_widget(Clear, popup_area);
        frame.render_widget(overlay, popup_area);
    }

    /// `[L]` Streaming Large Log Forensics Workbench (94% x 88% centered overlay).
    fn render_log_forensics_overlay(&self, frame: &mut Frame, area: Rect) {
        let popup_area = centered_percent_rect(area, 94, 88);
        let (overlay_style, block_style) = self.modal_styles();
        let lf = &self.log_forensics;

        let (title, border_color) = if lf.scanning {
            (
                " LOG FORENSICS WORKBENCH — STREAMING SCAN [b: Background | Esc: Cancel] ",
                COLOR_AMBER,
            )
        } else if lf.slice_window.is_some() || lf.slice_loading {
            (
                " LOG FORENSICS — ±25L EXACT EVIDENCE SLICE [A: Attach -> 3:CHAT | e/Esc: Back] ",
                COLOR_EMERALD,
            )
        } else if lf.editing_launcher || lf.report.is_none() {
            (
                " LOG FORENSICS WORKBENCH — LAUNCHER (O(1) RAM, READ-ONLY) [Enter: Scan | Esc: Close] ",
                Color::Cyan,
            )
        } else {
            (
                " LOG FORENSICS WORKBENCH — INSPECTOR [1-4/Tab | e: ±25L | A: 3:CHAT | x: Export | o: Open | L/Esc: Close] ",
                Color::Cyan,
            )
        };

        let outer = Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(self.style_fg(border_color))
            .style(block_style);

        frame.render_widget(Clear, popup_area);
        let inner = outer.inner(popup_area);
        frame.render_widget(outer, popup_area);

        if inner.width < 10 || inner.height < 6 {
            return;
        }

        if lf.scanning {
            self.render_log_forensics_progress(frame, inner, overlay_style);
        } else if lf.editing_launcher || lf.report.is_none() {
            self.render_log_forensics_launcher(frame, inner, overlay_style);
        } else if lf.slice_window.is_some() || lf.slice_loading {
            self.render_log_forensics_slice(frame, inner, overlay_style);
        } else if let Some(ref report) = lf.report {
            self.render_log_forensics_inspector(frame, inner, report, overlay_style);
        }
    }

    fn render_log_forensics_launcher(&self, frame: &mut Frame, area: Rect, overlay_style: Style) {
        let lf = &self.log_forensics;
        let field_style = |idx: usize| {
            if lf.focused_field == idx {
                self.modal_selected_style()
            } else {
                self.modal_span_style(COLOR_HEADER_FG, false)
            }
        };
        let cursor = |idx: usize| if lf.focused_field == idx { "_" } else { "" };
        let marker = |idx: usize| if lf.focused_field == idx { " > " } else { "   " };

        let paths_val = if lf.paths_input.is_empty() {
            "(e.g. /var/log/nginx/access.log, /var/log/auth.log.gz, journalctl)".to_string()
        } else {
            lf.paths_input.clone()
        };
        let ssh_val = if lf.ssh_target_input.is_empty() {
            "(empty = Local Read-Only, NET TX: 0 B | or user@vps)".to_string()
        } else {
            lf.ssh_target_input.clone()
        };
        let filter_val = if lf.filter_input.is_empty() {
            "(optional regex filter, e.g. 500|Failed password|UNION SELECT)".to_string()
        } else {
            lf.filter_input.clone()
        };
        let since_val = if lf.since_input.is_empty() {
            "(optional timestamp/window, e.g. 2026-12-15T00:00:00Z or 24h)".to_string()
        } else {
            lf.since_input.clone()
        };
        let max_bytes_val = if lf.remote_max_bytes_input.is_empty() {
            "512M".to_string()
        } else {
            lf.remote_max_bytes_input.clone()
        };

        let mut lines = vec![
            Line::from(Span::styled(
                "  Streaming Large Log Forensics Engine — strictly O(1) RAM (<25 MiB heap), Read-Only, Zero Disk Extraction",
                self.modal_span_style(Color::Cyan, true),
            )),
            Line::from(Span::styled(
                "  Local paths (.log, .gz, multi-file) or Remote SSH (/var/log/..., journalctl).",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )),
            Line::from(Span::styled(
                "  Remote Max Bytes: 512M default, 0 = full >100GB stream.",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )),
            Line::from(""),
            Line::from(vec![
                Span::styled(marker(0), self.modal_span_style(Color::Cyan, true)),
                Span::styled(
                    "Log Path(s)      : ",
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                ),
                Span::styled(format!("{paths_val}{}", cursor(0)), field_style(0)),
            ]),
            Line::from(vec![
                Span::styled(marker(1), self.modal_span_style(Color::Cyan, true)),
                Span::styled(
                    "SSH Target (opt) : ",
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                ),
                Span::styled(format!("{ssh_val}{}", cursor(1)), field_style(1)),
            ]),
            Line::from(vec![
                Span::styled(marker(2), self.modal_span_style(Color::Cyan, true)),
                Span::styled(
                    "Regex Filter     : ",
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                ),
                Span::styled(format!("{filter_val}{}", cursor(2)), field_style(2)),
            ]),
            Line::from(vec![
                Span::styled(marker(3), self.modal_span_style(Color::Cyan, true)),
                Span::styled(
                    "Since Timestamp  : ",
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                ),
                Span::styled(format!("{since_val}{}", cursor(3)), field_style(3)),
            ]),
            Line::from(vec![
                Span::styled(marker(4), self.modal_span_style(Color::Cyan, true)),
                Span::styled(
                    "Remote Max Bytes : ",
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                ),
                Span::styled(format!("{max_bytes_val}{}", cursor(4)), field_style(4)),
            ]),
        ];

        if let Some(ref err) = lf.error {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("  [ERROR] {err}"),
                self.modal_span_style(Color::Red, true),
            )));
        }

        if let Some(ref note) = lf.status_note {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("  Note: {note}"),
                self.modal_span_style(COLOR_AMBER, false),
            )));
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  Security Guarantees: 2-stage SecretRedactor + Prompt-Injection Quarantine · Multi-member .gz zip-bomb guard · RAM-only",
            self.modal_span_style(COLOR_EMERALD, false),
        )));
        lines.push(Line::from(""));
        let esc_label = if lf.report.is_some() {
            "[Esc] Back to Cached Report"
        } else {
            "[Esc] Close"
        };
        lines.push(Line::from(Span::styled(
            format!("  [Tab / ↑↓] Switch Field   [Backspace] Edit   [Enter] Start Streaming Scan   {esc_label}"),
            self.modal_span_style(COLOR_EMERALD, true),
        )));

        let para = Paragraph::new(lines)
            .style(overlay_style)
            .wrap(Wrap { trim: false });
        frame.render_widget(para, area);
    }

    fn render_log_forensics_progress(&self, frame: &mut Frame, area: Rect, overlay_style: Style) {
        let lf = &self.log_forensics;
        let is_ssh = lf.last_ssh_config.is_some();
        let bar_width: usize = 32;

        let (bar_str, pct_label, source_label, lines_proc, alerts_n, redacted_n, quar_n, mbps, disk_b, uncomp_b, elapsed_s, file_idx, file_cnt) =
            if let Some(ref p) = lf.progress {
                let (bar, pct_txt) = if let Some(pct) = p.percent {
                    let clamped = pct.clamp(0.0, 100.0);
                    let filled = ((clamped / 100.0) * bar_width as f64).round() as usize;
                    let empty = bar_width.saturating_sub(filled);
                    (
                        format!("[{}{}]", "█".repeat(filled), "░".repeat(empty)),
                        format!("{clamped:>5.1}%"),
                    )
                } else {
                    let pos = ((p.elapsed_ms / 150) as usize) % bar_width;
                    let mut bar = String::with_capacity(bar_width + 2);
                    bar.push('[');
                    for i in 0..bar_width {
                        let dist = (i + bar_width - pos) % bar_width;
                        bar.push(if dist < 6 { '█' } else { '░' });
                    }
                    bar.push(']');
                    (bar, "STREAM".to_string())
                };
                (
                    bar,
                    pct_txt,
                    p.current_source.clone(),
                    p.lines_processed,
                    p.alerts_found,
                    p.redactions_applied,
                    p.quarantined_count,
                    p.throughput_mb_per_sec,
                    p.bytes_read_disk,
                    p.bytes_read_uncompressed,
                    p.elapsed_ms as f64 / 1000.0,
                    p.file_index + 1,
                    p.file_count.max(1),
                )
            } else {
                (
                    format!("[{}]", "░".repeat(bar_width)),
                    " 0.0%".to_string(),
                    lf.paths_input.trim().to_string(),
                    0,
                    0,
                    0,
                    0,
                    0.0,
                    0,
                    0,
                    0.0,
                    1,
                    1,
                )
            };

        let net_badge = if let Some(ref ssh) = lf.last_ssh_config {
            format!(
                "SSH RX: {} (Read-Only Pull from {})",
                format_bytes_human(disk_b),
                ssh.target
            )
        } else {
            "NET TX: 0 B (Air-Gapped Local Read-Only)".to_string()
        };

        let mut lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                format!("  Streaming Source ({file_idx}/{file_cnt}): {source_label}"),
                self.modal_span_style(Color::Cyan, true),
            )),
            Line::from(""),
            Line::from(vec![
                Span::styled("  Progress   : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(bar_str, self.modal_span_style(COLOR_EMERALD, true)),
                Span::styled(format!("  {pct_label}"), self.modal_span_style(COLOR_HEADER_FG, true)),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("  Throughput : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!("{mbps:.1} MB/s"),
                    self.modal_span_style(Color::Cyan, true),
                ),
                Span::styled("  │  Lines: ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!("{lines_proc}"),
                    self.modal_span_style(COLOR_HEADER_FG, true),
                ),
                Span::styled("  │  Elapsed: ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!("{elapsed_s:.1}s"),
                    self.modal_span_style(COLOR_HEADER_FG, false),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Volume     : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!(
                        "{} uncompressed ({} disk/wire)",
                        format_bytes_human(uncomp_b),
                        format_bytes_human(disk_b)
                    ),
                    self.modal_span_style(COLOR_HEADER_FG, false),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Signals    : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!("Alerts: {alerts_n}"),
                    self.modal_span_style(if alerts_n > 0 { COLOR_AMBER } else { COLOR_EMERALD }, true),
                ),
                Span::styled("  │  Redacted: ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!("{redacted_n}"),
                    self.modal_span_style(Color::Cyan, true),
                ),
                Span::styled("  │  Quarantined: ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!("{quar_n}"),
                    self.modal_span_style(if quar_n > 0 { COLOR_AMBER } else { COLOR_SLATE_MUTED }, true),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Network    : ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    net_badge,
                    self.modal_span_style(if is_ssh { Color::Cyan } else { COLOR_EMERALD }, true),
                ),
            ]),
        ];

        if let Some(ref note) = lf.status_note {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("  {note}"),
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            )));
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  [b] Background · [Esc] Cancel",
            self.modal_span_style(COLOR_EMERALD, true),
        )));

        let para = Paragraph::new(lines)
            .style(overlay_style)
            .wrap(Wrap { trim: false });
        frame.render_widget(para, area);
    }

    fn render_log_forensics_slice(&self, frame: &mut Frame, area: Rect, overlay_style: Style) {
        let lf = &self.log_forensics;
        if lf.slice_loading && lf.slice_window.is_none() {
            let para = Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled(
                    "  Loading exact ±25L evidence slice (SecretRedactor + AI Guard screening)...",
                    self.modal_span_style(Color::Cyan, true),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "  [e / Esc] Back to Inspector",
                    self.modal_span_style(COLOR_EMERALD, true),
                )),
            ])
            .style(overlay_style);
            frame.render_widget(para, area);
            return;
        }

        let Some(ref win) = lf.slice_window else {
            return;
        };

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(2), Constraint::Min(4), Constraint::Length(1)])
            .split(area);

        let seek_tag = if win.used_fast_seek {
            "O(1) FAST SEEK"
        } else if win.remote_ssh_target.is_some() {
            "SSH READ-ONLY"
        } else if win.compressed_gzip {
            "GZIP STREAM"
        } else {
            "STREAM"
        };
        let header = Paragraph::new(vec![
            Line::from(vec![
                Span::styled(
                    format!(" Source: {} ", win.source),
                    self.modal_span_style(Color::Cyan, true),
                ),
                Span::styled(
                    format!("│ Target: L{} (±{}L) │ [{seek_tag}] ", win.target_line, win.radius),
                    self.modal_span_style(COLOR_EMERALD, true),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!(
                        " Lines: {} │ Secrets Redacted: {} │ Prompt Injections Quarantined: {}",
                        win.lines.len(),
                        win.total_redactions,
                        win.prompt_injections_flagged
                    ),
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                ),
            ]),
        ])
        .style(overlay_style);
        frame.render_widget(header, chunks[0]);

        let mut body_lines: Vec<Line<'static>> = Vec::with_capacity(win.lines.len() + 2);
        for line in &win.lines {
            let marker = if line.is_target { ">>" } else { "  " };
            let num_style = if line.is_target {
                self.modal_span_style(COLOR_AMBER, true)
            } else {
                self.modal_span_style(COLOR_SLATE_MUTED, false)
            };
            let content_style = if line.is_target {
                self.modal_span_style(Color::Cyan, true)
            } else {
                self.modal_span_style(COLOR_HEADER_FG, false)
            };
            let mut spans = vec![Span::styled(
                format!("{marker}{:>7} | ", line.line_number),
                num_style,
            )];
            if line.prompt_injection_detected {
                spans.push(Span::styled(
                    "[QUARANTINED] ",
                    self.modal_span_style(COLOR_AMBER, true),
                ));
            }
            spans.push(Span::styled(line.content.clone(), content_style));
            body_lines.push(Line::from(spans));
        }

        let body = Paragraph::new(body_lines)
            .style(overlay_style)
            .scroll((lf.slice_scroll, 0))
            .wrap(Wrap { trim: false });
        frame.render_widget(body, chunks[1]);

        let footer = Paragraph::new(Line::from(Span::styled(
            " [j/k/PgUp/PgDn] Scroll · [A] Attach Slice + Brief -> 3:CHAT · [e / Esc] Back to Inspector",
            self.modal_span_style(COLOR_EMERALD, true),
        )))
        .style(overlay_style);
        frame.render_widget(footer, chunks[2]);
    }

    fn render_log_forensics_inspector(
        &self,
        frame: &mut Frame,
        area: Rect,
        report: &LogForensicReport,
        overlay_style: Style,
    ) {
        let lf = &self.log_forensics;
        let has_note = lf.status_note.is_some();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2),
                Constraint::Length(1),
                Constraint::Min(5),
                Constraint::Length(if has_note { 1 } else { 0 }),
                Constraint::Length(1),
            ])
            .split(area);

        // 1. Top quantitative telemetry strip
        let net_str = if let Some(ref ssh) = report.remote_ssh_target {
            format!("SSH RX: {} ({ssh})", format_bytes_human(report.ssh_rx_bytes))
        } else {
            format!("NET TX: {} B", report.net_tx_bytes)
        };
        let summary_lines = vec![
            Line::from(vec![
                Span::styled(
                    format!(" Source: {} ", report.primary_source),
                    self.modal_span_style(Color::Cyan, true),
                ),
                Span::styled(
                    format!(
                        "│ fmt={} │ {} lines │ {} uncomp ({} disk) │ {:.1} MB/s",
                        report.detected_format.as_label(),
                        report.total_lines,
                        format_bytes_human(report.uncompressed_bytes_read),
                        format_bytes_human(report.disk_bytes_read),
                        report.throughput_mb_per_sec
                    ),
                    self.modal_span_style(COLOR_HEADER_FG, false),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!(" {net_str} "),
                    self.modal_span_style(COLOR_EMERALD, true),
                ),
                Span::styled("│ ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!("Redacted: {}", report.secrets_redacted_count),
                    self.modal_span_style(Color::Cyan, false),
                ),
                Span::styled(" │ ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
                Span::styled(
                    format!("Quarantined: {}", report.prompt_injections_detected),
                    self.modal_span_style(
                        if report.prompt_injections_detected > 0 {
                            COLOR_AMBER
                        } else {
                            COLOR_SLATE_MUTED
                        },
                        report.prompt_injections_detected > 0,
                    ),
                ),
                Span::styled(
                    format!(
                        " │ Brief: {} B (~{} tok)",
                        report.forensic_brief.byte_len, report.forensic_brief.estimated_tokens
                    ),
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                ),
            ]),
        ];
        frame.render_widget(Paragraph::new(summary_lines).style(overlay_style), chunks[0]);

        // 2. 4-Tab navigation strip
        let tab_span = |tab: LogForensicsTab, label: String| {
            if lf.active_tab == tab {
                Span::styled(format!(" {label} "), self.modal_selected_style())
            } else {
                Span::styled(
                    format!(" {label} "),
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                )
            }
        };
        let spikes_count = report.time_series.iter().filter(|b| b.is_spike).count();
        let tab_bar = Line::from(vec![
            Span::styled(" ", overlay_style),
            tab_span(
                LogForensicsTab::Alerts,
                format!("[1] Alerts ({})", report.alerts.len()),
            ),
            Span::styled(" ", overlay_style),
            tab_span(
                LogForensicsTab::Templates,
                format!("[2] Templates ({})", report.templates.len()),
            ),
            Span::styled(" ", overlay_style),
            tab_span(
                LogForensicsTab::Entities,
                format!("[3] IPs & Paths ({})", report.top_source_ips.len()),
            ),
            Span::styled(" ", overlay_style),
            tab_span(
                LogForensicsTab::Spikes,
                format!("[4] Spikes & Summary ({spikes_count} spikes)"),
            ),
        ]);
        frame.render_widget(Paragraph::new(tab_bar).style(overlay_style), chunks[1]);

        // 3. Active tab body
        let mut body_lines: Vec<Line<'static>> = Vec::new();
        let mut scroll_y: u16 = lf.scroll_offset;

        match lf.active_tab {
            LogForensicsTab::Alerts => {
                if report.alerts.is_empty() {
                    body_lines.push(Line::from(""));
                    body_lines.push(Line::from(Span::styled(
                        "  ✓ 0 Tier-1 security alerts triggered across analyzed log stream.",
                        self.modal_span_style(COLOR_EMERALD, true),
                    )));
                    body_lines.push(Line::from(Span::styled(
                        "  Inspect [2] Templates, [3] IPs & Paths, or [4] Spikes & Summary, or press [A] to attach brief to 3:CHAT.",
                        self.modal_span_style(COLOR_SLATE_MUTED, false),
                    )));
                } else {
                    let selected = lf.selected_idx.min(report.alerts.len().saturating_sub(1));
                    let max_list_rows = (chunks[2].height as usize).saturating_sub(8).max(4);
                    let start = selected.saturating_sub(max_list_rows / 2);
                    let end = (start + max_list_rows).min(report.alerts.len());

                    for (idx, alert) in report.alerts[start..end].iter().enumerate() {
                        let real_idx = start + idx;
                        let is_sel = real_idx == selected;
                        let marker = if is_sel { " > " } else { "   " };
                        let sev_c = log_severity_color(alert.severity);
                        let anchor_tag = alert
                            .anchors
                            .first()
                            .map(|a| format!("[L{} @{}] ", a.line_number, a.byte_offset))
                            .unwrap_or_default();
                        let ent_tag = alert
                            .source_entity
                            .as_deref()
                            .map(|e| format!(" ({e})"))
                            .unwrap_or_default();
                        let quar_flag = alert.anchors.iter().any(|a| a.quarantined);
                        let title_style = if is_sel {
                            self.modal_selected_style()
                        } else {
                            self.modal_span_style(COLOR_HEADER_FG, false)
                        };
                        let mut spans = vec![
                            Span::styled(marker, self.modal_span_style(Color::Cyan, true)),
                            Span::styled(
                                format!("[{}] ", log_severity_badge(alert.severity)),
                                self.modal_span_style(sev_c, true),
                            ),
                        ];
                        if let Some((cat_badge, cat_color)) =
                            counter_aof_category_badge(alert.category)
                        {
                            spans.push(Span::styled(
                                format!("[{cat_badge}] "),
                                self.modal_span_style(cat_color, true),
                            ));
                        }
                        spans.push(Span::styled(
                            format!("[{}] ", alert.rule_id),
                            self.modal_span_style(Color::Cyan, false),
                        ));
                        if quar_flag {
                            spans.push(Span::styled(
                                "[QUARANTINED] ",
                                self.modal_span_style(COLOR_AMBER, true),
                            ));
                        }
                        spans.push(Span::styled(
                            format!("x{:<4} ", alert.count),
                            self.modal_span_style(COLOR_AMBER, true),
                        ));
                        spans.push(Span::styled(
                            anchor_tag,
                            self.modal_span_style(COLOR_SLATE_MUTED, false),
                        ));
                        spans.push(Span::styled(
                            format!("{}{ent_tag}", alert.title),
                            title_style,
                        ));
                        body_lines.push(Line::from(spans));
                    }

                    if let Some(alert) = report.alerts.get(selected) {
                        body_lines.push(Line::from(""));
                        let mitre = alert.mitre_attack.as_deref().unwrap_or("N/A");
                        body_lines.push(Line::from(vec![
                            Span::styled(
                                "  Selected Alert: ",
                                self.modal_span_style(Color::Cyan, true),
                            ),
                            Span::styled(
                                format!(
                                    "{} · {} · {} · MITRE: {}",
                                    alert.category.label(),
                                    alert.rule_id,
                                    alert.cwe_id,
                                    mitre
                                ),
                                self.modal_span_style(COLOR_HEADER_FG, true),
                            ),
                        ]));
                        body_lines.push(Line::from(Span::styled(
                            format!("  Summary : {}", alert.summary),
                            self.modal_span_style(COLOR_SLATE_MUTED, false),
                        )));
                        for anc in alert.anchors.iter().take(2) {
                            let mut aspans = vec![
                                Span::styled(
                                    format!(
                                        "  Anchor  : [L{} @{}] ",
                                        anc.line_number, anc.byte_offset
                                    ),
                                    self.modal_span_style(COLOR_EMERALD, true),
                                ),
                            ];
                            if anc.quarantined {
                                aspans.push(Span::styled(
                                    "[QUARANTINED] ",
                                    self.modal_span_style(COLOR_AMBER, true),
                                ));
                            }
                            aspans.push(Span::styled(
                                anc.excerpt.clone(),
                                self.modal_span_style(COLOR_HEADER_FG, false),
                            ));
                            body_lines.push(Line::from(aspans));
                        }
                        if let Some(ref cmd) = alert.suggested_containment_cmd {
                            body_lines.push(Line::from(Span::styled(
                                format!("  HITL (Read-Only): $ {cmd}"),
                                self.modal_span_style(COLOR_AMBER, false),
                            )));
                        }
                    }
                    scroll_y = 0;
                }
            }
            LogForensicsTab::Templates => {
                if report.templates.is_empty() {
                    body_lines.push(Line::from(""));
                    body_lines.push(Line::from(Span::styled(
                        "  No log templates clustered.",
                        self.modal_span_style(COLOR_SLATE_MUTED, false),
                    )));
                } else {
                    let selected = lf.selected_idx.min(report.templates.len().saturating_sub(1));
                    let max_list_rows = (chunks[2].height as usize).saturating_sub(6).max(4);
                    let start = selected.saturating_sub(max_list_rows / 2);
                    let end = (start + max_list_rows).min(report.templates.len());

                    for (idx, tpl) in report.templates[start..end].iter().enumerate() {
                        let real_idx = start + idx;
                        let is_sel = real_idx == selected;
                        let marker = if is_sel { " > " } else { "   " };
                        let (tag, tag_c) = if tpl.is_error_like {
                            ("[ERR ] ", Color::Red)
                        } else {
                            ("[INFO] ", COLOR_SLATE_MUTED)
                        };
                        let pat_style = if is_sel {
                            self.modal_selected_style()
                        } else {
                            self.modal_span_style(COLOR_HEADER_FG, false)
                        };
                        body_lines.push(Line::from(vec![
                            Span::styled(marker, self.modal_span_style(Color::Cyan, true)),
                            Span::styled(tag, self.modal_span_style(tag_c, true)),
                            Span::styled(
                                format!("x{:<6} ", tpl.count),
                                self.modal_span_style(COLOR_AMBER, true),
                            ),
                            Span::styled(
                                format!(
                                    "[L{} @{}] ",
                                    tpl.sample_anchor.line_number, tpl.sample_anchor.byte_offset
                                ),
                                self.modal_span_style(COLOR_EMERALD, false),
                            ),
                            Span::styled(tpl.pattern.clone(), pat_style),
                        ]));
                    }

                    if let Some(tpl) = report.templates.get(selected) {
                        body_lines.push(Line::from(""));
                        let mut spans = vec![Span::styled(
                            format!(
                                "  Sample [L{} @{}]: ",
                                tpl.sample_anchor.line_number, tpl.sample_anchor.byte_offset
                            ),
                            self.modal_span_style(Color::Cyan, true),
                        )];
                        if tpl.sample_anchor.quarantined {
                            spans.push(Span::styled(
                                "[QUARANTINED] ",
                                self.modal_span_style(COLOR_AMBER, true),
                            ));
                        }
                        spans.push(Span::styled(
                            tpl.sample_anchor.excerpt.clone(),
                            self.modal_span_style(COLOR_HEADER_FG, false),
                        ));
                        body_lines.push(Line::from(spans));
                    }
                    scroll_y = 0;
                }
            }
            LogForensicsTab::Entities => {
                body_lines.push(Line::from(Span::styled(
                    format!("  TOP SOURCE IPs ({})", report.top_source_ips.len()),
                    self.modal_span_style(Color::Cyan, true),
                )));
                if report.top_source_ips.is_empty() {
                    body_lines.push(Line::from(Span::styled(
                        "    (no source IPs parsed)",
                        self.modal_span_style(COLOR_SLATE_MUTED, false),
                    )));
                } else {
                    for ent in report.top_source_ips.iter().take(12) {
                        let scope = ent.scope.as_deref().unwrap_or("-");
                        let extra = ent.extra.as_deref().unwrap_or("");
                        body_lines.push(Line::from(vec![
                            Span::styled(
                                format!("    {:<24} ", ent.value),
                                self.modal_span_style(COLOR_HEADER_FG, true),
                            ),
                            Span::styled(
                                format!("x{:<7} ", ent.count),
                                self.modal_span_style(COLOR_AMBER, true),
                            ),
                            Span::styled(
                                format!("[{scope}] "),
                                self.modal_span_style(Color::Cyan, false),
                            ),
                            Span::styled(extra.to_string(), self.modal_span_style(COLOR_EMERALD, false)),
                        ]));
                    }
                }

                body_lines.push(Line::from(""));
                body_lines.push(Line::from(Span::styled(
                    format!("  TOP PATHS ({})", report.top_paths.len()),
                    self.modal_span_style(Color::Cyan, true),
                )));
                if report.top_paths.is_empty() {
                    body_lines.push(Line::from(Span::styled(
                        "    (no HTTP paths parsed)",
                        self.modal_span_style(COLOR_SLATE_MUTED, false),
                    )));
                } else {
                    for ent in report.top_paths.iter().take(10) {
                        let extra = ent.extra.as_deref().unwrap_or("");
                        body_lines.push(Line::from(vec![
                            Span::styled(
                                format!("    x{:<7} ", ent.count),
                                self.modal_span_style(COLOR_AMBER, true),
                            ),
                            Span::styled(
                                ent.value.clone(),
                                self.modal_span_style(COLOR_HEADER_FG, false),
                            ),
                            Span::styled(
                                if extra.is_empty() {
                                    String::new()
                                } else {
                                    format!("  ({extra})")
                                },
                                self.modal_span_style(Color::Red, false),
                            ),
                        ]));
                    }
                }

                if !report.top_users.is_empty() {
                    body_lines.push(Line::from(""));
                    body_lines.push(Line::from(Span::styled(
                        format!("  TOP USERS ({})", report.top_users.len()),
                        self.modal_span_style(Color::Cyan, true),
                    )));
                    for ent in report.top_users.iter().take(8) {
                        let extra = ent.extra.as_deref().unwrap_or("");
                        body_lines.push(Line::from(Span::styled(
                            format!("    {:<20} x{:<7} {extra}", ent.value, ent.count),
                            self.modal_span_style(COLOR_HEADER_FG, false),
                        )));
                    }
                }

                if !report.top_domains.is_empty() {
                    body_lines.push(Line::from(""));
                    body_lines.push(Line::from(Span::styled(
                        format!("  TOP DOMAINS ({})", report.top_domains.len()),
                        self.modal_span_style(Color::Cyan, true),
                    )));
                    for ent in report.top_domains.iter().take(8) {
                        let extra = ent.extra.as_deref().unwrap_or("");
                        body_lines.push(Line::from(Span::styled(
                            format!("    {:<34} x{:<7} {extra}", ent.value, ent.count),
                            self.modal_span_style(COLOR_HEADER_FG, false),
                        )));
                    }
                }

                if !report.status_code_counts.is_empty() {
                    let codes = report
                        .status_code_counts
                        .iter()
                        .map(|(k, v)| format!("{k}:{v}"))
                        .collect::<Vec<_>>()
                        .join("  │  ");
                    body_lines.push(Line::from(""));
                    body_lines.push(Line::from(vec![
                        Span::styled(
                            "  HTTP STATUS : ",
                            self.modal_span_style(Color::Cyan, true),
                        ),
                        Span::styled(codes, self.modal_span_style(COLOR_HEADER_FG, false)),
                    ]));
                }
            }
            LogForensicsTab::Spikes => {
                body_lines.push(Line::from(Span::styled(
                    format!(
                        "  TIME-SERIES SPARKLINE ({} buckets, {} anomaly spikes)",
                        report.time_series.len(),
                        spikes_count
                    ),
                    self.modal_span_style(Color::Cyan, true),
                )));

                if report.time_series.is_empty() {
                    body_lines.push(Line::from(Span::styled(
                        "    (no time-series buckets recorded)",
                        self.modal_span_style(COLOR_SLATE_MUTED, false),
                    )));
                } else {
                    let max_vol = report
                        .time_series
                        .iter()
                        .map(|b| b.total_lines)
                        .max()
                        .unwrap_or(1);
                    let mut spark_spans = vec![Span::styled("    ", overlay_style)];
                    for bucket in report.time_series.iter().take(80) {
                        let ch = sparkline_char(bucket.total_lines, max_vol);
                        let color = if bucket.is_spike {
                            Color::Red
                        } else if bucket.http_5xx > 0 || bucket.security_hits > 0 {
                            COLOR_AMBER
                        } else {
                            COLOR_EMERALD
                        };
                        spark_spans.push(Span::styled(
                            ch.to_string(),
                            self.modal_span_style(color, bucket.is_spike),
                        ));
                    }
                    body_lines.push(Line::from(spark_spans));

                    let spikes: Vec<&TimeBucketMetric> =
                        report.time_series.iter().filter(|b| b.is_spike).collect();
                    if !spikes.is_empty() {
                        body_lines.push(Line::from(""));
                        body_lines.push(Line::from(Span::styled(
                            "  SPIKE BUCKETS (z >= 2.0):",
                            self.modal_span_style(Color::Red, true),
                        )));
                        for b in spikes.iter().take(10) {
                            body_lines.push(Line::from(Span::styled(
                                format!(
                                    "    [SPIKE] {:<18} total={:<7} 5xx={:<5} err={:<5} auth={:<5} sec={:<5} z={:.2}",
                                    b.bucket_label,
                                    b.total_lines,
                                    b.http_5xx,
                                    b.error_lines,
                                    b.auth_failures,
                                    b.security_hits,
                                    b.z_score
                                ),
                                self.modal_span_style(COLOR_AMBER, true),
                            )));
                        }
                    }
                }

                body_lines.push(Line::from(""));
                body_lines.push(Line::from(Span::styled(
                    "  FORENSIC INTEGRITY & SUMMARY",
                    self.modal_span_style(Color::Cyan, true),
                )));
                body_lines.push(Line::from(Span::styled(
                    format!("    Stream SHA-256 : {}", report.stream_sha256),
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                )));
                if let (Some(ref first), Some(ref last)) =
                    (&report.first_timestamp, &report.last_timestamp)
                {
                    body_lines.push(Line::from(Span::styled(
                        format!("    Time Span      : {first} -> {last}"),
                        self.modal_span_style(COLOR_HEADER_FG, false),
                    )));
                }
                body_lines.push(Line::from(Span::styled(
                    format!(
                        "    Lines          : {} total ({} matched, {} parsed, {} truncated, {} non-UTF8)",
                        report.total_lines,
                        report.matched_lines,
                        report.parsed_lines,
                        report.oversized_lines_truncated,
                        report.invalid_utf8_lines
                    ),
                    self.modal_span_style(COLOR_HEADER_FG, false),
                )));
                body_lines.push(Line::from(Span::styled(
                    format!(
                        "    ForensicBrief  : {} / {} B (~{} tokens, {}/{} alerts, {} ONNX checks, {} quarantined)",
                        report.forensic_brief.byte_len,
                        report.forensic_brief.max_bytes_budget,
                        report.forensic_brief.estimated_tokens,
                        report.forensic_brief.included_alerts,
                        report.forensic_brief.total_alerts,
                        report.forensic_brief.onnx_checks_run,
                        report.forensic_brief.quarantined_excerpts
                    ),
                    self.modal_span_style(COLOR_EMERALD, false),
                )));
                if !report.blind_spots.is_empty() {
                    body_lines.push(Line::from(Span::styled(
                        format!("    Blind Spots ({}):", report.blind_spots.len()),
                        self.modal_span_style(COLOR_AMBER, true),
                    )));
                    for bs in report.blind_spots.iter().take(4) {
                        body_lines.push(Line::from(Span::styled(
                            format!("      - [{}] {}: {}", bs.stage, bs.path, bs.reason),
                            self.modal_span_style(COLOR_SLATE_MUTED, false),
                        )));
                    }
                }
                if !report.notes.is_empty() {
                    for note in report.notes.iter().take(4) {
                        body_lines.push(Line::from(Span::styled(
                            format!("    Note: {note}"),
                            self.modal_span_style(COLOR_SLATE_MUTED, false),
                        )));
                    }
                }
            }
        }

        let body = Paragraph::new(body_lines)
            .style(overlay_style)
            .scroll((scroll_y, 0))
            .wrap(Wrap { trim: false });
        frame.render_widget(body, chunks[2]);

        // 4. Optional status note line
        if let Some(ref note) = lf.status_note {
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    format!(" {note}"),
                    self.modal_span_style(COLOR_AMBER, false),
                )))
                .style(overlay_style),
                chunks[3],
            );
        }

        // 5. Action footer strip
        let actions = Paragraph::new(Line::from(Span::styled(
            " [1-4/Tab] Tabs · [j/k] Nav · [e/Enter] ±25L Slice · [A] Ask 4B -> 3:CHAT · [x] Export (.md/.json/.sarif) · [o] Open · [L/Esc] Close",
            self.modal_span_style(COLOR_EMERALD, true),
        )))
        .style(overlay_style);
        frame.render_widget(actions, chunks[4]);
    }

    /// `[G]` Offline Exposure Graph & Choke-Points modal (`ActiveModal::ExposureGraph`).
    fn render_exposure_graph_overlay(&self, frame: &mut Frame, area: Rect) {
        let popup_area = centered_percent_rect(area, 94, 88);
        let (overlay_style, block_style) = self.modal_styles();

        let outer_block = Block::default()
            .title(" EXPOSURE GRAPH & CHOKE POINTS [READ-ONLY | NET TX: 0 B] ")
            .borders(Borders::ALL)
            .border_style(self.style_fg(Color::Cyan))
            .style(block_style);

        frame.render_widget(Clear, popup_area);
        let inner = outer_block.inner(popup_area);
        frame.render_widget(outer_block, popup_area);

        if inner.width < 20 || inner.height < 6 {
            return;
        }

        let Some(ref report) = self.exposure_graph else {
            let empty = Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled(
                    "  0 attack paths detected in current session — run a scan, inspect host/fleet, or [L] Log Forensics first",
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                )),
            ])
            .style(overlay_style)
            .wrap(Wrap { trim: false });
            frame.render_widget(empty, inner);
            return;
        };

        self.render_exposure_graph_report(frame, inner, report, overlay_style);
    }

    fn render_exposure_graph_report(
        &self,
        frame: &mut Frame,
        area: Rect,
        report: &ExposureGraphReport,
        overlay_style: Style,
    ) {
        let summary_height: u16 = if area.width >= 100 { 1 } else { 2 };
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(summary_height),
                Constraint::Length(1),
                Constraint::Min(4),
                Constraint::Length(1),
            ])
            .split(area);

        // 1. Summary bar
        let summary_line = Line::from(vec![
            Span::styled(" Nodes: ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
            Span::styled(
                report.nodes.len().to_string(),
                self.modal_span_style(Color::Cyan, true),
            ),
            Span::styled(" | Edges: ", self.modal_span_style(COLOR_SLATE_MUTED, false)),
            Span::styled(
                report.edges.len().to_string(),
                self.modal_span_style(Color::Cyan, true),
            ),
            Span::styled(
                " | Attack Paths: ",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            ),
            Span::styled(
                report.attack_paths.len().to_string(),
                self.modal_span_style(
                    if report.attack_paths.is_empty() {
                        COLOR_EMERALD
                    } else {
                        Color::Red
                    },
                    true,
                ),
            ),
            Span::styled(
                " | Entrypoints: ",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            ),
            Span::styled(
                report.external_entrypoints.to_string(),
                self.modal_span_style(COLOR_AMBER, true),
            ),
            Span::styled(
                " | Crown Jewels: ",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            ),
            Span::styled(
                report.crown_jewels.to_string(),
                self.modal_span_style(Color::LightRed, true),
            ),
            Span::styled(
                " | Active Attackers: ",
                self.modal_span_style(COLOR_SLATE_MUTED, false),
            ),
            Span::styled(
                report.active_attacker_signals.to_string(),
                self.modal_span_style(
                    if report.active_attacker_signals > 0 {
                        Color::Red
                    } else {
                        COLOR_SLATE_MUTED
                    },
                    true,
                ),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(summary_line)
                .style(overlay_style)
                .wrap(Wrap { trim: false }),
            chunks[0],
        );

        // 2. 3-Tab navigation bar
        let tab_idx = self.exposure_graph_tab % 3;
        let tab_span = |idx: usize, label: String| {
            if tab_idx == idx {
                Span::styled(format!(" {label} "), self.modal_selected_style())
            } else {
                Span::styled(
                    format!(" {label} "),
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                )
            }
        };
        let tab_bar = Line::from(vec![
            Span::styled(" ", overlay_style),
            tab_span(
                0,
                format!("[1] Top Choke Points ({})", report.choke_points.len()),
            ),
            Span::styled(" ", overlay_style),
            tab_span(
                1,
                format!("[2] Attack Paths ({})", report.attack_paths.len()),
            ),
            Span::styled(" ", overlay_style),
            tab_span(
                2,
                format!("[3] Incident Cases ({})", report.incident_cases.len()),
            ),
        ]);
        frame.render_widget(Paragraph::new(tab_bar).style(overlay_style), chunks[1]);

        // 3. Body content
        let mut body_lines: Vec<Line<'static>> = Vec::new();
        if report.attack_paths.is_empty() {
            body_lines.push(Line::from(""));
            body_lines.push(Line::from(Span::styled(
                "  0 attack paths detected in current session — run a scan, inspect host/fleet, or [L] Log Forensics first",
                self.modal_span_style(COLOR_EMERALD, true),
            )));
            if !report.nodes.is_empty() {
                body_lines.push(Line::from(Span::styled(
                    format!(
                        "  Observed {} entity node(s) and {} causal edge(s) in scope '{}', with 0 end-to-end entry->target paths.",
                        report.nodes.len(),
                        report.edges.len(),
                        report.workspace_or_scope
                    ),
                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                )));
            }
        } else {
            match tab_idx {
                0 => {
                    body_lines.push(Line::from(Span::styled(
                        format!(
                            "  {:<4} | {:<28} | {:>12} | {:>10} | {}",
                            "Rank", "Node", "Paths Broken", "Coverage %", "HITL Fix"
                        ),
                        self.modal_span_style(Color::Cyan, true),
                    )));
                    body_lines.push(Line::from(Span::styled(
                        format!(
                            "  {:-<4}-+-{:-<28}-+-{:-<12}-+-{:-<10}-+-{:-<36}",
                            "", "", "", "", ""
                        ),
                        self.modal_span_style(COLOR_BORDER_DIM, false),
                    )));
                    if report.choke_points.is_empty() {
                        body_lines.push(Line::from(Span::styled(
                            "  (no prioritized choke points computed)",
                            self.modal_span_style(COLOR_SLATE_MUTED, false),
                        )));
                    } else {
                        for cp in &report.choke_points {
                            let rank_color = match cp.rank {
                                1 => Color::Red,
                                2 | 3 => COLOR_AMBER,
                                _ => Color::Cyan,
                            };
                            let node_col = truncate_chars(
                                &format!("[{}] {}", cp.kind.display_badge(), cp.label),
                                28,
                            );
                            body_lines.push(Line::from(vec![
                                Span::styled(
                                    format!("  #{:<3} | ", cp.rank),
                                    self.modal_span_style(rank_color, true),
                                ),
                                Span::styled(
                                    format!("{:<28} | ", node_col),
                                    self.modal_span_style(COLOR_HEADER_FG, true),
                                ),
                                Span::styled(
                                    format!("{:>12} | ", cp.paths_broken),
                                    self.modal_span_style(COLOR_AMBER, true),
                                ),
                                Span::styled(
                                    format!("{:>9.1}% | ", cp.coverage_pct),
                                    self.modal_span_style(COLOR_EMERALD, true),
                                ),
                                Span::styled(
                                    cp.recommended_fix.clone(),
                                    self.modal_span_style(COLOR_HEADER_FG, false),
                                ),
                            ]));
                        }
                    }
                }
                1 => {
                    let node_label = |id: &str| -> String {
                        report
                            .nodes
                            .iter()
                            .find(|n| n.id == id)
                            .map(|n| n.label.clone())
                            .unwrap_or_else(|| id.to_string())
                    };
                    for path in &report.attack_paths {
                        let sev_badge = log_severity_badge(path.severity);
                        let sev_color = log_severity_color(path.severity);
                        let chain = path
                            .node_ids
                            .iter()
                            .map(|id| node_label(id))
                            .collect::<Vec<_>>()
                            .join(" -> ");
                        let mitre = if path.mitre_chain.is_empty() {
                            "N/A".to_string()
                        } else {
                            path.mitre_chain.join(" -> ")
                        };
                        body_lines.push(Line::from(vec![
                            Span::styled(
                                format!("  {} ", path.id),
                                self.modal_span_style(Color::Cyan, true),
                            ),
                            Span::styled(
                                format!("[{} {}] ", sev_badge.trim(), path.risk_score),
                                self.modal_span_style(sev_color, true),
                            ),
                            Span::styled(chain, self.modal_span_style(COLOR_HEADER_FG, false)),
                        ]));
                        body_lines.push(Line::from(vec![
                            Span::styled(
                                "    MITRE: ",
                                self.modal_span_style(COLOR_SLATE_MUTED, false),
                            ),
                            Span::styled(mitre, self.modal_span_style(COLOR_AMBER, true)),
                            Span::styled(
                                format!("  |  Rules: {}", path.edge_rules.join(", ")),
                                self.modal_span_style(COLOR_SLATE_MUTED, false),
                            ),
                        ]));
                    }
                }
                _ => {
                    if report.incident_cases.is_empty() {
                        body_lines.push(Line::from(Span::styled(
                            "  (no incident cases grouped for current paths)",
                            self.modal_span_style(COLOR_SLATE_MUTED, false),
                        )));
                    } else {
                        for case in &report.incident_cases {
                            let sev_badge = log_severity_badge(case.severity);
                            let sev_color = log_severity_color(case.severity);
                            let stages = if case.stages_observed.is_empty() {
                                "(none)".to_string()
                            } else {
                                case.stages_observed.join(" -> ")
                            };
                            let choke = case
                                .top_choke_point
                                .as_deref()
                                .unwrap_or("(none)");
                            body_lines.push(Line::from(vec![
                                Span::styled(
                                    format!("  [{}] ", sev_badge.trim()),
                                    self.modal_span_style(sev_color, true),
                                ),
                                Span::styled(
                                    format!("{} — ", case.case_id),
                                    self.modal_span_style(Color::Cyan, true),
                                ),
                                Span::styled(
                                    case.title.clone(),
                                    self.modal_span_style(COLOR_HEADER_FG, true),
                                ),
                            ]));
                            body_lines.push(Line::from(vec![
                                Span::styled(
                                    "    Stages       : ",
                                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                                ),
                                Span::styled(stages, self.modal_span_style(COLOR_AMBER, false)),
                            ]));
                            body_lines.push(Line::from(vec![
                                Span::styled(
                                    "    Attack Paths : ",
                                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                                ),
                                Span::styled(
                                    format!(
                                        "{} ({} affected node(s))",
                                        case.attack_path_ids.join(", "),
                                        case.affected_nodes.len()
                                    ),
                                    self.modal_span_style(COLOR_HEADER_FG, false),
                                ),
                            ]));
                            body_lines.push(Line::from(vec![
                                Span::styled(
                                    "    Top Choke Pt : ",
                                    self.modal_span_style(COLOR_SLATE_MUTED, false),
                                ),
                                Span::styled(
                                    choke.to_string(),
                                    self.modal_span_style(COLOR_EMERALD, true),
                                ),
                            ]));
                            body_lines.push(Line::from(""));
                        }
                    }
                }
            }
        }

        let scroll_y = self.exposure_graph_scroll.min(u16::MAX as usize) as u16;
        let body = Paragraph::new(body_lines)
            .style(overlay_style)
            .scroll((scroll_y, 0))
            .wrap(Wrap { trim: false });
        frame.render_widget(body, chunks[2]);

        // 4. Modal footer controls
        let footer = Paragraph::new(Line::from(Span::styled(
            " [Tab / 1-3] Switch Tab · [↑/↓ / j/k / PgUp/PgDn] Scroll · [G / Esc] Close",
            self.modal_span_style(COLOR_EMERALD, true),
        )))
        .style(overlay_style);
        frame.render_widget(footer, chunks[3]);
    }

    /// `[?]` Complete keybindings overlay (Founder Decision #2 — zero collisions).
    fn render_help_overlay(&self, frame: &mut Frame, area: Rect) {
        let popup_area = centered_rect(area, 82, 29);
        let (overlay_style, block_style) = self.modal_styles();

        let lines = vec![
            Line::from("  1 / 2 / 3       Switch mode: [1:LIVE] | [2:STATIC] | [3:CHAT] Air-Gapped 4B"),
            Line::from("  A               Ask 4B about selected finding (attaches redacted ctx -> 3:CHAT)"),
            Line::from("  L               Log Forensics Workbench (>100GB local/gz/SSH stream, ±25L, 4B)"),
            Line::from("  G               Exposure Graph & Choke-Points (attack paths, HITL fixes, cases)"),
            Line::from("  3:CHAT Ctrl     Ctrl+L Wipe RAM | Ctrl+R RAG | Ctrl+P Redact | Ctrl+G Strict | Ctrl+X Detach"),
            Line::from("  F / I / Enter   Multi-Host Fleet Matrix ([I] import ~/.ssh/config, [Enter] drill)"),
            Line::from("  h               Host / SSH Target & Live Watch control (Local <-> VPS)"),
            Line::from("  v               Cycle LIVE views: Alerts / Fleet / Flows&Telemetry / IPs / Procs"),
            Line::from("  Tab / Shift+Tab Cycle 3-pane focus (Feed -> Reasoning -> Evidence)"),
            Line::from("  j / k / ↑ / ↓   Navigate feed or scroll focused detail / chat transcript"),
            Line::from("  PgUp/PgDn/End   Jump 10 rows/lines or jump to bottom"),
            Line::from("  Space           Freeze / Resume Live Feed (queues events while frozen)"),
            Line::from("  /               Structured filter (sev:crit guard:quarantined src:deps)"),
            Line::from("  f               Open Filter Picker presets modal"),
            Line::from("  g               Quarantine Inspector (score, signals, Alert Preserved)"),
            Line::from("  e               Expand / collapse ±25L redacted file context"),
            Line::from("  r               Redaction Summary (masked secret counts & previews)"),
            Line::from("  R               Background Re-run / Rescan (or probe 4B /health in 3:CHAT)"),
            Line::from("  t               Tool Trace Replay (tool name, args, latency, output)"),
            Line::from("  c               Copy HITL playbook / diff / 4B reply (OSC 52 + clipboard)"),
            Line::from("  m               Mute to Baseline with TTL (7d/30d/90d/Perm + audit)"),
            Line::from("  x               1-Key Export ([1] .md, [2] .sarif.json, [3] .html)"),
            Line::from("  d               Doctor Overlay (VRAM/RAM Fit Pill, Guard, Audit Chain)"),
            Line::from("  s               Settings, Models & Speed Profile (config.toml + Guard)"),
            Line::from("  Esc             Close modal / cancel 4B stream / unfocus chat / clear filter"),
            Line::from("  q / Ctrl+C      Quit VAegis TUI (instant exit, wipes 3:CHAT RAM)"),
        ];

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
}

#[allow(dead_code)]
const _KEEP_BORDER_DIM: Color = COLOR_BORDER_DIM;
