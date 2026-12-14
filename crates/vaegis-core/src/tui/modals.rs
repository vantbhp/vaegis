//! Modal popup overlays for the VAegis 3-Pane Combat Workbench TUI.
//!
//! All overlays render over `Clear`, respect `NO_COLOR`, and never execute commands or modify code.

use crate::baseline::canonical_rule_id;
use crate::guard_onnx::GuardEngineMode;
use crate::hw_probe::FitPill;
use crate::models::QuarantineDetail;
use crate::runtime::InferencePerfProfile;
use crate::tui::render::{
    COLOR_AMBER, COLOR_BORDER_DIM, COLOR_EMERALD, COLOR_HEADER_BG, COLOR_HEADER_FG,
    COLOR_SLATE_MUTED,
};
use crate::tui::state::{
    ActiveModal, ExportFormat, TuiApp, BASELINE_TTL_PRESETS, FILTER_PRESETS,
    LIVE_WATCH_INTERVAL_PRESETS, SETTINGS_ROW_COUNT,
};
use ratatui::layout::Rect;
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

impl TuiApp {
    pub(crate) fn render_active_modal(&self, frame: &mut Frame, area: Rect) {
        match &self.active_modal {
            ActiveModal::None => {}
            ActiveModal::Help => self.render_help_overlay(frame, area),
            ActiveModal::Settings => self.render_settings_overlay(frame, area),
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

    /// `[?]` Complete keybindings overlay (Founder Decision #2 — zero collisions).
    fn render_help_overlay(&self, frame: &mut Frame, area: Rect) {
        let popup_area = centered_rect(area, 82, 27);
        let (overlay_style, block_style) = self.modal_styles();

        let lines = vec![
            Line::from("  1 / 2 / 3       Switch mode: [1:LIVE] | [2:STATIC] | [3:CHAT] Air-Gapped 4B"),
            Line::from("  A               Ask 4B about selected finding (attaches redacted ctx -> 3:CHAT)"),
            Line::from("  3:CHAT Ctrl     Ctrl+L Wipe RAM | Ctrl+R RAG | Ctrl+P Redact | Ctrl+G Strict | Ctrl+X Detach"),
            Line::from("  F / I / Enter   Multi-Host Fleet Matrix ([I] import ~/.ssh/config, [Enter] drill)"),
            Line::from("  h               Host / SSH Target & Live Watch control (Local <-> VPS)"),
            Line::from("  v               Cycle LIVE views: Alerts / Fleet / Flows&Telemetry / IPs / Procs"),
            Line::from("  Tab / Shift+Tab Cycle 3-pane focus (Feed -> Reasoning -> Evidence)"),
            Line::from("  j / k / ↑ / ↓   Navigate feed or scroll focused detail / chat transcript"),
            Line::from("  PgUp/PgDn/End   Jump 10 rows/lines or jump to bottom (G)"),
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
