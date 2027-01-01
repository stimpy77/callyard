//! Live operator-gated terminal panel (`callyard watch`) built with Ratatui (`M4-05`).
//!
//! Renders roster state (including per-member DND and urgent ACL badges), live UDS event
//! stream traffic, open Type-2 `owed` requests, recent human alerts, active `brb` countdowns,
//! slow-reader `event_log.seq` gap banners (`Codex #7`), and unmistakable
//! `[GUARDRAILS: RELAXED]` / `[GUARDRAILS: YOLO]` banners (`ADR-0004`).
//!
//! Supports both wide standalone/`tmux` terminals (`>= 72` cols) and narrow `cmux 2` right-Dock
//! layouts (`>= 36` cols).

use std::collections::VecDeque;
use std::io;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Duration;

use callyard_protocol::{
    EventLogEntry, EventStreamPacket, GuardrailMode, WatchSnapshot, sanitize_inline_text,
};
use crossterm::event::{self, Event as KeyEventKind, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

/// Minimum supported column width for the `cmux 2` narrow Dock layout.
pub const MIN_DOCK_COLUMNS: u16 = 36;

/// Width threshold switching from stacked narrow `cmux 2` Dock layout to two-column wide layout.
pub const WIDE_LAYOUT_MIN_COLUMNS: u16 = 72;

/// Maximum buffered live event entries retained in the TUI scrollback ring.
const MAX_BUFFERED_EVENTS: usize = 200;

/// Recorded slow-reader sequence gap (`Codex #7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GapNotice {
    pub dropped_count: usize,
    pub first_missed_seq: i64,
    pub last_missed_seq: i64,
}

/// Live UI state backing `callyard watch`.
#[derive(Debug, Clone)]
pub struct WatchState {
    pub snapshot: WatchSnapshot,
    pub events: VecDeque<EventLogEntry>,
    pub gap_notice: Option<GapNotice>,
    pub total_gaps_dropped: usize,
    pub event_scroll: usize,
    pub stream_disconnected: Option<String>,
    pub needs_snapshot_refresh: bool,
    pub last_deadline_refresh_at: i64,
}

impl WatchState {
    /// Initializes live watch state from an operator-authorized `WatchSnapshot`.
    pub fn from_snapshot(snapshot: WatchSnapshot) -> Self {
        let mut events = VecDeque::with_capacity(MAX_BUFFERED_EVENTS);
        for ev in &snapshot.recent_events {
            if events.len() == MAX_BUFFERED_EVENTS {
                events.pop_front();
            }
            events.push_back(ev.clone());
        }
        Self {
            snapshot,
            events,
            gap_notice: None,
            total_gaps_dropped: 0,
            event_scroll: 0,
            stream_disconnected: None,
            needs_snapshot_refresh: false,
            last_deadline_refresh_at: 0,
        }
    }

    /// Triggers a snapshot refresh when any displayed time-sensitive indicator crosses its
    /// expiration boundary (`alerts_muted_until`, any member's `dnd_until`, active `brb` deadline,
    /// or periodic quiet-hours boundary check, `Add-M4`).
    pub fn check_time_sensitive_deadlines(&mut self, now_secs: i64) {
        if now_secs <= self.last_deadline_refresh_at {
            return;
        }
        let mute_expired = self.snapshot.alerts_muted
            && self
                .snapshot
                .alerts_muted_until
                .is_some_and(|u| u <= now_secs);
        let dnd_expired = self
            .snapshot
            .members
            .iter()
            .any(|m| m.dnd_until.is_some_and(|u| u <= now_secs));
        let brb_expired = self
            .snapshot
            .active_brb
            .as_ref()
            .is_some_and(|b| b.deadline_at <= now_secs);
        let quiet_hours_tick =
            self.snapshot.quiet_hours.is_some() && now_secs - self.last_deadline_refresh_at >= 15;
        if mute_expired || dnd_expired || brb_expired || quiet_hours_tick {
            self.last_deadline_refresh_at = now_secs;
            self.needs_snapshot_refresh = true;
        }
    }

    /// Replaces the backing snapshot after a manual (`r`) or automatic structural refresh while
    /// preserving any live events newer than `snapshot.latest_seq`.
    ///
    /// Automatic refreshes pass `clear_gap = false` so slow-reader `gap_notice` warnings are NEVER
    /// cleared before being rendered (`M4`); explicit operator refreshes (`r`) pass `clear_gap = true`.
    pub fn apply_refreshed_snapshot(&mut self, fresh: WatchSnapshot, clear_gap: bool) {
        let fresh_latest = fresh.latest_seq;
        let newer: Vec<EventLogEntry> = self
            .events
            .iter()
            .filter(|e| e.seq > fresh_latest)
            .cloned()
            .collect();
        self.events.clear();
        for ev in &fresh.recent_events {
            if self.events.len() == MAX_BUFFERED_EVENTS {
                self.events.pop_front();
            }
            self.events.push_back(ev.clone());
        }
        for ev in newer {
            if self.events.len() == MAX_BUFFERED_EVENTS {
                self.events.pop_front();
            }
            self.events.push_back(ev);
        }
        self.snapshot = fresh;
        if clear_gap {
            self.gap_notice = None;
        }
        self.needs_snapshot_refresh = false;
    }

    /// Applies an incoming UDS [`EventStreamPacket`] without blocking broker delivery.
    #[allow(clippy::too_many_lines)]
    pub fn apply_packet(&mut self, packet: EventStreamPacket) {
        match packet {
            EventStreamPacket::Event(ev) => {
                // Discard obsolete events already incorporated into the current snapshot so a
                // delayed stream packet can NEVER overwrite newer refreshed state (`Add-M4`).
                if ev.seq <= self.snapshot.latest_seq {
                    return;
                }
                self.snapshot.latest_seq = ev.seq;
                match ev.event_kind.as_str() {
                    "yard_paused" => {
                        self.snapshot.paused = true;
                        self.snapshot.paused_reason = ev
                            .payload
                            .get("reason")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string);
                    }
                    "yard_resumed" => {
                        self.snapshot.paused = false;
                        self.snapshot.paused_reason = None;
                    }
                    "alerts_mute_changed" => {
                        if let Some(m) =
                            ev.payload.get("muted").and_then(serde_json::Value::as_bool)
                        {
                            self.snapshot.alerts_muted = m;
                        }
                        self.snapshot.alerts_muted_until = ev
                            .payload
                            .get("muted_until")
                            .and_then(serde_json::Value::as_i64);
                    }
                    "quiet_hours_changed" => {
                        self.snapshot.quiet_hours = ev
                            .payload
                            .get("spec")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string);
                        if let Some(a) = ev
                            .payload
                            .get("active_now")
                            .and_then(serde_json::Value::as_bool)
                        {
                            self.snapshot.quiet_hours_active = a;
                        }
                    }
                    "guardrails_changed" => {
                        if let Some(m) = ev.payload.get("mode").and_then(|v| v.as_str()) {
                            match m {
                                "standard" => {
                                    self.snapshot.guardrails_mode = GuardrailMode::Standard;
                                    self.snapshot.persisted_guardrails_mode =
                                        GuardrailMode::Standard;
                                    self.snapshot.process_yolo_override = false;
                                }
                                "relaxed" => {
                                    self.snapshot.guardrails_mode = GuardrailMode::Relaxed;
                                    self.snapshot.persisted_guardrails_mode =
                                        GuardrailMode::Relaxed;
                                    self.snapshot.process_yolo_override = false;
                                }
                                "yolo" => {
                                    self.snapshot.guardrails_mode = GuardrailMode::Yolo;
                                    self.snapshot.persisted_guardrails_mode = GuardrailMode::Yolo;
                                }
                                _ => {}
                            }
                        }
                    }
                    "member_joined"
                    | "member_left"
                    | "member_renamed"
                    | "member_described"
                    | "member_dnd_changed"
                    | "member_dnd_expired"
                    | "member_urgent_acl_changed"
                    | "message_sent"
                    | "message_replied"
                    | "owed_reminder_enqueued"
                    | "owed_nagged"
                    | "owed_dismissed"
                    | "alert_sent"
                    | "alert_queued"
                    | "alert_delivery_completed"
                    | "alert_coalesced"
                    | "alert_suppressed"
                    | "alert_dismissed"
                    | "attachment_state_changed"
                    | "group_changed"
                    | "confirmation_created"
                    | "confirmation_resolved"
                    | "operator_reply_received"
                    | "companion_trust_updated"
                    | "delivery_accepted"
                    | "delivery_unknown"
                    | "obligation_owed"
                    | "brb_started"
                    | "brb_replied"
                    | "brb_cancelled"
                    | "brb_proceeded"
                    | "brb_then_outcome"
                    | "host_quit_detected"
                    | "system_reboot_detected" => {
                        self.needs_snapshot_refresh = true;
                    }
                    _ => {}
                }
                if self.events.len() == MAX_BUFFERED_EVENTS {
                    self.events.pop_front();
                }
                self.events.push_back(ev);
            }
            EventStreamPacket::Gap {
                dropped_count,
                first_missed_seq,
                last_missed_seq,
            } => {
                self.total_gaps_dropped = self.total_gaps_dropped.saturating_add(dropped_count);
                if last_missed_seq > self.snapshot.latest_seq {
                    self.snapshot.latest_seq = last_missed_seq;
                }
                self.gap_notice = Some(GapNotice {
                    dropped_count,
                    first_missed_seq,
                    last_missed_seq,
                });
                self.needs_snapshot_refresh = true;
            }
            EventStreamPacket::Keepalive { latest_seq } => {
                if latest_seq > self.snapshot.latest_seq {
                    self.snapshot.latest_seq = latest_seq;
                }
            }
        }
    }

    pub fn scroll_up(&mut self) {
        let max_scroll = self.events.len().saturating_sub(1);
        self.event_scroll = (self.event_scroll + 1).min(max_scroll);
    }

    pub fn scroll_down(&mut self) {
        self.event_scroll = self.event_scroll.saturating_sub(1);
    }
}

/// Returns the canonical unmistakable guardrail banner label when non-standard mode is active
/// (`ADR-0004`, `M4-05`), or `None` in `standard` mode.
pub fn guardrail_banner_text(
    mode: GuardrailMode,
    process_yolo_override: bool,
    narrow: bool,
) -> Option<String> {
    match mode {
        GuardrailMode::Standard => None,
        GuardrailMode::Relaxed => {
            if narrow {
                Some("[GUARDRAILS: RELAXED]".to_string())
            } else {
                Some("[GUARDRAILS: RELAXED] — operator confirmations reduced".to_string())
            }
        }
        GuardrailMode::Yolo => {
            if narrow {
                Some("[GUARDRAILS: YOLO]".to_string())
            } else if process_yolo_override {
                Some(
                    "[GUARDRAILS: YOLO] — local roots may self-manage (process-only --dangerously-skip-guardrails)"
                        .to_string(),
                )
            } else {
                Some(
                    "[GUARDRAILS: YOLO] — local roots may self-manage; host controls remain operator-only"
                        .to_string(),
                )
            }
        }
    }
}

/// Renders one complete Ratatui frame for `state`, automatically adapting between the narrow
/// `cmux 2` right-Dock layout (`width < 72`) and the wide standalone/`tmux` layout (`width >= 72`).
pub fn render_watch_frame(frame: &mut Frame<'_>, state: &WatchState) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }
    let narrow = area.width < WIDE_LAYOUT_MIN_COLUMNS;
    let has_guardrail_banner = state.snapshot.guardrails_mode != GuardrailMode::Standard;
    let has_gap_banner = state.gap_notice.is_some() || state.stream_disconnected.is_some();

    let mut top_constraints = Vec::new();
    if has_guardrail_banner {
        top_constraints.push(Constraint::Length(1));
    }
    top_constraints.push(Constraint::Length(if narrow { 2 } else { 1 }));
    if has_gap_banner {
        top_constraints.push(Constraint::Length(1));
    }
    top_constraints.push(Constraint::Min(4));
    top_constraints.push(Constraint::Length(1));

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(top_constraints)
        .split(area);

    let mut idx = 0usize;
    if has_guardrail_banner {
        render_guardrail_banner(frame, chunks[idx], state, narrow);
        idx += 1;
    }
    render_status_bar(frame, chunks[idx], state, narrow);
    idx += 1;
    if has_gap_banner {
        render_gap_or_disconnect_banner(frame, chunks[idx], state, narrow);
        idx += 1;
    }

    let body_area = chunks[idx];
    let footer_area = chunks[idx + 1];

    if narrow {
        render_narrow_dock_body(frame, body_area, state);
    } else {
        render_wide_body(frame, body_area, state);
    }

    render_footer(frame, footer_area, narrow);
}

fn render_guardrail_banner(frame: &mut Frame<'_>, area: Rect, state: &WatchState, narrow: bool) {
    let Some(text) = guardrail_banner_text(
        state.snapshot.guardrails_mode,
        state.snapshot.process_yolo_override,
        narrow,
    ) else {
        return;
    };
    let style = match state.snapshot.guardrails_mode {
        GuardrailMode::Yolo => Style::default()
            .fg(Color::White)
            .bg(Color::Red)
            .add_modifier(Modifier::BOLD),
        GuardrailMode::Relaxed => Style::default()
            .fg(Color::Black)
            .bg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        GuardrailMode::Standard => Style::default(),
    };
    frame.render_widget(Paragraph::new(Line::from(Span::styled(text, style))), area);
}

fn render_status_bar(frame: &mut Frame<'_>, area: Rect, state: &WatchState, narrow: bool) {
    let s = &state.snapshot;
    let mut badges: Vec<Span<'_>> = vec![Span::styled(
        if narrow {
            "CALLYARD "
        } else {
            "CALLYARD WATCH "
        },
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )];

    if s.paused {
        badges.push(Span::styled(
            "[PAUSED] ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ));
    }
    if s.alerts_muted {
        badges.push(Span::styled(
            "[MUTED] ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        ));
    }
    if s.quiet_hours_active {
        badges.push(Span::styled(
            "[QUIET] ",
            Style::default()
                .fg(Color::White)
                .bg(Color::Blue)
                .add_modifier(Modifier::BOLD),
        ));
    } else if let Some(ref qh) = s.quiet_hours
        && !narrow
    {
        badges.push(Span::styled(
            format!("qh:{qh} "),
            Style::default().fg(Color::DarkGray),
        ));
    }
    if let Some(ref brb) = s.active_brb {
        badges.push(Span::styled(
            format!("[BRB #{} {}] ", brb.short_id, brb.status.as_str()),
            Style::default()
                .fg(Color::White)
                .bg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
        ));
    }
    badges.push(Span::styled(
        format!(
            "m:{} owed:{} seq:{}",
            s.members.len(),
            s.open_owed.len(),
            s.latest_seq
        ),
        Style::default().fg(Color::Gray),
    ));

    let p = Paragraph::new(Line::from(badges)).wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn render_gap_or_disconnect_banner(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &WatchState,
    narrow: bool,
) {
    let text = if let Some(ref gap) = state.gap_notice {
        if narrow {
            format!(
                "[EVENT GAP: -{} (#{}..{}) r=sync]",
                gap.dropped_count, gap.first_missed_seq, gap.last_missed_seq
            )
        } else {
            format!(
                "[EVENT GAP] slow reader missed {} event(s) (seq {}..={}; total dropped {}) — press r to resync",
                gap.dropped_count,
                gap.first_missed_seq,
                gap.last_missed_seq,
                state.total_gaps_dropped
            )
        }
    } else if let Some(ref err) = state.stream_disconnected {
        let clean = sanitize_inline_text(err);
        format!("[STREAM DISCONNECTED: {clean}]")
    } else {
        return;
    };
    let style = Style::default()
        .fg(Color::Black)
        .bg(Color::LightYellow)
        .add_modifier(Modifier::BOLD);
    frame.render_widget(Paragraph::new(Line::from(Span::styled(text, style))), area);
}

fn render_narrow_dock_body(frame: &mut Frame<'_>, area: Rect, state: &WatchState) {
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(34),
            Constraint::Percentage(30),
            Constraint::Percentage(36),
        ])
        .split(area);

    render_members_panel(frame, sections[0], state, true);
    render_owed_and_alerts_combined(frame, sections[1], state, true);
    render_events_panel(frame, sections[2], state, true);
}

fn render_wide_body(frame: &mut Frame<'_>, area: Rect, state: &WatchState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(area);

    let left = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(cols[0]);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
        .split(cols[1]);

    render_members_panel(frame, left[0], state, false);
    render_owed_panel(frame, left[1], state, false);
    render_alerts_panel(frame, right[0], state, false);
    render_events_panel(frame, right[1], state, false);
}

fn render_members_panel(frame: &mut Frame<'_>, area: Rect, state: &WatchState, narrow: bool) {
    let title = format!("Members ({})", state.snapshot.members.len());
    let items: Vec<ListItem<'_>> = if state.snapshot.members.is_empty() {
        vec![ListItem::new(Span::styled(
            "  (no active members)",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        state
            .snapshot
            .members
            .iter()
            .map(|m| {
                let mut tags = String::new();
                if m.dnd_until.is_some() {
                    tags.push_str(" [DND]");
                }
                if m.urgent_allowed {
                    tags.push_str(" [URG]");
                }
                let st = if m.status == "offline" {
                    "offline"
                } else if m.attachment_state.is_empty() {
                    m.status.as_str()
                } else {
                    m.attachment_state.as_str()
                };
                let line = if narrow {
                    format!("@{} ({st}){tags}", m.name)
                } else {
                    let desc = truncate_chars(&sanitize_inline_text(&m.description), 28);
                    format!("@{} [{}|{st}]{tags} {desc}", m.name, m.harness)
                };
                let style = if m.status == "offline" {
                    Style::default().fg(Color::DarkGray)
                } else if m.dnd_until.is_some() {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default().fg(Color::Green)
                };
                ListItem::new(Span::styled(line, style))
            })
            .collect()
    };

    let list = List::new(items).block(Block::default().title(title).borders(Borders::ALL));
    frame.render_widget(list, area);
}

fn render_owed_panel(frame: &mut Frame<'_>, area: Rect, state: &WatchState, narrow: bool) {
    let title = format!("Owed Requests ({})", state.snapshot.open_owed.len());
    let items: Vec<ListItem<'_>> = if state.snapshot.open_owed.is_empty() {
        vec![ListItem::new(Span::styled(
            "  (no open Type-2 requests)",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        state
            .snapshot
            .open_owed
            .iter()
            .map(|o| {
                let rem = if o.reminder_sent_at.is_some() {
                    " [reminded]"
                } else {
                    ""
                };
                let holds = if o.holds.paused && o.holds.dnd {
                    " [P+DND]"
                } else if o.holds.paused {
                    " [P]"
                } else if o.holds.dnd {
                    " [DND]"
                } else {
                    ""
                };
                let preview = truncate_chars(&sanitize_inline_text(&o.body_preview), 32);
                let text = if narrow {
                    format!(
                        "#{} {}->{} {rem}{holds}",
                        o.short_id, o.sender_name, o.recipient_name
                    )
                } else {
                    format!(
                        "#{} @{}->@{} ({:?}){holds}{rem}: {preview}",
                        o.short_id, o.sender_name, o.recipient_name, o.delivery_status
                    )
                };
                ListItem::new(Span::styled(text, Style::default().fg(Color::LightCyan)))
            })
            .collect()
    };
    let list = List::new(items).block(Block::default().title(title).borders(Borders::ALL));
    frame.render_widget(list, area);
}

fn render_alerts_panel(frame: &mut Frame<'_>, area: Rect, state: &WatchState, narrow: bool) {
    let title = format!("Alerts ({})", state.snapshot.recent_alerts.len());
    let items: Vec<ListItem<'_>> = if state.snapshot.recent_alerts.is_empty() {
        vec![ListItem::new(Span::styled(
            "  (no recent alerts)",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        state
            .snapshot
            .recent_alerts
            .iter()
            .map(|a| {
                let urg = if a.urgency == "urgent" { "URG " } else { "" };
                let coal = if a.coalesced_count > 1 {
                    format!(" (x{})", a.coalesced_count)
                } else {
                    String::new()
                };
                let msg = truncate_chars(
                    &sanitize_inline_text(&a.message),
                    if narrow { 20 } else { 36 },
                );
                let text = format!("{urg}@{}{coal}: {msg}", a.sender_name);
                let style = if a.suppressed_reason.is_some() {
                    Style::default().fg(Color::DarkGray)
                } else if a.urgency == "urgent" {
                    Style::default()
                        .fg(Color::LightRed)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                ListItem::new(Span::styled(text, style))
            })
            .collect()
    };
    let list = List::new(items).block(Block::default().title(title).borders(Borders::ALL));
    frame.render_widget(list, area);
}

fn render_owed_and_alerts_combined(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &WatchState,
    narrow: bool,
) {
    let title = format!(
        "Owed({}) / Alerts({})",
        state.snapshot.open_owed.len(),
        state.snapshot.recent_alerts.len()
    );
    let mut items = Vec::new();
    for o in state.snapshot.open_owed.iter().take(4) {
        let text = format!(
            "OWED #{} {}->{}",
            o.short_id, o.sender_name, o.recipient_name
        );
        items.push(ListItem::new(Span::styled(
            text,
            Style::default().fg(Color::LightCyan),
        )));
    }
    for a in state.snapshot.recent_alerts.iter().take(4) {
        let tag = if a.urgency == "urgent" { "URG" } else { "ALRT" };
        let msg = truncate_chars(
            &sanitize_inline_text(&a.message),
            if narrow { 18 } else { 32 },
        );
        let text = format!("{tag} @{}: {msg}", a.sender_name);
        items.push(ListItem::new(Span::styled(
            text,
            if a.urgency == "urgent" {
                Style::default().fg(Color::LightRed)
            } else {
                Style::default().fg(Color::White)
            },
        )));
    }
    if items.is_empty() {
        items.push(ListItem::new(Span::styled(
            "  (all clear)",
            Style::default().fg(Color::DarkGray),
        )));
    }
    let list = List::new(items).block(Block::default().title(title).borders(Borders::ALL));
    frame.render_widget(list, area);
}

fn render_events_panel(frame: &mut Frame<'_>, area: Rect, state: &WatchState, narrow: bool) {
    let title = format!("Events (#{})", state.snapshot.latest_seq);
    let total = state.events.len();
    let skip_from_end = state.event_scroll.min(total);
    let items: Vec<ListItem<'_>> = if total == 0 {
        vec![ListItem::new(Span::styled(
            "  (waiting for events...)",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        state
            .events
            .iter()
            .rev()
            .skip(skip_from_end)
            .take(area.height.saturating_sub(2).max(1) as usize)
            .map(|ev| {
                let summary = format_event_summary(ev, narrow);
                ListItem::new(Span::raw(summary))
            })
            .collect()
    };
    let list = List::new(items).block(Block::default().title(title).borders(Borders::ALL));
    frame.render_widget(list, area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, narrow: bool) {
    let text = if narrow {
        "q:quit r:sync j/k:scroll"
    } else {
        "q / Esc: quit  |  r: refresh snapshot  |  j/k or Up/Down: scroll events"
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            text,
            Style::default().fg(Color::DarkGray),
        ))),
        area,
    );
}

fn format_event_summary(ev: &EventLogEntry, narrow: bool) -> String {
    let detail = ev
        .payload
        .get("member")
        .or_else(|| ev.payload.get("name"))
        .or_else(|| ev.payload.get("sender"))
        .or_else(|| ev.payload.get("mode"))
        .or_else(|| ev.payload.get("short_id"))
        .and_then(|v| v.as_str())
        .map(sanitize_inline_text)
        .unwrap_or_default();
    let raw = if detail.is_empty() {
        format!("#{} {}", ev.seq, ev.event_kind)
    } else {
        format!("#{} {}: {detail}", ev.seq, ev.event_kind)
    };
    truncate_chars(&raw, if narrow { 34 } else { 76 })
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

/// Renders a single Ratatui frame into plain text at `(width, height)` via [`TestBackend`].
/// Used for `callyard watch --once`, non-TTY snapshot inspection, and deterministic layout tests.
pub fn render_watch_plain(state: &WatchState, width: u16, height: u16) -> String {
    let w = width.max(MIN_DOCK_COLUMNS);
    let h = height.max(12);
    let backend = TestBackend::new(w, h);
    let mut terminal = Terminal::new(backend).expect("infallible TestBackend");
    terminal
        .draw(|f| render_watch_frame(f, state))
        .expect("infallible TestBackend draw");
    let buf = terminal.backend().buffer();
    let mut lines = Vec::with_capacity(usize::from(h));
    for y in 0..h {
        let mut row = String::with_capacity(usize::from(w));
        for x in 0..w {
            row.push_str(buf[(x, y)].symbol());
        }
        lines.push(row.trim_end().to_string());
    }
    lines.join("\n")
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
    }
}

/// Runs the interactive live Ratatui TUI until the operator presses `q`, `Esc`, or `Ctrl-C`.
///
/// Consumes `EventStreamPacket` items from `packet_rx` (fed by a background UDS streaming thread)
/// and calls `refresh_snapshot` whenever the operator presses `r` or a structural event requests
/// a roster/owed/alert refresh.
pub fn run_watch_tui<F>(
    initial: WatchSnapshot,
    packet_rx: &Receiver<Result<EventStreamPacket, String>>,
    mut refresh_snapshot: F,
) -> io::Result<()>
where
    F: FnMut() -> Result<WatchSnapshot, String>,
{
    const MAX_PACKETS_PER_FRAME: usize = 64;
    let _guard = TerminalGuard::enter()?;
    let stdout = io::stdout();
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let mut state = WatchState::from_snapshot(initial);

    loop {
        // Drain a bounded batch of stream packets per frame so event bursts can never starve
        // rendering or keypress handling (`M4`).
        for _ in 0..MAX_PACKETS_PER_FRAME {
            match packet_rx.try_recv() {
                Ok(Ok(pkt)) => state.apply_packet(pkt),
                Ok(Err(err)) => {
                    state.stream_disconnected = Some(err);
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if state.stream_disconnected.is_none() {
                        state.stream_disconnected = Some("event stream closed".to_string());
                    }
                    break;
                }
            }
        }

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
        state.check_time_sensitive_deadlines(now_secs);

        if state.needs_snapshot_refresh {
            if let Ok(fresh) = refresh_snapshot() {
                // Preserve any active `gap_notice` across automatic refresh so at least one
                // rendered frame visibly displays the gap warning until operator acknowledges (`r`) (`M4`)!
                state.apply_refreshed_snapshot(fresh, false);
            } else {
                state.needs_snapshot_refresh = false;
            }
        }

        terminal.draw(|f| render_watch_frame(f, &state))?;

        if event::poll(Duration::from_millis(150))?
            && let KeyEventKind::Key(key) = event::read()?
        {
            match (key.code, key.modifiers) {
                (KeyCode::Char('q') | KeyCode::Esc, _)
                | (KeyCode::Char('c'), KeyModifiers::CONTROL) => break,
                (KeyCode::Char('r'), _) => {
                    if let Ok(fresh) = refresh_snapshot() {
                        state.apply_refreshed_snapshot(fresh, true);
                    }
                }
                (KeyCode::Up | KeyCode::Char('k'), _) => state.scroll_up(),
                (KeyCode::Down | KeyCode::Char('j'), _) => state.scroll_down(),
                _ => {}
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use callyard_protocol::{
        AlertRecordView, DeliveryStatus, HoldFlags, IsolationBoundary, MemberSummary,
        OwedObligationState, OwedObligationView,
    };

    #[allow(clippy::too_many_lines)]
    fn sample_snapshot(mode: GuardrailMode, process_yolo: bool) -> WatchSnapshot {
        WatchSnapshot {
            machine_id: "tardis-test".to_string(),
            daemon_gen: 7,
            guardrails_mode: mode,
            persisted_guardrails_mode: mode,
            process_yolo_override: process_yolo,
            paused: true,
            paused_reason: Some("investigating".to_string()),
            alerts_muted: true,
            alerts_muted_until: None,
            quiet_hours: Some("22:00-07:00".to_string()),
            quiet_hours_active: true,
            urgent_sound: "Glass.aiff".to_string(),
            members: vec![
                MemberSummary {
                    name: "backend".to_string(),
                    description: "API refactor".to_string(),
                    status: "active".to_string(),
                    harness: "claude".to_string(),
                    harness_version: "2.1.352".to_string(),
                    sandbox_mode: "sandboxed".to_string(),
                    permission_mode: "default".to_string(),
                    isolation: IsolationBoundary::OsIsolatedWriteConfined,
                    conversation_id: "conv-1".to_string(),
                    native_session_id: "sess-1".to_string(),
                    membership_epoch: 1,
                    attachment_gen: 1,
                    cwd: "/tmp/work".to_string(),
                    machine_id: "tardis-test".to_string(),
                    model: None,
                    git_branch: None,
                    attachment_state: "idle".to_string(),
                    joined_at: 1000,
                    last_seen_at: 1050,
                    dnd_until: Some(2000),
                    urgent_allowed: true,
                    display_order: 0,
                    group_id: None,
                    host_window_hint: None,
                },
                MemberSummary {
                    name: "frontend".to_string(),
                    description: "UI".to_string(),
                    status: "offline".to_string(),
                    harness: "codex".to_string(),
                    harness_version: "0.179.0".to_string(),
                    sandbox_mode: "sandboxed".to_string(),
                    permission_mode: "default".to_string(),
                    isolation: IsolationBoundary::OsIsolatedWriteConfined,
                    conversation_id: "conv-2".to_string(),
                    native_session_id: "sess-2".to_string(),
                    membership_epoch: 1,
                    attachment_gen: 1,
                    cwd: "/tmp/work".to_string(),
                    machine_id: "tardis-test".to_string(),
                    model: None,
                    git_branch: None,
                    attachment_state: "offline".to_string(),
                    joined_at: 1000,
                    last_seen_at: 1020,
                    dnd_until: None,
                    urgent_allowed: false,
                    display_order: 1,
                    group_id: None,
                    host_window_hint: None,
                },
            ],
            total_members: 2,
            members_truncated: false,
            open_owed: vec![OwedObligationView {
                msg_id: "msg-1".to_string(),
                short_id: "k7q".to_string(),
                sender_name: "backend".to_string(),
                sender_conv_id: Some("conv-1".to_string()),
                recipient_name: "frontend".to_string(),
                recipient_conv_id: "conv-2".to_string(),
                recipient_epoch: 1,
                state: OwedObligationState::Open,
                closed_reason: None,
                reply_short_id: None,
                body_preview: "confirm API schema".to_string(),
                delivery_status: DeliveryStatus::Accepted,
                holds: HoldFlags {
                    paused: false,
                    dnd: true,
                },
                delivered_at: Some(1010),
                reminder_due_at: Some(2810),
                reminder_sent_at: None,
                created_at: 1005,
            }],
            total_open_owed: 1,
            open_owed_truncated: false,
            active_brb: None,
            recent_alerts: vec![AlertRecordView {
                alert_id: "alrt-1".to_string(),
                sender_name: "backend".to_string(),
                urgency: "urgent".to_string(),
                message: "prod migration blocked".to_string(),
                route_taken: "swift_notifier:urgent".to_string(),
                suppressed_reason: None,
                coalesced_count: 1,
                target_host_kind: Some("cmux2".to_string()),
                target_resume_cmd: Some("claude --resume sess-1".to_string()),
                dismissed_at: None,
                created_at: 1040,
            }],
            alerts_truncated: false,
            recent_events: vec![EventLogEntry {
                seq: 42,
                event_kind: "member_joined".to_string(),
                payload: serde_json::json!({ "name": "backend" }),
                created_at: 1000,
            }],
            latest_seq: 42,
            groups: Vec::new(),
            total_groups: 0,
            groups_truncated: false,
            pending_confirmations: Vec::new(),
            total_pending_confirmations: 0,
            pending_confirmations_truncated: false,
            operator_mailbox: Vec::new(),
            operator_mailbox_truncated: false,
            unread_operator_replies: 0,
            attention_total_count: 1,
            companion_trusted: false,
        }
    }

    #[test]
    fn renders_narrow_cmux2_dock_layout_with_yolo_and_gap_banners() {
        let mut st = WatchState::from_snapshot(sample_snapshot(GuardrailMode::Yolo, true));
        st.apply_packet(EventStreamPacket::Gap {
            dropped_count: 17,
            first_missed_seq: 43,
            last_missed_seq: 59,
        });
        st.apply_packet(EventStreamPacket::Event(EventLogEntry {
            seq: 60,
            event_kind: "alert_sent".to_string(),
            payload: serde_json::json!({ "sender": "backend" }),
            created_at: 1060,
        }));

        let rendered = render_watch_plain(&st, MIN_DOCK_COLUMNS, 24);
        assert!(
            rendered.contains("[GUARDRAILS: YOLO]"),
            "missing YOLO banner:\n{rendered}"
        );
        assert!(
            rendered.contains("[EVENT GAP:"),
            "missing slow-reader gap banner:\n{rendered}"
        );
        assert!(rendered.contains("[PAUSED]"), "missing PAUSED badge");
        assert!(rendered.contains("[MUTED]"), "missing MUTED badge");
        assert!(rendered.contains("[QUIET]"), "missing QUIET badge");
        assert!(rendered.contains("@backend"), "missing member");
        assert!(rendered.contains("[DND]"), "missing DND badge");
        assert!(rendered.contains("#k7q"), "missing owed request");
        assert!(rendered.contains("#60"), "missing live event seq");
    }

    #[test]
    fn renders_wide_layout_with_relaxed_banner_and_standard_without_warning_banner() {
        let relaxed = WatchState::from_snapshot(sample_snapshot(GuardrailMode::Relaxed, false));
        let wide_relaxed = render_watch_plain(&relaxed, 100, 28);
        assert!(
            wide_relaxed.contains("[GUARDRAILS: RELAXED]"),
            "missing RELAXED banner:\n{wide_relaxed}"
        );
        assert!(wide_relaxed.contains("Owed Requests (1)"));
        assert!(wide_relaxed.contains("Alerts (1)"));
        assert!(wide_relaxed.contains("prod migration blocked"));

        let standard = WatchState::from_snapshot(sample_snapshot(GuardrailMode::Standard, false));
        let wide_std = render_watch_plain(&standard, 100, 28);
        assert!(!wide_std.contains("[GUARDRAILS:"));
        assert!(wide_std.contains("CALLYARD WATCH"));
    }

    #[test]
    fn stream_reducer_updates_flags_and_clears_gap_on_refresh() {
        let mut st = WatchState::from_snapshot(sample_snapshot(GuardrailMode::Standard, false));
        st.apply_packet(EventStreamPacket::Event(EventLogEntry {
            seq: 43,
            event_kind: "yard_resumed".to_string(),
            payload: serde_json::json!({}),
            created_at: 1070,
        }));
        assert!(!st.snapshot.paused);

        st.apply_packet(EventStreamPacket::Event(EventLogEntry {
            seq: 44,
            event_kind: "guardrails_changed".to_string(),
            payload: serde_json::json!({ "mode": "yolo" }),
            created_at: 1071,
        }));
        assert_eq!(st.snapshot.guardrails_mode, GuardrailMode::Yolo);

        st.apply_packet(EventStreamPacket::Gap {
            dropped_count: 5,
            first_missed_seq: 45,
            last_missed_seq: 49,
        });
        assert_eq!(st.total_gaps_dropped, 5);
        assert!(st.gap_notice.is_some());
        assert!(st.needs_snapshot_refresh);

        // Automatic refresh-then-draw MUST preserve the gap banner visibly (`M4`)!
        st.apply_refreshed_snapshot(sample_snapshot(GuardrailMode::Yolo, false), false);
        assert!(
            st.gap_notice.is_some(),
            "auto-refresh must keep gap_notice visible until operator acknowledges (`M4`)"
        );
        assert!(!st.needs_snapshot_refresh);
        let rendered_after_auto = render_watch_plain(&st, MIN_DOCK_COLUMNS, 24);
        assert!(
            rendered_after_auto.contains("[EVENT GAP:"),
            "gap warning must render after automatic snapshot refresh:\n{rendered_after_auto}"
        );

        // Explicit manual operator refresh (`r`) clears the acknowledged gap banner!
        st.apply_refreshed_snapshot(sample_snapshot(GuardrailMode::Yolo, false), true);
        assert!(st.gap_notice.is_none());
        assert!(!st.needs_snapshot_refresh);
    }

    #[test]
    fn discards_obsolete_events_and_refreshes_expired_time_sensitive_deadlines() {
        let mut snap = sample_snapshot(GuardrailMode::Standard, false);
        snap.latest_seq = 50;
        snap.paused = false;
        snap.alerts_muted = true;
        snap.alerts_muted_until = Some(1500);
        let mut st = WatchState::from_snapshot(snap);

        // Obsolete event (`seq <= snapshot.latest_seq`) MUST be discarded without overwriting state (`Add-M4`)!
        st.apply_packet(EventStreamPacket::Event(EventLogEntry {
            seq: 49,
            event_kind: "yard_paused".to_string(),
            payload: serde_json::json!({ "reason": "stale" }),
            created_at: 1000,
        }));
        assert!(
            !st.snapshot.paused,
            "obsolete event seq <= latest_seq must not overwrite fresher snapshot"
        );
        assert_eq!(st.snapshot.latest_seq, 50);

        // Before deadline (`1499`), `check_time_sensitive_deadlines` does not trigger refresh for mute/DND
        // (note: `quiet_hours` is Some so set it None to isolate mute/DND boundary check).
        st.snapshot.quiet_hours = None;
        st.check_time_sensitive_deadlines(1499);
        assert!(!st.needs_snapshot_refresh);

        // At deadline (`1500`), mute expiration triggers snapshot refresh (`Add-M4`).
        st.check_time_sensitive_deadlines(1500);
        assert!(st.needs_snapshot_refresh);
    }
}
