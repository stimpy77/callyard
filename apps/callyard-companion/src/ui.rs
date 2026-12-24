//! Complete Phase A Companion Sidebar & Switchboard UI (`M4.5a-04`..`05`, `SIDEBAR_DESIGN_SPEC.md`).
//!
//! Supports all four responsive width tiers (`300–319px` compact narrow, `320–440px` docked rail,
//! `441–679px` medium single-column, `>= 680px` wide two-column split), all four WCAG-verified
//! themes, anti-misclick `Attention` hover/focus freeze & 400ms disarm, full untruncated
//! confirmation review modal, hierarchical Groups & Roster tree, two-mode Operator Mail Composer,
//! filtered Stream & Inspector Drawer, `⌘K` Command Palette, and live 2D Metal Switchboard Canvas.

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use callyard_protocol::{
    ConfirmationDecisionKind, ErrorCode, GuardrailMode, MemberSummary, MessageType, RpcResult,
    sanitize_inline_text,
};
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::label::Label;
use gpui_kit::component::{Disableable, Sizable};
use gpui_kit::prelude::*;
use gpui_kit::{
    App, Context, Entity, FocusHandle, Focusable, KeyBinding, SharedString, Window, actions, div,
    px, rgb,
};
use uuid::Uuid;

use crate::canvas::render_switchboard_canvas;
use crate::client::{ClientError, CompanionClient, StreamHandle, now_ms};
use crate::config::CompanionConfig;
use crate::state::{
    ActionNotice, ActiveTab, AttentionKind, CompanionState, ComposerMode, ConnectionState,
    GroupDialogMode, InspectedDetail, LoadedMessageDetail, NoticeLevel, RosterTreeNode,
    StreamFilter,
};
use crate::theme::{ThemeId, ThemePalette};

actions!(
    companion_ui,
    [
        TabRoster,
        TabStream,
        TabGraph,
        TogglePalette,
        FocusComposer,
        SubmitComposer,
        DismissOverlay,
        ReorderMemberUp,
        ReorderMemberDown,
    ]
);

/// Registers Companion in-app keyboard shortcuts (`SIDEBAR_DESIGN_SPEC.md` §6).
pub fn register_keybindings(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("cmd-1", TabRoster, None),
        KeyBinding::new("cmd-2", TabStream, None),
        KeyBinding::new("cmd-3", TabGraph, None),
        KeyBinding::new("cmd-k", TogglePalette, None),
        KeyBinding::new("cmd-l", FocusComposer, None),
        KeyBinding::new("cmd-enter", SubmitComposer, None),
        KeyBinding::new("cmd-up", ReorderMemberUp, None),
        KeyBinding::new("cmd-down", ReorderMemberDown, None),
        KeyBinding::new("escape", DismissOverlay, None),
    ]);
}

/// Copies plain text to the macOS pasteboard strictly via `execve` `/usr/bin/pbcopy` (zero shell).
pub fn copy_to_clipboard(text: &str) {
    if let Ok(mut child) = Command::new("/usr/bin/pbcopy")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
        let _ = child.wait();
    }
}

fn wall_epoch_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(0)
}

/// Returns `true` for Unicode bidi overrides, isolates, invisible/zero-width formatters,
/// fillers, variation selectors, interlinear annotations, tag characters, or non-ASCII line
/// separators that could visually reorder or conceal approval payload text (`M2`, `R2-Low8`, `R3-Low8`).
const fn is_bidi_or_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{0085}'
            | '\u{00AD}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E01EF}'
    )
}

/// Formats untrusted text for human inspection while visibly escaping control, bidi, and
/// zero-width format characters (`B4`, `M2`).
pub(crate) fn escape_visible_controls(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\n' => out.push('\n'),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() || is_bidi_or_invisible_format(c) => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{{{:04X}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

/// Responsive layout tier computed strictly from live window width (`SIDEBAR_DESIGN_SPEC.md` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WidthTier {
    /// `300–319px`: ultra-compact single column; canvas moves into `Graph` tab; badges overflow.
    CompactNarrow,
    /// `320–440px`: primary docked rail; pinned Attention + inline canvas + `Roster | Stream` tabs.
    DockedRail,
    /// `441–679px`: medium single column with roomier canvas and uncollapsed metadata.
    MediumSingle,
    /// `>= 680px`: two-column workspace (left rail + right live canvas & stream/inspector).
    WideSplit,
}

impl WidthTier {
    pub fn from_width(w: f32) -> Self {
        if w < 320.0 {
            Self::CompactNarrow
        } else if w <= 440.0 {
            Self::DockedRail
        } else if w < 680.0 {
            Self::MediumSingle
        } else {
            Self::WideSplit
        }
    }
}

/// Callback pushing live Companion state snapshots back to the app-owned OS menu bar tray.
pub type TraySyncCallback = Arc<dyn Fn(&CompanionState, &mut App) + Send + Sync>;

/// Interactive GPUI root view for Callyard Companion Phase A.
pub struct CompanionView {
    pub state: CompanionState,
    pub client: CompanionClient,
    pub stream_handle: Option<Arc<StreamHandle>>,
    pub focus_handle: FocusHandle,
    pub attention_focus_handle: FocusHandle,
    pub composer_input: Entity<InputState>,
    pub search_input: Entity<InputState>,
    pub group_name_input: Entity<InputState>,
    pub on_tray_sync: Option<TraySyncCallback>,
}

impl Focusable for CompanionView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl CompanionView {
    pub fn new(
        state: CompanionState,
        client: CompanionClient,
        stream_handle: Option<Arc<StreamHandle>>,
        on_tray_sync: Option<TraySyncCallback>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        state.theme.apply_gpui_theme(cx);
        let composer_input = cx
            .new(|cx| InputState::new(window, cx).placeholder("Write Operator Mail… (⌘⏎ to send)"));
        let search_input = cx.new(|cx| InputState::new(window, cx).placeholder("Filter stream…"));
        let group_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Group name (e.g. backend)"));

        // Seed inputs from restored CompanionState BEFORE subscribing so reopening the sidebar
        // never shows an empty box over a preserved `draft_text` or `stream_search` (`H7`).
        if !state.draft_text.is_empty() {
            let draft_seed = state.draft_text.clone();
            composer_input.update(cx, |inp, cx| inp.set_value(&draft_seed, window, cx));
        }
        if !state.stream_search.is_empty() {
            let search_seed = state.stream_search.clone();
            search_input.update(cx, |inp, cx| inp.set_value(&search_seed, window, cx));
        }

        cx.subscribe(&composer_input, |this, entity, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                let next_val = entity.read(cx).value().to_string();
                if next_val != this.state.draft_text {
                    this.state.draft_text = next_val;
                    this.state.pending_send_op_id = None;
                    this.state.composer_error = None;
                    cx.notify();
                }
            }
        })
        .detach();

        cx.subscribe(&search_input, |this, entity, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) {
                this.state.stream_search = entity.read(cx).value().to_string();
                cx.notify();
            }
        })
        .detach();

        // Freeze Attention ordering while keyboard focus is inside the Attention strip (`M1`).
        let attention_focus_handle = cx.focus_handle();
        cx.on_focus_in(&attention_focus_handle, window, |this, _, cx| {
            this.state.set_attention_focused(true, now_ms());
            cx.notify();
        })
        .detach();
        cx.on_focus_out(&attention_focus_handle, window, |this, _, _, cx| {
            this.state.set_attention_focused(false, now_ms());
            cx.notify();
        })
        .detach();

        // Active-burst animation ticker: only repaints while live Switchboard Canvas pulses or
        // 400ms confirmation disarm windows (strip or open modal) are active (plus one final
        // transition frame when disarm lifts!).
        cx.spawn(async move |weak, cx| {
            let mut prev_had_disarmed = false;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(33))
                    .await;
                let ok = weak.update(cx, |this, cx| {
                    let now = now_ms();
                    let had_pulses = !this.state.traffic_pulses.is_empty();
                    let has_disarmed = this.state.attention_rows.iter().any(|r| r.is_disarmed(now))
                        || this.state.is_modal_disarmed(now);
                    let disarm_just_lifted = prev_had_disarmed && !has_disarmed;
                    prev_had_disarmed = has_disarmed;
                    this.state.prune_expired_pulses(now);
                    if had_pulses || has_disarmed || disarm_just_lifted {
                        cx.notify();
                    }
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();

        Self {
            state,
            client,
            stream_handle,
            focus_handle: cx.focus_handle(),
            attention_focus_handle,
            composer_input,
            search_input,
            group_name_input,
            on_tray_sync,
        }
    }

    pub fn sync_tray(&self, cx: &mut Context<Self>) {
        if let Some(ref cb) = self.on_tray_sync {
            let cb_c = Arc::clone(cb);
            cb_c(&self.state, cx);
        }
    }

    pub fn set_theme(&mut self, theme: ThemeId, cx: &mut Context<Self>) {
        self.state.theme = theme;
        theme.apply_gpui_theme(cx);
        let mut cfg = CompanionConfig::load();
        cfg.theme = theme;
        let _ = cfg.save();
        self.sync_tray(cx);
        cx.notify();
    }

    pub fn cycle_theme(&mut self, cx: &mut Context<Self>) {
        let next = match self.state.theme {
            ThemeId::SwitchboardObsidian => ThemeId::DraftingVellum,
            ThemeId::DraftingVellum => ThemeId::AmberConstellation,
            ThemeId::AmberConstellation => ThemeId::DaylightTelemetry,
            ThemeId::DaylightTelemetry => ThemeId::SwitchboardObsidian,
        };
        self.set_theme(next, cx);
    }

    pub fn request_resync(&self) {
        if let Some(ref h) = self.stream_handle {
            h.request_resync();
        }
    }

    pub fn request_reconnect(&self) {
        if let Some(ref h) = self.stream_handle {
            h.request_reconnect();
        }
    }

    /// Refreshes authoritative `PreviewRecipients` asynchronously from the daemon (`I6`/`I7`/`L8`).
    pub fn refresh_recipient_preview(&mut self, cx: &mut Context<Self>) {
        let targets = self.state.target_tokens.clone();
        self.state.pending_send_op_id = None;
        if targets.is_empty() {
            self.state.recipient_preview = None;
            self.state.preview_failed = false;
            cx.notify();
            return;
        }
        self.state.preview_failed = false;
        let expected_targets = targets.clone();
        let client = self.client.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.preview_recipients(targets) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                if this.state.target_tokens != expected_targets {
                    return;
                }
                match res {
                    Ok(preview) => {
                        this.state.recipient_preview = Some(preview);
                        this.state.preview_failed = false;
                        this.state.composer_error = None;
                    }
                    Err(err) => {
                        this.state.recipient_preview = None;
                        this.state.preview_failed = true;
                        this.state.composer_error = Some(err.display_message());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Submits Operator Mail (New Message via `SendValidated` or Reply via `Reply`) with strict
    /// draft preservation and same-`op_id` idempotent retries after uncertain timeouts (`I7`, `M4`).
    #[allow(clippy::too_many_lines)]
    pub fn submit_composer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.state.can_submit_composer() {
            return;
        }
        let draft = self.state.draft_text.trim().to_string();
        if draft.is_empty() {
            return;
        }
        let op_id = self
            .state
            .pending_send_op_id
            .clone()
            .unwrap_or_else(|| format!("cmp-{}", Uuid::now_v7().simple()));
        self.state.pending_send_op_id = Some(op_id.clone());
        self.state.pending_send_draft = Some(draft.clone());
        self.state.composer_sending = true;
        self.state.composer_error = None;
        self.state.preview_stale_notice = None;
        cx.notify();

        let client = self.client.clone();
        let mode = self.state.composer_mode.clone();
        let targets = self.state.target_tokens.clone();
        let expected_digest = self
            .state
            .recipient_preview
            .as_ref()
            .map(|p| p.recipient_digest.clone());
        let stream_h = self.stream_handle.clone();
        let composer_input = self.composer_input.clone();

        cx.spawn_in(window, async move |weak, cx| {
            let send_res = cx
                .background_executor()
                .spawn({
                    let client = client.clone();
                    let targets = targets.clone();
                    let op_id = op_id.clone();
                    async move {
                        match mode {
                            ComposerMode::NewMessage { msg_type } => client.send_validated(
                                op_id,
                                msg_type,
                                targets,
                                draft,
                                expected_digest,
                            ),
                            ComposerMode::ReplyTo { short_id, .. } => {
                                client.reply(op_id, short_id, draft)
                            }
                        }
                    }
                })
                .await;

            match send_res {
                Ok(RpcResult::MessageSent {
                    short_id,
                    recipients,
                    ..
                }) => {
                    let _ = weak.update_in(cx, |this, window, cx| {
                        this.state.composer_sending = false;
                        this.state.pending_send_op_id = None;
                        this.state.uncertain_op_id = None;
                        this.state.draft_text.clear();
                        composer_input.update(cx, |inp, cx| inp.set_value("", window, cx));
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: format!(
                                "Sent #{short_id} to {}",
                                recipients
                                    .iter()
                                    .map(|r| format!("@{r}"))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ),
                            copyable_cmd: Some(CompanionState::copyable_show_command(&short_id)),
                        });
                        if let Some(ref h) = stream_h {
                            h.request_resync();
                        }
                        cx.notify();
                    });
                }
                Ok(RpcResult::Replied {
                    short_id,
                    reply_to_short_id,
                    ..
                }) => {
                    let _ = weak.update_in(cx, |this, window, cx| {
                        this.state.composer_sending = false;
                        this.state.pending_send_op_id = None;
                        this.state.uncertain_op_id = None;
                        this.state.draft_text.clear();
                        this.state.composer_mode = ComposerMode::default();
                        composer_input.update(cx, |inp, cx| inp.set_value("", window, cx));
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: format!("Replied #{short_id} to #{reply_to_short_id}"),
                            copyable_cmd: Some(CompanionState::copyable_show_command(&short_id)),
                        });
                        if let Some(ref h) = stream_h {
                            h.request_resync();
                        }
                        cx.notify();
                    });
                }
                Ok(_) => {
                    let _ = weak.update(cx, |this, cx| {
                        this.state.composer_sending = false;
                        this.state.pending_send_op_id = None;
                        cx.notify();
                    });
                }
                Err(ClientError::Rpc(ref rpc_err))
                    if rpc_err
                        .message
                        .contains("recipient set changed since preview") =>
                {
                    // Refresh preview automatically while preserving the user's draft verbatim!
                    let refreshed = cx
                        .background_executor()
                        .spawn(async move { client.preview_recipients(targets).ok() })
                        .await;
                    let _ = weak.update(cx, |this, cx| {
                        this.state.pending_send_op_id = None;
                        this.state.preview_failed = refreshed.is_none();
                        this.state
                            .mark_preview_changed_and_preserve_draft(refreshed);
                        cx.notify();
                    });
                }
                Err(ClientError::TimeoutOrUncertain { op_id: oid, reason }) => {
                    let _ = weak.update(cx, |this, cx| {
                        this.state.mark_send_uncertain(oid.unwrap_or(op_id), reason);
                        cx.notify();
                    });
                }
                Err(err) => {
                    let _ = weak.update(cx, |this, cx| {
                        this.state.composer_sending = false;
                        this.state.pending_send_op_id = None;
                        this.state.composer_error = Some(err.display_message());
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    /// Checks the durable outcome of an uncertain `op_id` via `OpLookup` without double-sending (`M4`).
    pub fn check_uncertain_op(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(op_id) = self.state.uncertain_op_id.clone() else {
            return;
        };
        let lookup_op_id = op_id.clone();
        let client = self.client.clone();
        let composer_input = self.composer_input.clone();
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.op_lookup(lookup_op_id) })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                match res {
                    Ok(RpcResult::OpResult { found: true, .. }) => {
                        this.state.uncertain_op_id = None;
                        this.state.pending_send_op_id = None;
                        let sent_draft = this.state.pending_send_draft.take();
                        this.state.composer_error = None;
                        // Only clear `draft_text` if the operator hasn't typed a new draft since (`R3-Low4`)!
                        let unchanged = sent_draft
                            .as_deref()
                            .is_none_or(|s| this.state.draft_text.trim() == s.trim());
                        if unchanged {
                            this.state.draft_text.clear();
                            composer_input.update(cx, |inp, cx| inp.set_value("", window, cx));
                        }
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: if unchanged {
                                "Confirmed: prior send succeeded in broker.".to_string()
                            } else {
                                "Confirmed: prior send succeeded in broker (your newly edited draft was preserved).".to_string()
                            },
                            copyable_cmd: None,
                        });
                    }
                    Ok(RpcResult::OpResult { found: false, .. }) => {
                        this.state.uncertain_op_id = None;
                        // Retain `pending_send_op_id` so retrying reuses the exact same idempotent
                        // `op_id` in case the prior in-flight send commits late (`M4`)!
                        this.state.pending_send_op_id = Some(op_id);
                        this.state.composer_error = Some(
                            "No committed record yet; draft preserved — retrying will reuse the same idempotent op_id."
                                .to_string(),
                        );
                    }
                    Ok(_) => {}
                    Err(err) => {
                        this.state.composer_error = Some(err.display_message());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Opens the full untruncated `GetConfirmationDetail` review modal (`ADR-0012` §5, `B4`, `M1`).
    pub fn open_confirmation_detail(&mut self, confirmation_id: String, cx: &mut Context<Self>) {
        let client = self.client.clone();
        self.state.confirmation_detail_error = None;
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.get_confirmation_detail(confirmation_id) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(detail) => {
                        this.state.active_confirmation_detail = Some(detail);
                        this.state.modal_opened_at_ms = now_ms();
                        this.state.modal_obsolete = false;
                        this.state.confirmation_detail_error = None;
                    }
                    Err(err) => {
                        let msg = err.display_message();
                        this.state.confirmation_detail_error = Some(msg.clone());
                        // Also surface via top-level banner if modal isn't open (`R2-Low3`).
                        if this.state.active_confirmation_detail.is_none() {
                            this.state.notice = Some(ActionNotice {
                                level: NoticeLevel::Error,
                                message: format!("Could not load confirmation detail: {msg}"),
                                copyable_cmd: None,
                            });
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn submit_confirmation_decision(
        &mut self,
        confirmation_id: String,
        binding_sha256: String,
        decision: ConfirmationDecisionKind,
        cx: &mut Context<Self>,
    ) {
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    client.confirm_decision(confirmation_id, binding_sha256, decision)
                })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(RpcResult::ConfirmationDecided {
                        confirmation_id: cid,
                        status,
                        ..
                    }) => {
                        if let Some(ref mut d) = this.state.active_confirmation_detail
                            && d.confirmation_id == cid
                        {
                            d.status.clone_from(&status);
                        }
                        if status == "denied" {
                            this.state.active_confirmation_detail = None;
                        }
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: if status == "confirmed" {
                                format!(
                                    "Approved {cid} — waiting for initiator (you can still Revoke until consumed)."
                                )
                            } else {
                                format!("Confirmation {cid}: {status}")
                            },
                            copyable_cmd: None,
                        });
                        if let Some(ref h) = stream_h {
                            h.request_resync();
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        let msg = err.display_message();
                        this.state.confirmation_detail_error = Some(msg.clone());
                        // Also surface via top-level banner if modal isn't open (`R2-Low3`).
                        if this.state.active_confirmation_detail.is_none() {
                            this.state.notice = Some(ActionNotice {
                                level: NoticeLevel::Error,
                                message: format!("Could not load confirmation detail: {msg}"),
                                copyable_cmd: None,
                            });
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn revoke_confirmation(&mut self, confirmation_id: String, cx: &mut Context<Self>) {
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.revoke_confirmation(confirmation_id) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(_) => {
                        this.state.active_confirmation_detail = None;
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: "Confirmation grant revoked.".to_string(),
                            copyable_cmd: None,
                        });
                        if let Some(ref h) = stream_h {
                            h.request_resync();
                        }
                    }
                    Err(err) => {
                        let msg = err.display_message();
                        this.state.confirmation_detail_error = Some(msg.clone());
                        // Also surface via top-level banner if modal isn't open (`R2-Low3`).
                        if this.state.active_confirmation_detail.is_none() {
                            this.state.notice = Some(ActionNotice {
                                level: NoticeLevel::Error,
                                message: format!("Could not load confirmation detail: {msg}"),
                                copyable_cmd: None,
                            });
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn focus_member(&mut self, member: &MemberSummary, cx: &mut Context<Self>) {
        let client = self.client.clone();
        let name = member.name.clone();
        let conv_id = member.conversation_id.clone();
        let epoch = member.membership_epoch;
        let att_gen = member.attachment_gen;
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.focus_member(name, conv_id, epoch, att_gen) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(RpcResult::MemberFocused {
                        member_name,
                        outcome,
                        detail,
                        resume_cmd,
                        ..
                    }) => {
                        let (level, msg) = match outcome.as_str() {
                            "focused" => (NoticeLevel::Info, format!("Focused @{member_name}")),
                            "selected_window_not_raised" => (
                                NoticeLevel::Warning,
                                format!(
                                    "Selected @{member_name} — raise terminal window to view ({detail})"
                                ),
                            ),
                            _ => (
                                NoticeLevel::Warning,
                                format!("Could not focus @{member_name} ({outcome}): {detail}"),
                            ),
                        };
                        this.state.notice = Some(ActionNotice {
                            level,
                            message: msg,
                            copyable_cmd: if outcome == "focused" { None } else { resume_cmd },
                        });
                    }
                    Ok(_) => {}
                    Err(err) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Error,
                            message: err.display_message(),
                            copyable_cmd: None,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn inspect_message(&mut self, short_id: &str, cx: &mut Context<Self>) {
        let bare = short_id.trim().trim_start_matches('#').to_string();
        let expected_sid = bare.clone();
        self.state.inspected = Some(InspectedDetail::Message {
            short_id: bare.clone(),
            loaded: None,
            error: None,
        });
        cx.notify();
        let client = self.client.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.show_message(bare) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                // Guard against out-of-order late responses overwriting a newer selection (`L9`).
                if let Some(InspectedDetail::Message {
                    ref short_id,
                    ref mut loaded,
                    ref mut error,
                }) = this.state.inspected
                    && short_id == &expected_sid
                {
                    match res {
                        Ok(RpcResult::ShownMessage {
                            short_id,
                            sender_name,
                            msg_type,
                            body,
                            deliveries,
                            ..
                        }) => {
                            *loaded = Some(LoadedMessageDetail {
                                short_id,
                                sender_name,
                                msg_type,
                                body,
                                deliveries: deliveries.unwrap_or_default(),
                            });
                        }
                        Ok(_) => *error = Some("Unexpected broker response".to_string()),
                        Err(err) => *error = Some(err.display_message()),
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn toggle_pause(&mut self, cx: &mut Context<Self>) {
        let next = !self.state.snapshot.as_ref().is_some_and(|s| s.paused);
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.set_paused(next) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(_) => {
                        if let Some(ref h) = stream_h {
                            h.request_resync();
                        }
                    }
                    Err(err) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Error,
                            message: err.display_message(),
                            copyable_cmd: None,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn toggle_mute(&mut self, cx: &mut Context<Self>) {
        let next = !self.state.snapshot.as_ref().is_some_and(|s| s.alerts_muted);
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.set_mute(next) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(_) => {
                        if let Some(ref h) = stream_h {
                            h.request_resync();
                        }
                    }
                    Err(err) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Error,
                            message: err.display_message(),
                            copyable_cmd: None,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn toggle_member_dnd(&mut self, name: String, currently_dnd: bool, cx: &mut Context<Self>) {
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.set_member_dnd(name, !currently_dnd) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(_) => {
                        if let Some(ref h) = stream_h {
                            h.request_resync();
                        }
                    }
                    Err(err) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Error,
                            message: err.display_message(),
                            copyable_cmd: None,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn reorder_member(&mut self, conv_id: &str, delta: i64, cx: &mut Context<Self>) {
        let Some(ref snap) = self.state.snapshot else {
            return;
        };
        let Some(cur) = snap.members.iter().find(|m| m.conversation_id == conv_id) else {
            return;
        };
        let owner_gid = cur.group_id.clone();
        // Sort siblings within the same group (or ungrouped) and swap with adjacent neighbor so
        // tied `display_order` values always move cleanly by 1 slot (`R2-Low4`), passing
        // `expected_group_revisions` when grouped (`R2-Low12`).
        let mut siblings: Vec<&MemberSummary> = snap
            .members
            .iter()
            .filter(|m| m.group_id == owner_gid)
            .collect();
        siblings.sort_by(|a, b| {
            a.display_order
                .cmp(&b.display_order)
                .then_with(|| a.name.cmp(&b.name))
        });
        let Some(pos) = siblings.iter().position(|m| m.conversation_id == conv_id) else {
            return;
        };
        let target_pos = if delta < 0 {
            if pos == 0 {
                return;
            }
            pos - 1
        } else {
            if pos + 1 >= siblings.len() {
                return;
            }
            pos + 1
        };
        siblings.swap(pos, target_pos);
        let member_orders: Vec<(String, i64)> = siblings
            .iter()
            .enumerate()
            .map(|(idx, m)| (m.conversation_id.clone(), i64::try_from(idx).unwrap_or(0)))
            .collect();
        let expected_revs: Vec<(String, i64)> = owner_gid
            .as_deref()
            .and_then(|gid| snap.groups.iter().find(|g| g.group_id == gid))
            .map(|g| vec![(g.group_id.clone(), g.revision)])
            .unwrap_or_default();
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(
                    async move { client.reorder_groups(Vec::new(), member_orders, expected_revs) },
                )
                .await;
            let _ = weak.update(cx, |this, cx| {
                if let Err(err) = res {
                    this.state.notice = Some(ActionNotice {
                        level: NoticeLevel::Error,
                        message: err.display_message(),
                        copyable_cmd: None,
                    });
                } else if let Some(ref h) = stream_h {
                    h.request_resync();
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn reparent_group(
        &mut self,
        group_id: String,
        parent_group_id: Option<String>,
        expected_revision: i64,
        cx: &mut Context<Self>,
    ) {
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        self.state.group_dialog = None;
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    client.update_group_parent(group_id, parent_group_id, expected_revision)
                })
                .await;
            let _ = weak.update(cx, |this, cx| {
                if let Err(err) = res {
                    this.state.notice = Some(ActionNotice {
                        level: NoticeLevel::Error,
                        message: err.display_message(),
                        copyable_cmd: None,
                    });
                } else if let Some(ref h) = stream_h {
                    h.request_resync();
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn cancel_brb(&mut self, run_id: String, cx: &mut Context<Self>) {
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.cancel_brb(Some(run_id)) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                match res {
                    Ok(_) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Info,
                            message: "Planned BRB run cancelled.".to_string(),
                            copyable_cmd: None,
                        });
                        if let Some(ref h) = stream_h {
                            h.request_resync();
                        }
                    }
                    Err(err) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Error,
                            message: err.display_message(),
                            copyable_cmd: None,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn submit_group_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(dialog) = self.state.group_dialog.clone() else {
            return;
        };
        let entered = self.group_name_input.read(cx).value().trim().to_string();
        if entered.is_empty() {
            return;
        }
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        let group_input = self.group_name_input.clone();
        cx.spawn_in(window, async move |weak, cx| {
            let res =
                cx.background_executor()
                    .spawn(async move {
                        match dialog {
                            GroupDialogMode::Create {
                                parent_group_id, ..
                            } => client.create_group(entered, parent_group_id, String::new()),
                            GroupDialogMode::Rename {
                                group_id,
                                expected_revision,
                                ..
                            } => client.rename_group(group_id, entered, expected_revision),
                            GroupDialogMode::MoveMember { .. }
                            | GroupDialogMode::MoveGroup { .. } => Ok(RpcResult::GroupsReordered {
                                updated_groups: 0,
                                updated_members: 0,
                            }),
                        }
                    })
                    .await;
            let _ = weak.update_in(cx, |this, window, cx| {
                match res {
                    Ok(_) => {
                        this.state.group_dialog = None;
                        group_input.update(cx, |inp, cx| inp.set_value("", window, cx));
                        if let Some(ref h) = stream_h {
                            h.request_resync();
                        }
                    }
                    Err(err) => {
                        this.state.notice = Some(ActionNotice {
                            level: NoticeLevel::Error,
                            message: err.display_message(),
                            copyable_cmd: None,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn assign_member_to_group(
        &mut self,
        conversation_id: String,
        target_group_id: Option<String>,
        cx: &mut Context<Self>,
    ) {
        let Some(ref snap) = self.state.snapshot else {
            return;
        };
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        let groups_copy = snap.groups.clone();
        self.state.group_dialog = None;
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    if let Some(gid) = target_group_id {
                        let Some(g) = groups_copy.iter().find(|g| g.group_id == gid) else {
                            return Err(ClientError::Offline("group not found".to_string()));
                        };
                        let mut next_ids = g.member_conv_ids.clone();
                        if !next_ids.iter().any(|c| c == &conversation_id) {
                            next_ids.push(conversation_id);
                        }
                        client.set_group_members(g.group_id.clone(), next_ids, g.revision)
                    } else {
                        // Ungroup by removing from current group.
                        if let Some(cur_g) = groups_copy
                            .iter()
                            .find(|g| g.member_conv_ids.iter().any(|c| c == &conversation_id))
                        {
                            let next_ids: Vec<String> = cur_g
                                .member_conv_ids
                                .iter()
                                .filter(|c| *c != &conversation_id)
                                .cloned()
                                .collect();
                            client.set_group_members(
                                cur_g.group_id.clone(),
                                next_ids,
                                cur_g.revision,
                            )
                        } else {
                            Ok(RpcResult::GroupsReordered {
                                updated_groups: 0,
                                updated_members: 0,
                            })
                        }
                    }
                })
                .await;
            let _ = weak.update(cx, |this, cx| {
                if let Err(err) = res {
                    this.state.notice = Some(ActionNotice {
                        level: NoticeLevel::Error,
                        message: err.display_message(),
                        copyable_cmd: None,
                    });
                } else if let Some(ref h) = stream_h {
                    h.request_resync();
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn delete_group(&mut self, group_id: String, expected_revision: i64, cx: &mut Context<Self>) {
        let client = self.client.clone();
        let stream_h = self.stream_handle.clone();
        cx.spawn(async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { client.delete_group(group_id, expected_revision) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                if let Err(err) = res {
                    this.state.notice = Some(ActionNotice {
                        level: NoticeLevel::Error,
                        message: err.display_message(),
                        copyable_cmd: None,
                    });
                } else if let Some(ref h) = stream_h {
                    h.request_resync();
                }
                cx.notify();
            });
        })
        .detach();
    }

    // -----------------------------------------------------------------------
    // Modular Section Renderers
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn render_header(
        &self,
        tier: WidthTier,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let attn = self.state.attention_total_count();
        let snap = self.state.snapshot.as_ref();
        let paused = snap.is_some_and(|s| s.paused);
        let muted = snap.is_some_and(|s| s.alerts_muted);
        let gmode = snap.map_or(GuardrailMode::Standard, |s| s.guardrails_mode);
        let non_std_guardrails = gmode != GuardrailMode::Standard;

        let conn_label = match &self.state.connection {
            ConnectionState::Connecting => ("SYNCING", p.muted),
            ConnectionState::Connected => ("LIVE", p.accent_text),
            ConnectionState::UntrustedOrRevoked { .. } => ("UNTRUSTED", p.urgent_text),
            ConnectionState::DaemonOffline { .. } => ("OFFLINE", p.urgent_text),
        };

        let active_badges =
            usize::from(paused) + usize::from(muted) + usize::from(non_std_guardrails);
        let collapse_badges = tier == WidthTier::CompactNarrow
            || (tier == WidthTier::DockedRail && active_badges >= 2);

        let compact = tier == WidthTier::CompactNarrow;
        let mut bar = div()
            .id("companion-header")
            .h(px(38.0))
            .w_full()
            .px(if compact { px(8.0) } else { px(12.0) })
            .bg(rgb(p.surface))
            .border_b_1()
            .border_color(rgb(p.border))
            .flex()
            .items_center()
            .justify_between()
            .gap(if compact { px(4.0) } else { px(8.0) })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(if compact { px(4.0) } else { px(8.0) })
                    .min_w_0()
                    .child(
                        div()
                            .w(px(8.0))
                            .h(px(8.0))
                            .flex_shrink_0()
                            .rounded_full()
                            .bg(rgb(conn_label.1)),
                    )
                    .child(
                        div()
                            .text_sm()
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .text_color(rgb(p.text))
                            .child("Callyard"),
                    )
                    .child(
                        div()
                            .px_1p5()
                            .py_0p5()
                            .rounded_sm()
                            .bg(rgb(p.surface_elevated))
                            .border_1()
                            .border_color(rgb(p.border))
                            .text_xs()
                            .text_color(rgb(conn_label.1))
                            .child(conn_label.0),
                    )
                    .when(attn > 0, |el| {
                        el.child(
                            div()
                                .id("header-attention-pill")
                                .px_1p5()
                                .py_0p5()
                                .rounded_sm()
                                .bg(ThemePalette::hsla(p.attention, 0.18))
                                .border_1()
                                .border_color(rgb(p.attention))
                                .text_xs()
                                .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                .text_color(rgb(p.attention_text))
                                .child(if compact {
                                    format!("Attn {attn}")
                                } else {
                                    format!("Attention {attn}")
                                }),
                        )
                    }),
            );

        let mut right = div().flex().items_center().flex_shrink_0().gap_1();
        if collapse_badges && active_badges > 0 {
            right = right.child(
                Button::new("btn-header-overflow")
                    .accessibility_id("btn-header-overflow")
                    .accessibility_label("Show status badges")
                    .outline()
                    .compact()
                    .label(format!("+{active_badges}"))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.header_overflow_open = !this.state.header_overflow_open;
                        cx.notify();
                    })),
            );
        } else {
            if non_std_guardrails {
                right = right.child(
                    div()
                        .px_1p5()
                        .py_0p5()
                        .rounded_sm()
                        .bg(ThemePalette::hsla(p.urgent, 0.18))
                        .border_1()
                        .border_color(rgb(p.urgent))
                        .text_xs()
                        .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                        .text_color(rgb(p.urgent_text))
                        .child(gmode.as_str().to_uppercase()),
                );
            }
            if paused {
                right = right.child(
                    div()
                        .px_1p5()
                        .py_0p5()
                        .rounded_sm()
                        .bg(ThemePalette::hsla(p.attention, 0.18))
                        .border_1()
                        .border_color(rgb(p.attention))
                        .text_xs()
                        .text_color(rgb(p.attention_text))
                        .child("PAUSED"),
                );
            }
            if muted {
                right = right.child(
                    div()
                        .px_1p5()
                        .py_0p5()
                        .rounded_sm()
                        .bg(rgb(p.surface_elevated))
                        .border_1()
                        .border_color(rgb(p.border))
                        .text_xs()
                        .text_color(rgb(p.muted))
                        .child("MUTED"),
                );
            }
        }

        let theme_btn_label = match (compact, p.is_dark) {
            (true, true) => "☀",
            (true, false) => "☾",
            (false, true) => "Light",
            (false, false) => "Dark",
        };
        right = right
            .child(
                Button::new("btn-cycle-theme")
                    .accessibility_id("btn-cycle-theme")
                    .accessibility_label("Switch visual theme")
                    .ghost()
                    .compact()
                    .label(theme_btn_label)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.cycle_theme(cx);
                    })),
            )
            .child(
                Button::new("btn-open-palette")
                    .accessibility_id("btn-open-palette")
                    .accessibility_label("Open command palette")
                    .ghost()
                    .compact()
                    .label("⌘K")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.palette_open = !this.state.palette_open;
                        cx.notify();
                    })),
            );

        bar = bar.child(right);
        bar
    }

    #[allow(clippy::too_many_lines)]
    fn render_banners(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let mut stack = div().w_full().flex().flex_col().gap_1p5();

        if self.state.header_overflow_open
            && let Some(ref snap) = self.state.snapshot
        {
            stack = stack.child(
                div()
                    .mx_2()
                    .mt_1()
                    .p_2()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        Label::new(format!(
                            "Guardrails: {} | Paused: {} | Muted: {}",
                            snap.guardrails_mode.as_str().to_uppercase(),
                            if snap.paused { "YES" } else { "NO" },
                            if snap.alerts_muted { "YES" } else { "NO" }
                        ))
                        .text_xs(),
                    )
                    .child(
                        Button::new("btn-overflow-toggle-pause")
                            .compact()
                            .label(if snap.paused { "Resume" } else { "Pause" })
                            .on_click(cx.listener(|this, _, _, cx| this.toggle_pause(cx))),
                    ),
            );
        }

        match &self.state.connection {
            ConnectionState::UntrustedOrRevoked { reason } => {
                stack = stack.child(
                    div()
                        .id("banner-untrusted")
                        .mx_2()
                        .mt_1()
                        .p_2p5()
                        .rounded_md()
                        .bg(ThemePalette::hsla(p.urgent, 0.14))
                        .border_1()
                        .border_color(rgb(p.urgent))
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                .text_color(rgb(p.urgent_text))
                                .child("Companion enrollment required or revoked"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(p.text))
                                .child(format!(
                                    "Run `callyard companion trust` from an outside operator terminal. ({})",
                                    sanitize_inline_text(reason)
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .child(
                                    Button::new("btn-copy-trust")
                                        .accessibility_id("btn-copy-trust")
                                        .primary()
                                        .compact()
                                        .label("Copy trust command")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            copy_to_clipboard("callyard companion trust");
                                            this.state.notice = Some(ActionNotice {
                                                level: NoticeLevel::Info,
                                                message: "Copied `callyard companion trust` to clipboard."
                                                    .to_string(),
                                                copyable_cmd: None,
                                            });
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("btn-retry-trust")
                                        .accessibility_id("btn-retry-trust")
                                        .outline()
                                        .compact()
                                        .label("Retry Connection")
                                        .on_click(cx.listener(|this, _, _, _| {
                                            this.request_reconnect();
                                        })),
                                ),
                        ),
                );
            }
            ConnectionState::DaemonOffline {
                reason,
                last_snapshot_at,
            } => {
                let stale_note = last_snapshot_at.map_or_else(
                    || "No snapshot loaded yet.".to_string(),
                    |ts| format!("Showing last snapshot from epoch {ts}."),
                );
                stack = stack.child(
                    div()
                        .id("banner-offline")
                        .mx_2()
                        .mt_1()
                        .p_2p5()
                        .rounded_md()
                        .bg(ThemePalette::hsla(p.urgent, 0.14))
                        .border_1()
                        .border_color(rgb(p.urgent))
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                .text_color(rgb(p.urgent_text))
                                .child("Daemon offline"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(p.text))
                                .child(format!("{stale_note} ({})", sanitize_inline_text(reason))),
                        )
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .child(
                                    Button::new("btn-reconnect")
                                        .accessibility_id("btn-reconnect")
                                        .primary()
                                        .compact()
                                        .label("Reconnect")
                                        .on_click(cx.listener(|this, _, _, _| {
                                            this.request_reconnect();
                                        })),
                                )
                                .child(
                                    Button::new("btn-copy-daemon-cmd")
                                        .outline()
                                        .compact()
                                        .label("Copy daemon start")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            copy_to_clipboard("callyard daemon");
                                            this.state.notice = Some(ActionNotice {
                                                level: NoticeLevel::Info,
                                                message: "Copied `callyard daemon` to clipboard."
                                                    .to_string(),
                                                copyable_cmd: None,
                                            });
                                            cx.notify();
                                        })),
                                ),
                        ),
                );
            }
            ConnectionState::Connecting | ConnectionState::Connected => {}
        }

        if let Some(ref gap) = self.state.gap_notice {
            stack = stack.child(
                div()
                    .id("banner-gap")
                    .mx_2()
                    .mt_1()
                    .px_2p5()
                    .py_1p5()
                    .rounded_md()
                    .bg(ThemePalette::hsla(p.attention, 0.16))
                    .border_1()
                    .border_color(rgb(p.attention))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.attention_text))
                            .child(format!(
                                "Sync gap detected ({} events missed: {}..{})",
                                gap.dropped_count, gap.first_missed_seq, gap.last_missed_seq
                            )),
                    )
                    .child(
                        Button::new("btn-resync-gap")
                            .accessibility_id("btn-resync-gap")
                            .compact()
                            .label("Resync Now")
                            .on_click(cx.listener(|this, _, _, _| {
                                this.request_resync();
                            })),
                    ),
            );
        }

        if let Some(ref snap) = self.state.snapshot
            && (snap.members_truncated || snap.open_owed_truncated || snap.groups_truncated)
        {
            stack = stack.child(
                div()
                    .mx_2()
                    .px_2p5()
                    .py_1()
                    .rounded_sm()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.border))
                    .text_xs()
                    .text_color(rgb(p.muted))
                    .child(format!(
                        "Showing {} of {} members (attention_total_count={} remains exact)",
                        snap.members.len(),
                        snap.total_members,
                        snap.attention_total_count
                    )),
            );
        }

        if let Some(ref notice) = self.state.notice {
            let (border_hex, text_hex) = match notice.level {
                NoticeLevel::Info => (p.accent, p.accent_text),
                NoticeLevel::Warning => (p.attention, p.attention_text),
                NoticeLevel::Error => (p.urgent, p.urgent_text),
            };
            let copy_cmd = notice.copyable_cmd.clone();
            stack = stack.child(
                div()
                    .id("banner-action-notice")
                    .mx_2()
                    .mt_1()
                    .px_2p5()
                    .py_1p5()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(border_hex))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(text_hex))
                            .child(sanitize_inline_text(&notice.message)),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1()
                            .when_some(copy_cmd, |el, cmd| {
                                el.child(
                                    Button::new("btn-copy-notice-cmd")
                                        .outline()
                                        .compact()
                                        .label("Copy cmd")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            copy_to_clipboard(&cmd);
                                            this.state.notice = None;
                                            cx.notify();
                                        })),
                                )
                            })
                            .child(
                                Button::new("btn-dismiss-notice")
                                    .ghost()
                                    .compact()
                                    .label("×")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.notice = None;
                                        cx.notify();
                                    })),
                            ),
                    ),
            );
        }

        stack
    }

    #[allow(clippy::too_many_lines)]
    fn render_attention_strip(
        &self,
        max_list_h: f32,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let total = self.state.attention_total_count();
        let now = now_ms();
        let frozen = self.state.attention_frozen;

        let mut container = div()
            .id("attention-strip")
            .track_focus(&self.attention_focus_handle)
            .flex_shrink_0()
            .mx_2()
            .mt_1p5()
            .rounded_md()
            .bg(rgb(p.surface))
            .border_1()
            .border_color(rgb(if total > 0 { p.attention } else { p.border }))
            .flex()
            .flex_col()
            .on_hover(cx.listener(|this, hovered: &bool, _, cx| {
                this.state.set_attention_hovered(*hovered, now_ms());
                cx.notify();
            }))
            .child(
                div()
                    .px_2p5()
                    .py_1()
                    .border_b_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                    .text_color(rgb(if total > 0 {
                                        p.attention_text
                                    } else {
                                        p.muted
                                    }))
                                    .child(format!("Attention ({total})")),
                            )
                            .when(frozen, |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(p.muted))
                                        .child("Order frozen while hovering/focused"),
                                )
                            }),
                    )
                    .child(
                        Button::new("btn-toggle-attention")
                            .accessibility_id("btn-toggle-attention")
                            .ghost()
                            .compact()
                            .label(if self.state.attention_collapsed {
                                "Expand"
                            } else {
                                "Hide"
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.attention_collapsed = !this.state.attention_collapsed;
                                cx.notify();
                            })),
                    ),
            );

        if self.state.attention_collapsed {
            return container;
        }

        if self.state.attention_rows.is_empty() {
            return container.child(
                div()
                    .px_2p5()
                    .py_1p5()
                    .text_xs()
                    .text_color(rgb(p.muted))
                    .child(
                        "All clear — no pending confirmations, unread replies, or urgent alerts.",
                    ),
            );
        }

        let mut list = div()
            .id("attention-list")
            .max_h(px(max_list_h))
            .overflow_y_scroll()
            .flex()
            .flex_col();

        for (idx, row) in self.state.attention_rows.iter().enumerate() {
            let disarmed = row.is_disarmed(now);
            let disabled_row = row.obsolete;
            let badge_color = if row.obsolete {
                p.muted
            } else if row.is_urgent {
                p.urgent_text
            } else {
                p.attention_text
            };

            let mut actions = div().flex().items_center().flex_shrink_0().gap_1();
            match &row.kind {
                AttentionKind::Confirmation(cfm) => {
                    let cid = cfm.confirmation_id.clone();
                    let status = cfm.status.clone();
                    actions = actions.child(
                        Button::new(SharedString::from(format!("btn-attn-review-{idx}")))
                            .accessibility_id(SharedString::from(format!(
                                "btn-review-{}",
                                cfm.confirmation_id
                            )))
                            .primary()
                            .compact()
                            .disabled(disabled_row || disarmed)
                            .label(if status == "confirmed" {
                                "Details"
                            } else {
                                "Review"
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_confirmation_detail(cid.clone(), cx);
                            })),
                    );
                    if status == "confirmed" {
                        let cid_rev = cfm.confirmation_id.clone();
                        actions = actions.child(
                            Button::new(SharedString::from(format!("btn-attn-revoke-{idx}")))
                                .danger()
                                .compact()
                                .disabled(disabled_row)
                                .label("Revoke")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.revoke_confirmation(cid_rev.clone(), cx);
                                })),
                        );
                    }
                }
                AttentionKind::OperatorReply(rep) => {
                    let short_id = rep.short_id.clone();
                    let sender = rep.sender_name.clone();
                    let msg_id = rep.msg_id.clone();
                    actions = actions
                        .child(
                            Button::new(SharedString::from(format!("btn-attn-reply-{idx}")))
                                .primary()
                                .compact()
                                .disabled(disabled_row)
                                .label("Reply")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.state.prime_reply_mode(
                                        short_id.clone(),
                                        sender.clone(),
                                        vec![format!("@{sender}")],
                                    );
                                    this.composer_input
                                        .update(cx, |inp, cx| inp.focus(window, cx));
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new(SharedString::from(format!("btn-attn-read-{idx}")))
                                .ghost()
                                .compact()
                                .disabled(disabled_row)
                                .label("Read")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let client = this.client.clone();
                                    let stream_h = this.stream_handle.clone();
                                    let mid = msg_id.clone();
                                    cx.spawn(async move |weak, cx| {
                                        let _ = cx
                                            .background_executor()
                                            .spawn(async move {
                                                client.mark_operator_reply_read(mid, false)
                                            })
                                            .await;
                                        let _ = weak.update(cx, |_, _| {
                                            if let Some(ref h) = stream_h {
                                                h.request_resync();
                                            }
                                        });
                                    })
                                    .detach();
                                })),
                        );
                }
                AttentionKind::Alert(alert) => {
                    let aid_f = alert.alert_id.clone();
                    let aid_d = alert.alert_id.clone();
                    actions = actions
                        .child(
                            Button::new(SharedString::from(format!("btn-attn-focus-al-{idx}")))
                                .outline()
                                .compact()
                                .disabled(disabled_row)
                                .label("Focus")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let client = this.client.clone();
                                    let aid = aid_f.clone();
                                    cx.spawn(async move |weak, cx| {
                                        let res = cx
                                            .background_executor()
                                            .spawn(async move { client.focus_alert(aid) })
                                            .await;
                                        let _ = weak.update(cx, |this, cx| {
                                            if let Ok(RpcResult::AlertFocused {
                                                member_name,
                                                outcome,
                                                detail,
                                                resume_cmd,
                                                ..
                                            }) = res
                                            {
                                                this.state.notice = Some(ActionNotice {
                                                    level: if outcome == "focused" {
                                                        NoticeLevel::Info
                                                    } else {
                                                        NoticeLevel::Warning
                                                    },
                                                    message: format!(
                                                        "Alert @{member_name} ({outcome}): {detail}"
                                                    ),
                                                    copyable_cmd: resume_cmd,
                                                });
                                                cx.notify();
                                            }
                                        });
                                    })
                                    .detach();
                                })),
                        )
                        .child(
                            Button::new(SharedString::from(format!("btn-attn-dismiss-al-{idx}")))
                                .ghost()
                                .compact()
                                .disabled(disabled_row)
                                .label("Dismiss")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let client = this.client.clone();
                                    let stream_h = this.stream_handle.clone();
                                    let aid = aid_d.clone();
                                    cx.spawn(async move |weak, cx| {
                                        let _ = cx
                                            .background_executor()
                                            .spawn(async move { client.dismiss_alert(aid) })
                                            .await;
                                        let _ = weak.update(cx, |_, _| {
                                            if let Some(ref h) = stream_h {
                                                h.request_resync();
                                            }
                                        });
                                    })
                                    .detach();
                                })),
                        );
                }
                AttentionKind::WaitingApproval(m) => {
                    let m_clone = m.clone();
                    actions = actions.child(
                        Button::new(SharedString::from(format!("btn-attn-focus-m-{idx}")))
                            .primary()
                            .compact()
                            .disabled(disabled_row)
                            .label("Focus")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.focus_member(&m_clone, cx);
                            })),
                    );
                }
                AttentionKind::OwedRequest(owed) => {
                    let sid = owed.short_id.clone();
                    actions = actions.child(
                        Button::new(SharedString::from(format!("btn-attn-inspect-owed-{idx}")))
                            .outline()
                            .compact()
                            .disabled(disabled_row)
                            .label("Inspect")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.inspect_message(&sid, cx);
                            })),
                    );
                }
                AttentionKind::BrbDecision { run_id, .. } => {
                    let rid = run_id.clone();
                    actions = actions.child(
                        Button::new(SharedString::from(format!("btn-attn-cancel-brb-{idx}")))
                            .danger()
                            .compact()
                            .disabled(disabled_row)
                            .label("Cancel BRB")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.cancel_brb(rid.clone(), cx);
                            })),
                    );
                }
            }

            list = list.child(
                div()
                    .px_2()
                    .py_1()
                    .border_b_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_1p5()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .min_w_0()
                                    .flex_1()
                                    .gap_1p5()
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_xs()
                                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                            .text_color(rgb(badge_color))
                                            .child(if row.obsolete {
                                                "RESOLVED".to_string()
                                            } else {
                                                row.badge.clone()
                                            }),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .text_xs()
                                            .font_weight(gpui_kit::FontWeight::MEDIUM)
                                            .text_color(rgb(p.text))
                                            .child(sanitize_inline_text(&row.title)),
                                    ),
                            )
                            .child(actions),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.muted))
                            .child(sanitize_inline_text(&row.subtitle)),
                    ),
            );
        }

        container = container.child(list);
        container
    }

    #[allow(clippy::too_many_lines)]
    fn render_canvas_section(
        &self,
        height_px: f32,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let members = self
            .state
            .snapshot
            .as_ref()
            .map_or_else(Vec::new, |s| s.members.clone());
        let groups = self
            .state
            .snapshot
            .as_ref()
            .map_or_else(Vec::new, |s| s.groups.clone());
        let pulse_count = self.state.traffic_pulses.len();

        let mut sec = div()
            .id("switchboard-canvas-section")
            .flex_shrink_0()
            .mx_2()
            .mt_1p5()
            .rounded_md()
            .bg(rgb(p.surface))
            .border_1()
            .border_color(rgb(p.border))
            .flex()
            .flex_col()
            .child(
                div()
                    .px_2p5()
                    .py_1()
                    .border_b_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                    .text_color(rgb(p.text))
                                    .child("Switchboard Graph"),
                            )
                            .child(div().text_xs().text_color(rgb(p.muted)).child(
                                if self.state.reduce_motion {
                                    format!("{} nodes · Reduce Motion", members.len())
                                } else if pulse_count > 0 {
                                    format!("{} nodes · {pulse_count} active", members.len())
                                } else {
                                    format!("{} nodes · idle", members.len())
                                },
                            )),
                    )
                    .child(
                        Button::new("btn-toggle-canvas")
                            .accessibility_id("btn-toggle-canvas")
                            .ghost()
                            .compact()
                            .label(if self.state.canvas_collapsed {
                                "Show"
                            } else {
                                "Fold"
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.canvas_collapsed = !this.state.canvas_collapsed;
                                cx.notify();
                            })),
                    ),
            );

        if self.state.canvas_collapsed {
            return sec;
        }

        sec = sec.child(div().p_1p5().child(render_switchboard_canvas(
            p,
            members.clone(),
            groups,
            self.state.traffic_pulses.clone(),
            self.state.selected_member_conv_id.clone(),
            self.state.selected_group_id.clone(),
            self.state.reduce_motion,
            now_ms(),
            height_px,
        )));

        // Accessible interactive legend chips beneath canvas keyed by conversation_id!
        if !members.is_empty() {
            let mut chips = div().px_2().pb_1p5().flex().flex_wrap().gap_1();
            for m in members.iter().take(10) {
                let m_sel = m.clone();
                let is_sel = self.state.selected_member_conv_id.as_deref()
                    == Some(m.conversation_id.as_str());
                let mut chip_btn = Button::new(SharedString::from(format!(
                    "canvas-node-{}",
                    m.conversation_id
                )))
                .accessibility_id(SharedString::from(format!("canvas-node-{}", m.name)))
                .compact()
                .label(format!("@{}", m.name))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state.select_member_target(&m_sel);
                    this.refresh_recipient_preview(cx);
                    cx.notify();
                }));
                chip_btn = if is_sel {
                    chip_btn.primary()
                } else {
                    chip_btn.outline()
                };
                chips = chips.child(chip_btn);
            }
            sec = sec.child(chips);
        }

        sec
    }

    #[allow(clippy::too_many_lines)]
    fn render_roster_pane(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let tree = self.state.build_roster_tree();
        let member_count = self.state.snapshot.as_ref().map_or(0, |s| s.members.len());

        let mut pane = div()
            .id("roster-pane")
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(
                div()
                    .px_2p5()
                    .py_1p5()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                            .text_color(rgb(p.muted))
                            .child(format!("GROUPS & ROSTER ({member_count})")),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_1()
                            .child(
                                Button::new("btn-target-all")
                                    .accessibility_id("btn-target-all")
                                    .ghost()
                                    .compact()
                                    .label("@all")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.selected_member_conv_id = None;
                                        this.state.selected_group_id = None;
                                        this.state.target_tokens = vec!["@all".to_string()];
                                        this.refresh_recipient_preview(cx);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("btn-new-group")
                                    .accessibility_id("btn-new-group")
                                    .outline()
                                    .compact()
                                    .label("+ Group")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.state.group_dialog = Some(GroupDialogMode::Create {
                                            parent_group_id: None,
                                            parent_name: None,
                                        });
                                        this.group_name_input
                                            .update(cx, |inp, cx| inp.set_value("", window, cx));
                                        this.group_name_input
                                            .update(cx, |inp, cx| inp.focus(window, cx));
                                        cx.notify();
                                    })),
                            ),
                    ),
            );

        // Inline Group Create / Rename / Move dialog.
        if let Some(ref dialog) = self.state.group_dialog {
            pane = pane.child(self.render_group_dialog(dialog, p, cx));
        }

        // Distinct "No Records" empty state (`SIDEBAR_DESIGN_SPEC.md` §5).
        if member_count == 0 && tree.is_empty() {
            return pane.child(
                div()
                    .id("roster-empty-state")
                    .m_2()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(p.surface))
                    .border_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(gpui_kit::FontWeight::MEDIUM)
                            .text_color(rgb(p.text))
                            .child("No sessions in the yard yet"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.muted))
                            .child("Join an active Claude Code or Codex session with `callyard joinas <name>`."),
                    )
                    .child(
                        Button::new("btn-copy-join")
                            .accessibility_id("btn-copy-join")
                            .outline()
                            .compact()
                            .label("Copy join command")
                            .on_click(cx.listener(|this, _, _, cx| {
                                copy_to_clipboard("callyard joinas agent-1");
                                this.state.notice = Some(ActionNotice {
                                    level: NoticeLevel::Info,
                                    message: "Copied `callyard joinas agent-1` to clipboard."
                                        .to_string(),
                                    copyable_cmd: None,
                                });
                                cx.notify();
                            })),
                    ),
            );
        }

        let mut list = div()
            .id("roster-tree-scroll")
            .flex_1()
            .overflow_y_scroll()
            .px_2()
            .pb_2()
            .flex()
            .flex_col()
            .gap_1();

        for node in tree {
            match node {
                RosterTreeNode::Group {
                    group,
                    depth,
                    active_count,
                    offline_count,
                    collapsed,
                } => {
                    #[allow(clippy::cast_precision_loss)]
                    let indent = px((depth.min(4) as f32) * 10.0);
                    let is_sel =
                        self.state.selected_group_id.as_deref() == Some(group.group_id.as_str());
                    let gid_toggle = group.group_id.clone();
                    let grp_sel = group.clone();
                    let grp_sub_id = group.group_id.clone();
                    let grp_sub_name = group.name.clone();
                    let grp_ren_id = group.group_id.clone();
                    let grp_ren_name = group.name.clone();
                    let grp_ren_rev = group.revision;
                    let grp_mov_id = group.group_id.clone();
                    let grp_mov_name = group.name.clone();
                    let grp_mov_rev = group.revision;
                    let grp_del_id = group.group_id.clone();
                    let grp_del_rev = group.revision;

                    list =
                        list.child(
                            div()
                                .id(SharedString::from(format!("group-row-{}", group.group_id)))
                                .ml(indent)
                                .px_2()
                                .py_1()
                                .rounded_md()
                                .bg(rgb(if is_sel {
                                    p.surface_elevated
                                } else {
                                    p.surface
                                }))
                                .border_1()
                                .border_color(rgb(if is_sel { p.accent } else { p.border }))
                                .flex()
                                .flex_col()
                                .gap_0p5()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap_1()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .min_w_0()
                                                .flex_1()
                                                .gap_1()
                                                .overflow_hidden()
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "btn-grp-fold-{}",
                                                        group.group_id
                                                    )))
                                                    .ghost()
                                                    .compact()
                                                    .label(if collapsed { "▸" } else { "▾" })
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        if !this
                                                            .state
                                                            .collapsed_groups
                                                            .remove(&gid_toggle)
                                                        {
                                                            this.state
                                                                .collapsed_groups
                                                                .insert(gid_toggle.clone());
                                                        }
                                                        cx.notify();
                                                    })),
                                                )
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "btn-grp-select-{}",
                                                        group.group_id
                                                    )))
                                                    .accessibility_id(SharedString::from(format!(
                                                        "group-target-{}",
                                                        group.name
                                                    )))
                                                    .ghost()
                                                    .compact()
                                                    .label(format!("@{}", group.name))
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.state.select_group_target(&grp_sel);
                                                        this.refresh_recipient_preview(cx);
                                                        cx.notify();
                                                    })),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .flex_shrink_0()
                                                .gap_0p5()
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "btn-grp-sub-{}",
                                                        group.group_id
                                                    )))
                                                    .ghost()
                                                    .compact()
                                                    .label("+")
                                                    .tooltip("New sub-group")
                                                    .on_click(cx.listener(
                                                        move |this, _, window, cx| {
                                                            this.state.group_dialog =
                                                                Some(GroupDialogMode::Create {
                                                                    parent_group_id: Some(
                                                                        grp_sub_id.clone(),
                                                                    ),
                                                                    parent_name: Some(
                                                                        grp_sub_name.clone(),
                                                                    ),
                                                                });
                                                            this.group_name_input.update(
                                                                cx,
                                                                |inp, cx| {
                                                                    inp.set_value("", window, cx);
                                                                    inp.focus(window, cx);
                                                                },
                                                            );
                                                            cx.notify();
                                                        },
                                                    )),
                                                )
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "btn-grp-ren-{}",
                                                        group.group_id
                                                    )))
                                                    .ghost()
                                                    .compact()
                                                    .label("Ren")
                                                    .on_click(cx.listener(
                                                        move |this, _, window, cx| {
                                                            this.state.group_dialog =
                                                                Some(GroupDialogMode::Rename {
                                                                    group_id: grp_ren_id.clone(),
                                                                    current_name: grp_ren_name
                                                                        .clone(),
                                                                    expected_revision: grp_ren_rev,
                                                                });
                                                            this.group_name_input.update(
                                                                cx,
                                                                |inp, cx| {
                                                                    inp.set_value(
                                                                        &grp_ren_name,
                                                                        window,
                                                                        cx,
                                                                    );
                                                                    inp.focus(window, cx);
                                                                },
                                                            );
                                                            cx.notify();
                                                        },
                                                    )),
                                                )
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "btn-grp-mov-{}",
                                                        group.group_id
                                                    )))
                                                    .ghost()
                                                    .compact()
                                                    .label("Mv")
                                                    .tooltip("Reparent group")
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.state.group_dialog =
                                                            Some(GroupDialogMode::MoveGroup {
                                                                group_id: grp_mov_id.clone(),
                                                                group_name: grp_mov_name.clone(),
                                                                expected_revision: grp_mov_rev,
                                                            });
                                                        cx.notify();
                                                    })),
                                                )
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "btn-grp-del-{}",
                                                        group.group_id
                                                    )))
                                                    .ghost()
                                                    .compact()
                                                    .label("×")
                                                    .tooltip("Delete group (reparents children)")
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.delete_group(
                                                            grp_del_id.clone(),
                                                            grp_del_rev,
                                                            cx,
                                                        );
                                                    })),
                                                ),
                                        ),
                                )
                                .child(div().pl_4().text_xs().text_color(rgb(p.muted)).child(
                                    format!("{active_count} active, {offline_count} offline"),
                                )),
                        );
                }
                RosterTreeNode::Member { member, depth } => {
                    #[allow(clippy::cast_precision_loss)]
                    let indent = px((depth.min(4) as f32) * 10.0);
                    let is_sel = self.state.selected_member_conv_id.as_deref()
                        == Some(member.conversation_id.as_str());
                    let status_badge = if member.status != "active" {
                        ("OFFLINE", p.muted)
                    } else if member
                        .attachment_state
                        .eq_ignore_ascii_case("waiting_approval")
                    {
                        ("APPROVAL", p.urgent_text)
                    } else if member.dnd_until.is_some() {
                        ("DND", p.attention_text)
                    } else if member.attachment_state.eq_ignore_ascii_case("working") {
                        ("BUSY", p.reply_text)
                    } else {
                        ("IDLE", p.accent_text)
                    };

                    let m_sel = member.clone();
                    let m_focus = member.clone();
                    let m_dnd_name = member.name.clone();
                    let m_dnd_on = member.dnd_until.is_some();
                    let m_move_cid = member.conversation_id.clone();
                    let m_move_name = member.name.clone();
                    let m_up_cid = member.conversation_id.clone();
                    let m_dn_cid = member.conversation_id.clone();

                    list =
                        list.child(
                            div()
                                .id(SharedString::from(format!(
                                    "member-row-{}",
                                    member.conversation_id
                                )))
                                .ml(indent)
                                .px_2()
                                .py_1p5()
                                .rounded_md()
                                .bg(rgb(if is_sel {
                                    p.surface_elevated
                                } else {
                                    p.surface
                                }))
                                .border_1()
                                .border_color(rgb(if is_sel { p.accent } else { p.border }))
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap_1p5()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .min_w_0()
                                                .flex_1()
                                                .gap_1p5()
                                                .child(
                                                    Button::new(SharedString::from(format!(
                                                        "btn-mem-select-{}",
                                                        member.conversation_id
                                                    )))
                                                    .accessibility_id(SharedString::from(format!(
                                                        "member-target-{}",
                                                        member.name
                                                    )))
                                                    .ghost()
                                                    .compact()
                                                    .label(format!("@{}", member.name))
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.state.select_member_target(&m_sel);
                                                        this.refresh_recipient_preview(cx);
                                                        cx.notify();
                                                    })),
                                                )
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .px_1()
                                                        .rounded_sm()
                                                        .bg(rgb(p.bg))
                                                        .border_1()
                                                        .border_color(rgb(p.border))
                                                        .text_xs()
                                                        .text_color(rgb(status_badge.1))
                                                        .child(status_badge.0),
                                                )
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_xs()
                                                        .text_color(rgb(p.muted))
                                                        .child(member.harness.clone()),
                                                ),
                                        ),
                                )
                                .when(!member.description.trim().is_empty(), |el| {
                                    el.child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(p.muted))
                                            .child(sanitize_inline_text(&member.description)),
                                    )
                                })
                                .child(
                                    div()
                                        .flex()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_1()
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "btn-mem-focus-{}",
                                                member.conversation_id
                                            )))
                                            .accessibility_id(SharedString::from(format!(
                                                "btn-focus-{}",
                                                member.name
                                            )))
                                            .outline()
                                            .compact()
                                            .label("Focus")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.focus_member(&m_focus, cx);
                                            })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "btn-mem-dnd-{}",
                                                member.conversation_id
                                            )))
                                            .ghost()
                                            .compact()
                                            .label(if m_dnd_on { "DND✓" } else { "DND" })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.toggle_member_dnd(
                                                    m_dnd_name.clone(),
                                                    m_dnd_on,
                                                    cx,
                                                );
                                            })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "btn-mem-move-{}",
                                                member.conversation_id
                                            )))
                                            .ghost()
                                            .compact()
                                            .label("Grp")
                                            .tooltip("Move to group")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.state.group_dialog =
                                                    Some(GroupDialogMode::MoveMember {
                                                        conversation_id: m_move_cid.clone(),
                                                        member_name: m_move_name.clone(),
                                                    });
                                                cx.notify();
                                            })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "btn-mem-up-{}",
                                                member.conversation_id
                                            )))
                                            .ghost()
                                            .compact()
                                            .label("↑")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.reorder_member(&m_up_cid, -1, cx);
                                            })),
                                        )
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "btn-mem-dn-{}",
                                                member.conversation_id
                                            )))
                                            .ghost()
                                            .compact()
                                            .label("↓")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.reorder_member(&m_dn_cid, 1, cx);
                                            })),
                                        ),
                                ),
                        );
                }
            }
        }

        pane = pane.child(list);
        pane
    }

    #[allow(clippy::too_many_lines)]
    fn render_group_dialog(
        &self,
        dialog: &GroupDialogMode,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        match dialog {
            GroupDialogMode::Create { parent_name, .. } => {
                let heading = match parent_name {
                    Some(pn) => format!("New sub-group inside @{pn}"),
                    None => "New top-level group".to_string(),
                };
                div()
                    .mx_2()
                    .mb_1p5()
                    .p_2()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.accent))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(div().text_xs().text_color(rgb(p.text)).child(heading))
                    .child(Input::new(&self.group_name_input).small())
                    .child(
                        div()
                            .flex()
                            .gap_1p5()
                            .child(
                                Button::new("btn-group-dialog-save")
                                    .primary()
                                    .compact()
                                    .label("Create")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.submit_group_dialog(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("btn-group-dialog-cancel")
                                    .ghost()
                                    .compact()
                                    .label("Cancel")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.group_dialog = None;
                                        cx.notify();
                                    })),
                            ),
                    )
            }
            GroupDialogMode::Rename { current_name, .. } => div()
                .mx_2()
                .mb_1p5()
                .p_2()
                .rounded_md()
                .bg(rgb(p.surface_elevated))
                .border_1()
                .border_color(rgb(p.accent))
                .flex()
                .flex_col()
                .gap_1p5()
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(p.text))
                        .child(format!("Rename group @{current_name}")),
                )
                .child(Input::new(&self.group_name_input).small())
                .child(
                    div()
                        .flex()
                        .gap_1p5()
                        .child(
                            Button::new("btn-group-dialog-rename")
                                .primary()
                                .compact()
                                .label("Rename")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.submit_group_dialog(window, cx);
                                })),
                        )
                        .child(
                            Button::new("btn-group-dialog-cancel")
                                .ghost()
                                .compact()
                                .label("Cancel")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.group_dialog = None;
                                    cx.notify();
                                })),
                        ),
                ),
            GroupDialogMode::MoveMember {
                conversation_id,
                member_name,
            } => {
                let groups = self
                    .state
                    .snapshot
                    .as_ref()
                    .map_or_else(Vec::new, |s| s.groups.clone());
                let cid_none = conversation_id.clone();
                let mut box_el = div()
                    .mx_2()
                    .mb_1p5()
                    .p_2()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.accent))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.text))
                            .child(format!("Move @{member_name} to group:")),
                    );
                let mut row = div().flex().flex_wrap().gap_1();
                row = row.child(
                    Button::new("btn-move-ungrouped")
                        .outline()
                        .compact()
                        .label("Ungrouped")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.assign_member_to_group(cid_none.clone(), None, cx);
                        })),
                );
                for g in groups {
                    let cid_g = conversation_id.clone();
                    let gid = g.group_id.clone();
                    row = row.child(
                        Button::new(SharedString::from(format!("btn-move-to-{}", g.group_id)))
                            .outline()
                            .compact()
                            .label(format!("@{}", g.name))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.assign_member_to_group(cid_g.clone(), Some(gid.clone()), cx);
                            })),
                    );
                }
                row = row.child(
                    Button::new("btn-move-cancel")
                        .ghost()
                        .compact()
                        .label("Cancel")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.group_dialog = None;
                            cx.notify();
                        })),
                );
                box_el = box_el.child(row);
                box_el
            }
            GroupDialogMode::MoveGroup {
                group_id,
                group_name,
                expected_revision,
            } => {
                let groups = self
                    .state
                    .snapshot
                    .as_ref()
                    .map_or_else(Vec::new, |s| s.groups.clone());
                let gid_root = group_id.clone();
                let rev_root = *expected_revision;
                let mut box_el = div()
                    .mx_2()
                    .mb_1p5()
                    .p_2()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.accent))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.text))
                            .child(format!("Move group @{group_name} under:")),
                    );
                let mut row = div().flex().flex_wrap().gap_1();
                row = row.child(
                    Button::new("btn-movegroup-root")
                        .outline()
                        .compact()
                        .label("Root (Top-level)")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.reparent_group(gid_root.clone(), None, rev_root, cx);
                        })),
                );
                for g in groups {
                    if g.group_id == *group_id {
                        continue;
                    }
                    let gid_src = group_id.clone();
                    let target_pid = g.group_id.clone();
                    let rev_g = *expected_revision;
                    row = row.child(
                        Button::new(SharedString::from(format!(
                            "btn-movegroup-to-{}",
                            g.group_id
                        )))
                        .outline()
                        .compact()
                        .label(format!("@{}", g.name))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.reparent_group(
                                gid_src.clone(),
                                Some(target_pid.clone()),
                                rev_g,
                                cx,
                            );
                        })),
                    );
                }
                row = row.child(
                    Button::new("btn-movegroup-cancel")
                        .ghost()
                        .compact()
                        .label("Cancel")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.group_dialog = None;
                            cx.notify();
                        })),
                );
                box_el = box_el.child(row);
                box_el
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn render_composer(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let can_send = self.state.can_submit_composer();
        let connected = matches!(self.state.connection, ConnectionState::Connected);

        let mut box_el = div()
            .id("operator-composer")
            .flex_shrink_0()
            .w_full()
            .p_2()
            .bg(rgb(p.surface))
            .border_t_1()
            .border_color(rgb(p.border))
            .flex()
            .flex_col()
            .gap_1p5();

        // Explicit Mode Bar: `New Message` (Info 1 | Request 2) vs `Reply to #short_id`.
        match &self.state.composer_mode {
            ComposerMode::NewMessage { msg_type } => {
                let target_summary = if let Some(ref prev) = self.state.recipient_preview {
                    format!(
                        "→ {} ({} active, {} offline)",
                        self.state.target_tokens.join(" "),
                        prev.active_count,
                        prev.offline_count
                    )
                } else if self.state.target_tokens.is_empty() {
                    "Pick @member, @group, or @all".to_string()
                } else if self.state.preview_failed {
                    format!("→ {} (preview failed)", self.state.target_tokens.join(" "))
                } else {
                    format!("→ {} (resolving…)", self.state.target_tokens.join(" "))
                };
                let is_bcast = self
                    .state
                    .recipient_preview
                    .as_ref()
                    .is_some_and(|pr| pr.is_broadcast);

                box_el = box_el.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_1()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(p.accent_text))
                                        .child(target_summary),
                                )
                                .when(is_bcast, |el| {
                                    el.child(
                                        div()
                                            .px_1()
                                            .rounded_sm()
                                            .bg(ThemePalette::hsla(p.attention, 0.2))
                                            .text_xs()
                                            .text_color(rgb(p.attention_text))
                                            .child("Broadcast"),
                                    )
                                }),
                        )
                        .child({
                            let mut info_btn = Button::new("btn-type-info")
                                .accessibility_id("btn-type-info")
                                .compact()
                                .label("Info")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.composer_mode = ComposerMode::NewMessage {
                                        msg_type: MessageType::Fyi,
                                    };
                                    this.state.pending_send_op_id = None;
                                    cx.notify();
                                }));
                            info_btn = if *msg_type == MessageType::Fyi {
                                info_btn.primary()
                            } else {
                                info_btn.outline()
                            };
                            let mut req_btn = Button::new("btn-type-request")
                                .accessibility_id("btn-type-request")
                                .compact()
                                .label("Request")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.composer_mode = ComposerMode::NewMessage {
                                        msg_type: MessageType::Request,
                                    };
                                    this.state.pending_send_op_id = None;
                                    cx.notify();
                                }));
                            req_btn = if *msg_type == MessageType::Request {
                                req_btn.primary()
                            } else {
                                req_btn.outline()
                            };
                            div()
                                .flex()
                                .flex_shrink_0()
                                .gap_1()
                                .child(info_btn)
                                .child(req_btn)
                        }),
                );
            }
            ComposerMode::ReplyTo {
                short_id,
                parent_sender,
                effective_recipients,
            } => {
                box_el = box_el.child(
                    div()
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(ThemePalette::hsla(p.reply, 0.14))
                        .border_1()
                        .border_color(rgb(p.reply))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_1()
                        .child(div().text_xs().text_color(rgb(p.reply_text)).child(format!(
                            "Reply to #{short_id} (@{parent_sender} → {})",
                            effective_recipients.join(", ")
                        )))
                        .child(
                            Button::new("btn-cancel-reply-mode")
                                .ghost()
                                .compact()
                                .label("Cancel")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.state.composer_mode = ComposerMode::default();
                                    this.state.pending_send_op_id = None;
                                    cx.notify();
                                })),
                        ),
                );
            }
        }

        if let Some(ref stale) = self.state.preview_stale_notice {
            box_el = box_el.child(
                div()
                    .text_xs()
                    .text_color(rgb(p.attention_text))
                    .child(stale.clone()),
            );
        }

        // Always render the uncertain-op status bar whenever `uncertain_op_id` is set, even if
        // `composer_error` was cleared by editing the draft or refreshing preview (`R2-High2`)!
        if let Some(ref oid) = self.state.uncertain_op_id {
            let msg = self
                .state
                .composer_error
                .clone()
                .unwrap_or_else(|| format!("Send ({oid}) outcome uncertain — check status."));
            box_el = box_el.child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_1p5()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(rgb(p.urgent_text))
                            .child(sanitize_inline_text(&msg)),
                    )
                    .child(
                        div().flex_shrink_0().child(
                            Button::new("btn-check-op-status")
                                .accessibility_id("btn-check-op-status")
                                .outline()
                                .compact()
                                .label("Check op")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.check_uncertain_op(window, cx);
                                })),
                        ),
                    ),
            );
        } else if let Some(ref err) = self.state.composer_error {
            box_el = box_el.child(
                div()
                    .text_xs()
                    .text_color(rgb(p.urgent_text))
                    .child(sanitize_inline_text(err)),
            );
        }

        box_el = box_el.child(
            div()
                .flex()
                .items_center()
                .gap_1p5()
                .child(
                    div()
                        .flex_1()
                        .child(Input::new(&self.composer_input).small()),
                )
                .child(
                    Button::new("btn-send-mail")
                        .accessibility_id("btn-send-mail")
                        .accessibility_label("Send Operator Mail")
                        .primary()
                        .compact()
                        .disabled(!can_send || !connected)
                        .label(if self.state.composer_sending {
                            "Sending…"
                        } else {
                            "Send"
                        })
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.submit_composer(window, cx);
                        })),
                ),
        );

        box_el
    }

    #[allow(clippy::too_many_lines)]
    fn render_stream_and_inspector(
        &self,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let filtered = self.state.filtered_events();
        let has_filters = self.state.stream_filter != StreamFilter::All
            || !self.state.stream_search.trim().is_empty();

        let mut pane = div()
            .id("stream-pane")
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .overflow_hidden();

        // Filter chips + search input.
        let mut chip_row = div()
            .px_2()
            .pt_1p5()
            .pb_1()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_1();
        for f in StreamFilter::ALL {
            let mut chip_btn = Button::new(SharedString::from(format!("btn-filter-{}", f.label())))
                .accessibility_id(SharedString::from(format!("filter-{}", f.label())))
                .compact()
                .label(f.label())
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state.stream_filter = f;
                    cx.notify();
                }));
            chip_btn = if self.state.stream_filter == f {
                chip_btn.primary()
            } else {
                chip_btn.outline()
            };
            chip_row = chip_row.child(chip_btn);
        }
        pane = pane.child(chip_row).child(
            div()
                .px_2()
                .pb_1p5()
                .child(Input::new(&self.search_input).small()),
        );

        // Detail Inspector Drawer (if open) — tracked by ID, `Esc` restores filter & scroll!
        if let Some(ref detail) = self.state.inspected {
            pane = pane.child(Self::render_inspector_drawer(detail, p, cx));
        }

        if filtered.is_empty() {
            return pane.child(
                div()
                    .id("stream-empty-state")
                    .m_2()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(p.surface))
                    .border_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.muted))
                            .child(if has_filters {
                                "No matching events for current filters."
                            } else {
                                "No events recorded yet."
                            }),
                    )
                    .when(has_filters, |el| {
                        el.child(
                            Button::new("btn-clear-stream-filters")
                                .accessibility_id("btn-clear-stream-filters")
                                .outline()
                                .compact()
                                .label("Clear filters")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.state.stream_filter = StreamFilter::All;
                                    this.state.stream_search.clear();
                                    this.search_input
                                        .update(cx, |inp, cx| inp.set_value("", window, cx));
                                    cx.notify();
                                })),
                        )
                    }),
            );
        }

        let mut list = div()
            .id("stream-scroll")
            .flex_1()
            .overflow_y_scroll()
            .px_2()
            .pb_2()
            .flex()
            .flex_col()
            .gap_1();

        for ev in filtered.into_iter().take(120) {
            let short_id_opt = ev
                .payload
                .get("short_id")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let sender = ev
                .payload
                .get("sender")
                .or_else(|| ev.payload.get("sender_name"))
                .and_then(|v| v.as_str())
                .unwrap_or("broker");
            let preview = ev
                .payload
                .get("body_preview")
                .or_else(|| ev.payload.get("preview"))
                .or_else(|| ev.payload.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");

            let kind_color = match ev.event_kind.as_str() {
                "alert_sent" | "delivery_unknown" => p.urgent_text,
                "obligation_owed" | "confirmation_created" => p.attention_text,
                "message_replied" | "operator_reply_received" => p.reply_text,
                _ => p.accent_text,
            };

            let inspect_sid = short_id_opt.clone();
            list = list.child(
                div()
                    .id(SharedString::from(format!("stream-ev-{}", ev.seq)))
                    .px_2()
                    .py_1()
                    .rounded_sm()
                    .bg(rgb(p.surface))
                    .border_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(p.muted))
                                            .child(format!("#{}", ev.seq)),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(gpui_kit::FontWeight::MEDIUM)
                                            .text_color(rgb(kind_color))
                                            .child(ev.event_kind.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(p.text))
                                            .child(sanitize_inline_text(sender)),
                                    )
                                    .when_some(short_id_opt, |el, sid| {
                                        el.child(
                                            div()
                                                .text_xs()
                                                .text_color(rgb(p.reply_text))
                                                .child(format!("#{sid}")),
                                        )
                                    }),
                            )
                            .when(!preview.is_empty(), |el| {
                                el.child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(p.muted))
                                        .child(sanitize_inline_text(preview)),
                                )
                            }),
                    )
                    .when_some(inspect_sid, |el, sid| {
                        el.child(
                            Button::new(SharedString::from(format!("btn-inspect-ev-{}", ev.seq)))
                                .ghost()
                                .compact()
                                .label("Show")
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.inspect_message(&sid, cx);
                                })),
                        )
                    }),
            );
        }

        pane = pane.child(list);
        pane
    }

    #[allow(clippy::too_many_lines)]
    fn render_inspector_drawer(
        detail: &InspectedDetail,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        match detail {
            InspectedDetail::Message {
                short_id,
                loaded,
                error,
            } => {
                let bare_id = short_id.clone();
                let mut box_el = div()
                    .id("inspector-drawer")
                    .mx_2()
                    .mb_1p5()
                    .p_2p5()
                    .rounded_md()
                    .bg(rgb(p.surface_elevated))
                    .border_1()
                    .border_color(rgb(p.accent))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                    .text_color(rgb(p.text))
                                    .child(format!("Message #{short_id}")),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap_1()
                                    .child(
                                        Button::new("btn-inspector-copy-id")
                                            .accessibility_id("btn-inspector-copy-id")
                                            .outline()
                                            .compact()
                                            .label("Copy ID")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                // Always copy BARE short ID per ADR-0003!
                                                copy_to_clipboard(&bare_id);
                                                this.state.notice = Some(ActionNotice {
                                                    level: NoticeLevel::Info,
                                                    message: format!("Copied bare ID `{bare_id}`."),
                                                    copyable_cmd: None,
                                                });
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        Button::new("btn-inspector-close")
                                            .accessibility_id("btn-inspector-close")
                                            .ghost()
                                            .compact()
                                            .label("Esc")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.state.inspected = None;
                                                cx.notify();
                                            })),
                                    ),
                            ),
                    );

                if let Some(err) = error {
                    box_el = box_el.child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.urgent_text))
                            .child(sanitize_inline_text(err)),
                    );
                } else if let Some(shown) = loaded {
                    let reply_sid = shown.short_id.clone();
                    let reply_sender = shown.sender_name.clone();
                    box_el = box_el
                        .child(div().text_xs().text_color(rgb(p.muted)).child(format!(
                            "From {} · type {}",
                            shown.sender_name,
                            shown.msg_type.as_u8()
                        )))
                        .child(
                            div()
                                .p_2()
                                .rounded_sm()
                                .bg(rgb(p.bg))
                                .text_xs()
                                .text_color(rgb(p.text))
                                .child(shown.body.as_deref().map_or_else(
                                    || "[body purged]".to_string(),
                                    sanitize_inline_text,
                                )),
                        );
                    if !shown.deliveries.is_empty() {
                        let mut dlv_box = div().flex().flex_col().gap_0p5();
                        for d in &shown.deliveries {
                            dlv_box = dlv_box.child(
                                div().text_xs().text_color(rgb(p.muted)).child(format!(
                                    "→ @{}: {:?} (paused={}, dnd={})",
                                    d.recipient_name, d.status, d.holds.paused, d.holds.dnd
                                )),
                            );
                        }
                        box_el = box_el.child(dlv_box);
                    }
                    box_el = box_el.child(
                        div().flex().gap_1p5().child(
                            Button::new("btn-inspector-reply")
                                .primary()
                                .compact()
                                .label("Reply")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.state.prime_reply_mode(
                                        reply_sid.clone(),
                                        reply_sender.clone(),
                                        vec![format!("@{reply_sender}")],
                                    );
                                    this.composer_input
                                        .update(cx, |inp, cx| inp.focus(window, cx));
                                    cx.notify();
                                })),
                        ),
                    );
                } else {
                    box_el = box_el.child(
                        div()
                            .text_xs()
                            .text_color(rgb(p.muted))
                            .child("Loading full message…"),
                    );
                }
                box_el
            }
            InspectedDetail::Alert(a) => div()
                .id("inspector-drawer")
                .mx_2()
                .mb_1p5()
                .p_2p5()
                .rounded_md()
                .bg(rgb(p.surface_elevated))
                .border_1()
                .border_color(rgb(p.urgent))
                .child(format!(
                    "Alert {} ({}): {}",
                    a.alert_id, a.urgency, a.message
                )),
            InspectedDetail::OperatorReply(r) => div()
                .id("inspector-drawer")
                .mx_2()
                .mb_1p5()
                .p_2p5()
                .rounded_md()
                .bg(rgb(p.surface_elevated))
                .border_1()
                .border_color(rgb(p.reply))
                .child(format!(
                    "Reply #{} from @{}: {}",
                    r.short_id, r.sender_name, r.body_preview
                )),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn render_confirmation_modal(
        &self,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement> {
        let detail = self.state.active_confirmation_detail.as_ref()?;
        let cid_app = detail.confirmation_id.clone();
        let bind_app = detail.binding_sha256.clone();
        let cid_deny = detail.confirmation_id.clone();
        let bind_deny = detail.binding_sha256.clone();
        let cid_rev = detail.confirmation_id.clone();

        let pretty_payload = detail.display_json.as_ref().map_or_else(
            || "[missing structured payload — inline approval refused]".to_string(),
            |v| escape_visible_controls(&serde_json::to_string_pretty(v).unwrap_or_default()),
        );
        let now = now_ms();
        let modal_disarmed = self.state.is_modal_disarmed(now);
        let modal_obsolete = self.state.modal_obsolete || detail.status == "obsolete";
        // Fail closed if `complete` is missing OR false (`R2-Low9`).
        let payload_complete = detail
            .display_json
            .as_ref()
            .is_some_and(|v| v.get("complete").and_then(serde_json::Value::as_bool) == Some(true));
        let can_approve = detail.status == "pending"
            && !modal_obsolete
            && !modal_disarmed
            && detail.initiator_surface != "companion"
            && payload_complete;
        let can_deny = detail.status == "pending" && !modal_obsolete && !modal_disarmed;

        Some(
            div()
                .id("confirmation-detail-modal")
                .occlude()
                .absolute()
                .inset_0()
                .bg(ThemePalette::hsla(p.bg, 0.88))
                .flex()
                .items_center()
                .justify_center()
                .p_4()
                .child(
                    div()
                        .w_full()
                        .max_w(px(520.0))
                        .p_4()
                        .rounded_lg()
                        .bg(rgb(p.surface))
                        .border_1()
                        .border_color(rgb(p.attention))
                        .flex()
                        .flex_col()
                        .gap_2p5()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                        .text_color(rgb(p.attention_text))
                                        .child(format!(
                                            "Confirm {} ({})",
                                            detail.action_kind, detail.confirmation_id
                                        )),
                                )
                                .child(
                                    Button::new("btn-close-cfm-modal")
                                        .ghost()
                                        .compact()
                                        .label("Close (Esc)")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.state.active_confirmation_detail = None;
                                            this.state.modal_obsolete = false;
                                            cx.notify();
                                        })),
                                ),
                        )
                        .child(div().text_xs().text_color(rgb(p.muted)).child(format!(
                            "Status: {} · Initiator: {} · Binding: {}..",
                            detail.status,
                            detail.initiator_surface,
                            &detail.binding_sha256[..detail.binding_sha256.len().min(16)]
                        )))
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(p.text))
                                .child(escape_visible_controls(&detail.display_summary)),
                        )
                        .child(
                            div()
                                .id("cfm-payload-scroll")
                                .max_h(px(220.0))
                                .overflow_y_scroll()
                                .p_2()
                                .rounded_sm()
                                .bg(rgb(p.bg))
                                .border_1()
                                .border_color(rgb(p.border))
                                .text_xs()
                                .text_color(rgb(p.text))
                                .child(pretty_payload),
                        )
                        .when(modal_obsolete, |el| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(p.urgent_text))
                                    .child("Confirmation expired or resolved — actions disabled."),
                            )
                        })
                        .when(!modal_obsolete && modal_disarmed, |el| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(p.muted))
                                    .child("Anti-misclick safety pause (400ms)…"),
                            )
                        })
                        .when_some(self.state.confirmation_detail_error.clone(), |el, err| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(p.urgent_text))
                                    .child(sanitize_inline_text(&err)),
                            )
                        })
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .when(detail.status == "pending" || modal_obsolete, |el| {
                                    el.child(
                                        Button::new("btn-modal-approve")
                                            .accessibility_id("btn-modal-approve")
                                            .primary()
                                            .disabled(!can_approve)
                                            .label("Approve")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.submit_confirmation_decision(
                                                    cid_app.clone(),
                                                    bind_app.clone(),
                                                    ConfirmationDecisionKind::Approve,
                                                    cx,
                                                );
                                            })),
                                    )
                                    .child(
                                        Button::new("btn-modal-deny")
                                            .accessibility_id("btn-modal-deny")
                                            .danger()
                                            .disabled(!can_deny)
                                            .label("Deny")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.submit_confirmation_decision(
                                                    cid_deny.clone(),
                                                    bind_deny.clone(),
                                                    ConfirmationDecisionKind::Deny,
                                                    cx,
                                                );
                                            })),
                                    )
                                })
                                .when(!modal_obsolete && detail.status == "confirmed", |el| {
                                    el.child(
                                        div()
                                            .text_xs()
                                            .text_color(rgb(p.accent_text))
                                            .child("Approved — waiting for initiator"),
                                    )
                                    .child(
                                        Button::new("btn-modal-revoke")
                                            .accessibility_id("btn-modal-revoke")
                                            .danger()
                                            .label("Revoke Grant")
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.revoke_confirmation(cid_rev.clone(), cx);
                                            })),
                                    )
                                }),
                        ),
                ),
        )
    }

    #[allow(clippy::too_many_lines)]
    fn render_palette_overlay(
        &self,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement> {
        if !self.state.palette_open {
            return None;
        }
        let paused = self.state.snapshot.as_ref().is_some_and(|s| s.paused);
        let muted = self.state.snapshot.as_ref().is_some_and(|s| s.alerts_muted);

        let mut list = div().flex().flex_col().gap_1();
        list = list
            .child(
                Button::new("pal-toggle-pause")
                    .ghost()
                    .label(if paused {
                        "Resume Yard Delivery"
                    } else {
                        "Pause Yard Delivery"
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.palette_open = false;
                        this.toggle_pause(cx);
                    })),
            )
            .child(
                Button::new("pal-toggle-mute")
                    .ghost()
                    .label(if muted {
                        "Unmute Human Alerts"
                    } else {
                        "Mute Human Alerts"
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.palette_open = false;
                        this.toggle_mute(cx);
                    })),
            )
            .child(
                Button::new("pal-resync")
                    .ghost()
                    .label("Resync WatchSnapshot")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.palette_open = false;
                        this.request_resync();
                        cx.notify();
                    })),
            );
        for t in ThemeId::ALL {
            list = list.child(
                Button::new(SharedString::from(format!("pal-theme-{}", t.label())))
                    .ghost()
                    .label(format!(
                        "Theme: {}{}",
                        t.label(),
                        if t == self.state.theme {
                            " (active)"
                        } else {
                            ""
                        }
                    ))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.palette_open = false;
                        this.set_theme(t, cx);
                    })),
            );
        }

        Some(
            div()
                .id("command-palette-overlay")
                .occlude()
                .absolute()
                .inset_0()
                .bg(ThemePalette::hsla(p.bg, 0.78))
                .flex()
                .items_start()
                .justify_center()
                .pt_12()
                .px_4()
                .child(
                    div()
                        .w_full()
                        .max_w(px(360.0))
                        .p_3()
                        .rounded_lg()
                        .bg(rgb(p.surface))
                        .border_1()
                        .border_color(rgb(p.accent))
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(gpui_kit::FontWeight::SEMIBOLD)
                                        .text_color(rgb(p.text))
                                        .child("Command Palette (⌘K)"),
                                )
                                .child(
                                    Button::new("btn-close-palette")
                                        .ghost()
                                        .compact()
                                        .label("Esc")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.state.palette_open = false;
                                            cx.notify();
                                        })),
                                ),
                        )
                        .child(list),
                ),
        )
    }
}

impl Render for CompanionView {
    #[allow(clippy::too_many_lines)]
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.state.theme.palette();
        let win_w = f32::from(window.viewport_size().width);
        let tier = WidthTier::from_width(win_w);

        let mut root = div()
            .id("callyard-companion-root")
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|this, _: &TabRoster, _, cx| {
                this.state.active_tab = ActiveTab::Roster;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabStream, _, cx| {
                this.state.active_tab = ActiveTab::Stream;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TabGraph, _, cx| {
                this.state.active_tab = ActiveTab::Graph;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TogglePalette, _, cx| {
                this.state.palette_open = !this.state.palette_open;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &FocusComposer, window, cx| {
                this.composer_input
                    .update(cx, |inp, cx| inp.focus(window, cx));
            }))
            .on_action(cx.listener(|this, _: &SubmitComposer, window, cx| {
                // Never fire Composer/Roster shortcuts while a modal or palette overlay is open (`R2-Low2`)!
                if this.state.active_confirmation_detail.is_some()
                    || this.state.palette_open
                    || this.state.group_dialog.is_some()
                {
                    return;
                }
                this.submit_composer(window, cx);
            }))
            .on_action(cx.listener(|this, _: &ReorderMemberUp, _, cx| {
                if this.state.active_confirmation_detail.is_some()
                    || this.state.palette_open
                    || this.state.group_dialog.is_some()
                {
                    return;
                }
                if let Some(cid) = this.state.selected_member_conv_id.clone() {
                    this.reorder_member(&cid, -1, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ReorderMemberDown, _, cx| {
                if this.state.active_confirmation_detail.is_some()
                    || this.state.palette_open
                    || this.state.group_dialog.is_some()
                {
                    return;
                }
                if let Some(cid) = this.state.selected_member_conv_id.clone() {
                    this.reorder_member(&cid, 1, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &DismissOverlay, _, cx| {
                if this.state.palette_open {
                    this.state.palette_open = false;
                } else if this.state.active_confirmation_detail.is_some() {
                    this.state.active_confirmation_detail = None;
                    this.state.modal_obsolete = false;
                } else if this.state.group_dialog.is_some() {
                    this.state.group_dialog = None;
                } else if this.state.inspected.is_some() {
                    this.state.inspected = None;
                }
                cx.notify();
            }))
            .relative()
            .size_full()
            .bg(rgb(p.bg))
            .text_color(rgb(p.text))
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(self.render_header(tier, p, cx))
            .child(self.render_banners(p, cx));

        if tier == WidthTier::WideSplit {
            // Wide Two-Column Workspace (`>= 680px`):
            // Left (`330px`): Attention + Groups & Roster + Pinned Composer
            // Right (flex): Top Live 2D Switchboard Canvas + Bottom Live Stream & Detail Inspector
            let left_col = div()
                .w(px(330.0))
                .h_full()
                .min_h_0()
                .border_r_1()
                .border_color(rgb(p.border))
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(self.render_attention_strip(168.0, p, cx))
                .child(self.render_roster_pane(p, cx))
                .child(self.render_composer(p, cx));

            let right_col = div()
                .flex_1()
                .h_full()
                .min_h_0()
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(self.render_canvas_section(220.0, p, cx))
                .child(self.render_stream_and_inspector(p, cx));

            root = root.child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .flex_row()
                    .overflow_hidden()
                    .child(left_col)
                    .child(right_col),
            );
        } else {
            // Single-column modes (`300–319px`, `320–440px`, `441–679px`):
            // Body strictly shrinks/scrolls (`flex_1().min_h_0().overflow_hidden()`) while the
            // Composer stays pinned on-screen as a `flex_shrink_0` footer (`M5`)!
            let mut body = div()
                .flex_1()
                .min_h_0()
                .w_full()
                .flex()
                .flex_col()
                .overflow_hidden()
                .child(self.render_attention_strip(118.0, p, cx));

            if tier != WidthTier::CompactNarrow {
                let canvas_h = if tier == WidthTier::MediumSingle {
                    160.0
                } else {
                    104.0
                };
                body = body.child(self.render_canvas_section(canvas_h, p, cx));
            }

            // Tab switcher (`Roster | Stream`, plus `Graph` tab at `300–319px`).
            let mut roster_tab = Button::new("tab-roster")
                .accessibility_id("tab-roster")
                .compact()
                .label("Roster")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.active_tab = ActiveTab::Roster;
                    cx.notify();
                }));
            roster_tab = if self.state.active_tab == ActiveTab::Roster {
                roster_tab.primary()
            } else {
                roster_tab.outline()
            };
            let mut stream_tab = Button::new("tab-stream")
                .accessibility_id("tab-stream")
                .compact()
                .label("Stream")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.active_tab = ActiveTab::Stream;
                    cx.notify();
                }));
            stream_tab = if self.state.active_tab == ActiveTab::Stream {
                stream_tab.primary()
            } else {
                stream_tab.outline()
            };

            let mut tabs = div()
                .flex_shrink_0()
                .px_2()
                .pt_1p5()
                .pb_1()
                .flex()
                .items_center()
                .gap_1()
                .child(roster_tab)
                .child(stream_tab);

            if tier == WidthTier::CompactNarrow {
                let mut graph_tab = Button::new("tab-graph")
                    .accessibility_id("tab-graph")
                    .compact()
                    .label("Graph")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.active_tab = ActiveTab::Graph;
                        cx.notify();
                    }));
                graph_tab = if self.state.active_tab == ActiveTab::Graph {
                    graph_tab.primary()
                } else {
                    graph_tab.outline()
                };
                tabs = tabs.child(graph_tab);
            }
            body = body.child(tabs);

            match self.state.active_tab {
                ActiveTab::Roster => {
                    body = body.child(self.render_roster_pane(p, cx));
                }
                ActiveTab::Stream => {
                    body = body.child(self.render_stream_and_inspector(p, cx));
                }
                ActiveTab::Graph => {
                    body = body.child(self.render_canvas_section(200.0, p, cx));
                }
            }

            root = root.child(body).child(self.render_composer(p, cx));
        }

        if let Some(modal) = self.render_confirmation_modal(p, cx) {
            root = root.child(modal);
        }
        if let Some(palette) = self.render_palette_overlay(p, cx) {
            root = root.child(palette);
        }

        // Keep wall clock helper used.
        let _ = wall_epoch_secs;
        let _ = ErrorCode::Forbidden;
        root
    }
}
