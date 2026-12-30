//! Live 120fps 2D Metal Switchboard Traffic Canvas (`SIDEBAR_DESIGN_SPEC.md` §4.4, `M4.5a-05`).
//!
//! Renders a high-DPI architectural switchboard schematic keyed strictly by `conversation_id`
//! (immune to mid-flight member renames):
//! - Precision `16px` sub-grid + `48px` calibration grid with machined `+` crosshairs and corner
//!   frame reticles.
//! - Dashed architectural group cluster frames with corner brackets and crisp inline Metal
//!   micro-labels (`@backend`, `@frontend`).
//! - Central `OP` switchboard hub + precision concentric session nodes (`IDLE`, `BUSY`,
//!   `APPROVAL`, `DND`, `OFFLINE`) with inline `@name` micro-labels so the canvas reads cleanly
//!   without wasting vertical height on a redundant chip bar.
//! - 120fps multi-layer fiber-optic Bézier splines with tapered 6-stage photon comet tails and
//!   expanding arrival ripple rings (`Reduce Motion` switches gracefully to static `1.5s` traces).
//! - Direct geometric pointer hit-testing over every node, active pulse arc, and group cluster.

use std::cell::RefCell;
use std::collections::HashMap;
use std::f32::consts::PI;
use std::rc::Rc;

use callyard_protocol::{GroupSummary, MemberSummary, sanitize_inline_text};
use gpui_kit::prelude::*;
use gpui_kit::{
    App, Bounds, Corners, Edges, FontWeight, Hsla, MouseButton, MouseDownEvent, PathBuilder,
    Pixels, Point, SharedString, Size, TextAlign, TextRun, Window, canvas, div, fill, point, px,
    rgb,
};

use crate::state::{TrafficKind, TrafficPulse};
use crate::theme::ThemePalette;

/// Positioned node on the 2D Switchboard Canvas, strictly keyed by `conversation_id`.
#[derive(Debug, Clone)]
pub struct CanvasNodeLayout {
    pub conversation_id: String,
    pub name: String,
    pub status: String,
    pub attachment_state: String,
    pub dnd_active: bool,
    pub group_id: Option<String>,
    pub center: Point<Pixels>,
    pub radius: f32,
}

/// Visual enclosure rect for a group cluster on the canvas.
#[derive(Debug, Clone)]
pub struct CanvasClusterRect {
    pub group_id: String,
    pub name: String,
    pub bounds: Bounds<Pixels>,
}

/// Complete deterministic layout computed for a given canvas bounding box.
#[derive(Debug, Clone)]
pub struct SwitchboardLayout {
    pub operator_center: Point<Pixels>,
    pub nodes: Vec<CanvasNodeLayout>,
    pub node_by_conv: HashMap<String, usize>,
    pub clusters: Vec<CanvasClusterRect>,
}

/// Deterministically lays out the `OP` hub, group clusters, and member nodes inside `bounds`.
#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
pub fn compute_switchboard_layout(
    bounds: Bounds<Pixels>,
    members: &[MemberSummary],
    groups: &[GroupSummary],
) -> SwitchboardLayout {
    let w = f32::from(bounds.size.width).max(120.0);
    let h = f32::from(bounds.size.height).max(88.0);
    let ox = f32::from(bounds.origin.x);
    let oy = f32::from(bounds.origin.y);

    let wide = w >= 360.0;
    let operator_center = if wide {
        point(px(ox + 44.0), px(oy + h * 0.5))
    } else {
        point(px(ox + w * 0.5), px(oy + 17.0))
    };

    // Sort deterministically by `(group_id, display_order, conversation_id)` so layout stays
    // rock-steady across snapshots and renames!
    let mut sorted: Vec<&MemberSummary> = members.iter().collect();
    sorted.sort_by(|a, b| {
        a.group_id
            .cmp(&b.group_id)
            .then_with(|| a.display_order.cmp(&b.display_order))
            .then_with(|| a.conversation_id.cmp(&b.conversation_id))
    });

    let count = sorted.len();
    let mut nodes = Vec::with_capacity(count);
    let mut node_by_conv = HashMap::with_capacity(count);

    for (idx, m) in sorted.iter().enumerate() {
        let frac = if count <= 1 {
            0.5
        } else {
            idx as f32 / (count - 1) as f32
        };

        let center = if wide {
            // Precision two-tier switchboard constellation fanning rightward from the OP hub.
            let rx = (w - 130.0).max(76.0) * 0.44;
            let ry = (h - 54.0).max(38.0) * 0.42;
            let cx = ox + 98.0 + (w - 138.0).max(60.0) * 0.52;
            let cy = oy + h * 0.5;
            let angle = if count == 1 {
                0.0
            } else {
                -0.80 * PI * 0.5 + frac * (0.80 * PI)
            };
            let tier_scale = if count > 6 && idx % 2 == 1 { 0.66 } else { 1.0 };
            point(
                px(cx + rx * tier_scale * angle.cos()),
                px(cy + ry * tier_scale * angle.sin()),
            )
        } else {
            // Sleek horizontal arc beneath OP hub with guaranteed clearance for inline `@name` tags.
            let pad_x = 38.0;
            let span_x = (w - pad_x * 2.0).max(40.0);
            let x = ox + pad_x + frac * span_x;
            let arch = if count <= 2 {
                0.0
            } else {
                ((frac - 0.5) * 2.0).powi(2) * 12.0
            };
            let row_offset = if count > 5 && idx % 2 == 1 {
                -18.0
            } else {
                0.0
            };
            let y = oy + (h - 22.0 - arch + row_offset).clamp(52.0, h - 18.0);
            point(px(x), px(y))
        };

        node_by_conv.insert(m.conversation_id.clone(), nodes.len());
        nodes.push(CanvasNodeLayout {
            conversation_id: m.conversation_id.clone(),
            name: sanitize_inline_text(&m.name),
            status: m.status.clone(),
            attachment_state: m.attachment_state.clone(),
            dnd_active: m.dnd_until.is_some(),
            group_id: m.group_id.clone(),
            center,
            radius: if wide { 8.0 } else { 6.5 },
        });
    }

    // Build bounding cluster boxes for groups containing >= 1 positioned node.
    let mut clusters = Vec::new();
    for g in groups {
        let mut min_x = f32::INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        let mut matched = 0usize;
        for n in &nodes {
            if n.group_id.as_deref() == Some(g.group_id.as_str()) {
                let cx = f32::from(n.center.x);
                let cy = f32::from(n.center.y);
                min_x = min_x.min(cx - n.radius - 16.0);
                min_y = min_y.min(cy - n.radius - if wide { 17.0 } else { 18.0 });
                max_x = max_x.max(cx + n.radius + 16.0);
                max_y = max_y.max(cy + n.radius + 16.0);
                matched += 1;
            }
        }
        if matched > 0 && min_x.is_finite() {
            // Ensure cluster box is wide enough for its inline `@group` pill label inside the frame.
            let min_label_w = ((g.name.len() + 1) as f32 * 6.4 + 14.0).min((w - 10.0).max(24.0));
            let cur_w = max_x - min_x;
            if cur_w < min_label_w {
                let extra = (min_label_w - cur_w) * 0.5;
                min_x -= extra;
                max_x += extra;
            }
            // Clamp cluster bounds cleanly inside canvas frame with 4px inset while preserving min_label_w.
            let mut x0 = min_x.max(ox + 4.0);
            let mut x1 = max_x.min(ox + w - 4.0);
            if x1 - x0 < min_label_w {
                x0 = (x1 - min_label_w).max(ox + 4.0);
                x1 = (x0 + min_label_w).min(ox + w - 4.0);
            }
            let y0 = min_y.max(oy + 4.0);
            let y1 = max_y.min(oy + h - 4.0);
            clusters.push(CanvasClusterRect {
                group_id: g.group_id.clone(),
                name: sanitize_inline_text(&g.name),
                bounds: Bounds::new(
                    point(px(x0), px(y0)),
                    Size::new(px((x1 - x0).max(24.0)), px((y1 - y0).max(24.0))),
                ),
            });
        }
    }

    SwitchboardLayout {
        operator_center,
        nodes,
        node_by_conv,
        clusters,
    }
}

fn quad_bezier_point(
    p0: Point<Pixels>,
    ctrl: Point<Pixels>,
    p1: Point<Pixels>,
    t: f32,
) -> Point<Pixels> {
    let inv = 1.0 - t;
    let x =
        inv * inv * f32::from(p0.x) + 2.0 * inv * t * f32::from(ctrl.x) + t * t * f32::from(p1.x);
    let y =
        inv * inv * f32::from(p0.y) + 2.0 * inv * t * f32::from(ctrl.y) + t * t * f32::from(p1.y);
    point(px(x), px(y))
}

fn curve_control_point(p0: Point<Pixels>, p1: Point<Pixels>, arc_lift: f32) -> Point<Pixels> {
    let x0 = f32::from(p0.x);
    let y0 = f32::from(p0.y);
    let x1 = f32::from(p1.x);
    let y1 = f32::from(p1.y);
    let mx = f32::midpoint(x0, x1);
    let my = f32::midpoint(y0, y1);
    let dx = x1 - x0;
    let dy = y1 - y0;
    let len = (dx * dx + dy * dy).sqrt().max(1.0);
    let nx = -dy / len;
    let ny = dx / len;
    point(px(mx + nx * arc_lift), px(my + ny * arc_lift))
}

#[allow(clippy::cast_precision_loss)]
pub(crate) fn pulse_control_point(
    from_pt: Point<Pixels>,
    to_pt: Point<Pixels>,
    is_group_wave: bool,
    branch_idx: usize,
) -> Point<Pixels> {
    let lift = if is_group_wave {
        -20.0 - (branch_idx as f32 * 4.5)
    } else {
        -16.0
    };
    curve_control_point(from_pt, to_pt, lift)
}

fn pulse_color(kind: TrafficKind, palette: ThemePalette) -> u32 {
    match kind {
        TrafficKind::Info => palette.accent,
        TrafficKind::Request => palette.attention,
        TrafficKind::Reply | TrafficKind::OperatorReply => palette.reply,
        TrafficKind::Alert | TrafficKind::DeliveryUnknown => palette.urgent,
    }
}

fn node_status_color(node: &CanvasNodeLayout, palette: ThemePalette) -> u32 {
    if node.status != "active" {
        return palette.muted;
    }
    if node
        .attachment_state
        .eq_ignore_ascii_case("waiting_approval")
    {
        return palette.urgent;
    }
    if node.dnd_active {
        return palette.attention;
    }
    if node.attachment_state.eq_ignore_ascii_case("working") {
        return palette.reply;
    }
    palette.accent
}

#[allow(clippy::too_many_arguments)]
fn paint_micro_label(
    text: &str,
    center_x: f32,
    top_y: f32,
    font_size_px: f32,
    color: Hsla,
    bold: bool,
    window: &mut Window,
    cx: &mut App,
) {
    let label: SharedString = text.to_string().into();
    let mut font = window.text_style().font();
    font.weight = if bold {
        FontWeight::SEMIBOLD
    } else {
        FontWeight::MEDIUM
    };
    let run = TextRun {
        len: label.len(),
        font,
        color,
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let shaped = window
        .text_system()
        .shape_line(label, px(font_size_px), &[run], None);
    let origin = point(px(center_x - f32::from(shaped.width) * 0.5), px(top_y));
    let _ = shaped.paint(
        origin,
        px(font_size_px * 1.2),
        TextAlign::Left,
        None,
        window,
        cx,
    );
}

fn paint_micro_label_left(
    text: &str,
    left_x: f32,
    top_y: f32,
    font_size_px: f32,
    color: Hsla,
    window: &mut Window,
    cx: &mut App,
) {
    let label: SharedString = text.to_string().into();
    let mut font = window.text_style().font();
    font.weight = FontWeight::MEDIUM;
    let run = TextRun {
        len: label.len(),
        font,
        color,
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let shaped = window
        .text_system()
        .shape_line(label, px(font_size_px), &[run], None);
    let _ = shaped.paint(
        point(px(left_x), px(top_y)),
        px(font_size_px * 1.2),
        TextAlign::Left,
        None,
        window,
        cx,
    );
}

fn paint_corner_brackets(
    rect: Bounds<Pixels>,
    arm: f32,
    color: Hsla,
    stroke_w: f32,
    window: &mut Window,
) {
    let x0 = f32::from(rect.origin.x);
    let y0 = f32::from(rect.origin.y);
    let x1 = x0 + f32::from(rect.size.width);
    let y1 = y0 + f32::from(rect.size.height);

    let corners = [
        ((x0, y0 + arm), (x0, y0), (x0 + arm, y0)),
        ((x1 - arm, y0), (x1, y0), (x1, y0 + arm)),
        ((x0, y1 - arm), (x0, y1), (x0 + arm, y1)),
        ((x1 - arm, y1), (x1, y1), (x1, y1 - arm)),
    ];
    for (a, b, c) in corners {
        let mut pb = PathBuilder::stroke(px(stroke_w));
        pb.move_to(point(px(a.0), px(a.1)));
        pb.line_to(point(px(b.0), px(b.1)));
        pb.line_to(point(px(c.0), px(c.1)));
        if let Ok(path) = pb.build() {
            window.paint_path(path, color);
        }
    }
}

/// Hit-test target resolved from live Switchboard Canvas layout geometry (`M11`, `M12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanvasHit {
    Member(String),
    Group(String),
    PulseMessage(String),
    PulseAlert(String),
}

fn dist_sq_point_to_quad_bezier(
    px_x: f32,
    px_y: f32,
    p0: Point<Pixels>,
    ctrl: Point<Pixels>,
    p2: Point<Pixels>,
) -> f32 {
    let mut best = f32::MAX;
    for step in 0..=16 {
        #[allow(clippy::cast_precision_loss)]
        let t = (step as f32) / 16.0;
        let pt = quad_bezier_point(p0, ctrl, p2, t);
        let dx = px_x - f32::from(pt.x);
        let dy = px_y - f32::from(pt.y);
        let d2 = dx * dx + dy * dy;
        if d2 < best {
            best = d2;
        }
    }
    best
}

/// Hit-tests a pointer coordinate against the latest painted [`SwitchboardLayout`] geometry
/// (checking member node circles first, then active traffic pulse edges, then group clusters, `M11`).
#[must_use]
pub fn hit_test_switchboard(
    pos: Point<Pixels>,
    layout: &SwitchboardLayout,
    pulses: &[TrafficPulse],
    now_ms: u64,
) -> Option<CanvasHit> {
    let px_x = f32::from(pos.x);
    let px_y = f32::from(pos.y);

    // 1. Direct member nodes: pick the NEAREST node within hit radius (never first-in-slice bias!).
    let mut best_member: Option<(&str, f32)> = None;
    for node in &layout.nodes {
        let dx = px_x - f32::from(node.center.x);
        let dy = px_y - f32::from(node.center.y);
        let hit_r = node.radius + 8.0;
        let d2 = dx * dx + dy * dy;
        if d2 <= hit_r * hit_r && best_member.is_none_or(|(_, best_d2)| d2 < best_d2) {
            best_member = Some((node.conversation_id.as_str(), d2));
        }
    }
    if let Some((cid, _)) = best_member {
        return Some(CanvasHit::Member(cid.to_string()));
    }

    // 2. Active message/reply/alert traffic arcs while visibly lingering on canvas!
    let edge_hit_sq = 7.5_f32 * 7.5_f32;
    for pulse in pulses.iter().rev() {
        if now_ms.saturating_sub(pulse.started_at_ms) > pulse.duration_ms + 600 {
            continue;
        }
        let target_hit = if let Some(ref sid) = pulse.short_id {
            CanvasHit::PulseMessage(sid.clone())
        } else if let Some(ref aid) = pulse.alert_id {
            CanvasHit::PulseAlert(aid.clone())
        } else {
            continue;
        };
        let from_pt = pulse
            .from_conv_id
            .as_deref()
            .and_then(|cid| layout.node_by_conv.get(cid))
            .map_or(layout.operator_center, |&idx| layout.nodes[idx].center);
        let targets: Vec<Point<Pixels>> = if pulse.to_conv_ids.is_empty() {
            vec![layout.operator_center]
        } else {
            pulse
                .to_conv_ids
                .iter()
                .filter_map(|cid| layout.node_by_conv.get(cid))
                .map(|&idx| layout.nodes[idx].center)
                .collect()
        };
        for (branch_idx, &to_pt) in targets.iter().enumerate() {
            let ctrl = pulse_control_point(from_pt, to_pt, pulse.is_group_wave, branch_idx);
            if dist_sq_point_to_quad_bezier(px_x, px_y, from_pt, ctrl, to_pt) <= edge_hit_sq {
                return Some(target_hit);
            }
        }
    }

    // 3. Group cluster enclosures.
    for cluster in &layout.clusters {
        let x0 = f32::from(cluster.bounds.origin.x);
        let y0 = f32::from(cluster.bounds.origin.y);
        let x1 = x0 + f32::from(cluster.bounds.size.width);
        let y1 = y0 + f32::from(cluster.bounds.size.height);
        if px_x >= x0 && px_x <= x1 && px_y >= y0 && px_y <= y1 {
            return Some(CanvasHit::Group(cluster.group_id.clone()));
        }
    }
    None
}

/// Paints the GPU-accelerated 120fps 2D Metal Switchboard Traffic Canvas (`gpui::canvas` + `PathBuilder`)
/// with schematic calibration grid, inline micro-labels, photon comet trails, arrival ripple rings,
/// and direct pointer hit-testing over every rendered member node, active edge, and group cluster.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cast_precision_loss
)]
pub fn render_switchboard_canvas(
    palette: ThemePalette,
    members: Vec<MemberSummary>,
    groups: Vec<GroupSummary>,
    pulses: Vec<TrafficPulse>,
    selected_conv_id: Option<String>,
    selected_group_id: Option<String>,
    reduce_motion: bool,
    ui_scale: f32,
    now_ms: u64,
    height_px: f32,
    on_hit: impl Fn(CanvasHit, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let members_for_paint = members;
    let groups_for_paint = groups;
    let pulses_for_hit = pulses.clone();
    let pulses_for_paint = pulses;
    let latest_layout: Rc<RefCell<Option<SwitchboardLayout>>> = Rc::new(RefCell::new(None));
    let layout_for_paint = Rc::clone(&latest_layout);
    let label_font_px = (10.5 * ui_scale).clamp(8.5, 12.5);
    let cluster_font_px = (9.5 * ui_scale).clamp(8.0, 11.5);

    div()
        .id("switchboard-canvas-frame")
        .relative()
        .w_full()
        .h(px(height_px))
        .rounded_sm()
        .bg(rgb(palette.bg))
        .border_1()
        .border_color(rgb(palette.border))
        .overflow_hidden()
        .on_mouse_down(
            MouseButton::Left,
            move |ev: &MouseDownEvent, window: &mut Window, cx: &mut App| {
                let hit = latest_layout.borrow().as_ref().and_then(|layout| {
                    hit_test_switchboard(ev.position, layout, &pulses_for_hit, now_ms)
                });
                if let Some(target) = hit {
                    on_hit(target, window, cx);
                }
            },
        )
        .child(
            canvas(
                move |bounds, _window, _cx| {
                    let layout =
                        compute_switchboard_layout(bounds, &members_for_paint, &groups_for_paint);
                    *layout_for_paint.borrow_mut() = Some(layout.clone());
                    layout
                },
                move |bounds, layout, window: &mut Window, cx: &mut App| {
                    let w = f32::from(bounds.size.width);
                    let h = f32::from(bounds.size.height);
                    let ox = f32::from(bounds.origin.x);
                    let oy = f32::from(bounds.origin.y);

                    // 1. High-DPI precision schematic micro-grid (16px minor, 48px major + `+` ticks).
                    let minor_c = ThemePalette::hsla(
                        palette.border,
                        if palette.is_dark { 0.16 } else { 0.24 },
                    );
                    let major_c = ThemePalette::hsla(
                        palette.border,
                        if palette.is_dark { 0.34 } else { 0.45 },
                    );
                    let tick_c = ThemePalette::hsla(palette.muted, 0.35);

                    let minor_step = 16.0_f32;
                    let mut col = 1u32;
                    while (col as f32) * minor_step < w {
                        let gx = ox + (col as f32) * minor_step;
                        let mut pb = PathBuilder::stroke(px(0.75));
                        pb.move_to(point(px(gx), px(oy)));
                        pb.line_to(point(px(gx), px(oy + h)));
                        if let Ok(path) = pb.build() {
                            window.paint_path(
                                path,
                                if col.is_multiple_of(3) {
                                    major_c
                                } else {
                                    minor_c
                                },
                            );
                        }
                        col += 1;
                    }
                    let mut row = 1u32;
                    while (row as f32) * minor_step < h {
                        let gy = oy + (row as f32) * minor_step;
                        let mut pb = PathBuilder::stroke(px(0.75));
                        pb.move_to(point(px(ox), px(gy)));
                        pb.line_to(point(px(ox + w), px(gy)));
                        if let Ok(path) = pb.build() {
                            window.paint_path(
                                path,
                                if row.is_multiple_of(3) {
                                    major_c
                                } else {
                                    minor_c
                                },
                            );
                        }
                        row += 1;
                    }
                    // Precision `+` registration crosshairs at 48px intersections.
                    let mut mx = 48.0_f32;
                    while mx < w - 8.0 {
                        let mut my = 48.0_f32;
                        while my < h - 8.0 {
                            let mut h_pb = PathBuilder::stroke(px(1.0));
                            h_pb.move_to(point(px(ox + mx - 2.5), px(oy + my)));
                            h_pb.line_to(point(px(ox + mx + 2.5), px(oy + my)));
                            if let Ok(p) = h_pb.build() {
                                window.paint_path(p, tick_c);
                            }
                            let mut v_pb = PathBuilder::stroke(px(1.0));
                            v_pb.move_to(point(px(ox + mx), px(oy + my - 2.5)));
                            v_pb.line_to(point(px(ox + mx), px(oy + my + 2.5)));
                            if let Ok(p) = v_pb.build() {
                                window.paint_path(p, tick_c);
                            }
                            my += 48.0;
                        }
                        mx += 48.0;
                    }
                    // Corner viewport reticles.
                    let inset_bounds = Bounds::new(
                        point(px(ox + 3.0), px(oy + 3.0)),
                        Size::new(px((w - 6.0).max(16.0)), px((h - 6.0).max(16.0))),
                    );
                    paint_corner_brackets(
                        inset_bounds,
                        6.0,
                        ThemePalette::hsla(palette.accent, 0.38),
                        1.0,
                        window,
                    );

                    // 2. Architectural group cluster enclosures + machined corner brackets + inline tag.
                    for cl in &layout.clusters {
                        let is_sel = selected_group_id.as_deref() == Some(cl.group_id.as_str());
                        let fill_c = ThemePalette::hsla(
                            if is_sel {
                                palette.accent
                            } else {
                                palette.surface_elevated
                            },
                            if is_sel { 0.14 } else { 0.28 },
                        );
                        let border_c = ThemePalette::hsla(
                            if is_sel {
                                palette.accent
                            } else {
                                palette.border
                            },
                            if is_sel { 0.85 } else { 0.72 },
                        );
                        window.paint_quad(gpui_kit::quad(
                            cl.bounds,
                            Corners::all(px(4.0)),
                            fill_c,
                            Edges::all(px(0.85)),
                            border_c,
                            gpui_kit::BorderStyle::Dashed,
                        ));
                        paint_corner_brackets(
                            cl.bounds,
                            5.0,
                            ThemePalette::hsla(
                                if is_sel {
                                    palette.accent
                                } else {
                                    palette.muted
                                },
                                if is_sel { 0.9 } else { 0.55 },
                            ),
                            1.1,
                            window,
                        );
                    }

                    // 3. Quiescent fiber-optic switchboard bus traces connecting OP hub to each node.
                    let bus_color = ThemePalette::hsla(palette.border, 0.72);
                    for n in &layout.nodes {
                        let ctrl = curve_control_point(layout.operator_center, n.center, -12.0);
                        let mut pb = PathBuilder::stroke(px(0.85));
                        pb.move_to(layout.operator_center);
                        pb.curve_to(n.center, ctrl);
                        if let Ok(path) = pb.build() {
                            window.paint_path(path, bus_color);
                        }
                    }

                    // 4. 120fps Kinetic Fiber-Optic Splines + 6-Stage Photon Comet Tails + Arrival Ripples.
                    for pulse in &pulses_for_paint {
                        let elapsed = now_ms.saturating_sub(pulse.started_at_ms);
                        if elapsed > pulse.duration_ms + 600 {
                            continue;
                        }
                        let raw_t =
                            (elapsed as f32 / pulse.duration_ms.max(1) as f32).clamp(0.0, 1.0);
                        let eased_t = 1.0 - (1.0 - raw_t).powi(3);
                        let fade = if elapsed > pulse.duration_ms {
                            1.0 - ((elapsed - pulse.duration_ms) as f32 / 600.0).clamp(0.0, 1.0)
                        } else {
                            1.0
                        };

                        let from_pt = match pulse.from_conv_id.as_deref() {
                            Some(cid) => layout
                                .node_by_conv
                                .get(cid)
                                .map_or(layout.operator_center, |&idx| layout.nodes[idx].center),
                            None => layout.operator_center,
                        };

                        let targets: Vec<Point<Pixels>> = if pulse.to_conv_ids.is_empty() {
                            vec![layout.operator_center]
                        } else {
                            pulse
                                .to_conv_ids
                                .iter()
                                .filter_map(|cid| {
                                    layout
                                        .node_by_conv
                                        .get(cid)
                                        .map(|&idx| layout.nodes[idx].center)
                                })
                                .collect()
                        };

                        let base_hex = pulse_color(pulse.kind, palette);
                        let core_hex = if palette.is_dark {
                            0xFF_FF_FF
                        } else {
                            base_hex
                        };

                        for (branch_idx, &to_pt) in targets.iter().enumerate() {
                            let ctrl = pulse_control_point(
                                from_pt,
                                to_pt,
                                pulse.is_group_wave,
                                branch_idx,
                            );

                            // Layer A: Wide optical bloom halo spline.
                            let mut bloom_pb = PathBuilder::stroke(px(if pulse.is_group_wave {
                                5.5
                            } else {
                                4.5
                            }));
                            bloom_pb.move_to(from_pt);
                            bloom_pb.curve_to(to_pt, ctrl);
                            if let Ok(path) = bloom_pb.build() {
                                window.paint_path(
                                    path,
                                    ThemePalette::hsla(
                                        base_hex,
                                        (if palette.is_dark { 0.16 } else { 0.12 }) * fade,
                                    ),
                                );
                            }

                            // Layer B: Primary colored fiber filament.
                            let mut mid_pb = PathBuilder::stroke(px(if pulse.is_group_wave {
                                2.0
                            } else {
                                1.6
                            }));
                            mid_pb.move_to(from_pt);
                            mid_pb.curve_to(to_pt, ctrl);
                            if let Ok(path) = mid_pb.build() {
                                window.paint_path(
                                    path,
                                    ThemePalette::hsla(
                                        base_hex,
                                        if reduce_motion {
                                            0.88 * fade
                                        } else {
                                            0.62 * fade
                                        },
                                    ),
                                );
                            }

                            // Layer C: Crisp inner specular core filament.
                            let mut core_pb = PathBuilder::stroke(px(0.8));
                            core_pb.move_to(from_pt);
                            core_pb.curve_to(to_pt, ctrl);
                            if let Ok(path) = core_pb.build() {
                                window.paint_path(path, ThemePalette::hsla(core_hex, 0.32 * fade));
                            }

                            // Traveling 6-stage tapered photon comet + arrival ripple ring (disabled in Reduce Motion).
                            if !reduce_motion {
                                if raw_t < 1.0 {
                                    for tail_step in (1..=5).rev() {
                                        let trail_t =
                                            (eased_t - (tail_step as f32) * 0.032).max(0.0);
                                        let pt = quad_bezier_point(from_pt, ctrl, to_pt, trail_t);
                                        let decay = 1.0 - (tail_step as f32) * 0.16;
                                        let tr = 2.6 * decay;
                                        window.paint_quad(
                                            fill(
                                                Bounds::new(
                                                    point(
                                                        px(f32::from(pt.x) - tr),
                                                        px(f32::from(pt.y) - tr),
                                                    ),
                                                    Size::new(px(tr * 2.0), px(tr * 2.0)),
                                                ),
                                                ThemePalette::hsla(base_hex, 0.55 * decay * fade),
                                            )
                                            .corner_radii(Corners::all(px(tr))),
                                        );
                                    }

                                    let head = quad_bezier_point(from_pt, ctrl, to_pt, eased_t);
                                    let glow_r = 6.2;
                                    let dot_r = 2.4;
                                    window.paint_quad(
                                        fill(
                                            Bounds::new(
                                                point(
                                                    px(f32::from(head.x) - glow_r),
                                                    px(f32::from(head.y) - glow_r),
                                                ),
                                                Size::new(px(glow_r * 2.0), px(glow_r * 2.0)),
                                            ),
                                            ThemePalette::hsla(base_hex, 0.30 * fade),
                                        )
                                        .corner_radii(Corners::all(px(glow_r))),
                                    );
                                    window.paint_quad(
                                        fill(
                                            Bounds::new(
                                                point(
                                                    px(f32::from(head.x) - dot_r),
                                                    px(f32::from(head.y) - dot_r),
                                                ),
                                                Size::new(px(dot_r * 2.0), px(dot_r * 2.0)),
                                            ),
                                            ThemePalette::hsla(core_hex, 0.98 * fade),
                                        )
                                        .corner_radii(Corners::all(px(dot_r))),
                                    );
                                }

                                // Arrival expanding ripple bloom ring when packet lands (`t >= 0.72`).
                                if raw_t >= 0.72 {
                                    let imp_t = ((raw_t - 0.72) / 0.28).min(1.0).max(1.0 - fade);
                                    let ripple_r = 7.0 + imp_t * 11.0;
                                    let ripple_alpha = (1.0 - imp_t * 0.85) * 0.65 * fade;
                                    if ripple_alpha > 0.04 {
                                        let rb = Bounds::new(
                                            point(
                                                px(f32::from(to_pt.x) - ripple_r),
                                                px(f32::from(to_pt.y) - ripple_r),
                                            ),
                                            Size::new(px(ripple_r * 2.0), px(ripple_r * 2.0)),
                                        );
                                        window.paint_quad(gpui_kit::quad(
                                            rb,
                                            Corners::all(px(ripple_r)),
                                            ThemePalette::hsla(base_hex, 0.0),
                                            Edges::all(px(1.25)),
                                            ThemePalette::hsla(base_hex, ripple_alpha),
                                            gpui_kit::BorderStyle::Solid,
                                        ));
                                    }
                                }
                            }
                        }
                    }

                    // 5. Central OP switchboard hub (machined concentric ring + core pip + micro label).
                    let is_wide_canvas = w >= 360.0;
                    let op_r = if is_wide_canvas { 8.5_f32 } else { 7.0_f32 };
                    let op_halo_r = op_r + 3.0;
                    window.paint_quad(
                        fill(
                            Bounds::new(
                                point(
                                    px(f32::from(layout.operator_center.x) - op_halo_r),
                                    px(f32::from(layout.operator_center.y) - op_halo_r),
                                ),
                                Size::new(px(op_halo_r * 2.0), px(op_halo_r * 2.0)),
                            ),
                            ThemePalette::hsla(palette.accent, 0.14),
                        )
                        .corner_radii(Corners::all(px(op_halo_r))),
                    );
                    let op_bounds = Bounds::new(
                        point(
                            px(f32::from(layout.operator_center.x) - op_r),
                            px(f32::from(layout.operator_center.y) - op_r),
                        ),
                        Size::new(px(op_r * 2.0), px(op_r * 2.0)),
                    );
                    window.paint_quad(gpui_kit::quad(
                        op_bounds,
                        Corners::all(px(op_r)),
                        ThemePalette::hsla(palette.surface_elevated, 1.0),
                        Edges::all(px(1.6)),
                        ThemePalette::hsla(palette.accent, 0.96),
                        gpui_kit::BorderStyle::Solid,
                    ));
                    let op_core = 2.4_f32;
                    window.paint_quad(
                        fill(
                            Bounds::new(
                                point(
                                    px(f32::from(layout.operator_center.x) - op_core),
                                    px(f32::from(layout.operator_center.y) - op_core),
                                ),
                                Size::new(px(op_core * 2.0), px(op_core * 2.0)),
                            ),
                            ThemePalette::hsla(palette.accent, 0.95),
                        )
                        .corner_radii(Corners::all(px(op_core))),
                    );
                    if is_wide_canvas {
                        paint_micro_label(
                            "OP",
                            f32::from(layout.operator_center.x),
                            f32::from(layout.operator_center.y) + op_r + 2.0,
                            label_font_px,
                            ThemePalette::hsla(palette.accent_text, 0.92),
                            true,
                            window,
                            cx,
                        );
                    } else {
                        paint_micro_label_left(
                            "OP",
                            f32::from(layout.operator_center.x) + op_r + 4.0,
                            f32::from(layout.operator_center.y) - label_font_px * 0.55,
                            label_font_px,
                            ThemePalette::hsla(palette.accent_text, 0.92),
                            window,
                            cx,
                        );
                    }

                    // 6. Machined session nodes with telemetry rings, inner core pips & inline `@name` tags.
                    for n in &layout.nodes {
                        let status_hex = node_status_color(n, palette);
                        let is_selected =
                            selected_conv_id.as_deref() == Some(n.conversation_id.as_str());
                        let is_working = n.status == "active"
                            && n.attachment_state.eq_ignore_ascii_case("working");
                        if is_selected || is_working {
                            let halo_r = n.radius + if is_selected { 4.5 } else { 3.0 };
                            window.paint_quad(
                                fill(
                                    Bounds::new(
                                        point(
                                            px(f32::from(n.center.x) - halo_r),
                                            px(f32::from(n.center.y) - halo_r),
                                        ),
                                        Size::new(px(halo_r * 2.0), px(halo_r * 2.0)),
                                    ),
                                    ThemePalette::hsla(
                                        if is_selected {
                                            palette.accent
                                        } else {
                                            status_hex
                                        },
                                        if is_selected { 0.24 } else { 0.14 },
                                    ),
                                )
                                .corner_radii(Corners::all(px(halo_r))),
                            );
                        }
                        let nb = Bounds::new(
                            point(
                                px(f32::from(n.center.x) - n.radius),
                                px(f32::from(n.center.y) - n.radius),
                            ),
                            Size::new(px(n.radius * 2.0), px(n.radius * 2.0)),
                        );
                        window.paint_quad(gpui_kit::quad(
                            nb,
                            Corners::all(px(n.radius)),
                            ThemePalette::hsla(palette.surface, 1.0),
                            Edges::all(px(if is_selected { 2.0 } else { 1.4 })),
                            ThemePalette::hsla(status_hex, 0.96),
                            gpui_kit::BorderStyle::Solid,
                        ));
                        // Inner precision indicator pip.
                        let pip_r = 2.0_f32;
                        window.paint_quad(
                            fill(
                                Bounds::new(
                                    point(
                                        px(f32::from(n.center.x) - pip_r),
                                        px(f32::from(n.center.y) - pip_r),
                                    ),
                                    Size::new(px(pip_r * 2.0), px(pip_r * 2.0)),
                                ),
                                ThemePalette::hsla(
                                    status_hex,
                                    if n.status == "active" { 0.95 } else { 0.45 },
                                ),
                            )
                            .corner_radii(Corners::all(px(pip_r))),
                        );

                        // Crisp WCAG-AA opaque Retina inline `@name` label right beneath the node (`M11`/`M-6`).
                        let tag = format!("@{}", n.name);
                        paint_micro_label(
                            &tag,
                            f32::from(n.center.x),
                            f32::from(n.center.y) + n.radius + 2.0,
                            label_font_px,
                            ThemePalette::hsla(
                                if is_selected {
                                    palette.accent_text
                                } else if n.status == "active" {
                                    palette.text
                                } else {
                                    palette.muted
                                },
                                1.0,
                            ),
                            is_selected,
                            window,
                            cx,
                        );
                    }

                    // 7. Paint cluster micro-tags LAST with an opaque background pill so traffic
                    //    arcs can NEVER cross over or obscure `@group` labels (`L2`/`M-6`).
                    for cl in &layout.clusters {
                        let is_sel = selected_group_id.as_deref() == Some(cl.group_id.as_str());
                        let tag = format!("@{}", cl.name);
                        let pill_w = (tag.len() as f32 * cluster_font_px * 0.62 + 8.0)
                            .min((f32::from(cl.bounds.size.width) - 8.0).max(20.0));
                        let pill_h = cluster_font_px + 4.0;
                        let pill_x = f32::from(cl.bounds.origin.x) + 4.0;
                        let pill_y = f32::from(cl.bounds.origin.y) + 2.0;
                        window.paint_quad(
                            fill(
                                Bounds::new(
                                    point(px(pill_x), px(pill_y)),
                                    Size::new(px(pill_w), px(pill_h)),
                                ),
                                ThemePalette::hsla(palette.bg, 0.94),
                            )
                            .corner_radii(Corners::all(px(3.0))),
                        );
                        paint_micro_label_left(
                            &tag,
                            pill_x + 3.0,
                            pill_y + 1.0,
                            cluster_font_px,
                            ThemePalette::hsla(
                                if is_sel {
                                    palette.accent_text
                                } else {
                                    palette.muted
                                },
                                1.0,
                            ),
                            window,
                            cx,
                        );
                    }
                },
            )
            .size_full(),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use callyard_protocol::IsolationBoundary;

    #[test]
    fn switchboard_layout_keys_strictly_by_conversation_id_and_builds_group_clusters() {
        let m1 = MemberSummary {
            name: "alpha".to_string(),
            description: String::new(),
            status: "active".to_string(),
            harness: "claude".to_string(),
            harness_version: "2.1".to_string(),
            sandbox_mode: "sandboxed".to_string(),
            permission_mode: "default".to_string(),
            isolation: IsolationBoundary::OsIsolatedWriteConfined,
            conversation_id: "conv-1".to_string(),
            native_session_id: "s1".to_string(),
            membership_epoch: 1,
            attachment_gen: 1,
            cwd: "/tmp".to_string(),
            machine_id: "m1".to_string(),
            model: None,
            git_branch: None,
            attachment_state: "idle".to_string(),
            joined_at: 0,
            last_seen_at: 0,
            dnd_until: None,
            urgent_allowed: false,
            display_order: 0,
            group_id: Some("g1".to_string()),
            host_window_hint: None,
        };
        let mut m2 = m1.clone();
        m2.conversation_id = "conv-2".to_string();
        m2.name = "beta".to_string();
        m2.display_order = 1;

        let grp = GroupSummary {
            group_id: "g1".to_string(),
            name: "backend".to_string(),
            parent_group_id: None,
            display_order: 0,
            revision: 1,
            description: String::new(),
            member_conv_ids: vec!["conv-1".to_string(), "conv-2".to_string()],
        };

        let layout = compute_switchboard_layout(
            Bounds::new(point(px(0.0), px(0.0)), Size::new(px(420.0), px(180.0))),
            &[m1, m2],
            &[grp],
        );
        assert_eq!(layout.nodes.len(), 2);
        assert_eq!(layout.node_by_conv.get("conv-1"), Some(&0));
        assert_eq!(layout.node_by_conv.get("conv-2"), Some(&1));
        assert_eq!(layout.clusters.len(), 1);
        assert_eq!(layout.clusters[0].group_id, "g1");
        assert_eq!(layout.clusters[0].name, "backend");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn m11_switchboard_hit_testing_selects_all_nodes_edges_and_clusters() {
        let mut members = Vec::new();
        let mut conv_ids = Vec::new();
        for i in 0..12 {
            let cid = format!("conv-{i}");
            conv_ids.push(cid.clone());
            members.push(MemberSummary {
                name: format!("agent-{i}"),
                description: String::new(),
                status: "active".to_string(),
                harness: "claude".to_string(),
                harness_version: "2.1".to_string(),
                sandbox_mode: "sandboxed".to_string(),
                permission_mode: "default".to_string(),
                isolation: IsolationBoundary::OsIsolatedWriteConfined,
                conversation_id: cid,
                native_session_id: format!("s-{i}"),
                membership_epoch: 1,
                attachment_gen: 1,
                cwd: "/tmp".to_string(),
                machine_id: "m1".to_string(),
                model: None,
                git_branch: None,
                attachment_state: "idle".to_string(),
                joined_at: 0,
                last_seen_at: 0,
                dnd_until: None,
                urgent_allowed: false,
                display_order: i64::from(i),
                group_id: Some("g1".to_string()),
                host_window_hint: None,
            });
        }
        let grp = GroupSummary {
            group_id: "g1".to_string(),
            name: "fleet".to_string(),
            parent_group_id: None,
            display_order: 0,
            revision: 1,
            description: String::new(),
            member_conv_ids: conv_ids,
        };
        let layout = compute_switchboard_layout(
            Bounds::new(point(px(0.0), px(0.0)), Size::new(px(480.0), px(220.0))),
            &members,
            &[grp],
        );

        // Node #11 (beyond the 10-chip legend!) MUST hit directly by canvas geometry!
        let node11 = layout
            .nodes
            .iter()
            .find(|n| n.conversation_id == "conv-11")
            .expect("node 11");
        assert_eq!(
            hit_test_switchboard(node11.center, &layout, &[], 1000),
            Some(CanvasHit::Member("conv-11".to_string())),
            "M11: direct canvas hit-testing must select members beyond 10"
        );

        // Active pulse arc carrying `short_id` hits `CanvasHit::PulseMessage` along its exact painted midpoint!
        let n0 = &layout.nodes[0];
        let ctrl = pulse_control_point(layout.operator_center, n0.center, false, 0);
        let arc_pt = quad_bezier_point(layout.operator_center, ctrl, n0.center, 0.5);
        let pulse = TrafficPulse {
            id: "ev-1".to_string(),
            from_conv_id: None,
            to_conv_ids: vec![n0.conversation_id.clone()],
            is_group_wave: false,
            kind: TrafficKind::Request,
            short_id: Some("k7q".to_string()),
            alert_id: None,
            started_at_ms: 900,
            duration_ms: 420,
        };
        assert_eq!(
            hit_test_switchboard(arc_pt, &layout, &[pulse], 1000),
            Some(CanvasHit::PulseMessage("k7q".to_string())),
            "M11: clicking an active traffic edge must hit CanvasHit::PulseMessage"
        );

        // Active alert pulse arc carrying `alert_id` hits `CanvasHit::PulseAlert` (`M12`)!
        let alert_ctrl = pulse_control_point(n0.center, layout.operator_center, false, 0);
        let alert_pt = quad_bezier_point(n0.center, alert_ctrl, layout.operator_center, 0.5);
        let alert_pulse = TrafficPulse {
            id: "ev-al".to_string(),
            from_conv_id: Some(n0.conversation_id.clone()),
            to_conv_ids: Vec::new(),
            is_group_wave: false,
            kind: TrafficKind::Alert,
            short_id: None,
            alert_id: Some("alrt-9".to_string()),
            started_at_ms: 900,
            duration_ms: 420,
        };
        assert_eq!(
            hit_test_switchboard(alert_pt, &layout, &[alert_pulse], 1000),
            Some(CanvasHit::PulseAlert("alrt-9".to_string())),
            "M12: clicking an alert arc must hit CanvasHit::PulseAlert"
        );

        // Nearest-node tiebreaker: when two nodes have overlapping hit radii, pick the closer center!
        let mut tight_layout = layout.clone();
        tight_layout.nodes.truncate(2);
        tight_layout.nodes[0].center = point(px(100.0), px(100.0));
        tight_layout.nodes[1].center = point(px(110.0), px(100.0));
        assert_eq!(
            hit_test_switchboard(point(px(108.0), px(100.0)), &tight_layout, &[], 1000),
            Some(CanvasHit::Member(
                tight_layout.nodes[1].conversation_id.clone()
            )),
            "nearest node must win when hit radii overlap"
        );

        // Clicking empty interior of cluster bounding box (top-left corner away from nodes) hits cluster!
        let cl = &layout.clusters[0];
        let corner = point(
            px(f32::from(cl.bounds.origin.x) + 1.0),
            px(f32::from(cl.bounds.origin.y) + 1.0),
        );
        assert_eq!(
            hit_test_switchboard(corner, &layout, &[], 1000),
            Some(CanvasHit::Group("g1".to_string())),
            "M11: clicking cluster bounds must hit CanvasHit::Group"
        );
    }
}
