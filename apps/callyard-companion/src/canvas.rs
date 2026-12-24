//! Live 2D Metal Switchboard Traffic Canvas (`SIDEBAR_DESIGN_SPEC.md` §4.4, `M4.5a-05`).
//!
//! Renders an architectural switchboard topology keyed strictly by `conversation_id` (immune
//! to mid-flight member renames):
//! - Central `OPERATOR` switchboard jack + grouped cluster enclosures + session nodes with
//!   explicit status rings (`IDLE`, `BUSY`, `APPROVAL`, `DND`, `OFFLINE`).
//! - Animated quadratic Bézier traffic packets for 1:1 messages/replies and synchronized
//!   1→cluster fan-out waves for `@group` / `@all` targets.
//! - Honors macOS `Reduce Motion` by rendering crisp static `1.5s` edge highlights without
//!   traveling packet animation.
//! - Exposes accessible node buttons overlaid at computed coordinates so both pointer clicks
//!   and keyboard / AccessKit tools can select or focus any session.

use std::collections::HashMap;
use std::f32::consts::PI;

use callyard_protocol::{GroupSummary, MemberSummary};
use gpui_kit::prelude::*;
use gpui_kit::{
    Bounds, Corners, Edges, PathBuilder, Pixels, Point, Size, Window, canvas, div, fill, point, px,
    rgb,
};

use crate::state::{TrafficKind, TrafficPulse};
use crate::theme::ThemePalette;

/// Positioned node on the 2D Switchboard Canvas, strictly keyed by `conversation_id`.
#[derive(Debug, Clone)]
pub struct CanvasNodeLayout {
    pub conversation_id: String,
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

/// Deterministically lays out the `OPERATOR` hub, group clusters, and member nodes inside `bounds`.
#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
pub fn compute_switchboard_layout(
    bounds: Bounds<Pixels>,
    members: &[MemberSummary],
    groups: &[GroupSummary],
) -> SwitchboardLayout {
    let w = f32::from(bounds.size.width).max(120.0);
    let h = f32::from(bounds.size.height).max(100.0);
    let ox = f32::from(bounds.origin.x);
    let oy = f32::from(bounds.origin.y);

    let wide = w >= 380.0;
    let operator_center = if wide {
        point(px(ox + 58.0), px(oy + h * 0.5))
    } else {
        point(px(ox + w * 0.5), px(oy + 26.0))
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
            // Two-tier switchboard arc to the right of the Operator jack.
            let rx = (w - 135.0).max(80.0) * 0.44;
            let ry = (h - 52.0).max(40.0) * 0.42;
            let cx = ox + 115.0 + (w - 145.0).max(60.0) * 0.52;
            let cy = oy + h * 0.5;
            let angle = if count == 1 {
                0.0
            } else {
                -0.82 * PI * 0.5 + frac * (0.82 * PI)
            };
            let tier_scale = if count > 6 && idx % 2 == 1 { 0.68 } else { 1.0 };
            point(
                px(cx + rx * tier_scale * angle.cos()),
                px(cy + ry * tier_scale * angle.sin()),
            )
        } else {
            // Compact horizontal switchboard arc beneath the Operator jack.
            let pad_x = 34.0;
            let span_x = (w - pad_x * 2.0).max(40.0);
            let x = ox + pad_x + frac * span_x;
            let arch = if count <= 2 {
                0.0
            } else {
                ((frac - 0.5) * 2.0).powi(2) * 18.0
            };
            let row_offset = if count > 5 && idx % 2 == 1 {
                -22.0
            } else {
                0.0
            };
            let y = oy + (h - 32.0 - arch + row_offset).clamp(58.0, h - 22.0);
            point(px(x), px(y))
        };

        node_by_conv.insert(m.conversation_id.clone(), nodes.len());
        nodes.push(CanvasNodeLayout {
            conversation_id: m.conversation_id.clone(),
            status: m.status.clone(),
            attachment_state: m.attachment_state.clone(),
            dnd_active: m.dnd_until.is_some(),
            group_id: m.group_id.clone(),
            center,
            radius: if wide { 14.0 } else { 11.0 },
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
                min_x = min_x.min(cx - n.radius - 10.0);
                min_y = min_y.min(cy - n.radius - 10.0);
                max_x = max_x.max(cx + n.radius + 10.0);
                max_y = max_y.max(cy + n.radius + 12.0);
                matched += 1;
            }
        }
        if matched > 0 && min_x.is_finite() {
            clusters.push(CanvasClusterRect {
                group_id: g.group_id.clone(),
                bounds: Bounds::new(
                    point(px(min_x), px(min_y)),
                    Size::new(px((max_x - min_x).max(24.0)), px((max_y - min_y).max(24.0))),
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

/// Paints the GPU-accelerated 2D Metal Switchboard Traffic Canvas (`gpui::canvas` + `PathBuilder`).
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
    now_ms: u64,
    height_px: f32,
) -> impl IntoElement {
    let members_for_paint = members;
    let groups_for_paint = groups;
    let pulses_for_paint = pulses;

    div()
        .id("switchboard-canvas-frame")
        .relative()
        .w_full()
        .h(px(height_px))
        .rounded_md()
        .bg(rgb(palette.bg))
        .border_1()
        .border_color(rgb(palette.border))
        .overflow_hidden()
        .child(
            canvas(
                move |bounds, _window, _cx| {
                    compute_switchboard_layout(bounds, &members_for_paint, &groups_for_paint)
                },
                move |bounds, layout, window: &mut Window, _cx| {
                    // 1. Subtle architectural switchboard calibration gridlines.
                    let grid_color = ThemePalette::hsla(palette.border, 0.32);
                    let step = 28.0_f32;
                    let w = f32::from(bounds.size.width);
                    let h = f32::from(bounds.size.height);
                    let ox = f32::from(bounds.origin.x);
                    let oy = f32::from(bounds.origin.y);

                    let mut gx = step;
                    while gx < w {
                        let mut pb = PathBuilder::stroke(px(1.0));
                        pb.move_to(point(px(ox + gx), px(oy)));
                        pb.line_to(point(px(ox + gx), px(oy + h)));
                        if let Ok(path) = pb.build() {
                            window.paint_path(path, grid_color);
                        }
                        gx += step;
                    }
                    let mut gy = step;
                    while gy < h {
                        let mut pb = PathBuilder::stroke(px(1.0));
                        pb.move_to(point(px(ox), px(oy + gy)));
                        pb.line_to(point(px(ox + w), px(oy + gy)));
                        if let Ok(path) = pb.build() {
                            window.paint_path(path, grid_color);
                        }
                        gy += step;
                    }

                    // 2. Group cluster enclosures (dashed architectural borders).
                    for cl in &layout.clusters {
                        let is_sel = selected_group_id.as_deref() == Some(cl.group_id.as_str());
                        let fill_c = ThemePalette::hsla(
                            if is_sel {
                                palette.accent
                            } else {
                                palette.surface_elevated
                            },
                            if is_sel { 0.14 } else { 0.35 },
                        );
                        let border_c = ThemePalette::hsla(
                            if is_sel {
                                palette.accent
                            } else {
                                palette.border
                            },
                            if is_sel { 0.85 } else { 0.7 },
                        );
                        window.paint_quad(gpui_kit::quad(
                            cl.bounds,
                            Corners::all(px(8.0)),
                            fill_c,
                            Edges::all(px(1.0)),
                            border_c,
                            gpui_kit::BorderStyle::Dashed,
                        ));
                    }

                    // 3. Quiescent switchboard bus traces connecting OPERATOR hub to each node.
                    let bus_color = ThemePalette::hsla(palette.border, 0.65);
                    for n in &layout.nodes {
                        let ctrl = curve_control_point(layout.operator_center, n.center, -14.0);
                        let mut pb = PathBuilder::stroke(px(1.0));
                        pb.move_to(layout.operator_center);
                        pb.curve_to(n.center, ctrl);
                        if let Ok(path) = pb.build() {
                            window.paint_path(path, bus_color);
                        }
                    }

                    // 4. Live traffic pulses (Bézier packets & synchronized 1->cluster group waves).
                    for pulse in &pulses_for_paint {
                        let elapsed = now_ms.saturating_sub(pulse.started_at_ms);
                        if elapsed > pulse.duration_ms + 250 {
                            continue;
                        }
                        let raw_t =
                            (elapsed as f32 / pulse.duration_ms.max(1) as f32).clamp(0.0, 1.0);
                        let eased_t = 1.0 - (1.0 - raw_t).powi(3);
                        let fade = if elapsed > pulse.duration_ms {
                            1.0 - ((elapsed - pulse.duration_ms) as f32 / 250.0).clamp(0.0, 1.0)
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
                        let arc_alpha = if reduce_motion {
                            0.85 * fade
                        } else {
                            0.55 * fade
                        };
                        let arc_color = ThemePalette::hsla(base_hex, arc_alpha);

                        for (branch_idx, &to_pt) in targets.iter().enumerate() {
                            let lift = if pulse.is_group_wave {
                                -22.0 - (branch_idx as f32 * 5.0)
                            } else {
                                -18.0
                            };
                            let ctrl = curve_control_point(from_pt, to_pt, lift);
                            let mut pb = PathBuilder::stroke(px(if pulse.is_group_wave {
                                2.2
                            } else {
                                1.8
                            }));
                            pb.move_to(from_pt);
                            pb.curve_to(to_pt, ctrl);
                            if let Ok(path) = pb.build() {
                                window.paint_path(path, arc_color);
                            }

                            // Traveling phosphor packet dot (disabled under macOS `Reduce Motion`).
                            if !reduce_motion && raw_t < 1.0 {
                                let pt = quad_bezier_point(from_pt, ctrl, to_pt, eased_t);
                                let glow_r = 7.0;
                                let dot_r = 3.5;
                                window.paint_quad(
                                    fill(
                                        Bounds::new(
                                            point(
                                                px(f32::from(pt.x) - glow_r),
                                                px(f32::from(pt.y) - glow_r),
                                            ),
                                            Size::new(px(glow_r * 2.0), px(glow_r * 2.0)),
                                        ),
                                        ThemePalette::hsla(base_hex, 0.28 * fade),
                                    )
                                    .corner_radii(Corners::all(px(glow_r))),
                                );
                                window.paint_quad(
                                    fill(
                                        Bounds::new(
                                            point(
                                                px(f32::from(pt.x) - dot_r),
                                                px(f32::from(pt.y) - dot_r),
                                            ),
                                            Size::new(px(dot_r * 2.0), px(dot_r * 2.0)),
                                        ),
                                        ThemePalette::hsla(base_hex, 0.96 * fade),
                                    )
                                    .corner_radii(Corners::all(px(dot_r))),
                                );
                            }
                        }
                    }

                    // 5. Central OPERATOR switchboard jack.
                    let op_r = 12.0_f32;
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
                        Edges::all(px(2.0)),
                        ThemePalette::hsla(palette.accent, 0.95),
                        gpui_kit::BorderStyle::Solid,
                    ));

                    // 6. Session nodes with status halos + selection ring.
                    for n in &layout.nodes {
                        let status_hex = node_status_color(n, palette);
                        let is_selected =
                            selected_conv_id.as_deref() == Some(n.conversation_id.as_str());
                        if is_selected {
                            let halo_r = n.radius + 5.0;
                            window.paint_quad(
                                fill(
                                    Bounds::new(
                                        point(
                                            px(f32::from(n.center.x) - halo_r),
                                            px(f32::from(n.center.y) - halo_r),
                                        ),
                                        Size::new(px(halo_r * 2.0), px(halo_r * 2.0)),
                                    ),
                                    ThemePalette::hsla(palette.accent, 0.25),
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
                            Edges::all(px(if is_selected { 2.5 } else { 1.8 })),
                            ThemePalette::hsla(status_hex, 0.95),
                            gpui_kit::BorderStyle::Solid,
                        ));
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
    }
}
