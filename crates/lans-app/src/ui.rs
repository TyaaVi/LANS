//! Custom-painted widgets, vector icons, fonts and animation helpers for the
//! LANS mockup UI.

use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Painter,
    Pos2, Rect, Response, Sense, Stroke, StrokeKind, Ui, Vec2, pos2, vec2,
};

use crate::theme::Palette;

pub const BOLD_FAMILY: &str = "lans-bold";

pub fn font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn bold_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(Arc::from(BOLD_FAMILY)))
}

pub fn mono_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

fn read_system_font(name: &str) -> Option<Vec<u8>> {
    let mut candidates = Vec::new();
    if let Some(windir) = std::env::var_os("WINDIR") {
        candidates.push(PathBuf::from(windir).join("Fonts").join(name));
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        candidates.push(
            PathBuf::from(local)
                .join("Microsoft")
                .join("Windows")
                .join("Fonts")
                .join(name),
        );
    }
    #[cfg(not(windows))]
    {
        candidates.push(PathBuf::from(
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ));
    }
    candidates
        .into_iter()
        .find_map(|path| std::fs::read(path).ok())
}

/// Load Segoe UI / Cascadia Mono (or Consolas) from the system when present,
/// falling back to egui's bundled fonts otherwise.
pub fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let proportional = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let monospace = fonts
        .families
        .get(&FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();

    if let Some(bytes) = read_system_font("segoeui.ttf") {
        fonts.font_data.insert(
            "lans-sans".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "lans-sans".to_owned());
    }

    let mut bold_family = Vec::new();
    if let Some(bytes) =
        read_system_font("seguisb.ttf").or_else(|| read_system_font("segoeuib.ttf"))
    {
        fonts.font_data.insert(
            "lans-bold".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        bold_family.push("lans-bold".to_owned());
    }
    bold_family.extend(proportional);
    fonts
        .families
        .insert(FontFamily::Name(Arc::from(BOLD_FAMILY)), bold_family);

    if let Some(bytes) =
        read_system_font("CascadiaMono.ttf").or_else(|| read_system_font("consola.ttf"))
    {
        fonts.font_data.insert(
            "lans-mono".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "lans-mono".to_owned());
    }
    let _ = monospace;
    ctx.set_fonts(fonts);
}

pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix_channel = |x: u8, y: u8| (x as f32 * (1.0 - t) + y as f32 * t).round() as u8;
    Color32::from_rgba_unmultiplied(
        mix_channel(a.r(), b.r()),
        mix_channel(a.g(), b.g()),
        mix_channel(a.b(), b.b()),
        mix_channel(a.a(), b.a()),
    )
}

pub fn with_opacity(color: Color32, opacity: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(
        color.r(),
        color.g(),
        color.b(),
        (color.a() as f32 * opacity.clamp(0.0, 1.0)).round() as u8,
    )
}

pub fn rounded(radius: f32) -> CornerRadius {
    CornerRadius::same(radius.round().clamp(0.0, 255.0) as u8)
}

pub fn paint_shadow(painter: &Painter, rect: Rect, radius: f32, color: Color32, blur: u8, dy: i8) {
    let shadow = egui::epaint::Shadow {
        offset: [0, dy],
        blur,
        spread: 0,
        color,
    };
    painter.add(egui::Shape::Rect(shadow.as_shape(rect, rounded(radius))));
}

pub fn text_width(painter: &Painter, text: &str, font: FontId) -> f32 {
    painter
        .layout_no_wrap(text.to_owned(), font, Color32::WHITE)
        .size()
        .x
}

pub fn ellipsize(painter: &Painter, text: &str, font: FontId, max_width: f32) -> String {
    if max_width <= 0.0 {
        return String::new();
    }
    if text_width(painter, text, font.clone()) <= max_width {
        return text.to_owned();
    }
    let mut chars: Vec<char> = text.chars().collect();
    while !chars.is_empty() {
        chars.pop();
        let candidate = format!("{}…", chars.iter().collect::<String>());
        if text_width(painter, &candidate, font.clone()) <= max_width {
            return candidate;
        }
    }
    "…".to_owned()
}

// ---------------------------------------------------------------------------
// Vector icons (ported from the mockup's 24x24 SVG paths).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Settings,
    Minimize,
    Close,
    Retry,
    Journal,
    Leave,
    Copy,
    Check,
    Cross,
    Ping,
    Kick,
    Host,
    Folder,
    Server,
    Power,
    Friends,
    Lock,
    Approval,
}

pub fn paint_icon(painter: &Painter, icon: Icon, rect: Rect, color: Color32, stroke_width: f32) {
    let map = |x: f32, y: f32| -> Pos2 {
        pos2(
            rect.left() + x / 24.0 * rect.width(),
            rect.top() + y / 24.0 * rect.height(),
        )
    };
    let stroke = Stroke::new(stroke_width, color);
    let line = |a: Pos2, b: Pos2| {
        painter.line_segment([a, b], stroke);
        // Round caps/joins: egui strokes are butt-capped, so add tiny caps.
        let cap = stroke_width * 0.5;
        painter.circle_filled(a, cap, color);
        painter.circle_filled(b, cap, color);
    };
    let polyline = |points: &[(f32, f32)]| {
        for pair in points.windows(2) {
            line(map(pair[0].0, pair[0].1), map(pair[1].0, pair[1].1));
        }
    };
    match icon {
        Icon::Settings => {
            let center = map(12.0, 12.0);
            let scale = rect.width() / 24.0;
            painter.circle_stroke(center, 5.7 * scale, Stroke::new(stroke_width, color));
            painter.circle_stroke(center, 2.6 * scale, Stroke::new(stroke_width, color));
            for index in 0..8 {
                let angle = index as f32 * std::f32::consts::FRAC_PI_4;
                let direction = vec2(angle.cos(), angle.sin());
                let inner = center + direction * (5.7 * scale);
                let outer = center + direction * (8.2 * scale);
                painter.line_segment([inner, outer], stroke);
                painter.circle_filled(outer, stroke_width * 0.42, color);
            }
        }
        Icon::Minimize => {
            line(map(5.0, 12.0), map(19.0, 12.0));
        }
        Icon::Close => {
            polyline(&[(5.5, 5.5), (18.5, 18.5)]);
            polyline(&[(18.5, 5.5), (5.5, 18.5)]);
        }
        Icon::Retry => {
            let center = map(12.0, 12.0);
            let radius = 9.0 * (rect.width() / 24.0);
            let segments = 32;
            let start = 0.0_f32;
            let end = std::f32::consts::PI * 1.5;
            let mut points = Vec::with_capacity(segments + 1);
            for step in 0..=segments {
                let angle = start + (end - start) * step as f32 / segments as f32;
                points.push(center + vec2(angle.cos(), angle.sin()) * radius);
            }
            for pair in points.windows(2) {
                painter.line_segment([pair[0], pair[1]], stroke);
            }
            polyline(&[(12.0, 3.0), (18.7, 5.7), (21.0, 8.0)]);
            polyline(&[(21.0, 3.0), (21.0, 8.0), (16.0, 8.0)]);
        }
        Icon::Journal => {
            polyline(&[(5.0, 7.0), (19.0, 7.0)]);
            polyline(&[(5.0, 12.0), (19.0, 12.0)]);
            polyline(&[(5.0, 17.0), (14.0, 17.0)]);
        }
        Icon::Leave => {
            // Door + arrow pointing out (leave network).
            polyline(&[
                (9.0, 4.0),
                (5.0, 4.0),
                (3.0, 6.0),
                (3.0, 18.0),
                (5.0, 20.0),
                (9.0, 20.0),
            ]);
            polyline(&[(9.0, 12.0), (20.0, 12.0)]);
            polyline(&[(15.0, 7.0), (20.0, 12.0), (15.0, 17.0)]);
        }
        Icon::Copy => {
            let front = Rect::from_two_pos(map(9.0, 9.0), map(20.0, 20.0));
            painter.rect_stroke(
                front,
                rounded(2.0 * rect.width() / 24.0),
                stroke,
                StrokeKind::Middle,
            );
            polyline(&[
                (5.0, 15.0),
                (4.0, 15.0),
                (2.0, 13.0),
                (2.0, 4.0),
                (4.0, 2.0),
                (13.0, 2.0),
                (15.0, 4.0),
                (15.0, 5.0),
            ]);
        }
        Icon::Check => {
            polyline(&[(20.0, 6.0), (9.0, 17.0), (4.0, 12.0)]);
        }
        Icon::Cross => {
            polyline(&[(6.0, 6.0), (18.0, 18.0)]);
            polyline(&[(18.0, 6.0), (6.0, 18.0)]);
        }
        Icon::Ping => {
            polyline(&[
                (4.0, 12.0),
                (7.0, 12.0),
                (9.0, 6.0),
                (13.0, 18.0),
                (15.0, 12.0),
                (20.0, 12.0),
            ]);
        }
        Icon::Kick => {
            polyline(&[(4.0, 4.0), (20.0, 20.0)]);
            polyline(&[(20.0, 4.0), (4.0, 20.0)]);
        }
        Icon::Host => {
            // Simple crown: hand the host role over.
            polyline(&[
                (4.0, 18.0),
                (4.0, 8.0),
                (9.0, 12.0),
                (12.0, 6.0),
                (15.0, 12.0),
                (20.0, 8.0),
                (20.0, 18.0),
                (4.0, 18.0),
            ]);
        }
        Icon::Folder => {
            polyline(&[
                (3.0, 18.0),
                (3.0, 7.0),
                (4.0, 5.0),
                (9.0, 5.0),
                (11.0, 8.0),
                (19.0, 8.0),
                (21.0, 10.0),
                (21.0, 18.0),
                (19.0, 20.0),
                (5.0, 20.0),
                (3.0, 18.0),
            ]);
        }
        Icon::Server => {
            let top = Rect::from_two_pos(map(4.0, 4.0), map(20.0, 10.0));
            let bottom = Rect::from_two_pos(map(4.0, 14.0), map(20.0, 20.0));
            let radius = rounded(1.5 * rect.width() / 24.0);
            painter.rect_stroke(top, radius, stroke, StrokeKind::Middle);
            painter.rect_stroke(bottom, radius, stroke, StrokeKind::Middle);
            polyline(&[(7.0, 7.0), (8.5, 7.0)]);
            polyline(&[(7.0, 17.0), (8.5, 17.0)]);
        }
        Icon::Power => {
            let center = map(12.0, 12.0);
            let radius = rect.width() * 7.0 / 24.0;
            let start = -0.3 * std::f32::consts::PI;
            let end = 1.2 * std::f32::consts::PI;
            let segments = 18;
            let mut points = Vec::with_capacity(segments + 1);
            for step in 0..=segments {
                let angle = start + (end - start) * step as f32 / segments as f32;
                points.push(center + vec2(angle.cos(), angle.sin()) * radius);
            }
            for pair in points.windows(2) {
                painter.line_segment([pair[0], pair[1]], stroke);
            }
            polyline(&[(12.0, 3.0), (12.0, 11.0)]);
        }
        Icon::Friends => {
            let scale = rect.width() / 24.0;
            painter.circle_stroke(map(9.0, 8.0), 3.0 * scale, stroke);
            polyline(&[
                (3.5, 19.0),
                (5.0, 16.0),
                (8.0, 14.5),
                (10.0, 14.5),
                (13.0, 16.0),
                (14.5, 19.0),
            ]);
            painter.circle_stroke(map(17.0, 9.0), 2.5 * scale, stroke);
            polyline(&[(15.5, 14.2), (17.5, 13.2), (19.5, 14.0), (20.5, 18.5)]);
        }
        Icon::Lock => {
            let body = Rect::from_two_pos(map(5.0, 11.0), map(19.0, 20.0));
            painter.rect_stroke(
                body,
                rounded(2.0 * rect.width() / 24.0),
                stroke,
                StrokeKind::Middle,
            );
            polyline(&[
                (8.0, 11.0),
                (8.0, 8.0),
                (9.5, 6.0),
                (12.0, 5.2),
                (14.5, 6.0),
                (16.0, 8.0),
                (16.0, 11.0),
            ]);
        }
        Icon::Approval => {
            let scale = rect.width() / 24.0;
            painter.circle_stroke(map(12.0, 12.0), 8.0 * scale, stroke);
            polyline(&[(12.0, 7.5), (12.0, 12.0), (15.0, 14.0)]);
        }
    }
}

/// The small pixel "S" mark shown next to "LAN" in the mockup titlebar.
pub fn paint_logo_s(painter: &Painter, top_left: Pos2, height: f32, color: Color32) {
    const GLYPH: [u8; 7] = [
        0b01110, 0b10001, 0b10000, 0b01110, 0b00001, 0b10001, 0b01110,
    ];
    // Square cells snapped to the physical pixel grid keep the pixel mark crisp.
    let ppp = painter.pixels_per_point().max(1.0);
    let cell = ((height / 7.0 * ppp).round().max(1.0)) / ppp;
    let actual_h = cell * 7.0;
    let y0 = top_left.y + (height - actual_h) / 2.0;
    let snap = |v: f32| (v * ppp).round() / ppp;
    let base_x = snap(top_left.x);
    let base_y = snap(y0);
    for (row, bits) in GLYPH.iter().enumerate() {
        for col in 0..5 {
            if bits & (1 << (4 - col)) != 0 {
                let min = pos2(
                    snap(base_x + col as f32 * cell),
                    snap(base_y + row as f32 * cell),
                );
                let max = pos2(
                    snap(base_x + (col + 1) as f32 * cell),
                    snap(base_y + (row + 1) as f32 * cell),
                );
                painter.rect_filled(Rect::from_min_max(min, max), 0.0, color);
            }
        }
    }
}

pub fn paint_spinner(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    time: f64,
    track: Color32,
    head: Color32,
) {
    painter.circle_stroke(center, radius, Stroke::new(2.0, track));
    let start = (time * 5.5) as f32;
    let sweep = 1.6_f32;
    let segments = 10;
    let mut points = Vec::with_capacity(segments + 1);
    for step in 0..=segments {
        let angle = start + sweep * step as f32 / segments as f32;
        points.push(center + vec2(angle.cos(), angle.sin()) * radius);
    }
    for pair in points.windows(2) {
        painter.line_segment([pair[0], pair[1]], Stroke::new(2.0, head));
    }
}

// ---------------------------------------------------------------------------
// Buttons and inline controls.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonKind {
    Primary,
    Secondary,
    Danger,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ButtonStyle {
    pub icon: Option<Icon>,
    pub loading: bool,
    pub enabled: bool,
}

impl ButtonStyle {
    pub fn default_enabled() -> Self {
        Self {
            icon: None,
            loading: false,
            enabled: true,
        }
    }
}

pub fn paint_button(
    ui: &Ui,
    rect: Rect,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    label: &str,
    kind: ButtonKind,
    style: ButtonStyle,
    palette: &Palette,
) -> Response {
    let enabled = style.enabled;
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let response = ui.interact(rect, ui.scope_id().with(id_salt), sense);
    let hovered = enabled && response.hovered();
    let pressed = enabled && response.is_pointer_button_down_on();
    let hover_t = ui
        .ctx()
        .animate_bool_with_time(response.id.with("hover"), hovered, 0.12);
    let press_t = ui
        .ctx()
        .animate_bool_with_time(response.id.with("press"), pressed, 0.08);
    let painter = ui.painter();
    let radius_px = match kind {
        ButtonKind::Primary => 8.0,
        _ => 10.0,
    };
    let radius = rounded(radius_px);
    let (fill, stroke, text_color) = match kind {
        ButtonKind::Primary => {
            let fill = with_opacity(palette.accent, 0.07 + 0.06 * hover_t + 0.05 * press_t);
            let border = with_opacity(palette.accent, 0.34 + 0.21 * hover_t.max(press_t));
            let text = mix(palette.accent, palette.text, hover_t.max(press_t));
            (fill, Stroke::new(1.0, border), text)
        }
        ButtonKind::Secondary => {
            let fill = if pressed {
                palette.panel
            } else if hovered {
                palette.panel_hover
            } else {
                palette.panel2
            };
            let border = if hovered {
                palette.border_hover
            } else {
                palette.border
            };
            (fill, Stroke::new(1.0, border), palette.text)
        }
        ButtonKind::Danger => {
            let fill = if pressed {
                mix(palette.panel2, palette.danger, 0.20)
            } else if hovered {
                mix(palette.panel2, palette.danger, 0.16)
            } else {
                palette.danger_bg
            };
            let border = if hovered {
                mix(palette.danger, palette.window, 0.45)
            } else {
                palette.danger_border
            };
            (fill, Stroke::new(1.0, border), palette.danger)
        }
    };
    let alpha = if enabled { 1.0 } else { 0.45 };
    let paint_fill = if enabled {
        fill
    } else {
        mix(palette.window, fill, alpha)
    };
    let paint_text = if enabled {
        text_color
    } else {
        mix(palette.window, text_color, alpha)
    };
    // Tactile hover motion: a soft lift and low-alpha halo; press only changes
    // colors (no shrink or content shift).
    let scale = 1.0 + 0.010 * hover_t;
    let paint_rect = Rect::from_center_size(rect.center(), rect.size() * scale);
    let glow_color = match kind {
        ButtonKind::Danger => palette.danger,
        _ => palette.accent,
    };
    let glow = hover_t.max(press_t * 0.6);
    if enabled && glow > 0.001 {
        let shadow_color = match kind {
            ButtonKind::Primary => with_opacity(glow_color, 0.16 * glow),
            _ => with_opacity(glow_color, 0.08 * glow),
        };
        paint_shadow(painter, paint_rect, radius_px, shadow_color, 16, 4);
    }
    painter.rect_filled(paint_rect, radius, paint_fill);
    if stroke != Stroke::NONE {
        let stroke_color = if enabled {
            stroke.color
        } else {
            mix(palette.window, stroke.color, alpha)
        };
        painter.rect_stroke(
            paint_rect,
            radius,
            Stroke::new(1.0, stroke_color),
            StrokeKind::Inside,
        );
    }
    let center_y = rect.center().y;
    let font_id = bold_font(13.0);
    let text_w = text_width(painter, label, font_id.clone());
    if style.loading {
        let spinner_w = 13.0;
        let gap = 9.0;
        let total = spinner_w + gap + text_w;
        let start_x = rect.center().x - total / 2.0;
        let time = ui.input(|input| input.time);
        let (track, head) = (with_opacity(paint_text, 0.25), paint_text);
        paint_spinner(
            painter,
            pos2(start_x + spinner_w / 2.0, center_y),
            5.5,
            time,
            track,
            head,
        );
        painter.text(
            pos2(start_x + spinner_w + gap, center_y),
            Align2::LEFT_CENTER,
            label,
            font_id,
            paint_text,
        );
    } else if let Some(icon) = style.icon {
        let icon_size = 15.0;
        let gap = 9.0;
        let total = icon_size + gap + text_w;
        let start_x = rect.center().x - total / 2.0;
        let icon_rect = Rect::from_center_size(
            pos2(start_x + icon_size / 2.0, center_y),
            Vec2::splat(icon_size),
        );
        paint_icon(painter, icon, icon_rect, paint_text, 1.7);
        painter.text(
            pos2(start_x + icon_size + gap, center_y),
            Align2::LEFT_CENTER,
            label,
            font_id,
            paint_text,
        );
    } else {
        painter.text(
            pos2(rect.center().x, center_y),
            Align2::CENTER_CENTER,
            label,
            font_id,
            paint_text,
        );
    }
    response
        .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label.to_owned()));
    response
}

/// Icon segment rendered inside a shared grouped container: no own border or
/// full-size background bubble, only a subtle hover/active fill.
pub fn paint_icon_segment(
    ui: &Ui,
    rect: Rect,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    icon: Icon,
    active: bool,
    enabled: bool,
    palette: &Palette,
) -> Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let response = ui.interact(rect, ui.scope_id().with(id_salt), sense);
    let hovered = enabled && response.hovered();
    let pressed = enabled && response.is_pointer_button_down_on();
    let hover_t =
        ui.ctx()
            .animate_bool_with_time(response.id.with("hover"), hovered && !pressed, 0.12);
    let press_t = ui
        .ctx()
        .animate_bool_with_time(response.id.with("press"), pressed, 0.08);
    let painter = ui.painter();
    if enabled && (hover_t > 0.001 || press_t > 0.001) {
        let tint = with_opacity(
            palette.hover_tint,
            (hover_t * (1.0 - press_t) + press_t * 0.9).clamp(0.0, 1.0),
        );
        painter.rect_filled(rect.shrink(3.0), rounded(8.0), tint);
    }
    let color = if !enabled {
        with_opacity(palette.dim, 0.5)
    } else if active {
        palette.accent
    } else {
        mix(palette.muted, palette.soft, hover_t)
    };
    let size = 17.0 - 1.0 * press_t;
    let icon_rect = Rect::from_center_size(rect.center(), Vec2::splat(size));
    paint_icon(painter, icon, icon_rect, color, 1.75);
    response
}

/// Flat inline option ("Steam" / "Свой сервер" / settings choices).
pub fn paint_text_option(
    ui: &Ui,
    rect: Rect,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    label: &str,
    selected: bool,
    palette: &Palette,
    enabled: bool,
) -> Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let response = ui.interact(rect, ui.scope_id().with(id_salt), sense);
    let hovered = enabled && response.hovered();
    let hover_t = ui
        .ctx()
        .animate_bool_with_time(response.id.with("hover"), hovered, 0.12);
    let selected_t = ui
        .ctx()
        .animate_bool_with_time(response.id.with("selected"), selected, 0.16);
    let press_t = ui.ctx().animate_bool_with_time(
        response.id.with("press"),
        enabled && response.is_pointer_button_down_on(),
        0.08,
    );
    let painter = ui.painter();
    let base = if !enabled {
        palette.dim
    } else {
        mix(palette.dim, palette.soft, hover_t)
    };
    let color = mix(
        mix(base, palette.accent, selected_t),
        palette.text,
        0.15 * press_t,
    );
    painter.text(
        rect.center() + Vec2::new(0.0, press_t),
        Align2::CENTER_CENTER,
        label,
        bold_font(12.5),
        color,
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::RadioButton, enabled, selected, label.to_owned())
    });
    response
}

#[allow(clippy::too_many_arguments)]
pub fn paint_text_field(
    ui: &mut Ui,
    rect: Rect,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    value: &mut String,
    hint: &str,
    font_id: FontId,
    text_color: Color32,
    hint_color: Color32,
    password: bool,
    enabled: bool,
) -> Response {
    if !enabled {
        let painter = ui.painter();
        let text = if password {
            "•".repeat(value.chars().count().min(32))
        } else {
            value.clone()
        };
        if text.is_empty() {
            painter.text(
                pos2(rect.left(), rect.center().y),
                Align2::LEFT_CENTER,
                hint,
                font_id,
                hint_color,
            );
        } else {
            painter.text(
                pos2(rect.left(), rect.center().y),
                Align2::LEFT_CENTER,
                text,
                font_id,
                with_opacity(text_color, 0.7),
            );
        }
        return ui.interact(rect, ui.scope_id().with(id_salt), Sense::hover());
    }
    let edit = egui::TextEdit::singleline(value)
        .id(ui.scope_id().with(id_salt))
        .frame(egui::Frame::NONE)
        .margin(egui::Margin::same(0))
        .desired_width(rect.width())
        .font(font_id.clone())
        .text_color(text_color)
        .align(egui::Align2::LEFT_CENTER)
        .hint_text(
            egui::RichText::new(hint.to_owned())
                .font(font_id)
                .color(hint_color),
        )
        .password(password);
    ui.put(rect, edit)
}

/// Paint a 1px horizontal divider.
pub fn horizontal_line(painter: &Painter, x0: f32, x1: f32, y: f32, color: Color32) {
    painter.line_segment([pos2(x0, y), pos2(x1, y)], Stroke::new(1.0, color));
}
