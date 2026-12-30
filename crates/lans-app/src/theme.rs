//! Theme palette and OS theme detection.

use crate::settings::ThemeSetting;
use eframe::egui;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedTheme {
    Dark,
    Light,
}

pub fn resolve_theme(setting: ThemeSetting) -> ResolvedTheme {
    match setting {
        ThemeSetting::Dark => ResolvedTheme::Dark,
        ThemeSetting::Light => ResolvedTheme::Light,
        ThemeSetting::System => system_theme(),
    }
}

/// Whether the OS asks to reduce motion (Windows "Show animations" off).
pub fn reduced_motion() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW,
        };
        let mut animations_enabled: i32 = 1;
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_GETCLIENTAREAANIMATION,
                0,
                (&mut animations_enabled as *mut i32).cast(),
                0,
            )
        };
        ok != 0 && animations_enabled == 0
    }
    #[cfg(not(windows))]
    {
        std::env::var("LANS_REDUCED_MOTION")
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }
}

/// Follow the Windows "app mode" light/dark preference. Other platforms
/// default to dark (matching the mockup).
pub fn system_theme() -> ResolvedTheme {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Registry::{
            HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW,
        };
        let subkey: Vec<u16> =
            "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
                .encode_utf16()
                .collect();
        let value: Vec<u16> = "AppsUseLightTheme\0".encode_utf16().collect();
        let mut data: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&mut data as *mut u32).cast(),
                &mut size,
            )
        };
        if status == 0 && data != 0 {
            ResolvedTheme::Light
        } else {
            ResolvedTheme::Dark
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(value) = std::env::var("LANS_THEME") {
            if value.eq_ignore_ascii_case("light") {
                return ResolvedTheme::Light;
            }
            if value.eq_ignore_ascii_case("dark") {
                return ResolvedTheme::Dark;
            }
        }
        ResolvedTheme::Dark
    }
}

fn rgb(hex: u32) -> egui::Color32 {
    egui::Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

fn rgba(hex: u32, alpha: f32) -> egui::Color32 {
    egui::Color32::from_rgba_unmultiplied(
        (hex >> 16) as u8,
        (hex >> 8) as u8,
        hex as u8,
        (alpha.clamp(0.0, 1.0) * 255.0).round() as u8,
    )
}

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub window: egui::Color32,
    pub titlebar: egui::Color32,
    pub titlebar_border: egui::Color32,
    pub panel: egui::Color32,
    pub panel2: egui::Color32,
    pub panel_hover: egui::Color32,
    pub border: egui::Color32,
    pub border_hover: egui::Color32,
    pub border_soft: egui::Color32,
    pub text: egui::Color32,
    pub soft: egui::Color32,
    pub muted: egui::Color32,
    pub dim: egui::Color32,
    pub accent: egui::Color32,
    pub accent_strong: egui::Color32,
    pub accent_bg: egui::Color32,
    pub success: egui::Color32,
    pub success_border: egui::Color32,
    pub amber: egui::Color32,
    pub danger: egui::Color32,
    pub danger_bg: egui::Color32,
    pub danger_border: egui::Color32,
    pub popover: egui::Color32,
    pub popover_border: egui::Color32,
    pub scrollbar: egui::Color32,
    pub shadow: egui::Color32,
    pub modal_backdrop: egui::Color32,
    pub hover_tint: egui::Color32,
    pub row_hover: egui::Color32,
    pub menu_hover: egui::Color32,
    pub danger_menu_hover: egui::Color32,
    pub danger_menu_confirm: egui::Color32,
    pub title_text: egui::Color32,
    pub window_control: egui::Color32,
    pub window_close: egui::Color32,
    pub ip_text: egui::Color32,
    pub toast_bg: egui::Color32,
}

impl Palette {
    pub fn dark() -> Self {
        Self {
            window: egui::Color32::from_rgb(12, 15, 21),
            titlebar: egui::Color32::from_rgb(10, 12, 17),
            titlebar_border: egui::Color32::from_rgb(22, 28, 39),
            panel: egui::Color32::from_rgb(19, 24, 33),
            panel2: egui::Color32::from_rgb(22, 28, 39),
            panel_hover: egui::Color32::from_rgb(25, 33, 48),
            border: egui::Color32::from_rgb(35, 44, 59),
            border_hover: egui::Color32::from_rgb(52, 65, 85),
            border_soft: egui::Color32::from_rgb(28, 36, 49),
            text: egui::Color32::from_rgb(238, 242, 247),
            soft: egui::Color32::from_rgb(181, 192, 207),
            muted: egui::Color32::from_rgb(125, 137, 154),
            dim: egui::Color32::from_rgb(93, 105, 121),
            accent: egui::Color32::from_rgb(143, 168, 214),
            accent_strong: egui::Color32::from_rgb(111, 138, 184),
            accent_bg: egui::Color32::from_rgba_premultiplied(14, 17, 21, 26),
            success: egui::Color32::from_rgb(112, 218, 164),
            success_border: egui::Color32::from_rgba_premultiplied(28, 55, 41, 64),
            amber: egui::Color32::from_rgb(240, 184, 75),
            danger: egui::Color32::from_rgb(255, 112, 112),
            danger_bg: egui::Color32::from_rgba_premultiplied(20, 9, 9, 20),
            danger_border: egui::Color32::from_rgba_premultiplied(82, 36, 36, 82),
            popover: egui::Color32::from_rgb(27, 35, 48),
            popover_border: egui::Color32::from_rgb(52, 65, 86),
            scrollbar: egui::Color32::from_rgb(42, 53, 71),
            shadow: egui::Color32::from_rgba_premultiplied(0, 0, 0, 140),
            modal_backdrop: egui::Color32::from_rgba_unmultiplied(6, 9, 13, 168),
            hover_tint: egui::Color32::from_rgba_premultiplied(13, 13, 13, 13),
            row_hover: egui::Color32::from_rgba_premultiplied(6, 7, 7, 7),
            menu_hover: egui::Color32::from_rgba_premultiplied(19, 19, 19, 19),
            danger_menu_hover: egui::Color32::from_rgba_premultiplied(26, 11, 11, 26),
            danger_menu_confirm: egui::Color32::from_rgba_premultiplied(31, 13, 13, 31),
            title_text: egui::Color32::from_rgb(156, 169, 186),
            window_control: egui::Color32::from_rgb(105, 118, 136),
            window_close: egui::Color32::from_rgb(179, 188, 201),
            ip_text: egui::Color32::from_rgb(169, 182, 199),
            toast_bg: egui::Color32::from_rgb(23, 39, 31),
        }
    }

    pub fn light() -> Self {
        Self {
            window: rgb(0xf7f9fc),
            titlebar: rgb(0xedf2f8),
            titlebar_border: rgb(0xe1e8f2),
            panel: rgb(0xffffff),
            panel2: rgb(0xf1f5fa),
            panel_hover: rgb(0xe8eff8),
            border: rgb(0xd3ddea),
            border_hover: rgb(0xb8c5d8),
            border_soft: rgb(0xe1e8f2),
            text: rgb(0x1b2434),
            soft: rgb(0x3c4a5f),
            muted: rgb(0x65748a),
            dim: rgb(0x8f9caf),
            accent: rgb(0x5476ae),
            accent_strong: rgb(0x3d5f95),
            accent_bg: rgba(0x5476ae, 0.10),
            success: rgb(0x1c8a5b),
            success_border: rgba(0x1c8a5b, 0.25),
            amber: rgb(0xb47816),
            danger: rgb(0xc64747),
            danger_bg: rgba(0xc64747, 0.09),
            danger_border: rgba(0xc64747, 0.30),
            popover: rgb(0xffffff),
            popover_border: rgb(0xd3ddea),
            scrollbar: rgb(0xc3cfdf),
            shadow: rgba(0x263752, 0.20),
            modal_backdrop: egui::Color32::from_rgba_unmultiplied(31, 43, 61, 84),
            hover_tint: egui::Color32::from_rgba_premultiplied(0, 0, 0, 12),
            row_hover: egui::Color32::from_rgba_premultiplied(0, 0, 0, 6),
            menu_hover: egui::Color32::from_rgba_premultiplied(0, 0, 0, 11),
            danger_menu_hover: rgba(0xc64747, 0.08),
            danger_menu_confirm: rgba(0xc64747, 0.10),
            title_text: rgb(0x65748a),
            window_control: rgb(0x8f9caf),
            window_close: rgb(0x65748a),
            ip_text: rgb(0x3c4a5f),
            toast_bg: rgb(0xe8f7ef),
        }
    }

    pub fn for_theme(theme: ResolvedTheme) -> Self {
        match theme {
            ResolvedTheme::Dark => Self::dark(),
            ResolvedTheme::Light => Self::light(),
        }
    }
}

/// Configure egui's own widget styling (TextEdit selection, scrollbar, etc.)
/// to match our palette.
pub fn apply_style(ctx: &egui::Context, theme: ResolvedTheme, palette: &Palette) {
    let egui_theme = match theme {
        ResolvedTheme::Dark => egui::Theme::Dark,
        ResolvedTheme::Light => egui::Theme::Light,
    };
    ctx.set_theme(match theme {
        ResolvedTheme::Dark => egui::ThemePreference::Dark,
        ResolvedTheme::Light => egui::ThemePreference::Light,
    });
    let mut style = (*ctx.style_of(egui_theme)).clone();
    let mut visuals = match theme {
        ResolvedTheme::Dark => egui::Visuals::dark(),
        ResolvedTheme::Light => egui::Visuals::light(),
    };
    visuals.panel_fill = palette.window;
    visuals.window_fill = palette.window;
    visuals.extreme_bg_color = egui::Color32::TRANSPARENT;
    visuals.faint_bg_color = palette.panel;
    visuals.override_text_color = Some(palette.soft);
    visuals.weak_text_color = Some(palette.muted);
    visuals.selection.bg_fill = palette.accent_bg;
    visuals.selection.stroke = egui::Stroke::new(1.0, palette.accent);
    visuals.hyperlink_color = palette.accent;
    visuals.error_fg_color = palette.danger;
    visuals.warn_fg_color = palette.amber;
    visuals.widgets.noninteractive.bg_fill = palette.panel;
    visuals.widgets.noninteractive.weak_bg_fill = palette.panel;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, palette.border_soft);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, palette.soft);
    visuals.widgets.inactive.bg_fill = palette.scrollbar;
    visuals.widgets.inactive.weak_bg_fill = palette.scrollbar;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::NONE;
    visuals.widgets.hovered.bg_fill = palette.border_hover;
    visuals.widgets.hovered.weak_bg_fill = palette.border_hover;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::NONE;
    visuals.widgets.active.bg_fill = palette.accent_strong;
    visuals.widgets.active.weak_bg_fill = palette.accent_strong;
    visuals.widgets.active.bg_stroke = egui::Stroke::NONE;
    visuals.window_corner_radius = egui::CornerRadius::same(0);
    visuals.window_stroke = egui::Stroke::NONE;
    visuals.window_shadow = egui::Shadow::NONE;
    visuals.popup_shadow = egui::Shadow::NONE;
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.interact_size.y = 28.0;
    style.spacing.scroll.bar_width = 6.0;
    style.spacing.scroll.floating = false;
    style.spacing.scroll.foreground_color = false;
    style.spacing.scroll.bar_inner_margin = 2.0;
    style.spacing.scroll.bar_outer_margin = 0.0;
    style.spacing.scroll.handle_min_length = 20.0;
    style.animation_time = if reduced_motion() { 0.0 } else { 0.16 };
    ctx.set_style_of(egui_theme, style);
}
