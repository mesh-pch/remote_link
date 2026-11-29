//! Desktop tokens for the user's Remote Link v2 reference boards (/home/operator/ui).
//! Palette selection is UI-local; it never changes account/transport settings.
use eframe::egui::{self, Color32, FontId, Stroke, Vec2};
use std::cell::Cell;

#[derive(Clone, Copy, PartialEq)]
pub struct ThemeTokens {
    pub bg_app: Color32,
    pub bg_sidebar: Color32,
    pub bg_card: Color32,
    pub bg_header: Color32,
    pub bg_subtle: Color32,
    pub hover_background: Color32,
    pub selected_text: Color32,
    pub toggle_off: Color32,
    pub border_primary: Color32,
    pub border_weak: Color32,
    pub border_input: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub brand_primary: Color32,
    pub brand_hover: Color32,
    pub selection: Color32,
    pub avatar_background: Color32,
    pub illustration: Color32,
    pub illustration_soft: Color32,
    pub premium: Color32,
    pub premium_background: Color32,
    pub state_success: Color32,
    pub state_warning: Color32,
    pub state_danger: Color32,
    pub window_close: Color32,
    pub window_minimize: Color32,
}

pub const LIGHT: ThemeTokens = ThemeTokens {
    bg_app: Color32::from_rgb(252, 254, 255),
    bg_sidebar: Color32::from_rgb(244, 250, 254),
    bg_card: Color32::WHITE,
    bg_header: Color32::from_rgb(235, 242, 247),
    bg_subtle: Color32::from_rgb(244, 250, 255),
    hover_background: Color32::from_rgb(233, 244, 255),
    selected_text: Color32::WHITE,
    toggle_off: Color32::from_rgb(207, 212, 218),
    border_primary: Color32::from_rgb(224, 238, 252),
    border_weak: Color32::from_rgb(234, 242, 251),
    border_input: Color32::from_rgb(211, 230, 252),
    text_primary: Color32::from_rgb(7, 16, 98),
    text_secondary: Color32::from_rgb(64, 79, 147),
    text_muted: Color32::from_rgb(111, 131, 191),
    brand_primary: Color32::from_rgb(0, 94, 255),
    brand_hover: Color32::from_rgb(0, 78, 224),
    selection: Color32::from_rgb(229, 241, 255),
    avatar_background: Color32::from_rgb(229, 242, 255),
    illustration: Color32::from_rgb(81, 143, 255),
    illustration_soft: Color32::from_rgb(219, 236, 255),
    premium: Color32::from_rgb(173, 71, 18),
    premium_background: Color32::from_rgb(255, 235, 203),
    state_success: Color32::from_rgb(0, 181, 117),
    state_warning: Color32::from_rgb(209, 139, 36),
    state_danger: Color32::from_rgb(216, 74, 74),
    window_close: Color32::from_rgb(255, 95, 86),
    window_minimize: Color32::from_rgb(255, 189, 46),
};

pub const DARK: ThemeTokens = ThemeTokens {
    bg_app: Color32::from_rgb(19, 23, 32),
    bg_sidebar: Color32::from_rgb(23, 29, 40),
    bg_card: Color32::from_rgb(28, 35, 48),
    bg_header: Color32::from_rgb(24, 31, 43),
    bg_subtle: Color32::from_rgb(32, 41, 57),
    hover_background: Color32::from_rgb(39, 54, 77),
    selected_text: Color32::WHITE,
    toggle_off: Color32::from_rgb(75, 84, 102),
    border_primary: Color32::from_rgb(49, 62, 83),
    border_weak: Color32::from_rgb(39, 49, 66),
    border_input: Color32::from_rgb(64, 82, 110),
    text_primary: Color32::from_rgb(235, 241, 255),
    text_secondary: Color32::from_rgb(181, 194, 218),
    text_muted: Color32::from_rgb(137, 158, 190),
    brand_primary: Color32::from_rgb(82, 140, 255),
    brand_hover: Color32::from_rgb(109, 158, 255),
    selection: Color32::from_rgb(38, 60, 98),
    avatar_background: Color32::from_rgb(35, 54, 81),
    illustration: Color32::from_rgb(109, 160, 255),
    illustration_soft: Color32::from_rgb(38, 58, 89),
    premium: Color32::from_rgb(251, 186, 119),
    premium_background: Color32::from_rgb(66, 45, 29),
    state_success: Color32::from_rgb(56, 203, 148),
    state_warning: Color32::from_rgb(237, 176, 71),
    state_danger: Color32::from_rgb(250, 111, 117),
    ..LIGHT
};

thread_local! {
    static PALETTE: Cell<ThemeTokens> = const { Cell::new(LIGHT) };
}

pub fn palette() -> ThemeTokens {
    PALETTE.with(Cell::get)
}
pub fn tr(text: impl AsRef<str>) -> String {
    crate::localization::text(text.as_ref()).into_owned()
}

pub fn apply(ctx: &egui::Context, dark: bool) {
    let tokens = if dark { DARK } else { LIGHT };
    if palette() == tokens {
        return;
    }
    PALETTE.with(|value| value.set(tokens));
    apply_style(ctx, dark);
}

pub const SIDEBAR_WIDTH: f32 = 200.0;
pub const CONTENT_MAX_WIDTH: f32 = 1120.0;
pub const PAGE_PADDING: i8 = 20;
pub const CONTROL_HEIGHT: f32 = 38.0;
pub const ROW_HEIGHT: f32 = 52.0;
pub const HOVER_SECONDS: f32 = 0.14;
pub const DEVICE_ID_SIZE: f32 = 28.0;
pub const ACCESS_CODE_SIZE: f32 = 21.0;
pub const CREDENTIAL_INPUT_SIZE: f32 = 16.0;

pub fn emphasis(size: f32) -> FontId {
    FontId::new(size, egui::FontFamily::Name("ui-medium".into()))
}

pub fn brand_font(size: f32) -> FontId {
    FontId::new(size, egui::FontFamily::Name("ui-brand".into()))
}

pub fn device_id_font(size: f32) -> FontId {
    FontId::new(size, egui::FontFamily::Name("device-id".into()))
}

/// Credentials use the same quiet, embedded sans-serif face in displays and
/// inputs. Tracking is paint-only: no added characters in copied passwords.
pub fn device_id_text(text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text)
        .font(device_id_font(DEVICE_ID_SIZE))
        .extra_letter_spacing(0.4)
}

pub fn access_code_text(text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text)
        .font(device_id_font(ACCESS_CODE_SIZE))
        .extra_letter_spacing(0.7)
}

pub fn setup(ctx: &egui::Context) {
    PALETTE.with(|value| value.set(LIGHT));
    let mut fonts = egui::FontDefinitions::default();
    let mut cjk = egui::FontData::from_static(include_bytes!("../assets/NotoSansCJK-Regular.ttc"));
    cjk.index = 2; // Unmodified, licensed Noto Sans CJK: Simplified Chinese.
    fonts.font_data.insert("noto-cjk".into(), cjk.into());
    fonts
        .families
        .entry(egui::FontFamily::Proportional)
        .or_default()
        .insert(0, "noto-cjk".into());
    for (name, bytes) in [
        (
            "inter-regular",
            include_bytes!("../assets/Inter-Regular.ttf").as_slice(),
        ),
        (
            "inter-medium",
            include_bytes!("../assets/Inter-Medium.ttf").as_slice(),
        ),
        (
            "inter-semibold",
            include_bytes!("../assets/Inter-SemiBold.ttf").as_slice(),
        ),
        (
            "jetbrains-regular",
            include_bytes!("../assets/JetBrainsMono-Regular.ttf").as_slice(),
        ),
        (
            "jetbrains-medium",
            include_bytes!("../assets/JetBrainsMono-Medium.ttf").as_slice(),
        ),
    ] {
        fonts
            .font_data
            .insert(name.into(), egui::FontData::from_static(bytes).into());
    }
    fonts
        .families
        .get_mut(&egui::FontFamily::Proportional)
        .unwrap()
        .insert(0, "inter-regular".into());
    fonts
        .families
        .entry(egui::FontFamily::Monospace)
        .or_default()
        .push("noto-cjk".into());
    fonts.font_data.insert(
        "noto-ui-medium".into(),
        egui::FontData::from_static(include_bytes!("../assets/NotoSansCJK-UI-Medium.otf")).into(),
    );
    fonts.font_data.insert(
        "noto-ui-bold".into(),
        egui::FontData::from_static(include_bytes!("../assets/NotoSansCJK-UI-Bold.otf")).into(),
    );
    fonts.families.insert(
        egui::FontFamily::Name("ui-medium".into()),
        vec![
            "inter-medium".into(),
            "noto-ui-medium".into(),
            "noto-cjk".into(),
        ],
    );
    fonts.families.insert(
        egui::FontFamily::Name("ui-brand".into()),
        vec![
            "inter-semibold".into(),
            "noto-ui-bold".into(),
            "noto-cjk".into(),
        ],
    );
    fonts.families.insert(
        egui::FontFamily::Name("device-id".into()),
        vec!["inter-medium".into(), "noto-cjk".into()],
    );
    fonts
        .families
        .get_mut(&egui::FontFamily::Monospace)
        .unwrap()
        .insert(0, "jetbrains-regular".into());
    ctx.set_fonts(fonts);
    apply_style(ctx, false);
}

fn apply_style(ctx: &egui::Context, dark: bool) {
    ctx.set_theme(if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    });
    let tokens = palette();
    let mut style = egui::Style {
        visuals: if dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        },
        ..Default::default()
    };
    style.animation_time = HOVER_SECONDS;
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(12.0, 8.0);
    style.spacing.interact_size = Vec2::new(36.0, 32.0);
    style.visuals.override_text_color = Some(tokens.text_primary);
    style.visuals.weak_text_color = Some(tokens.text_muted);
    style.visuals.selection.bg_fill = tokens.selection;
    style.visuals.selection.stroke = Stroke::new(1.0, tokens.brand_primary);
    style.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, tokens.border_input);
    style.visuals.widgets.inactive.weak_bg_fill = tokens.bg_card;
    style.visuals.widgets.inactive.bg_fill = tokens.bg_card;
    style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, tokens.brand_primary);
    style.visuals.widgets.hovered.weak_bg_fill = tokens.hover_background;
    style.visuals.widgets.active.bg_stroke = Stroke::new(1.0, tokens.brand_primary);
    style.visuals.widgets.active.weak_bg_fill = tokens.selection;
    style.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, tokens.border_weak);
    for widget in [
        &mut style.visuals.widgets.inactive,
        &mut style.visuals.widgets.hovered,
        &mut style.visuals.widgets.active,
        &mut style.visuals.widgets.open,
        &mut style.visuals.widgets.noninteractive,
    ] {
        widget.corner_radius = egui::CornerRadius::same(5);
    }
    style.visuals.extreme_bg_color = tokens.bg_card;
    style.visuals.panel_fill = tokens.bg_app;
    style.visuals.window_fill = tokens.bg_card;
    style.visuals.window_stroke = Stroke::new(1.0, tokens.border_primary);
    style.visuals.window_corner_radius = egui::CornerRadius::same(12);
    style.visuals.window_shadow = egui::Shadow::NONE;
    style.visuals.popup_shadow = egui::Shadow::NONE;
    style.visuals.warn_fg_color = tokens.state_warning;
    style.visuals.error_fg_color = tokens.state_danger;
    for (role, font) in [
        (egui::TextStyle::Body, FontId::proportional(14.0)),
        (egui::TextStyle::Button, emphasis(13.0)),
        (egui::TextStyle::Small, FontId::proportional(12.0)),
        (egui::TextStyle::Heading, FontId::proportional(22.0)),
        (egui::TextStyle::Monospace, FontId::monospace(13.0)),
    ] {
        style.text_styles.insert(role, font);
    }
    ctx.set_global_style(style);
}
