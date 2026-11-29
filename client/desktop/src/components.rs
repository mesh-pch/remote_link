//! Shared native desktop widgets. They return ordinary egui responses, leaving
//! events, API calls, consent, authentication and validation in DesktopApp.
pub use crate::icons::{paint as paint_icon, Icon};
use crate::theme;
use eframe::egui::{self, Color32, FontId, RichText, Stroke, Vec2};

pub fn ghost(label: &str) -> egui::Button<'_> {
    egui::Button::new(
        RichText::new(theme::tr(label))
            .size(12.0)
            .color(theme::palette().brand_primary),
    )
    .frame(false)
    .corner_radius(7)
    .min_size(Vec2::new(0.0, 28.0))
}

pub fn icon(ui: &mut egui::Ui, icon: Icon, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    paint_icon(ui.painter(), rect, icon, color);
}

pub fn icon_button(ui: &mut egui::Ui, icon: Icon, label: &str, enabled: bool) -> egui::Response {
    let response = ui.add_enabled(
        enabled,
        egui::Button::new("")
            .small()
            .frame(false)
            .min_size(Vec2::splat(30.0))
            .fill(Color32::TRANSPARENT)
            .corner_radius(7)
            .stroke(Stroke::NONE),
    );
    let amount = ui.ctx().animate_bool_with_time(
        response.id.with("hover"),
        response.enabled() && response.hovered(),
        theme::HOVER_SECONDS,
    );
    ui.painter().rect_filled(
        response.rect,
        7,
        if response.is_pointer_button_down_on() {
            theme::palette().selection
        } else {
            theme::palette().hover_background.gamma_multiply(amount)
        },
    );
    if response.has_focus() {
        ui.painter().rect_stroke(
            response.rect,
            7,
            Stroke::new(1.0, theme::palette().brand_primary),
            egui::StrokeKind::Inside,
        );
    }
    paint_icon(
        ui.painter(),
        egui::Rect::from_center_size(response.rect.center(), Vec2::splat(16.0)),
        icon,
        if response.enabled() {
            if matches!(icon, Icon::Check) {
                theme::palette().state_success
            } else if response.hovered() {
                theme::palette().brand_primary
            } else {
                theme::palette().text_secondary
            }
        } else {
            theme::palette().text_muted
        },
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label));
    response.on_hover_text(label)
}

pub fn sidebar_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(theme::palette().bg_sidebar)
        .inner_margin(egui::Margin {
            left: 12,
            right: 12,
            top: 14,
            bottom: 16,
        })
}

pub fn sidebar_item(ui: &mut egui::Ui, label: &str, icon: Icon, selected: bool) -> egui::Response {
    let width = ui.available_width();
    let response = ui.add_sized(
        [width, 36.0],
        egui::Button::new("")
            .fill(if selected {
                theme::palette().brand_primary
            } else {
                theme::palette().bg_sidebar
            })
            .stroke(Stroke::NONE)
            .corner_radius(5),
    );
    if response.hovered() && !selected {
        ui.painter()
            .rect_filled(response.rect, 7, theme::palette().hover_background);
    }
    let color = if selected {
        theme::palette().selected_text
    } else {
        theme::palette().text_secondary
    };
    let icon_rect = egui::Rect::from_center_size(
        response.rect.left_center() + Vec2::new(17.0, 0.0),
        Vec2::splat(16.0),
    );
    paint_icon(ui.painter(), icon_rect, icon, color);
    ui.painter().text(
        response.rect.left_center() + Vec2::new(35.0, 0.0),
        egui::Align2::LEFT_CENTER,
        theme::tr(label),
        theme::emphasis(14.0),
        color,
    );
    if response.has_focus() {
        ui.painter().rect_stroke(
            response.rect,
            7,
            Stroke::new(1.0, theme::palette().brand_primary),
            egui::StrokeKind::Inside,
        );
    }
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::Button, true, selected, label)
    });
    response
}

#[derive(Default)]
pub struct WindowActions {
    pub settings: bool,
    pub account: bool,
    pub minimize: bool,
    pub close: bool,
    pub drag: bool,
}

fn window_dot(ui: &mut egui::Ui, color: Color32, glyph: Icon, label: &str) -> egui::Response {
    let response = ui.add(
        egui::Button::new("")
            .small()
            .frame(false)
            .min_size(Vec2::splat(20.0)),
    );
    let center = response.rect.center();
    ui.painter().circle_filled(center, 5.5, color);
    if response.hovered() || response.has_focus() {
        paint_icon(
            ui.painter(),
            egui::Rect::from_center_size(center, Vec2::splat(8.0)),
            glyph,
            theme::palette().text_primary,
        );
    }
    if response.has_focus() {
        ui.painter().circle_stroke(
            center,
            8.5,
            Stroke::new(1.0, theme::palette().brand_primary),
        );
    }
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    response.on_hover_text(label)
}

/// One consistent pair for both the workspace and remote-session window.
/// The latest brief explicitly removes maximize and duplicate right controls.
pub fn window_controls(ui: &mut egui::Ui, close_label: &str) -> WindowActions {
    let mut actions = WindowActions::default();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        actions.close =
            window_dot(ui, theme::palette().window_close, Icon::Close, close_label).clicked();
        actions.minimize = window_dot(
            ui,
            theme::palette().window_minimize,
            Icon::Minimize,
            "最小化",
        )
        .clicked();
    });
    actions
}

/// The full-height chrome is draggable, including its padding and far right.
/// Start on each primary press, not egui's drag lifecycle: the native window
/// manager may consume the release after taking over a window move on X11.
/// Reserve actual controls, never overlap their input region.
pub fn window_drag(
    ui: &mut egui::Ui,
    id: &str,
    height: f32,
    left_controls: f32,
    right_controls: f32,
) -> bool {
    let viewport = ui.ctx().viewport_rect();
    let rect = egui::Rect::from_min_max(
        viewport.min + Vec2::new(left_controls, 0.0),
        egui::pos2(viewport.max.x - right_controls, viewport.min.y + height),
    );
    if !rect.is_positive() {
        return false;
    }
    // Parent inner margins must not reduce the hit area to a narrow strip.
    let clipped = ui.clip_rect();
    ui.set_clip_rect(rect);
    let response = ui.interact(rect, ui.id().with(id), egui::Sense::drag());
    ui.set_clip_rect(clipped);
    let start = response.enabled()
        && response.contains_pointer()
        && ui.input(|i| i.pointer.primary_pressed() && i.pointer.primary_down());
    if start {
        // The OS owns the gesture from here. Keeping egui's drag captured can
        // swallow the next press when the OS does not deliver ButtonRelease.
        ui.ctx().stop_dragging();
    }
    start
}

pub fn top_bar(ui: &mut egui::Ui, _title: &str, _connected: bool) -> WindowActions {
    let rect = ui.available_rect_before_wrap();
    // Keep the reference palette, but apply the user's later two-control
    // amendment. This is custom client chrome, not OS decoration.
    let bar = rect.expand2(Vec2::new(16.0, 10.0));
    let chrome = ui.painter().with_clip_rect(bar);
    chrome.rect_filled(bar, 0, theme::palette().bg_header);
    ui.spacing_mut().interact_size.y = 24.0;
    let mut actions = window_controls(ui, "关闭窗口");
    actions.drag = window_drag(ui, "titlebar-drag", 30.0, 64.0, 0.0);
    actions
}

pub fn page_header(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    page_header_with_action(ui, title, subtitle, |_| {});
}

pub fn page_header_with_action(
    ui: &mut egui::Ui,
    title: &str,
    subtitle: &str,
    action: impl FnOnce(&mut egui::Ui),
) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(theme::tr(title))
                .font(theme::brand_font(22.0))
                .color(theme::palette().text_primary),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), action);
    });
    ui.label(
        RichText::new(theme::tr(subtitle))
            .size(12.0)
            .color(theme::palette().text_muted),
    );
    ui.add_space(12.0);
}

pub fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(12.0);
    ui.label(RichText::new(theme::tr(title)).font(theme::emphasis(13.0)));
    ui.add_space(4.0);
    ui.separator();
    ui.add_space(4.0);
}

pub fn card() -> egui::Frame {
    egui::Frame::new()
        .fill(theme::palette().bg_card)
        .stroke(Stroke::new(1.0, theme::palette().border_primary))
        .corner_radius(6)
        .inner_margin(14)
}

/// Compact white groups shared by the supplied v2 reference boards.
pub fn group() -> egui::Frame {
    egui::Frame::new()
        .fill(theme::palette().bg_card)
        .stroke(Stroke::new(1.0, theme::palette().border_primary))
        .corner_radius(6)
        .inner_margin(14)
}

pub fn group_header(ui: &mut egui::Ui, title: &str) {
    ui.label(RichText::new(theme::tr(title)).font(theme::brand_font(14.0)));
    ui.add_space(4.0);
    ui.add(egui::Separator::default().spacing(0.0));
    ui.add_space(4.0);
}

/// Reference-board tab proportions, with real room for translated labels.
pub fn tab(ui: &mut egui::Ui, label: &str, icon: Icon, selected: bool) -> egui::Response {
    let text = theme::tr(label);
    let color = if selected {
        Color32::WHITE
    } else {
        theme::palette().text_secondary
    };
    let font = FontId::proportional(13.0);
    let text_width = ui
        .painter()
        .layout_no_wrap(text.clone(), font.clone(), color)
        .size()
        .x;
    let width = (text_width + 44.0).max(104.0);
    let response = ui.add_sized(
        [width, 34.0],
        egui::Button::new("")
            .fill(if selected {
                theme::palette().brand_primary
            } else {
                theme::palette().bg_subtle
            })
            .stroke(Stroke::NONE)
            .corner_radius(5),
    );
    paint_icon(
        ui.painter(),
        egui::Rect::from_center_size(
            response.rect.left_center() + Vec2::new(14.0, 0.0),
            Vec2::splat(13.0),
        ),
        icon,
        color,
    );
    ui.painter().text(
        response.rect.left_center() + Vec2::new(((width - text_width) / 2.0).max(30.0), 0.0),
        egui::Align2::LEFT_CENTER,
        &text,
        font,
        color,
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::Button, true, selected, text.clone())
    });
    response
}

pub fn navigation_row(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let response = ui.add_sized(
        [ui.available_width(), 38.0],
        egui::Button::new("").frame(false),
    );
    if response.hovered() {
        ui.painter()
            .rect_filled(response.rect, 6, theme::palette().bg_app);
    }
    ui.painter().text(
        response.rect.left_center() + Vec2::new(4.0, 0.0),
        egui::Align2::LEFT_CENTER,
        theme::tr(label),
        FontId::proportional(13.0),
        theme::palette().text_secondary,
    );
    paint_icon(
        ui.painter(),
        egui::Rect::from_center_size(
            response.rect.right_center() - Vec2::new(10.0, 0.0),
            Vec2::splat(15.0),
        ),
        Icon::Chevron,
        theme::palette().text_secondary,
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    response
}

pub fn primary(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(theme::tr(text)).color(Color32::WHITE))
        .fill(theme::palette().brand_primary)
        .stroke(Stroke::NONE)
        .corner_radius(7)
        .min_size(Vec2::new(96.0, theme::CONTROL_HEIGHT))
}

pub fn secondary(text: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(theme::tr(text)).color(theme::palette().brand_primary))
        .fill(theme::palette().bg_card)
        .stroke(Stroke::new(1.0, theme::palette().border_input))
        .corner_radius(5)
        .min_size(Vec2::new(82.0, 32.0))
}

/// Compact secondary action with a real border in every state. Keep the same
/// hit area while working; an ordinary Button owns keyboard/accessibility
/// semantics, while theme tokens provide hover, press and focus feedback.
pub fn secondary_action(
    ui: &mut egui::Ui,
    text: &str,
    working_text: &str,
    enabled: bool,
    working: bool,
) -> egui::Response {
    let palette = theme::palette();
    let text = theme::tr(text);
    let working_text = theme::tr(working_text);
    let font = theme::emphasis(13.0);
    let measure = |label: &str| {
        ui.painter()
            .layout_no_wrap(label.into(), font.clone(), palette.brand_primary)
            .size()
            .x
    };
    let width = (measure(&text).max(measure(&working_text) + 20.0) + 24.0).max(82.0);
    let label = if working { &working_text } else { &text };
    let label_width = measure(label);
    let response = ui.add_enabled(
        enabled && !working,
        egui::Button::new("")
            .frame(false)
            .min_size(Vec2::new(width, 32.0)),
    );
    let hovered = response.enabled() && response.hovered();
    let amount = ui.ctx().animate_bool_with_time(
        response.id.with("secondary-hover"),
        hovered,
        theme::HOVER_SECONDS,
    );
    let color = if response.enabled() {
        palette.brand_primary
    } else {
        palette.text_muted
    };
    let fill = if response.is_pointer_button_down_on() {
        palette.selection
    } else if !response.enabled() {
        palette.bg_subtle
    } else {
        let a = palette.bg_card;
        let b = palette.hover_background;
        let lerp = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * amount) as u8;
        Color32::from_rgb(lerp(a.r(), b.r()), lerp(a.g(), b.g()), lerp(a.b(), b.b()))
    };
    ui.painter().rect(
        response.rect,
        5,
        fill,
        Stroke::new(
            1.0,
            if hovered || response.has_focus() {
                palette.brand_primary
            } else {
                palette.border_input
            },
        ),
        egui::StrokeKind::Inside,
    );
    if response.has_focus() {
        ui.painter().rect_stroke(
            response.rect.expand(2.0),
            7,
            Stroke::new(1.0, palette.brand_primary),
            egui::StrokeKind::Outside,
        );
    }
    let label_center = response.rect.center() + Vec2::new(if working { 10.0 } else { 0.0 }, 0.0);
    if working {
        let center = response.rect.center() - Vec2::new(label_width / 2.0 + 6.0, 0.0);
        egui::Spinner::new()
            .color(color)
            .paint_at(ui, egui::Rect::from_center_size(center, Vec2::splat(14.0)));
    }
    ui.painter().text(
        label_center,
        egui::Align2::CENTER_CENTER,
        label,
        font,
        color,
    );
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, response.enabled(), label)
    });
    if response.enabled() {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

pub fn action(
    ui: &mut egui::Ui,
    salt: &str,
    text: &str,
    enabled: bool,
    full_width: bool,
) -> egui::Response {
    let id = ui.make_persistent_id(salt);
    let hovered = ui.ctx().data(|d| d.get_temp::<bool>(id).unwrap_or(false));
    let amount =
        ui.ctx()
            .animate_bool_with_time(id.with("hover"), enabled && hovered, theme::HOVER_SECONDS);
    let base = theme::palette().brand_primary;
    let target = theme::palette().brand_hover;
    let lerp = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * amount) as u8;
    let button = if enabled {
        primary(text).fill(Color32::from_rgb(
            lerp(base.r(), target.r()),
            lerp(base.g(), target.g()),
            lerp(base.b(), target.b()),
        ))
    } else {
        egui::Button::new(RichText::new(theme::tr(text)).color(theme::palette().text_muted))
            .fill(theme::palette().bg_subtle)
            .stroke(Stroke::new(1.0, theme::palette().border_weak))
            .corner_radius(7)
            .min_size(Vec2::new(96.0, theme::CONTROL_HEIGHT))
    };
    let response = if full_width {
        ui.add_enabled_ui(enabled, |ui| {
            // Keep disabled actions legible rather than fading the whole card.
            ui.style_mut().visuals.disabled_alpha = 1.0;
            ui.add_sized([ui.available_width(), theme::CONTROL_HEIGHT], button)
        })
        .inner
    } else {
        ui.add_enabled(enabled, button)
    };
    ui.ctx().data_mut(|d| {
        d.insert_temp(
            id,
            response.hovered() || response.is_pointer_button_down_on(),
        )
    });
    response
}

pub fn input<'a>(
    value: &'a mut String,
    hint: &'a str,
    password: bool,
    limit: usize,
) -> egui::TextEdit<'a> {
    egui::TextEdit::singleline(value)
        .password(password)
        .hint_text(theme::tr(hint))
        .char_limit(limit)
        .margin(Vec2::new(12.0, 9.0))
        .desired_width(f32::INFINITY)
}

pub fn toggle(ui: &mut egui::Ui, value: &mut bool, label: &str) -> egui::Response {
    let (rect, mut response) = ui.allocate_exact_size(Vec2::new(34.0, 20.0), egui::Sense::click());
    if response.clicked()
        || response.has_focus()
            && ui.input(|i| i.key_pressed(egui::Key::Space) || i.key_pressed(egui::Key::Enter))
    {
        *value = !*value;
        response.mark_changed();
    }
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::Checkbox, ui.is_enabled(), *value, label)
    });
    let amount = ui
        .ctx()
        .animate_bool_with_time(response.id, *value, theme::HOVER_SECONDS);
    let color = if *value {
        theme::palette().brand_primary
    } else {
        theme::palette().toggle_off
    };
    ui.painter().rect_filled(
        rect,
        10,
        if ui.is_enabled() {
            color
        } else {
            color.gamma_multiply(0.55)
        },
    );
    ui.painter().circle_filled(
        rect.left_center() + Vec2::new(10.0 + amount * 14.0, 0.0),
        8.0,
        Color32::WHITE,
    );
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect.expand(2.0),
            11,
            Stroke::new(1.0, theme::palette().brand_primary),
            egui::StrokeKind::Outside,
        );
    }
    response
}

pub fn status_dot(ui: &mut egui::Ui, label: &str, color: Color32) {
    // Painter layout keeps dot + label ordered even inside a right-aligned bar.
    let text = ui.painter().layout_no_wrap(
        label.into(),
        FontId::proportional(13.0),
        theme::palette().text_secondary,
    );
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(text.size().x + 12.0, text.size().y.max(20.0)),
        egui::Sense::hover(),
    );
    ui.painter()
        .circle_filled(rect.left_center() + Vec2::new(3.0, 0.0), 3.0, color);
    ui.painter().galley(
        rect.left_center() + Vec2::new(12.0, -text.size().y / 2.0),
        text,
        theme::palette().text_secondary,
    );
}

pub fn setting_row(
    ui: &mut egui::Ui,
    title: &str,
    detail: &str,
    value: &mut bool,
    enabled: bool,
) -> egui::Response {
    let response = ui
        .horizontal(|ui| {
            let width = (ui.available_width() - 58.0).max(120.0);
            ui.allocate_ui_with_layout(
                Vec2::new(width, 36.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_width(width);
                    ui.set_max_width(width);
                    ui.label(theme::tr(title)).on_hover_text(detail);
                },
            );
            ui.add_enabled_ui(enabled, |ui| toggle(ui, value, title))
                .inner
        })
        .inner;
    ui.add(egui::Separator::default().spacing(0.0));
    response
        .on_hover_text(detail)
        .on_disabled_hover_text(detail)
}

pub fn value_row(ui: &mut egui::Ui, label: &str, value: &str, monospace: bool) {
    let label_width = (ui.available_width() * 0.43).min(270.0);
    ui.allocate_ui_with_layout(
        Vec2::new(ui.available_width(), 24.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.allocate_ui_with_layout(
                Vec2::new(label_width, 24.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_width(label_width);
                    ui.set_max_width(label_width);
                    ui.label(
                        RichText::new(theme::tr(label)).color(theme::palette().text_secondary),
                    );
                },
            );
            let text = RichText::new(value).color(theme::palette().text_primary);
            ui.label(if monospace { text.monospace() } else { text });
        },
    );
    ui.add(egui::Separator::default().spacing(0.0));
}

pub fn device_row<R>(ui: &mut egui::Ui, salt: &str, content: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.push_id(salt, |ui| {
        let rect = egui::Rect::from_min_size(
            ui.cursor().min,
            Vec2::new(ui.available_width(), theme::ROW_HEIGHT),
        );
        ui.painter().rect_filled(
            rect,
            6,
            if ui.rect_contains_pointer(rect) {
                theme::palette().bg_app
            } else {
                Color32::TRANSPARENT
            },
        );
        let result = ui
            .allocate_ui_with_layout(
                Vec2::new(ui.available_width(), theme::ROW_HEIGHT - 12.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_height(theme::ROW_HEIGHT - 12.0);
                    content(ui)
                },
            )
            .inner;
        ui.add(egui::Separator::default().spacing(4.0));
        result
    })
    .inner
}

pub fn list_cell(ui: &mut egui::Ui, width: f32, height: f32, text: RichText) {
    ui.allocate_ui_with_layout(
        Vec2::new(width, height),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            ui.add(egui::Label::new(text).truncate());
        },
    );
}

pub fn account_panel(ui: &mut egui::Ui, username: &str, detail: &str) {
    let detail = theme::tr(detail);
    let text_width = ui
        .painter()
        .layout_no_wrap(
            username.into(),
            theme::emphasis(12.0),
            theme::palette().text_primary,
        )
        .size()
        .x
        .max(
            ui.painter()
                .layout_no_wrap(
                    detail.clone(),
                    egui::FontId::proportional(11.0),
                    theme::palette().text_secondary,
                )
                .size()
                .x,
        );
    ui.allocate_ui_with_layout(
        Vec2::new(40.0 + text_width, 34.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(32.0), egui::Sense::hover());
            ui.painter()
                .circle_filled(rect.center(), 16.0, theme::palette().avatar_background);
            let initial = username
                .chars()
                .take(2)
                .flat_map(char::to_uppercase)
                .collect::<String>();
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                initial,
                theme::emphasis(12.0),
                theme::palette().brand_primary,
            );
            ui.vertical(|ui| {
                ui.label(RichText::new(username).font(theme::emphasis(12.0)));
                ui.label(
                    RichText::new(&detail)
                        .size(11.0)
                        .color(theme::palette().text_secondary),
                );
            });
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secondary_frame(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        enabled: bool,
        working: bool,
    ) -> (egui::Response, egui::FullOutput) {
        let mut response = None;
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(420.0, 100.0),
                )),
                events,
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default().show(root, |ui| {
                    response = Some(secondary_action(
                        ui,
                        "断开内网",
                        "正在断开…",
                        enabled,
                        working,
                    ));
                });
            },
        );
        output.textures_delta.clear(); // Headless paint assertions, no GPU upload.
        (response.unwrap(), output)
    }

    fn button_surface(output: &egui::FullOutput, rect: egui::Rect) -> egui::epaint::RectShape {
        output
            .shapes
            .iter()
            .rev()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(shape) if shape.rect == rect => Some(shape.clone()),
                _ => None,
            })
            .expect("secondary action must have a visible surface and border")
    }

    #[test]
    fn secondary_action_has_hover_press_focus_disabled_and_working_feedback() {
        for dark in [false, true] {
            let ctx = egui::Context::default();
            theme::setup(&ctx);
            theme::apply(&ctx, dark);
            let (normal, output) = secondary_frame(&ctx, vec![], true, false);
            let shape = button_surface(&output, normal.rect);
            assert_eq!(shape.fill, theme::palette().bg_card);
            assert_eq!(shape.stroke.color, theme::palette().border_input);
            assert!(shape.stroke.width >= 1.0 && normal.rect.height() >= 32.0);
            let pos = normal.rect.center();
            secondary_frame(&ctx, vec![egui::Event::PointerMoved(pos)], true, false);
            let (hovered, output) = secondary_frame(&ctx, vec![], true, false);
            assert!(hovered.hovered());
            assert_eq!(
                button_surface(&output, hovered.rect).stroke.color,
                theme::palette().brand_primary
            );
            assert_eq!(
                output.platform_output.cursor_icon,
                egui::CursorIcon::PointingHand
            );
            let press = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            let (down, output) = secondary_frame(&ctx, vec![press(true)], true, false);
            assert!(down.is_pointer_button_down_on());
            assert_eq!(
                button_surface(&output, down.rect).fill,
                theme::palette().selection
            );
            assert!(secondary_frame(&ctx, vec![press(false)], true, false)
                .0
                .clicked());
            ctx.memory_mut(|memory| memory.request_focus(normal.id));
            let (focused, output) =
                secondary_frame(&ctx, vec![egui::Event::PointerGone], true, false);
            assert!(focused.has_focus());
            assert!(output.shapes.iter().any(|s| matches!(&s.shape, egui::Shape::Rect(shape) if shape.rect == normal.rect.expand(2.0))));
            let (working, output) = secondary_frame(&ctx, vec![], true, true);
            assert_eq!(
                working.rect, normal.rect,
                "processing must not shift the row"
            );
            assert!(!working.enabled() && !working.clicked());
            assert_ne!(button_surface(&output, working.rect).fill, shape.fill);
            secondary_frame(&ctx, vec![press(true)], false, false);
            assert!(!secondary_frame(&ctx, vec![press(false)], false, false)
                .0
                .clicked());
        }
    }

    fn titlebar_frame(ctx: &egui::Context, events: Vec<egui::Event>) -> WindowActions {
        titlebar_frame_enabled(ctx, events, true)
    }

    fn titlebar_frame_enabled(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        enabled: bool,
    ) -> WindowActions {
        let mut actions = WindowActions::default();
        ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(1280.0, 44.0),
                )),
                events,
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().inner_margin(egui::Margin {
                        left: 16,
                        right: 16,
                        top: 10,
                        bottom: 10,
                    }))
                    .show(root, |ui| {
                        if !enabled {
                            ui.disable();
                        }
                        actions = top_bar(ui, "Remote Link", true);
                    });
            },
        )
        .drop_without_applying_deltas();
        actions
    }

    #[test]
    fn titlebar_keeps_only_left_close_and_minimize_controls() {
        for (index, x) in [26.0, 50.0, 74.0, 1196.0, 1230.0, 1252.0]
            .into_iter()
            .enumerate()
        {
            let ctx = egui::Context::default();
            theme::setup(&ctx);
            titlebar_frame(&ctx, vec![]);
            let pos = egui::pos2(x, 20.0);
            titlebar_frame(
                &ctx,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            let actions = titlebar_frame(
                &ctx,
                vec![egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }],
            );
            assert_eq!([actions.close, actions.minimize], [index == 0, index == 1]);
            assert!(!actions.drag, "window controls must not initiate dragging");
        }
    }

    #[test]
    fn titlebar_drag_starts_on_press_across_padding_middle_and_right_edge() {
        for point in [
            egui::pos2(75.0, 1.0),
            egui::pos2(640.0, 15.0),
            egui::pos2(1200.0, 28.0),
            egui::pos2(1279.0, 1.0),
        ] {
            let ctx = egui::Context::default();
            theme::setup(&ctx);
            titlebar_frame(&ctx, vec![]);
            let actions = titlebar_frame(
                &ctx,
                vec![
                    egui::Event::PointerMoved(point),
                    egui::Event::PointerButton {
                        pos: point,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            assert!(actions.drag, "entire blank titlebar must drag at {point:?}");
            assert!(!actions.close && !actions.minimize);
        }
    }

    #[test]
    fn titlebar_can_drag_again_when_native_window_manager_consumes_release() {
        let ctx = egui::Context::default();
        theme::setup(&ctx);
        titlebar_frame(&ctx, vec![]);
        // X11 hands the gesture to the window manager, which can consume the
        // release. A later physical press still has to initiate a new drag.
        for point in [egui::pos2(90.0, 2.0), egui::pos2(114.0, 18.0)] {
            let actions = titlebar_frame(
                &ctx,
                vec![
                    egui::Event::PointerMoved(point),
                    egui::Event::PointerButton {
                        pos: point,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            assert!(actions.drag, "each fresh press must start a native drag");
            assert!(
                !titlebar_frame(&ctx, vec![]).drag,
                "holding must not repeatedly send StartDrag"
            );
        }
    }

    #[test]
    fn titlebar_only_hands_fresh_enabled_primary_presses_to_the_os() {
        for (point, button, enabled) in [
            (
                egui::pos2(500.0, 15.0),
                egui::PointerButton::Secondary,
                true,
            ),
            (egui::pos2(500.0, 15.0), egui::PointerButton::Primary, false),
            (egui::pos2(500.0, 40.0), egui::PointerButton::Primary, true),
        ] {
            let ctx = egui::Context::default();
            theme::setup(&ctx);
            titlebar_frame_enabled(&ctx, vec![], enabled);
            let actions = titlebar_frame_enabled(
                &ctx,
                vec![
                    egui::Event::PointerMoved(point),
                    egui::Event::PointerButton {
                        pos: point,
                        button,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                enabled,
            );
            assert!(!actions.drag);
            assert!(
                !titlebar_frame_enabled(
                    &ctx,
                    vec![egui::Event::PointerMoved(egui::pos2(640.0, 15.0))],
                    enabled
                )
                .drag,
                "moving a held press into the titlebar is not a new drag"
            );
        }
    }
}
