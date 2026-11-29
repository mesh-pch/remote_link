//! Bundled, vector-only product promotion for the otherwise empty sidebar.
//! No downloads, decoder, video process, sound, credentials, or invented URL.
//! Short 5fps motion followed by a still hold; no animation wakeups when the
//! window is inactive/minimized or a remote desktop is being used.
use crate::{components, icons::Icon, theme};
use eframe::egui::{self, Align2, Pos2, Rect, Sense, Stroke, Vec2};
use std::time::{Duration, Instant};

const SCENE_SECONDS: f64 = 4.0;
const MOTION_SECONDS: f64 = 1.2;
const FRAME_INTERVAL: Duration = Duration::from_millis(200);

pub(crate) fn slot_height(available: f32) -> f32 {
    if available.is_finite() && available >= 116.0 {
        (available - 16.0).min(264.0)
    } else {
        0.0 // Navigation, help, and account access always have priority.
    }
}

#[derive(Clone, Copy)]
struct Frame {
    scene: usize,
    progress: f32,
    next: Duration,
}

fn frame_at(seconds: f64) -> Frame {
    let seconds = if seconds.is_finite() && seconds >= 0.0 {
        seconds % (3.0 * SCENE_SECONDS)
    } else {
        0.0
    };
    let within = seconds % SCENE_SECONDS;
    Frame {
        scene: (seconds / SCENE_SECONDS) as usize,
        progress: (within / MOTION_SECONDS).min(1.0) as f32,
        next: if within < MOTION_SECONDS {
            FRAME_INTERVAL
        } else {
            Duration::from_secs_f64(SCENE_SECONDS - within).max(FRAME_INTERVAL)
        },
    }
}

#[derive(Default)]
pub(crate) struct Promotion {
    elapsed: f64,
    last_tick: Option<Instant>,
    was_running: bool,
    paused: bool,
}

pub(crate) struct Response {
    pub area: egui::Response,
    pub pause: egui::Response,
}

impl Promotion {
    #[cfg(test)]
    pub fn preview(&mut self, seconds: f64) {
        self.elapsed = seconds;
        self.paused = true;
    }

    #[cfg(test)]
    pub fn is_paused(&self) -> bool {
        self.paused
    }

    fn tick(&mut self, now: Instant, running: bool) -> Frame {
        if running && self.was_running {
            if let Some(last) = self.last_tick {
                // A suspended window must not fast-forward on its first paint.
                self.elapsed += now.saturating_duration_since(last).as_secs_f64().min(4.0);
                self.elapsed %= 3.0 * SCENE_SECONDS;
            }
        }
        self.last_tick = Some(now);
        self.was_running = running;
        frame_at(self.elapsed)
    }

    pub fn show(&mut self, ui: &mut egui::Ui, height: f32, allow_motion: bool) -> Response {
        let (rect, area) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
        let palette = theme::palette();
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 6, palette.bg_card);
        painter.rect_stroke(
            rect,
            6,
            Stroke::new(1.0, palette.border_primary),
            egui::StrokeKind::Inside,
        );

        let toggle_rect =
            Rect::from_min_size(rect.right_top() + Vec2::new(-33.0, 8.0), Vec2::splat(26.0));
        let pause = ui.interact(toggle_rect, ui.id().with("promotion-pause"), Sense::click());
        if pause.clicked() {
            self.paused = !self.paused;
        }
        let title = theme::tr(if self.paused {
            "播放宣传动画"
        } else {
            "暂停宣传动画"
        });
        pause.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &title));
        if pause.hovered() || pause.is_pointer_button_down_on() {
            painter.rect_filled(toggle_rect, 5, palette.hover_background);
        }
        if pause.has_focus() {
            painter.rect_stroke(
                toggle_rect,
                5,
                Stroke::new(1.0, palette.brand_primary),
                egui::StrokeKind::Inside,
            );
        }
        let center = toggle_rect.center();
        let color = if pause.hovered() {
            palette.brand_primary
        } else {
            palette.text_muted
        };
        if self.paused {
            painter.add(egui::Shape::convex_polygon(
                vec![
                    center + Vec2::new(-3.0, -5.0),
                    center + Vec2::new(5.0, 0.0),
                    center + Vec2::new(-3.0, 5.0),
                ],
                color,
                Stroke::NONE,
            ));
        } else {
            for x in [-2.5, 2.5] {
                painter.line_segment(
                    [center + Vec2::new(x, -4.5), center + Vec2::new(x, 4.5)],
                    Stroke::new(1.5, color),
                );
            }
        }

        let running = !self.paused
            && allow_motion
            && ui.is_rect_visible(rect)
            && ui.input(|input| input.focused && input.viewport().minimized != Some(true));
        let frame = self.tick(Instant::now(), running);
        if running {
            ui.ctx().request_repaint_after(frame.next);
        }
        paint(&painter, rect, frame);
        Response {
            area,
            pause: pause.on_hover_text(title),
        }
    }
}

fn paint(painter: &egui::Painter, rect: Rect, frame: Frame) {
    let p = theme::palette();
    let origin = rect.min;
    components::paint_icon(
        painter,
        Rect::from_min_size(origin + Vec2::new(12.0, 12.0), Vec2::splat(18.0)),
        Icon::Brand,
        p.brand_primary,
    );
    painter.text(
        origin + Vec2::new(37.0, 21.0),
        Align2::LEFT_CENTER,
        "Remote Link",
        theme::brand_font(12.0),
        p.text_primary,
    );
    let (headline, caption) = match frame.scene {
        1 => ("加密聊天", "让沟通跟上协作"),
        2 => ("内网访问", "SSH 与网站，一处连接"),
        _ => ("远程桌面", "随时访问另一台电脑"),
    };
    let compact = rect.height() < 160.0;
    let large = rect.height() >= 220.0;
    let (heading_y, caption_y) = if compact {
        (51.0, 73.0)
    } else if large {
        (rect.height() - 78.0, rect.height() - 49.0)
    } else {
        (rect.height() - 63.0, rect.height() - 38.0)
    };
    if !compact {
        painter.text(
            origin + Vec2::new(12.0, 47.0),
            Align2::LEFT_CENTER,
            theme::tr("软件推广"),
            theme::emphasis(10.0),
            p.text_muted,
        );
        let art = Rect::from_min_max(
            origin + Vec2::new(12.0, 62.0),
            Pos2::new(rect.right() - 12.0, rect.top() + heading_y - 18.0),
        );
        diagram(painter, art, frame);
    }
    painter.text(
        Pos2::new(rect.center().x, rect.top() + heading_y),
        Align2::CENTER_CENTER,
        theme::tr(headline),
        theme::brand_font(if compact { 15.0 } else { 18.0 }),
        p.text_primary,
    );
    painter.text(
        Pos2::new(rect.center().x, rect.top() + caption_y),
        Align2::CENTER_CENTER,
        theme::tr(caption),
        egui::FontId::proportional(11.0),
        p.text_secondary,
    );
    for index in 0..3 {
        let center = Pos2::new(
            rect.center().x + (index as f32 - 1.0) * 12.0,
            rect.bottom() - 15.0,
        );
        painter.circle_filled(
            center,
            2.0,
            if index == frame.scene {
                p.brand_primary
            } else {
                p.border_input
            },
        );
    }
}

fn diagram(painter: &egui::Painter, rect: Rect, frame: Frame) {
    let p = theme::palette();
    let y = rect.center().y;
    let size = rect.height().min(52.0);
    let left = Pos2::new(rect.left() + size / 2.0, y);
    let right = Pos2::new(rect.right() - size / 2.0, y);
    let from = left + Vec2::new(size / 2.0, 0.0);
    let to = right - Vec2::new(size / 2.0, 0.0);
    painter.line_segment([from, to], Stroke::new(1.5, p.border_input));
    if frame.progress < 1.0 {
        painter.circle_filled(from.lerp(to, frame.progress), 3.0, p.brand_primary);
    } else {
        components::paint_icon(
            painter,
            Rect::from_center_size(from.lerp(to, 0.5), Vec2::splat(13.0)),
            Icon::Lock,
            p.brand_primary,
        );
    }
    let icons = match frame.scene {
        1 => [Icon::Chat, Icon::Chat],
        2 => [Icon::Monitor, Icon::Lan],
        _ => [Icon::Monitor, Icon::Monitor],
    };
    for (center, icon) in [(left, icons[0]), (right, icons[1])] {
        let tile = Rect::from_center_size(center, Vec2::splat(size));
        painter.rect_filled(tile, 8, p.illustration_soft);
        components::paint_icon(
            painter,
            Rect::from_center_size(center, Vec2::splat(size * 0.52)),
            icon,
            p.brand_primary,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidebar_ad_never_takes_space_reserved_for_navigation_and_account() {
        for height in [-1.0, 0.0, 100.0, f32::NAN] {
            assert_eq!(slot_height(height), 0.0);
        }
        for height in [116.0, 180.0, 240.0, 400.0] {
            assert!((100.0..=264.0).contains(&slot_height(height)));
            assert!(slot_height(height) + 16.0 <= height);
        }
    }

    #[test]
    fn three_product_scenes_have_bounded_motion_and_long_still_holds() {
        for seconds in [0.0, 4.0, 8.0, 12.0, 1e12, f64::NAN] {
            let frame = frame_at(seconds);
            assert!(frame.scene < 3 && (0.0..=1.0).contains(&frame.progress));
            assert!(frame.next >= FRAME_INTERVAL);
        }
        assert_eq!(frame_at(4.0).scene, 1);
        assert_eq!(frame_at(8.0).scene, 2);
        assert_eq!(frame_at(12.0).scene, 0);
        assert_eq!(frame_at(0.6).progress, 0.5);
        assert!(frame_at(1.3).next > Duration::from_secs(2));
    }

    #[test]
    fn inactive_or_remote_controlled_window_freezes_without_background_catchup() {
        let start = Instant::now();
        let mut promo = Promotion::default();
        promo.tick(start, true);
        promo.tick(start + Duration::from_millis(400), true);
        let previous = promo.elapsed;
        promo.tick(start + Duration::from_secs(1), false);
        promo.tick(start + Duration::from_secs(300), false);
        promo.tick(start + Duration::from_secs(301), true);
        assert_eq!(promo.elapsed, previous);
        promo.tick(start + Duration::from_secs(302), true);
        assert!(promo.elapsed > previous);
    }

    #[test]
    fn paused_or_blocked_animation_does_not_schedule_rapid_repaints() {
        for paused in [false, true] {
            let ctx = egui::Context::default();
            theme::setup(&ctx);
            let mut promo = Promotion {
                paused,
                ..Default::default()
            };
            let mut delay = Duration::ZERO;
            for _ in 0..6 {
                let output = ctx.run_ui(egui::RawInput::default(), |ui| {
                    promo.show(ui, 264.0, false);
                });
                delay = output.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
                output.drop_without_applying_deltas();
            }
            assert!(
                delay >= Duration::from_secs(1),
                "idle ad requests {delay:?}"
            );
            assert_eq!(promo.elapsed, 0.0);
        }
    }
}
