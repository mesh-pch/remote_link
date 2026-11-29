//! Original vector illustrations reconstructed from the supplied v2 boards.
//! Native, resolution independent, offline; never a screenshot of another UI.
use crate::{
    components::{paint_icon, Icon},
    theme,
};
use eframe::egui::{self, Color32, Rect, Shape, Stroke, Vec2};

#[derive(Clone, Copy)]
pub enum Illustration {
    Devices,
    Messages,
    Account,
    Premium,
    Secure,
}

pub fn show(ui: &mut egui::Ui, kind: Illustration, size: Vec2) {
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let p = ui.painter().with_clip_rect(rect);
    let c = rect.center();
    let s = size.x.min(size.y) / 120.0;
    let point = |x: f32, y: f32| c + Vec2::new(x, y) * s;
    let r =
        |x: f32, y: f32, w: f32, h: f32| Rect::from_center_size(point(x, y), Vec2::new(w, h) * s);
    match kind {
        Illustration::Devices => {
            for (x, y, radius) in [(12.0, -12.0, 28.0), (32.0, -3.0, 21.0), (-6.0, -5.0, 20.0)] {
                p.circle_filled(point(x, y), radius * s, theme::palette().illustration_soft);
            }
            p.rect_filled(
                r(20.0, 5.0, 70.0, 28.0),
                12.0 * s,
                theme::palette().illustration_soft,
            );
            let laptop = r(-16.0, 20.0, 58.0, 42.0);
            p.rect_filled(laptop, 3.0 * s, theme::palette().illustration);
            p.rect_filled(laptop.shrink(3.0 * s), 1.0 * s, theme::palette().bg_card);
            p.add(Shape::convex_polygon(
                vec![
                    point(-49.0, 42.0),
                    point(17.0, 42.0),
                    point(21.0, 47.0),
                    point(-53.0, 47.0),
                ],
                theme::palette().illustration,
                Stroke::NONE,
            ));
            p.rect_filled(r(4.0, 43.0, 15.0, 2.0), 1.0 * s, theme::palette().bg_card);
            p.rect_filled(
                r(28.0, 34.0, 15.0, 12.0),
                2.0 * s,
                theme::palette().illustration_soft,
            );
            p.rect_filled(
                r(48.0, 34.0, 16.0, 12.0),
                2.0 * s,
                theme::palette().illustration_soft,
            );
        }
        Illustration::Messages => {
            p.circle_filled(point(0.0, -3.0), 53.0 * s, theme::palette().bg_subtle);
            p.rect_filled(
                r(-14.0, -4.0, 68.0, 46.0),
                22.0 * s,
                theme::palette().illustration_soft,
            );
            p.add(Shape::convex_polygon(
                vec![point(-37.0, 13.0), point(-45.0, 31.0), point(-22.0, 19.0)],
                theme::palette().illustration_soft,
                Stroke::NONE,
            ));
            p.rect_filled(
                r(10.0, 4.0, 73.0, 52.0),
                25.0 * s,
                Color32::from_rgb(165, 204, 255),
            );
            p.add(Shape::convex_polygon(
                vec![point(32.0, 18.0), point(47.0, 37.0), point(45.0, 9.0)],
                Color32::from_rgb(165, 204, 255),
                Stroke::NONE,
            ));
            for x in [-6.0, 10.0, 26.0] {
                p.circle_filled(point(x, 4.0), 5.0 * s, theme::palette().bg_card);
            }
        }
        Illustration::Account => {
            p.circle_filled(c, 50.0 * s, theme::palette().avatar_background);
            p.circle_filled(point(0.0, -13.0), 14.0 * s, theme::palette().brand_primary);
            p.add(Shape::ellipse_filled(
                point(0.0, 17.0),
                Vec2::new(26.0, 16.0) * s,
                theme::palette().brand_primary,
            ));
        }
        Illustration::Premium => {
            p.circle_filled(c, 48.0 * s, theme::palette().avatar_background);
            paint_icon(&p, r(0.0, 0.0, 52.0, 52.0), Icon::Crown, Color32::WHITE);
        }
        Illustration::Secure => {
            p.circle_filled(c, 48.0 * s, theme::palette().bg_subtle);
            paint_icon(
                &p,
                r(0.0, 0.0, 56.0, 56.0),
                Icon::Shield,
                theme::palette().brand_primary,
            );
        }
    }
}
