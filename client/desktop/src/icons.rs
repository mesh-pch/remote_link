//! Pinned Lucide base icons and original v2 vectors, shared by native components.
//! SVGs and their notices are bundled; rendering is cached locally.
//! No icon font, emoji, network download, system theme or runtime dependency.
use eframe::egui::{self, Color32, Pos2, Rect};

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Icon {
    Brand,
    Home,
    Globe,
    Crown,
    Shield,
    Lock,
    Mail,
    File,
    Card,
    Direct,
    Lan,
    Bell,
    Google,
    Monitor,
    Connect,
    Chat,
    Settings,
    Search,
    Account,
    Copy,
    Clipboard,
    Scissors,
    More,
    Check,
    Eye,
    Refresh,
    Chevron,
    Minimize,
    Maximize,
    Close,
}

impl Icon {
    fn svg(self) -> &'static str {
        match self {
            Self::Brand => include_str!("../assets/remote-link.svg"),
            Self::Home => include_str!("../assets/icons/home.svg"),
            Self::Globe => include_str!("../assets/icons/globe.svg"),
            Self::Crown => include_str!("../assets/icons/crown.svg"),
            Self::Shield => include_str!("../assets/icons/shield-check.svg"),
            Self::Lock => include_str!("../assets/icons/lock.svg"),
            Self::Mail => include_str!("../assets/icons/mail.svg"),
            Self::File => include_str!("../assets/icons/file.svg"),
            Self::Card => include_str!("../assets/icons/card.svg"),
            Self::Direct => include_str!("../assets/icons/direct.svg"),
            Self::Lan => include_str!("../assets/icons/lan.svg"),
            Self::Bell => include_str!("../assets/icons/bell.svg"),
            Self::Google => include_str!("../assets/icons/provider-google.svg"),
            Self::Monitor => include_str!("../assets/icons/monitor.svg"),
            Self::Connect => include_str!("../assets/icons/network.svg"),
            Self::Chat => include_str!("../assets/icons/v2-chat.svg"),
            Self::Settings => include_str!("../assets/icons/settings.svg"),
            Self::Search => include_str!("../assets/icons/search.svg"),
            Self::Account => include_str!("../assets/icons/v2-account.svg"),
            Self::Copy => include_str!("../assets/icons/copy.svg"),
            Self::Clipboard => include_str!("../assets/icons/clipboard.svg"),
            Self::Scissors => include_str!("../assets/icons/scissors.svg"),
            Self::More => include_str!("../assets/icons/ellipsis.svg"),
            Self::Check => include_str!("../assets/icons/check.svg"),
            Self::Eye => include_str!("../assets/icons/eye.svg"),
            Self::Refresh => include_str!("../assets/icons/refresh-cw.svg"),
            Self::Chevron => include_str!("../assets/icons/chevron-right.svg"),
            Self::Minimize => include_str!("../assets/icons/minus.svg"),
            Self::Maximize => include_str!("../assets/icons/square.svg"),
            Self::Close => include_str!("../assets/icons/x.svg"),
        }
    }
}

pub fn paint(painter: &egui::Painter, rect: Rect, icon: Icon, color: Color32) {
    let id = egui::Id::new(("lucide-vector", icon));
    let ctx = painter.ctx();
    let texture = ctx
        .data(|data| data.get_temp::<egui::TextureHandle>(id))
        .unwrap_or_else(|| {
            // Oversampling preserves curved strokes at fractional desktop scales.
            // currentColor is white in the cache, then tinted by the current theme.
            let svg = icon.svg().replace("currentColor", "#ffffff");
            let image = egui_extras::image::load_svg_bytes_with_size(
                svg.as_bytes(),
                egui::SizeHint::Width(96),
                &Default::default(),
            )
            .expect("bundled and regression-tested SVG");
            let texture = ctx.load_texture(
                format!("remote-link-icon-{}", id.value()),
                image,
                egui::TextureOptions::LINEAR,
            );
            ctx.data_mut(|data| data.insert_temp(id, texture.clone()));
            texture
        });
    painter.image(
        texture.id(),
        rect,
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        if matches!(icon, Icon::Brand | Icon::Crown | Icon::Google) {
            Color32::WHITE
        } else {
            color
        },
    );
}

/// One canonical SVG supplies the sidebar, native window and installed icon.
pub fn window_icon() -> egui::IconData {
    let image = egui_extras::image::load_svg_bytes_with_size(
        Icon::Brand.svg().as_bytes(),
        egui::SizeHint::Width(64),
        &Default::default(),
    )
    .expect("bundled and regression-tested brand SVG");
    egui::IconData {
        rgba: image
            .pixels
            .iter()
            .flat_map(Color32::to_srgba_unmultiplied)
            .collect(),
        width: image.size[0] as u32,
        height: image.size[1] as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_bundled_icon_renders_with_transparency_without_external_fonts() {
        for icon in [
            Icon::Brand,
            Icon::Home,
            Icon::Globe,
            Icon::Crown,
            Icon::Shield,
            Icon::Lock,
            Icon::Mail,
            Icon::File,
            Icon::Card,
            Icon::Direct,
            Icon::Lan,
            Icon::Bell,
            Icon::Google,
            Icon::Monitor,
            Icon::Connect,
            Icon::Chat,
            Icon::Settings,
            Icon::Search,
            Icon::Account,
            Icon::Copy,
            Icon::Clipboard,
            Icon::Scissors,
            Icon::More,
            Icon::Check,
            Icon::Eye,
            Icon::Refresh,
            Icon::Chevron,
            Icon::Minimize,
            Icon::Maximize,
            Icon::Close,
        ] {
            let image = egui_extras::image::load_svg_bytes_with_size(
                icon.svg().replace("currentColor", "#ffffff").as_bytes(),
                egui::SizeHint::Width(96),
                &Default::default(),
            )
            .unwrap();
            assert_eq!(image.size, [96, 96]);
            assert!(image.pixels.iter().any(|p| p.a() == 0));
            assert!(image.pixels.iter().any(|p| p.a() > 0));
        }
        let icon = window_icon();
        assert_eq!(icon.rgba.len(), 64 * 64 * 4);
        assert!(icon.rgba.iter().skip(3).step_by(4).any(|alpha| *alpha == 0));
    }
}
