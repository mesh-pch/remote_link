//! A single latest-frame texture. Media work never occupies the business queue
//! or the UI thread; no HTML/webview, sound, transport spinner or login retry.
use crate::remote;
use eframe::egui;
use remote_link_protocol::Advertisement;
use serde::Deserialize;
use std::{
    sync::mpsc::{self, Receiver, TryRecvError},
    time::{Duration, Instant},
};

#[derive(Deserialize)]
pub(crate) struct FrameResponse {
    pub advertisement: Advertisement,
    pub frame: Option<Frame>,
}

#[derive(Deserialize)]
pub(crate) struct Frame {
    id: String,
    width: usize,
    height: usize,
    rgba: String,
}

pub(crate) fn safe_link(value: &str) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    if value.len() > 2048
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
        || url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some_and(|port| port != 443)
        || url.fragment().is_some()
    {
        return false;
    }
    match url.host() {
        Some(url::Host::Domain(host)) => {
            host.contains('.') && !host.ends_with('.') && !host.ends_with(".local")
        }
        Some(url::Host::Ipv4(host)) => {
            !host.is_private()
                && !host.is_loopback()
                && !host.is_link_local()
                && !host.is_multicast()
                && !host.is_unspecified()
                && !host.is_broadcast()
        }
        _ => false,
    }
}

fn validated(response: FrameResponse) -> Result<FrameResponse, String> {
    let meta = &response.advertisement;
    if meta.title.is_empty()
        || meta.title.chars().count() > 100
        || meta.title.chars().any(char::is_control)
        || (!meta.target_url.is_empty() && !safe_link(&meta.target_url))
        || !matches!(
            meta.kind.as_str(),
            "placeholder" | "image" | "animation" | "video"
        )
    {
        return Err("广告配置无效".into());
    }
    if let Some(frame) = &response.frame {
        if !meta.enabled
            || meta.kind == "placeholder"
            || frame.id.is_empty()
            || frame.id.len() > 100
            || !frame
                .id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b':')
            || !(1..=256).contains(&frame.width)
            || !(1..=48).contains(&frame.height)
            || frame.rgba.len() != frame.width * frame.height * 8
            || !frame.rgba.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err("广告画面无效".into());
        }
    }
    Ok(response)
}

impl Frame {
    fn image(&self) -> egui::ColorImage {
        let nibble = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0, // Only validated hex reaches this conversion.
        };
        let pixels: Vec<u8> = self
            .rgba
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| nibble(pair[0]) * 16 + nibble(pair[1]))
            .collect();
        egui::ColorImage::from_rgba_unmultiplied([self.width, self.height], &pixels)
    }
}

#[derive(Default)]
pub(crate) struct Player {
    pending: Option<Receiver<Result<FrameResponse, String>>>,
    next_poll: Option<Instant>,
    current: Option<Advertisement>,
    pub texture: Option<egui::TextureHandle>,
    frame_id: String,
}

impl Player {
    pub fn metadata(&self) -> Option<&Advertisement> {
        self.current.as_ref()
    }

    pub fn tick(&mut self, ctx: &egui::Context, token: Option<&str>) {
        let Some(token) = token else {
            *self = Self::default();
            return; // Dropping the receiver discards late account replies.
        };
        if let Some(receiver) = &self.pending {
            match receiver.try_recv() {
                Ok(Ok(response)) => {
                    self.pending = None;
                    self.current = Some(response.advertisement);
                    if let Some(frame) = response.frame {
                        if self.frame_id != frame.id {
                            let image = frame.image();
                            if let Some(texture) = &mut self.texture {
                                texture.set(image, egui::TextureOptions::LINEAR);
                            } else {
                                self.texture = Some(ctx.load_texture(
                                    "advertisement-frame",
                                    image,
                                    egui::TextureOptions::LINEAR,
                                ));
                            }
                            self.frame_id = frame.id;
                        }
                        self.next_poll = Some(Instant::now() + Duration::from_millis(200));
                    } else {
                        self.texture = None;
                        self.frame_id.clear();
                        self.next_poll = Some(Instant::now() + Duration::from_secs(1));
                    }
                }
                Ok(Err(_)) | Err(TryRecvError::Disconnected) => {
                    self.pending = None;
                    self.texture = None;
                    self.current = None;
                    self.frame_id.clear();
                    self.next_poll = Some(Instant::now() + Duration::from_secs(10));
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        let now = Instant::now();
        if self.pending.is_none()
            && self.next_poll.is_none_or(|deadline| deadline <= now)
            && remote::available()
        {
            let token = token.to_owned();
            let context = ctx.clone();
            let (sender, receiver) = mpsc::channel();
            if std::thread::Builder::new()
                .name("remote-link-media-slot".into())
                .spawn(move || {
                    let result = remote::advertisement_frame(&token)
                        .and_then(|value| {
                            serde_json::from_value(value).map_err(|_| "广告画面格式无效".into())
                        })
                        .and_then(validated);
                    let _ = sender.send(result);
                    context.request_repaint();
                })
                .is_ok()
            {
                self.pending = Some(receiver);
            } else {
                self.next_poll = Some(now + Duration::from_secs(10));
            }
        }
        if self.pending.is_some() {
            // The worker wakes the UI when its response is ready. Reusing the
            // expired poll deadline here schedules a 0ns repaint every frame
            // throughout a slow response, burning CPU/GPU without new pixels.
            ctx.request_repaint_after(Duration::from_secs(1));
        } else if let Some(deadline) = self.next_poll {
            ctx.request_repaint_after(
                deadline
                    .saturating_duration_since(now)
                    .max(Duration::from_millis(50)),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn delayed_advertisement_response_does_not_spin_the_ui_repaint_loop() {
        let (_sender, receiver) = mpsc::channel();
        let mut player = Player {
            pending: Some(receiver),
            next_poll: Some(Instant::now() - Duration::from_secs(1)),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        let mut delay = Duration::ZERO;
        // Warm up egui's initial paint passes. An unfinished network worker
        // must sleep, even after its previous poll deadline has elapsed.
        for _ in 0..5 {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                player.tick(ui.ctx(), Some("synthetic-token-no-network"));
            });
            delay = output.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
            output.textures_delta.clear();
        }
        assert!(player.pending.is_some());
        assert!(
            delay >= Duration::from_millis(900),
            "pending worker scheduled {delay:?}"
        );
    }

    #[test]
    fn media_links_never_embed_credentials_or_local_services() {
        assert!(safe_link("https://example.com/advertisement"));
        for value in [
            "http://example.com",
            "https://user:password@example.com",
            "https://127.0.0.1",
            "https://192.168.10.55",
            "https://example.com:8443",
            "https://localhost",
            "javascript:alert(1)",
            "https://example.com/\nsecret",
            "https://example.com/#fragment",
        ] {
            assert!(!safe_link(value), "{value}");
        }
    }

    #[test]
    fn bounded_media_frame_is_an_image_not_arbitrary_gpu_or_web_content() {
        let fixture = || {
            json!({"advertisement":{"enabled":true,"title":"test advertisement","kind":"image",
            "media_url":"","media_sha256":"","target_url":"https://example.com","updated_at":1},
            "frame":{"id":"abc:0","width":1,"height":1,"rgba":"ff0000ff"}})
        };
        let response = validated(serde_json::from_value(fixture()).unwrap()).unwrap();
        assert_eq!(
            response.frame.unwrap().image().pixels,
            vec![egui::Color32::RED]
        );
        for (key, value) in [
            ("width", json!(257)),
            ("height", json!(49)),
            ("rgba", json!("GG")),
            ("id", json!("bad/id")),
            ("width", json!(0)),
        ] {
            let mut value_fixture = fixture();
            value_fixture["frame"][key] = value;
            assert!(validated(serde_json::from_value(value_fixture).unwrap()).is_err());
        }
        // Internal CDN routing metadata must be removed by the local bridge,
        // never accepted by weakening the public account model's schema.
        let mut extended = fixture();
        extended["advertisement"]["media_addresses"] = json!(["9.9.9.9"]);
        assert!(serde_json::from_value::<FrameResponse>(extended).is_err());
    }

    #[test]
    fn signed_out_media_drops_texture_metadata_and_pending_results() {
        let (sender, receiver) = mpsc::channel();
        let mut player = Player {
            pending: Some(receiver),
            frame_id: "old:0".into(),
            ..Default::default()
        };
        player.tick(&egui::Context::default(), None);
        assert!(player.pending.is_none());
        assert!(player.frame_id.is_empty());
        assert!(sender.send(Err("late".into())).is_err());
    }
}
