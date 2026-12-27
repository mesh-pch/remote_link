//! Native remote desktop window. UI never reads sockets or queues frames.
mod wire;
use crate::{components, icons::Icon, remote, theme};
use eframe::egui::{self, Color32, RichText, Vec2};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::{mpsc, Arc, Mutex},
    time::{Duration, Instant},
};

struct Shared {
    latest: Option<PictureUpdate>,
    clipboard: Option<String>,
    clipboard_available: bool,
    error: Option<String>,
    last_activity: Instant,
}
const MAX_PARTIAL_TILES: usize = 160;
const STALL_NOTICE_AFTER: Duration = Duration::from_secs(4);

enum ImagePatch {
    Full(egui::ColorImage),
    Partial(Vec<wire::TilePatch>),
}
struct PictureUpdate {
    image: Option<ImagePatch>,
    cursor: Option<(egui::ColorImage, [u16; 2])>,
    cursor_pos: Option<[u16; 2]>,
}

fn select_image_patch(
    frame: &mut wire::Frame,
    pending: Option<ImagePatch>,
    last_sent_size: &mut Option<[usize; 2]>,
) -> Option<ImagePatch> {
    let size_changed = *last_sent_size != Some(frame.image.size);
    if frame.resized || size_changed {
        *last_sent_size = Some(frame.image.size);
        frame.dirty_tiles.clear();
        Some(ImagePatch::Full(frame.image.clone()))
    } else if !frame.image_changed {
        pending
    } else if frame.dirty_tiles.len() > MAX_PARTIAL_TILES {
        frame.dirty_tiles.clear();
        Some(ImagePatch::Full(frame.image.clone()))
    } else {
        let tiles = std::mem::take(&mut frame.dirty_tiles);
        match pending {
            Some(ImagePatch::Full(_)) => Some(ImagePatch::Full(frame.image.clone())),
            Some(ImagePatch::Partial(mut prev)) => {
                if prev.len() + tiles.len() > MAX_PARTIAL_TILES {
                    Some(ImagePatch::Full(frame.image.clone()))
                } else {
                    prev.extend(tiles);
                    Some(ImagePatch::Partial(prev))
                }
            }
            None => Some(ImagePatch::Partial(tiles)),
        }
    }
}
impl Shared {
    fn new() -> Self {
        Self {
            latest: None,
            clipboard: None,
            clipboard_available: false,
            error: None,
            last_activity: Instant::now(),
        }
    }
}
#[cfg(target_os = "linux")]
struct Peer {
    stream: std::os::unix::net::UnixStream,
    writer: mpsc::SyncSender<Vec<u8>>,
    state: Arc<Mutex<Shared>>,
    counters: Arc<wire::Counters>,
}
#[cfg(target_os = "linux")]
impl Peer {
    fn connect(path: PathBuf, ctx: egui::Context) -> Result<Self, String> {
        use std::{
            io::Write,
            net::Shutdown,
            os::unix::fs::{FileTypeExt, MetadataExt},
        };
        let uid = rustix::process::geteuid().as_raw();
        let meta = std::fs::symlink_metadata(&path).map_err(|_| "远控通道不存在")?;
        let parent = std::fs::symlink_metadata(path.parent().ok_or("远控通道路径无效")?)
            .map_err(|_| "远控通道路径无效")?;
        if uid == 0
            || !meta.file_type().is_socket()
            || meta.uid() != uid
            || meta.mode() & 0o077 != 0
            || !parent.is_dir()
            || parent.file_type().is_symlink()
            || parent.uid() != uid
            || parent.mode() & 0o077 != 0
        {
            return Err("远控通道权限不安全".into());
        }
        let stream =
            std::os::unix::net::UnixStream::connect(path).map_err(|_| "远控通道连接失败")?;
        let input = stream.try_clone().map_err(|_| "远控通道连接失败")?;
        let mut output = stream.try_clone().map_err(|_| "远控通道连接失败")?;
        input
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|_| "远控通道连接失败")?;
        output
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| "远控通道连接失败")?;
        let counters = Arc::new(wire::Counters::default());
        let mut input = wire::Counted {
            inner: input,
            counters: counters.clone(),
        };
        let state = Arc::new(Mutex::new(Shared::new()));
        let (writer, receiver) = mpsc::sync_channel::<Vec<u8>>(4096);
        let (ready_sender, ready_receiver) = mpsc::channel();
        let send = writer.clone();
        let snapshot = state.clone();
        let context = ctx.clone();
        std::thread::Builder::new()
            .name("remote-link-desktop-reader".into())
            .spawn(move || {
                let result = (|| -> std::io::Result<()> {
                    let mut frame = wire::handshake(&mut input)?;
                    ready_sender
                        .send(())
                        .map_err(|_| std::io::Error::other("远控线程已结束"))?;
                    // Static desktops are allowed indefinitely; heartbeat and grant
                    // expiry are the agent's job, not a picture inactivity timeout.
                    input.inner.set_read_timeout(None)?;
                    let mut published_sequence = 0;
                    let mut last_sent_size: Option<[usize; 2]> = None;
                    loop {
                        let message =
                            wire::read_message_with_ack(&mut input, &mut frame, |size| {
                                // At most one frame outstanding. Send the next
                                // request as soon as wire bytes are read, overlapping
                                // remote capture with local JPEG decoding.
                                send.try_send(wire::update(size[0] as u16, size[1] as u16, true))
                                    .map_err(|_| std::io::Error::other("远控发送队列已满"))
                            })?;
                        let mut repaint = false;
                        if let Ok(mut value) = snapshot.lock() {
                            value.last_activity = Instant::now();
                            match message {
                                wire::ServerMessage::Updated => {
                                    if frame.sequence != published_sequence {
                                        // Cursor-only and idle updates do not copy a
                                        // multi-megabyte desktop or upload a new GPU
                                        // texture. Incremental tile updates send only
                                        // dirty sub-rectangles instead of cloning and
                                        // re-uploading the full framebuffer. Always
                                        // send a Full image on first frame or after
                                        // any desktop resize (-223) even if the resize
                                        // arrived before pixel tiles.
                                        let pending =
                                            value.latest.take().and_then(|update| update.image);
                                        let image = select_image_patch(
                                            &mut frame,
                                            pending,
                                            &mut last_sent_size,
                                        );
                                        value.latest = Some(PictureUpdate {
                                            image,
                                            cursor: frame.cursor.clone(),
                                            cursor_pos: frame.cursor_pos,
                                        });
                                        published_sequence = frame.sequence;
                                        repaint = true;
                                    }
                                }
                                wire::ServerMessage::Clipboard(text) => {
                                    value.clipboard = Some(text);
                                    repaint = true;
                                }
                                wire::ServerMessage::ClipboardAvailable => {
                                    value.clipboard_available = true;
                                    repaint = true;
                                }
                                wire::ServerMessage::Bell => {}
                            }
                        }
                        if repaint {
                            context.request_repaint();
                        }
                    }
                })();
                if result.is_err() {
                    if let Ok(mut value) = snapshot.lock() {
                        value.error = Some("连接已结束，请重新连接设备".into());
                    }
                    let _ = input.inner.shutdown(Shutdown::Both);
                    context.request_repaint();
                }
            })
            .map_err(|_| "无法启动远控画面线程")?;
        let snapshot = state.clone();
        let sent = counters.clone();
        std::thread::Builder::new()
            .name("remote-link-desktop-writer".into())
            .spawn(move || {
                if ready_receiver.recv().is_err() {
                    return;
                }
                while let Ok(mut bytes) = receiver.recv() {
                    while bytes.len() < 16384 {
                        match receiver.try_recv() {
                            Ok(more) => bytes.extend_from_slice(&more),
                            Err(_) => break,
                        }
                    }
                    if output.write_all(&bytes).is_err() {
                        if let Ok(mut value) = snapshot.lock() {
                            value.error = Some("连接已结束，请重新连接设备".into());
                        }
                        let _ = output.shutdown(Shutdown::Both);
                        ctx.request_repaint();
                        break;
                    }
                    sent.sent
                        .fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
                }
            })
            .map_err(|_| "无法启动远控输入线程")?;
        Ok(Self {
            stream,
            writer,
            state,
            counters,
        })
    }
    fn send(&self, bytes: Vec<u8>) {
        if self.writer.try_send(bytes).is_err() {
            // Never silently lose a key-up or clipboard update under load.
            if let Ok(mut state) = self.state.lock() {
                state.error = Some("输入队列拥塞，连接已停止，请重连".into());
            }
            let _ = self.stream.shutdown(std::net::Shutdown::Both);
        }
    }
}
#[cfg(target_os = "linux")]
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

#[cfg(target_os = "linux")]
struct Viewer {
    peer: Peer,
    peer_id: String,
    texture: Option<egui::TextureHandle>,
    cursor_texture: Option<egui::TextureHandle>,
    cursor_hotspot: [u16; 2],
    cursor_position: Option<[u16; 2]>,
    image: Option<egui::ColorImage>,
    keys: BTreeSet<u32>,
    pointer_mask: u8,
    read_only: bool,
    control_allowed: bool,
    clipboard_enabled: bool,
    fullscreen: bool,
    pinned: bool,
    quality: u8,
    last_pointer: Option<[u16; 2]>,
    pending_motion: Option<[u16; 2]>,
    last_motion: Instant,
    last_server_activity: Instant,
    was_focused: bool,
    started: Instant,
    notice: Option<(String, Instant)>,
    error: Option<(String, Instant)>,
    ended_after: Option<Duration>,
    ended_normally: bool,
    navigation_request: Option<(remote::ViewerAction, mpsc::Receiver<Result<(), String>>)>,
}
#[cfg(target_os = "linux")]
impl Viewer {
    fn new(peer: Peer, peer_id: String, read_only: bool, quality: u8) -> Self {
        if quality != 7 {
            peer.send(wire::encodings(quality));
        }
        Self {
            peer,
            peer_id,
            texture: None,
            cursor_texture: None,
            cursor_hotspot: [0, 0],
            cursor_position: None,
            image: None,
            keys: BTreeSet::new(),
            pointer_mask: 0,
            read_only,
            control_allowed: !read_only,
            clipboard_enabled: !read_only,
            fullscreen: false,
            pinned: true,
            quality,
            last_pointer: None,
            pending_motion: None,
            last_motion: Instant::now(),
            last_server_activity: Instant::now(),
            was_focused: true,
            started: Instant::now(),
            notice: None,
            error: None,
            ended_after: None,
            ended_normally: false,
            navigation_request: None,
        }
    }
    fn release_input(&mut self) {
        self.pending_motion = None;
        for key in std::mem::take(&mut self.keys) {
            self.peer.send(wire::key(key, false));
        }
        if self.pointer_mask != 0 {
            self.pointer_mask = 0;
            self.peer
                .send(wire::pointer(self.last_pointer.unwrap_or([0, 0]), 0));
        }
    }
    fn stalled_seconds(&self) -> Option<u64> {
        if self.error.is_some() || self.texture.is_none() {
            return None;
        }
        let elapsed = self.last_server_activity.elapsed();
        (elapsed >= STALL_NOTICE_AFTER).then(|| elapsed.as_secs())
    }
    fn feedback(&mut self, text: &str) {
        self.notice = Some((text.into(), Instant::now()));
    }
    fn navigate(&mut self, action: remote::ViewerAction, ctx: &egui::Context) {
        if self.navigation_request.is_some() {
            return;
        }
        let (sender, receiver) = mpsc::channel();
        let context = ctx.clone();
        if std::thread::Builder::new()
            .name("remote-link-viewer-return".into())
            .spawn(move || {
                let _ = sender.send(request_navigation(action));
                context.request_repaint();
            })
            .is_ok()
        {
            self.navigation_request = Some((action, receiver));
        } else {
            self.feedback("无法返回主窗口，请重试");
        }
    }
    fn shortcut(&self, symbol: u8) {
        // A synthetic shortcut must not release a modifier that the user is
        // still holding, or a subsequent Ctrl+C/V silently becomes plain C/V.
        let held = self.keys.contains(&0xffe3);
        if !held {
            self.peer.send(wire::key(0xffe3, true));
        }
        self.peer.send(wire::key(u32::from(symbol), true));
        self.peer.send(wire::key(u32::from(symbol), false));
        if !held {
            self.peer.send(wire::key(0xffe3, false));
        }
    }
    fn modifiers(&mut self, modifiers: egui::Modifiers) {
        for (symbol, on) in [
            (0xffe1, modifiers.shift),
            (0xffe3, modifiers.ctrl),
            (0xffe9, modifiers.alt),
            (0xffeb, modifiers.mac_cmd),
        ] {
            if on && self.keys.insert(symbol) {
                self.peer.send(wire::key(symbol, true));
            }
            if !on && self.keys.remove(&symbol) {
                self.peer.send(wire::key(symbol, false));
            }
        }
    }
    fn draw(&mut self, root: &mut egui::Ui) {
        let context = root.ctx().clone();
        let ctx = &context;
        ctx.options_mut(|o| o.zoom_with_keyboard = false);
        if let Some(result) = self
            .navigation_request
            .as_ref()
            .map(|(_, receiver)| receiver.try_recv())
        {
            match result {
                Ok(Ok(())) => {
                    self.navigation_request = None;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Ok(Err(message)) => {
                    self.navigation_request = None;
                    self.feedback(&message);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.navigation_request = None;
                    self.feedback("返回主窗口的请求未完成，请重试");
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        let (frame, clipboard, available, error, activity) =
            if let Ok(mut value) = self.peer.state.lock() {
                (
                    value.latest.take(),
                    value.clipboard.take(),
                    std::mem::take(&mut value.clipboard_available),
                    value.error.take(),
                    Some(value.last_activity),
                )
            } else {
                (
                    None,
                    None,
                    false,
                    Some("远控状态不可用，请重新连接".into()),
                    None,
                )
            };
        if let Some(at) = activity {
            if at > self.last_server_activity {
                self.last_server_activity = at;
            }
        }
        if frame.is_some() {
            self.last_server_activity = Instant::now();
        }
        if let Some(text) = error {
            if self.error.is_none() {
                self.end_session(text, false);
            }
        }
        // A final buffered frame may arrive alongside EOF or after the user
        // ends control. Never bring private remote pixels back into a summary.
        if let Some(frame) = frame.filter(|_| self.error.is_none()) {
            if let Some(patch) = frame.image {
                match patch {
                    ImagePatch::Full(image) => {
                        if let Some(texture) = &mut self.texture {
                            texture.set(image.clone(), egui::TextureOptions::LINEAR);
                        } else {
                            self.texture = Some(ctx.load_texture(
                                "remote-desktop",
                                image.clone(),
                                egui::TextureOptions::LINEAR,
                            ));
                        }
                        self.image = Some(image);
                    }
                    ImagePatch::Partial(tiles) => {
                        if let (Some(texture), Some(canvas)) = (&mut self.texture, &mut self.image)
                        {
                            let [cw, ch] = canvas.size;
                            for tile in tiles {
                                let [tx, ty] = tile.pos;
                                let [tw, th] = tile.image.size;
                                if tx + tw <= cw && ty + th <= ch {
                                    for row in 0..th {
                                        let dst = (ty + row) * cw + tx;
                                        let src = row * tw;
                                        canvas.pixels[dst..dst + tw]
                                            .copy_from_slice(&tile.image.pixels[src..src + tw]);
                                    }
                                    texture.set_partial(
                                        tile.pos,
                                        tile.image,
                                        egui::TextureOptions::LINEAR,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            self.cursor_position = frame.cursor_pos;
            if let Some((image, hotspot)) = frame.cursor {
                self.cursor_hotspot = hotspot;
                if let Some(texture) = &mut self.cursor_texture {
                    texture.set(image, egui::TextureOptions::LINEAR);
                } else {
                    self.cursor_texture = Some(ctx.load_texture(
                        "remote-cursor",
                        image,
                        egui::TextureOptions::LINEAR,
                    ));
                }
            } else {
                self.cursor_texture = None;
            }
        }
        if self.clipboard_enabled && self.error.is_none() {
            if available {
                self.peer.send(wire::clip_request());
            }
            if let Some(text) = clipboard {
                ctx.copy_text(text);
            }
        }
        egui::Panel::top("remote-titlebar")
            .exact_size(42.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(theme::palette().bg_card)
                    .inner_margin(8),
            )
            .show(root, |ui| {
                ui.horizontal(|ui| {
                    let controls = components::window_controls(ui, "关闭窗口并结束桌面连接");
                    if controls.close {
                        self.end_session("远程会话已结束".into(), true);
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    if controls.minimize {
                        self.release_input();
                        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                    }
                    components::icon(ui, Icon::Brand, 20.0, theme::palette().brand_primary);
                    ui.label(RichText::new(theme::tr("Remote Link")).font(theme::brand_font(14.0)));
                    ui.separator();
                    ui.label(
                        RichText::new(remote::format_id(&self.peer_id))
                            .font(theme::device_id_font(12.0)),
                    );
                    let stalled = self.stalled_seconds();
                    let (status_text, status_color) = if self.error.is_some() {
                        ("连接已结束".to_string(), theme::palette().text_muted)
                    } else if let Some(secs) = stalled {
                        (
                            format!("● 连接中断，等待恢复 ({secs}s)…"),
                            theme::palette().state_warning,
                        )
                    } else if self.texture.is_some() {
                        ("● 加密连接".to_string(), theme::palette().state_success)
                    } else {
                        ("正在连接…".to_string(), theme::palette().state_success)
                    };
                    ui.label(RichText::new(status_text).size(12.0).color(status_color));
                    if let Some(image) = &self.image {
                        ui.label(
                            RichText::new(format!("{} × {}", image.size[0], image.size[1]))
                                .size(11.0)
                                .color(theme::palette().text_muted),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(components::secondary("结束控制")).clicked() {
                            self.end_session("远程会话已结束".into(), true);
                        }
                        let seconds = self
                            .ended_after
                            .unwrap_or_else(|| self.started.elapsed())
                            .as_secs();
                        ui.label(
                            RichText::new(format!(
                                "{:02}:{:02}:{:02}",
                                seconds / 3600,
                                seconds / 60 % 60,
                                seconds % 60
                            ))
                            .size(11.0)
                            .color(theme::palette().text_muted),
                        );
                    });
                });
                if components::window_drag(ui, "session-title-drag", 42.0, 60.0, 120.0) {
                    self.release_input();
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }
            });
        let central = egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(if self.error.is_some() {
                theme::palette().bg_app
            } else {
                Color32::from_rgb(17, 23, 38)
            }))
            .show(root, |ui| {
                if self.error.is_some() {
                    return None;
                }
                let area = ui.available_rect_before_wrap();
                let Some(image) = self.image.as_ref() else {
                    ui.centered_and_justified(|ui| {
                        ui.spinner();
                        ui.label(theme::tr("正在载入远程画面…"));
                    });
                    return None;
                };
                let native = Vec2::new(image.size[0] as f32, image.size[1] as f32);
                let scale = (area.width() / native.x).min(area.height() / native.y);
                let rect = egui::Rect::from_center_size(area.center(), native * scale);
                let response = ui.allocate_rect(
                    rect,
                    egui::Sense::click_and_drag().union(egui::Sense::focusable_noninteractive()),
                );
                if !self.read_only && self.error.is_none() {
                    response.request_focus();
                    ui.memory_mut(|m| {
                        m.set_focus_lock_filter(
                            response.id,
                            egui::EventFilter {
                                tab: true,
                                horizontal_arrows: true,
                                vertical_arrows: true,
                                escape: true,
                            },
                        );
                    });
                }
                if let Some(texture) = &self.texture {
                    ui.painter().image(
                        texture.id(),
                        rect,
                        egui::Rect::from_min_max(egui::Pos2::ZERO, egui::Pos2::new(1.0, 1.0)),
                        Color32::WHITE,
                    );
                }
                let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
                let stalled = self.stalled_seconds();
                let track_local_cursor =
                    response.hovered() && !self.read_only && stalled.is_none() && focused;
                if let Some(cursor) = &self.cursor_texture {
                    let position = if track_local_cursor {
                        response.hover_pos().map(|p| p - rect.min)
                    } else {
                        self.cursor_position
                            .map(|p| Vec2::new(f32::from(p[0]), f32::from(p[1])) * scale)
                    };
                    if let Some(position) = position {
                        let point = rect.min + position
                            - Vec2::new(
                                f32::from(self.cursor_hotspot[0]),
                                f32::from(self.cursor_hotspot[1]),
                            ) * scale;
                        ui.painter().with_clip_rect(rect).image(
                            cursor.id(),
                            egui::Rect::from_min_size(point, cursor.size_vec2() * scale),
                            egui::Rect::from_min_max(egui::Pos2::ZERO, egui::Pos2::new(1.0, 1.0)),
                            Color32::WHITE,
                        );
                        if track_local_cursor {
                            ctx.set_cursor_icon(egui::CursorIcon::None);
                        }
                    }
                }
                Some((rect, scale, response))
            });
        // Overlay controls own their clicks; no toolbar event leaks to target.
        let controls_hover = ctx
            .pointer_hover_pos()
            .is_some_and(|point| point.y > ctx.input(|i| i.content_rect().bottom()) - 100.0);
        let show = self.error.is_none()
            && (self.pinned
                || controls_hover
                || self.last_motion.elapsed() < Duration::from_secs(2));
        let opacity =
            ctx.animate_bool_with_time(egui::Id::new("remote-toolbar-visible"), show, 0.14);
        let mut toolbar_rect = None;
        if opacity > 0.01 {
            let response = egui::Area::new(egui::Id::new("session-toolbar"))
                .anchor(egui::Align2::CENTER_BOTTOM, Vec2::new(0.0, -20.0))
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    ui.set_opacity(opacity);
                    egui::Frame::new()
                        .fill(theme::palette().bg_card)
                        .stroke(egui::Stroke::new(1.0, theme::palette().border_primary))
                        .corner_radius(8)
                        .inner_margin(8)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                if toolbar_button(
                                    ui,
                                    Icon::Clipboard,
                                    "剪贴板",
                                    self.clipboard_enabled,
                                    self.control_allowed && self.error.is_none(),
                                )
                                .clicked()
                                {
                                    self.clipboard_enabled = !self.clipboard_enabled;
                                    self.feedback(if self.clipboard_enabled {
                                        "剪贴板共享已开启"
                                    } else {
                                        "剪贴板共享已关闭"
                                    });
                                }
                                if toolbar_button(
                                    ui,
                                    Icon::Scissors,
                                    "截图",
                                    false,
                                    self.image.is_some(),
                                )
                                .clicked()
                                {
                                    if let Some(image) = &self.image {
                                        ctx.copy_image(image.clone());
                                        self.feedback("截图已复制到剪贴板");
                                    }
                                }
                                if toolbar_button(
                                    ui,
                                    Icon::Maximize,
                                    "全屏",
                                    self.fullscreen,
                                    self.error.is_none(),
                                )
                                .clicked()
                                {
                                    self.fullscreen = !self.fullscreen;
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(
                                        self.fullscreen,
                                    ));
                                }
                                egui::Popup::menu(&toolbar_button(
                                    ui,
                                    Icon::More,
                                    "更多",
                                    false,
                                    self.error.is_none(),
                                ))
                                .show(|ui| {
                                    if ui
                                        .add_enabled(
                                            self.control_allowed,
                                            egui::Checkbox::new(
                                                &mut self.read_only,
                                                "只观看，不发送键鼠",
                                            ),
                                        )
                                        .changed()
                                    {
                                        self.release_input();
                                    }
                                    ui.checkbox(&mut self.pinned, "固定工具栏");
                                    ui.separator();
                                    for (title, value) in
                                        [("流畅画质", 4), ("平衡画质", 7), ("清晰画质", 9)]
                                    {
                                        if ui
                                            .selectable_label(self.quality == value, title)
                                            .clicked()
                                        {
                                            self.quality = value;
                                            self.peer.send(wire::encodings(value));
                                            if let Some(image) = &self.image {
                                                self.peer.send(wire::update(
                                                    image.size[0] as u16,
                                                    image.size[1] as u16,
                                                    false,
                                                ));
                                            }
                                            ui.close();
                                        }
                                    }
                                });
                            });
                        });
                });
            toolbar_rect = Some(response.response.rect);
            #[cfg(test)]
            ctx.data_mut(|data| {
                data.insert_temp(
                    egui::Id::new("review-session-toolbar"),
                    response.response.rect,
                );
            });
        }
        if let Some((rect, scale, response)) = central.inner {
            if response.clicked() {
                response.request_focus();
            }
            let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
            let point_owned = |p: egui::Pos2| {
                rect.contains(p)
                    && !toolbar_rect.is_some_and(|bar| bar.contains(p))
                    && ctx.layer_id_at(p) == Some(response.layer_id)
            };
            let owns_pointer = ctx.pointer_hover_pos().is_some_and(point_owned);
            if self.read_only || self.error.is_some() {
                self.release_input();
            } else {
                if self.was_focused && !focused {
                    // Release held keys and buttons once when OS focus is lost so
                    // switching windows never leaves modifiers or drags stuck.
                    self.release_input();
                } else if !focused {
                    // Never leave keyboard keys held while unfocused.
                    for key in std::mem::take(&mut self.keys) {
                        self.peer.send(wire::key(key, false));
                    }
                }
                let events = ctx.input(|i| i.events.clone());
                let mut coalesced_move: Option<egui::Pos2> = None;
                for event in events {
                    match event {
                        egui::Event::PointerMoved(position) if focused && point_owned(position) => {
                            coalesced_move = Some(position);
                        }
                        egui::Event::PointerButton {
                            pos,
                            button,
                            pressed,
                            ..
                        } if point_owned(pos) || (!pressed && self.pointer_mask != 0) => {
                            coalesced_move = None;
                            self.pending_motion = None;
                            if pressed && !focused && point_owned(pos) {
                                // X11/winit XI_FocusOut grab glitches or unfocused
                                // clicks directly on the remote canvas must still
                                // restore focus and deliver the user's click.
                                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                                response.request_focus();
                            }
                            let bit = match button {
                                egui::PointerButton::Primary => 1,
                                egui::PointerButton::Middle => 2,
                                egui::PointerButton::Secondary => 4,
                                _ => 0,
                            };
                            if bit != 0 {
                                if pressed {
                                    self.pointer_mask |= bit;
                                } else {
                                    self.pointer_mask &= !bit;
                                }
                                let point =
                                    map_pointer(pos, rect, scale, self.image.as_ref().unwrap().size);
                                self.last_pointer = Some(point);
                                self.peer.send(wire::pointer(point, self.pointer_mask));
                            }
                        }
                        egui::Event::MouseWheel { delta, .. } if focused && owns_pointer => {
                            let wheel = if delta.y > 0.0 {
                                8
                            } else if delta.y < 0.0 {
                                16
                            } else {
                                0
                            };
                            let point = self.last_pointer.unwrap_or([0, 0]);
                            if wheel != 0 {
                                self.peer
                                    .send(wire::pointer(point, self.pointer_mask | wheel));
                                self.peer.send(wire::pointer(point, self.pointer_mask));
                            }
                        }
                        egui::Event::ModifiersChanged(modifiers) if focused => {
                            self.modifiers(modifiers)
                        }
                        egui::Event::Key {
                            key,
                            pressed,
                            modifiers,
                            ..
                        } if focused => {
                            if let Some(symbol) = keysym(key, modifiers) {
                                if pressed {
                                    self.modifiers(modifiers);
                                    self.keys.insert(symbol);
                                    self.peer.send(wire::key(symbol, true));
                                } else if self.keys.remove(&symbol) {
                                    self.peer.send(wire::key(symbol, false));
                                }
                            } else if !pressed {
                                let name = key.name();
                                if name.len() == 1 {
                                    let symbol = u32::from(name.to_ascii_lowercase().as_bytes()[0]);
                                    if self.keys.remove(&symbol) {
                                        self.peer.send(wire::key(symbol, false));
                                    }
                                }
                            }
                        }
                        egui::Event::Text(text) if focused => {
                            for character in text.chars().take(4096) {
                                let symbol = unicode_symbol(character);
                                self.peer.send(wire::key(symbol, true));
                                self.peer.send(wire::key(symbol, false));
                            }
                        }
                        egui::Event::Paste(text) if focused => {
                            if !self.clipboard_enabled {
                                self.shortcut(b'v');
                            } else if let Ok(message) = wire::clipboard(&text) {
                                self.peer.send(message);
                                self.shortcut(b'v');
                            } else {
                                self.feedback("剪贴板内容过大，未发送");
                            }
                        }
                        egui::Event::Copy | egui::Event::Cut if focused => {
                            let symbol = if matches!(event, egui::Event::Cut) {
                                u32::from(b'x')
                            } else {
                                u32::from(b'c')
                            };
                            self.shortcut(symbol as u8);
                        }
                        _ => {}
                    }
                }
                if focused {
                    if let Some(position) = coalesced_move {
                        let point = map_pointer(
                            position,
                            rect,
                            scale,
                            self.image.as_ref().unwrap().size,
                        );
                        self.pending_motion = Some(point);
                    }
                    if let Some(point) = self.pending_motion {
                        if self.last_motion.elapsed() >= Duration::from_millis(16) {
                            self.pending_motion = None;
                            if self.last_pointer != Some(point) {
                                self.last_pointer = Some(point);
                                self.last_motion = Instant::now();
                                self.peer.send(wire::pointer(point, self.pointer_mask));
                            }
                        } else {
                            ctx.request_repaint_after(Duration::from_millis(16));
                        }
                    }
                } else {
                    self.pending_motion = None;
                }
            }
            self.was_focused = focused;
        }
        if let Some(secs) = self.stalled_seconds() {
            egui::Area::new(egui::Id::new("viewer-stall-notice"))
                .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0, 54.0))
                .order(egui::Order::Tooltip)
                .interactable(false)
                .show(ctx, |ui| {
                    egui::Frame::new()
                        .fill(theme::palette().bg_card)
                        .stroke(egui::Stroke::new(1.0, theme::palette().state_warning))
                        .corner_radius(6)
                        .inner_margin(10)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "网络暂时中断，正在等待恢复（已停顿 {secs} 秒）"
                                ))
                                .size(12.0)
                                .color(theme::palette().state_warning),
                            );
                        });
                });
        }
        if let Some((message, at)) = &self.notice {
            if at.elapsed() < Duration::from_secs(3) {
                let feedback = egui::Area::new(egui::Id::new("viewer-feedback"))
                    // Feedback sits above the floating controls, never over
                    // their labels or hit targets.
                    .anchor(egui::Align2::CENTER_BOTTOM, Vec2::new(0.0, -100.0))
                    .order(egui::Order::Tooltip)
                    .show(ctx, |ui| {
                        egui::Frame::new()
                            .fill(theme::palette().bg_card)
                            .stroke(egui::Stroke::new(1.0, theme::palette().border_primary))
                            .corner_radius(6)
                            .inner_margin(10)
                            .show(ui, |ui| {
                                ui.label(RichText::new(message).size(12.0));
                            });
                    });
                #[cfg(test)]
                ctx.data_mut(|data| {
                    data.insert_temp(
                        egui::Id::new("review-viewer-feedback"),
                        feedback.response.rect,
                    );
                });
                #[cfg(not(test))]
                let _ = feedback;
            }
        }
        if let Some((message, at)) = self.error.clone() {
            let summary = egui::Area::new(egui::Id::new("viewer-ended"))
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .order(egui::Order::Tooltip)
                .show(ctx, |ui| {
                    egui::Frame::new()
                        .fill(theme::palette().bg_card)
                        .corner_radius(8)
                        .inner_margin(20)
                        .show(ui, |ui| {
                            ui.set_width(380.0);
                            ui.vertical_centered(|ui| {
                                components::icon(
                                    ui,
                                    if self.ended_normally {
                                        Icon::Check
                                    } else {
                                        Icon::Close
                                    },
                                    30.0,
                                    if self.ended_normally {
                                        theme::palette().state_success
                                    } else {
                                        theme::palette().state_danger
                                    },
                                );
                                ui.label(
                                    RichText::new(theme::tr("远程会话已结束"))
                                        .font(theme::brand_font(18.0)),
                                );
                                ui.label(
                                    RichText::new(&message)
                                        .size(12.0)
                                        .color(theme::palette().text_secondary),
                                );
                            });
                            ui.add_space(16.0);
                            let seconds = self.ended_after.unwrap_or_default().as_secs();
                            let received = self
                                .peer
                                .counters
                                .received
                                .load(std::sync::atomic::Ordering::Relaxed);
                            let sent = self
                                .peer
                                .counters
                                .sent
                                .load(std::sync::atomic::Ordering::Relaxed);
                            components::value_row(
                                ui,
                                "会话时长",
                                &format!(
                                    "{:02}:{:02}:{:02}",
                                    seconds / 3600,
                                    seconds / 60 % 60,
                                    seconds % 60
                                ),
                                true,
                            );
                            components::value_row(
                                ui,
                                "接收数据",
                                &format!("{:.2} MB", received as f64 / 1_000_000.0),
                                true,
                            );
                            components::value_row(
                                ui,
                                "发送数据",
                                &format!("{:.2} MB", sent as f64 / 1_000_000.0),
                                true,
                            );
                            ui.label(
                                RichText::new(theme::tr(
                                    "连接与键鼠资源已释放。数据统计为本次应用数据。",
                                ))
                                .size(11.0)
                                .color(theme::palette().text_muted),
                            );
                            ui.add_space(16.0);
                            ui.columns(2, |columns| {
                                let response = columns[0].add_enabled(
                                    self.navigation_request.is_none(),
                                    components::primary(
                                        if self.navigation_request.as_ref().is_some_and(
                                            |(action, _)| {
                                                *action == remote::ViewerAction::Reconnect
                                            },
                                        ) {
                                            "正在返回…"
                                        } else {
                                            "重新连接"
                                        },
                                    )
                                    .min_size(Vec2::new(columns[0].available_width(), 38.0)),
                                );
                                if response.clicked() {
                                    self.navigate(remote::ViewerAction::Reconnect, ctx);
                                }
                                let response = columns[1].add_enabled(
                                    self.navigation_request.is_none(),
                                    components::secondary(
                                        if self.navigation_request.as_ref().is_some_and(
                                            |(action, _)| {
                                                *action == remote::ViewerAction::Workspace
                                            },
                                        ) {
                                            "正在返回…"
                                        } else {
                                            "返回工作台"
                                        },
                                    )
                                    .min_size(Vec2::new(columns[1].available_width(), 38.0)),
                                );
                                if response.clicked() {
                                    self.navigate(remote::ViewerAction::Workspace, ctx);
                                }
                            });
                        });
                });
            #[cfg(test)]
            ctx.data_mut(|data| {
                data.insert_temp(
                    egui::Id::new("review-session-summary"),
                    summary.response.rect,
                )
            });
            #[cfg(not(test))]
            let _ = summary;
            if self.ended_normally && at.elapsed() > Duration::from_secs(30) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            ctx.request_repaint_after(Duration::from_millis(100));
        } else {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }

    fn end_session(&mut self, message: String, normal: bool) {
        if self.error.is_some() {
            return;
        }
        self.release_input();
        self.clipboard_enabled = false;
        self.read_only = true;
        self.ended_after = Some(self.started.elapsed());
        self.ended_normally = normal;
        self.error = Some((message, Instant::now()));
        // Transport ends before the summary is shown. The target observes EOF
        // and releases all held input independently of this window's lifetime.
        let _ = self.peer.stream.shutdown(std::net::Shutdown::Both);
        self.texture = None;
        self.cursor_texture = None;
        self.image = None;
        self.cursor_position = None;
        self.cursor_hotspot = [0, 0];
        self.notice = None;
        if let Ok(mut shared) = self.peer.state.lock() {
            shared.latest = None;
            shared.clipboard = None;
            shared.clipboard_available = false;
        }
    }
}

#[cfg(target_os = "linux")]
fn request_navigation(action: remote::ViewerAction) -> Result<(), String> {
    use rustix::{net::sockopt::socket_peercred, process::geteuid};
    use std::io::{Read, Write};
    use std::os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    };
    let executable = std::env::current_exe().map_err(|_| "无法定位客户端")?;
    let bundle = crate::bootstrap::discover(&executable)?.ok_or("请返回主窗口重新连接")?;
    let path = bundle.root.join("client/state/control.sock");
    let metadata = std::fs::symlink_metadata(&path).map_err(|_| "设备服务尚未就绪")?;
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_socket()
        || metadata.uid() != geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err("本机连接接口权限无效".into());
    }
    let mut stream = UnixStream::connect(path).map_err(|_| "设备服务尚未就绪")?;
    let peer = socket_peercred(&stream).map_err(|_| "无法验证设备服务身份")?;
    if peer.uid != geteuid() {
        return Err("本机设备服务身份不匹配".into());
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| "设备服务尚未就绪")?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| "设备服务尚未就绪")?;
    let body = serde_json::to_vec(&serde_json::json!({"op": "viewer-action", "action": action}))
        .map_err(|_| "返回主窗口的请求无效")?;
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .and_then(|()| stream.write_all(&body))
        .map_err(|_| "返回主窗口的请求未完成")?;
    let mut length = [0_u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|_| "返回主窗口的请求未完成")?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > 8192 {
        return Err("返回主窗口的响应无效".into());
    }
    let mut body = vec![0_u8; length];
    stream
        .read_exact(&mut body)
        .map_err(|_| "返回主窗口的请求未完成")?;
    let value: serde_json::Value =
        serde_json::from_slice(&body).map_err(|_| "返回主窗口的响应无效")?;
    if value["ok"] == true {
        Ok(())
    } else {
        Err("无法返回主窗口，请重试".into())
    }
}
fn toolbar_button(
    ui: &mut egui::Ui,
    icon: Icon,
    label: &str,
    selected: bool,
    enabled: bool,
) -> egui::Response {
    let response = ui.add_enabled(
        enabled,
        egui::Button::new("")
            .min_size(Vec2::new(60.0, 52.0))
            .frame(false),
    );
    let hover = ui.ctx().animate_bool_with_time(
        response.id.with("hover"),
        response.hovered() && enabled,
        0.14,
    );
    ui.painter().rect_filled(
        response.rect,
        5,
        if selected {
            theme::palette().selection
        } else {
            theme::palette().hover_background.gamma_multiply(hover)
        },
    );
    let color = if enabled {
        theme::palette().brand_primary
    } else {
        theme::palette().text_muted
    };
    crate::icons::paint(
        ui.painter(),
        egui::Rect::from_center_size(
            response.rect.center_top() + Vec2::new(0.0, 17.0),
            Vec2::splat(18.0),
        ),
        icon,
        color,
    );
    ui.painter().text(
        response.rect.center_bottom() - Vec2::new(0.0, 8.0),
        egui::Align2::CENTER_BOTTOM,
        theme::tr(label),
        theme::emphasis(11.0),
        color,
    );
    if response.has_focus() {
        ui.painter().rect_stroke(
            response.rect,
            5,
            egui::Stroke::new(1.0, theme::palette().brand_primary),
            egui::StrokeKind::Inside,
        );
    }
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label));
    response.on_hover_text(label)
}
fn unicode_symbol(character: char) -> u32 {
    let value = u32::from(character);
    if value < 256 {
        value
    } else {
        0x01000000 | value
    }
}
fn keysym(key: egui::Key, modifiers: egui::Modifiers) -> Option<u32> {
    use egui::Key::*;
    let symbol = match key {
        ArrowLeft => 0xff51,
        ArrowUp => 0xff52,
        ArrowRight => 0xff53,
        ArrowDown => 0xff54,
        Escape => 0xff1b,
        Tab => 0xff09,
        Backspace => 0xff08,
        Enter => 0xff0d,
        Insert => 0xff63,
        Delete => 0xffff,
        Home => 0xff50,
        End => 0xff57,
        PageUp => 0xff55,
        PageDown => 0xff56,
        F1 => 0xffbe,
        F2 => 0xffbf,
        F3 => 0xffc0,
        F4 => 0xffc1,
        F5 => 0xffc2,
        F6 => 0xffc3,
        F7 => 0xffc4,
        F8 => 0xffc5,
        F9 => 0xffc6,
        F10 => 0xffc7,
        F11 => 0xffc8,
        F12 => 0xffc9,
        _ if modifiers.ctrl || modifiers.alt || modifiers.command => {
            let name = key.name();
            if name.len() == 1 {
                return Some(u32::from(name.to_ascii_lowercase().as_bytes()[0]));
            }
            return None;
        }
        _ => return None,
    };
    Some(symbol)
}
fn map_pointer(position: egui::Pos2, rect: egui::Rect, scale: f32, size: [usize; 2]) -> [u16; 2] {
    let point = (position - rect.min) / scale;
    [
        point.x.clamp(0.0, (size[0] - 1) as f32) as u16,
        point.y.clamp(0.0, (size[1] - 1) as f32) as u16,
    ]
}
#[cfg(target_os = "linux")]
impl eframe::App for Viewer {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }
}
pub fn run(
    socket: PathBuf,
    peer_id: String,
    read_only: bool,
    quality: u8,
    clipboard: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if !remote::valid_id(&peer_id) || ![4, 7, 9].contains(&quality) {
        return Err("目标设备 ID 无效".into());
    }
    #[cfg(target_os = "linux")]
    {
        let options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_inner_size([1280.0, 800.0])
                .with_min_inner_size([760.0, 480.0])
                .with_decorations(false)
                .with_maximize_button(false)
                .with_icon(crate::icons::window_icon())
                .with_app_id("remote-link-session"),
            renderer: eframe::Renderer::Glow,
            persist_window: false,
            ..Default::default()
        };
        eframe::run_native(
            "Remote Link · 远程桌面",
            options,
            Box::new(move |cc| {
                theme::setup(&cc.egui_ctx);
                if let Some(bundle) = crate::bootstrap::discover(&std::env::current_exe()?)? {
                    let local = crate::config::Config::load_local(&bundle.directory())?;
                    theme::apply(
                        &cc.egui_ctx,
                        local.appearance == crate::config::Appearance::Dark,
                    );
                    crate::localization::set_language(local.language);
                }
                let peer =
                    Peer::connect(socket, cc.egui_ctx.clone()).map_err(std::io::Error::other)?;
                let mut viewer = Viewer::new(peer, peer_id, read_only, quality);
                viewer.clipboard_enabled = clipboard && !read_only;
                Ok(Box::new(viewer))
            }),
        )
        .map_err(|_| "远控窗口启动失败，请检查图形会话".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, read_only, quality, clipboard);
        Err("本平台远控窗口尚未交付".into())
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    struct Harness {
        viewer: Viewer,
        ctx: egui::Context,
        messages: mpsc::Receiver<Vec<u8>>,
        time: f64,
        commands: Vec<egui::ViewportCommand>,
    }
    #[cfg(target_os = "linux")]
    impl Harness {
        fn new() -> Self {
            let ctx = egui::Context::default();
            theme::setup(&ctx);
            let (stream, _other) = std::os::unix::net::UnixStream::pair().unwrap();
            let (writer, messages) = mpsc::sync_channel(64);
            let mut state = Shared::new();
            state.latest = Some(PictureUpdate {
                image: Some(ImagePatch::Full(egui::ColorImage::filled(
                    [320, 200],
                    Color32::BLACK,
                ))),
                cursor: None,
                cursor_pos: None,
            });
            let viewer = Viewer::new(
                Peer {
                    stream,
                    writer,
                    state: Arc::new(Mutex::new(state)),
                    counters: Arc::new(wire::Counters::default()),
                },
                "123456789".into(),
                false,
                7,
            );
            Self {
                viewer,
                ctx,
                messages,
                time: 0.0,
                commands: Vec::new(),
            }
        }
        fn frame(&mut self, events: Vec<egui::Event>) {
            self.frame_focused(events, true);
        }
        fn frame_focused(&mut self, events: Vec<egui::Event>, focused: bool) {
            self.time += 0.02;
            let mut raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(1280.0, 800.0),
                )),
                time: Some(self.time),
                focused,
                events,
                ..Default::default()
            };
            raw.viewports
                .entry(egui::ViewportId::ROOT)
                .or_default()
                .focused = Some(focused);
            let output = self.ctx.run_ui(raw, |ui| self.viewer.draw(ui));
            self.commands = output.viewport_output[&egui::ViewportId::ROOT]
                .commands
                .clone();
            output.drop_without_applying_deltas();
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn session_left_window_controls_are_local_and_close_releases_resources() {
        for (x, close) in [(18.0, true), (42.0, false)] {
            let mut h = Harness::new();
            for _ in 0..3 {
                h.frame(vec![]);
            }
            h.viewer.keys.insert(0xffe3);
            let point = egui::pos2(x, 21.0);
            for pressed in [true, false] {
                h.frame(vec![
                    egui::Event::PointerMoved(point),
                    egui::Event::PointerButton {
                        pos: point,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ]);
            }
            assert!(h.viewer.keys.is_empty(), "release held remote modifiers");
            assert!(h.messages.try_iter().all(|bytes| bytes[0] != 5));
            if close {
                assert!(h
                    .commands
                    .iter()
                    .any(|cmd| matches!(cmd, egui::ViewportCommand::Close)));
                assert!(h.viewer.error.is_some());
                assert!(h.viewer.texture.is_none() && h.viewer.image.is_none());
            } else {
                assert!(h
                    .commands
                    .iter()
                    .any(|cmd| matches!(cmd, egui::ViewportCommand::Minimized(true))));
                assert!(
                    h.viewer.error.is_none(),
                    "minimize must not end the session"
                );
                assert!(h.viewer.texture.is_some());
            }
            assert!(!h
                .commands
                .iter()
                .any(|cmd| matches!(cmd, egui::ViewportCommand::Maximized(_))));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn session_header_text_and_padding_drag_without_remote_pointer_events() {
        for point in [
            egui::pos2(75.0, 2.0),
            egui::pos2(280.0, 20.0),
            egui::pos2(640.0, 15.0),
            egui::pos2(1100.0, 40.0),
        ] {
            let mut h = Harness::new();
            for _ in 0..3 {
                h.frame(vec![]);
            }
            h.viewer.keys.insert(0xffe3);
            h.frame(vec![
                egui::Event::PointerMoved(point),
                egui::Event::PointerButton {
                    pos: point,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
            assert!(
                h.commands
                    .iter()
                    .any(|cmd| matches!(cmd, egui::ViewportCommand::StartDrag)),
                "header text and padding must drag at {point:?}"
            );
            assert!(h.viewer.keys.is_empty());
            assert!(h.viewer.error.is_none());
            assert!(h.messages.try_iter().all(|bytes| bytes[0] != 5));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn floating_toolbar_click_does_not_send_a_click_to_the_controlled_computer() {
        let mut h = Harness::new();
        for _ in 0..3 {
            h.frame(vec![]);
        }
        let rect = h
            .ctx
            .data(|data| data.get_temp::<egui::Rect>(egui::Id::new("review-session-toolbar")))
            .unwrap();
        assert!(
            rect.min.y > 600.0,
            "toolbar must float at the bottom of the desktop"
        );
        let point = rect.min + Vec2::new(38.0, 34.0);
        for pressed in [true, false] {
            h.frame(vec![
                egui::Event::PointerMoved(point),
                egui::Event::PointerButton {
                    pos: point,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
        }
        assert!(
            !h.viewer.clipboard_enabled,
            "the toolbar itself must receive the click"
        );
        assert!(
            h.messages.try_iter().all(|bytes| bytes[0] != 5),
            "toolbar pointer events must never click through to the desktop"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn feedback_never_covers_floating_toolbar_controls() {
        let mut h = Harness::new();
        h.viewer.feedback("剪贴板共享已关闭");
        for _ in 0..3 {
            h.frame(vec![]);
        }
        let toolbar = h
            .ctx
            .data(|data| data.get_temp::<egui::Rect>(egui::Id::new("review-session-toolbar")))
            .unwrap();
        let feedback = h
            .ctx
            .data(|data| data.get_temp::<egui::Rect>(egui::Id::new("review-viewer-feedback")))
            .unwrap();
        assert!(!feedback.intersects(toolbar));
        assert!(feedback.max.y <= toolbar.min.y - 8.0);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn session_summary_is_disconnected_freezes_duration_and_has_measured_byte_counts() {
        let mut h = Harness::new();
        h.frame(vec![]);
        h.viewer.keys.insert(0xffe3);
        h.viewer.pointer_mask = 1;
        h.viewer
            .peer
            .counters
            .received
            .store(1234567, std::sync::atomic::Ordering::Relaxed);
        h.viewer.end_session("远程会话已结束".into(), true);
        let ended = h.viewer.ended_after;
        assert!(h.viewer.keys.is_empty());
        assert_eq!(h.viewer.pointer_mask, 0);
        assert!(h.viewer.read_only && !h.viewer.clipboard_enabled);
        assert!(h.viewer.image.is_none() && h.viewer.texture.is_none());
        assert!(h.viewer.cursor_texture.is_none() && h.viewer.cursor_position.is_none());
        // A reader finishing just after shutdown cannot resurrect old pixels
        // or clipboard content while the disconnected summary is still open.
        {
            let mut shared = h.viewer.peer.state.lock().unwrap();
            shared.latest = Some(PictureUpdate {
                image: Some(ImagePatch::Full(egui::ColorImage::filled(
                    [2, 2],
                    Color32::RED,
                ))),
                cursor: Some((egui::ColorImage::filled([1, 1], Color32::BLUE), [0, 0])),
                cursor_pos: Some([1, 1]),
            });
            shared.clipboard = Some("synthetic late clipboard".into());
            shared.clipboard_available = true;
        }
        h.frame(vec![]);
        h.frame(vec![]);
        assert!(h.viewer.image.is_none() && h.viewer.texture.is_none());
        assert!(h.viewer.cursor_texture.is_none() && h.viewer.cursor_position.is_none());
        assert!(h.viewer.peer.state.lock().unwrap().latest.is_none());
        assert!(h
            .ctx
            .data(|data| data.get_temp::<egui::Rect>(egui::Id::new("review-session-summary")))
            .is_some());
        h.viewer.end_session("duplicate".into(), false);
        assert_eq!(h.viewer.ended_after, ended);
        assert!(h.viewer.ended_normally);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn partial_tile_patch_updates_local_canvas_in_place() {
        let mut h = Harness::new();
        h.frame(vec![]);
        let ptr = h.viewer.image.as_ref().unwrap().pixels.as_ptr();
        {
            let mut shared = h.viewer.peer.state.lock().unwrap();
            shared.latest = Some(PictureUpdate {
                image: Some(ImagePatch::Partial(vec![wire::TilePatch {
                    pos: [10, 20],
                    image: egui::ColorImage::filled([4, 3], Color32::GREEN),
                }])),
                cursor: None,
                cursor_pos: None,
            });
        }
        h.frame(vec![]);
        let canvas = h.viewer.image.as_ref().unwrap();
        assert_eq!(canvas.pixels.as_ptr(), ptr, "partial update keeps canvas allocation");
        assert_eq!(canvas.pixels[20 * 320 + 10], Color32::GREEN);
        assert_eq!(canvas.pixels[22 * 320 + 13], Color32::GREEN);
        assert_eq!(canvas.pixels[0], Color32::BLACK);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn desktop_resize_forces_full_patch_even_before_next_partial_tile() {
        let mut frame = wire::Frame::new(320, 200).unwrap();
        let mut last_size = None;
        let first = select_image_patch(&mut frame, None, &mut last_size);
        assert!(matches!(first, Some(ImagePatch::Full(_))));
        assert_eq!(last_size, Some([320, 200]));

        // Simulate standalone -223 resize message (resized=true, dirty_tiles empty).
        let mut resize_msg = vec![0, 0, 0, 1];
        resize_msg.extend([0u16, 0, 640, 480].into_iter().flat_map(u16::to_be_bytes));
        resize_msg.extend((-223i32).to_be_bytes());
        wire::read_message(&mut resize_msg.as_slice(), &mut frame).unwrap();
        assert!(frame.resized && frame.dirty_tiles.is_empty());

        let resized_patch = select_image_patch(&mut frame, None, &mut last_size);
        assert!(matches!(
            resized_patch,
            Some(ImagePatch::Full(ref img)) if img.size == [640, 480]
        ));
        assert_eq!(last_size, Some([640, 480]));

        // Even if a standalone resize was not consumed before the next partial tile,
        // last_size mismatch still forces Full instead of dropping out-of-bounds tiles.
        let mut stale_last_size = Some([320, 200]);
        let mut tile_msg = vec![0, 0, 0, 1];
        tile_msg.extend([500u16, 400, 1, 1].into_iter().flat_map(u16::to_be_bytes));
        tile_msg.extend(0i32.to_be_bytes());
        tile_msg.extend([10, 20, 30, 0]);
        wire::read_message(&mut tile_msg.as_slice(), &mut frame).unwrap();
        assert!(!frame.resized && frame.dirty_tiles.len() == 1);
        let forced_full = select_image_patch(&mut frame, None, &mut stale_last_size);
        assert!(matches!(
            forced_full,
            Some(ImagePatch::Full(ref img)) if img.size == [640, 480]
        ));
        assert_eq!(stale_last_size, Some([640, 480]));

        // Next 1-tile update at the already-synced resolution uses Partial cleanly.
        wire::read_message(&mut tile_msg.as_slice(), &mut frame).unwrap();
        let partial = select_image_patch(&mut frame, None, &mut last_size);
        assert!(matches!(
            partial,
            Some(ImagePatch::Partial(ref tiles)) if tiles.len() == 1 && tiles[0].pos == [500, 400]
        ));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn switching_to_read_only_releases_held_keys_and_buttons_once() {
        let mut h = Harness::new();
        h.viewer.keys.insert(0xffe3);
        h.viewer.keys.insert(0xff51);
        h.viewer.pointer_mask = 1;
        h.viewer.last_pointer = Some([10, 20]);
        h.viewer.read_only = true;
        h.frame(vec![]);
        let messages: Vec<_> = h.messages.try_iter().collect();
        assert_eq!(
            messages,
            [
                wire::key(0xff51, false),
                wire::key(0xffe3, false),
                wire::pointer([10, 20], 0)
            ]
        );
        h.frame(vec![]);
        assert!(h.messages.try_iter().next().is_none());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn copying_does_not_release_a_physically_held_control_modifier() {
        let mut h = Harness::new();
        h.viewer.keys.insert(0xffe3);
        h.viewer.shortcut(b'c');
        assert_eq!(
            h.messages.try_iter().collect::<Vec<_>>(),
            [
                wire::key(u32::from(b'c'), true),
                wire::key(u32::from(b'c'), false)
            ]
        );
        assert!(h.viewer.keys.contains(&0xffe3));
    }

    #[test]
    fn mapped_pointer_stays_in_actual_pixels_after_scaling() {
        let rect = egui::Rect::from_min_size(egui::pos2(10.0, 20.0), Vec2::new(200.0, 100.0));
        assert_eq!(
            map_pointer(egui::pos2(110.0, 70.0), rect, 0.5, [400, 200]),
            [200, 100]
        );
        assert_eq!(
            map_pointer(egui::pos2(-10.0, 1000.0), rect, 0.5, [400, 200]),
            [0, 199]
        );
        assert_eq!(unicode_symbol('中'), 0x01004e2d);
        assert_eq!(
            keysym(egui::Key::A, egui::Modifiers::CTRL),
            Some(u32::from(b'a'))
        );
        assert_eq!(keysym(egui::Key::A, egui::Modifiers::NONE), None);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn unfocused_canvas_click_restores_focus_and_delivers_left_and_right_clicks() {
        let mut h = Harness::new();
        h.frame_focused(vec![], true);
        let point = egui::pos2(640.0, 400.0);
        // Simulate winit/X11 XI_FocusOut while clicking on the remote canvas.
        for (button, expected_mask) in [
            (egui::PointerButton::Primary, 1u8),
            (egui::PointerButton::Secondary, 4u8),
        ] {
            h.frame_focused(
                vec![
                    egui::Event::PointerButton {
                        pos: point,
                        button,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                    egui::Event::Key {
                        key: egui::Key::A,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: egui::Modifiers::CTRL,
                    },
                ],
                false,
            );
            assert!(
                h.commands
                    .iter()
                    .any(|cmd| matches!(cmd, egui::ViewportCommand::Focus)),
                "unfocused canvas click must request OS focus"
            );
            h.frame_focused(
                vec![egui::Event::PointerButton {
                    pos: point,
                    button,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                false,
            );
            let msgs: Vec<_> = h.messages.try_iter().collect();
            assert!(
                msgs.iter().all(|m| m[0] != 4),
                "keyboard events must still be blocked while unfocused"
            );
            assert_eq!(msgs.len(), 2, "press and release must both be delivered");
            assert_eq!(msgs[0][0], 5);
            assert_eq!(msgs[0][1], expected_mask);
            assert_eq!(msgs[1][0], 5);
            assert_eq!(msgs[1][1], 0);
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn focus_loss_releases_held_keys_and_buttons_once() {
        let mut h = Harness::new();
        h.frame_focused(vec![], true);
        h.viewer.keys.insert(0xffe3);
        h.viewer.pointer_mask = 1;
        h.viewer.last_pointer = Some([40, 50]);
        h.frame_focused(vec![], false);
        let msgs: Vec<_> = h.messages.try_iter().collect();
        assert_eq!(
            msgs,
            [wire::key(0xffe3, false), wire::pointer([40, 50], 0)]
        );
        // Subsequent unfocused frames do not spam repeated releases.
        h.frame_focused(vec![], false);
        assert!(h.messages.try_iter().next().is_none());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn pointer_button_delivers_when_pointer_gone_in_same_frame() {
        let mut h = Harness::new();
        h.frame(vec![]);
        let point = egui::pos2(640.0, 400.0);
        h.frame(vec![
            egui::Event::PointerButton {
                pos: point,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
            egui::Event::PointerGone,
        ]);
        let msgs: Vec<_> = h.messages.try_iter().collect();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0][0], 5);
        assert_eq!(msgs[0][1], 1);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn throttled_pointer_motion_flushes_final_position() {
        let mut h = Harness::new();
        h.frame(vec![]);
        h.viewer.last_motion = Instant::now();
        let target = egui::pos2(640.0, 400.0);
        h.frame(vec![egui::Event::PointerMoved(target)]);
        assert!(
            h.messages.try_iter().next().is_none(),
            "within 16ms throttle window motion is deferred, not dropped"
        );
        assert!(h.viewer.pending_motion.is_some());
        h.viewer.last_motion = Instant::now() - Duration::from_millis(20);
        h.frame(vec![]);
        let msgs: Vec<_> = h.messages.try_iter().collect();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0][0], 5);
        assert!(h.viewer.pending_motion.is_none());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn abnormal_disconnect_does_not_auto_close_after_30s_and_stall_notice_activates() {
        let mut h = Harness::new();
        h.frame(vec![]);
        assert!(h.viewer.stalled_seconds().is_none());
        h.viewer.last_server_activity = Instant::now() - Duration::from_secs(6);
        assert!(h.viewer.stalled_seconds().is_some_and(|s| s >= 6));

        h.viewer.end_session("连接已结束，请重新连接设备".into(), false);
        h.viewer.error = Some((
            "连接已结束，请重新连接设备".into(),
            Instant::now() - Duration::from_secs(35),
        ));
        h.frame(vec![]);
        assert!(
            !h.commands
                .iter()
                .any(|cmd| matches!(cmd, egui::ViewportCommand::Close)),
            "abnormal disconnect must keep reconnect summary open instead of auto-closing"
        );

        h.viewer.ended_normally = true;
        h.frame(vec![]);
        assert!(
            h.commands
                .iter()
                .any(|cmd| matches!(cmd, egui::ViewportCommand::Close)),
            "normal user-ended summary still auto-closes after 30s"
        );
    }
}
