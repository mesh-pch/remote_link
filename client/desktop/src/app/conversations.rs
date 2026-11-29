//! A bounded, volatile optimistic outbox, independent of background UI jobs.
use super::*;

/// Keep editing shortcuts separate from whether the current channel can send.
/// In particular, an unavailable send must never fall back to inserting Enter.
pub(super) fn composer(ui: &mut egui::Ui, text: &mut String) -> (egui::Response, bool) {
    let id = egui::Id::new("chat-composer");
    let ime_id = id.with("composition");
    let owns_ime = ui.memory(|m| m.owns_ime_events(id));
    let mut composing = owns_ime
        && ui
            .ctx()
            .data(|d| d.get_temp::<bool>(ime_id).unwrap_or(false));
    let mut ime_frame = composing;
    if owns_ime {
        ui.input(|input| {
            for event in &input.events {
                match event {
                    egui::Event::Ime(egui::ImeEvent::Preedit { text, .. }) => {
                        ime_frame |= composing || !text.is_empty();
                        composing = !text.is_empty();
                    }
                    egui::Event::Ime(egui::ImeEvent::Commit(text)) => {
                        // Some Linux IMEs emit empty events even outside a
                        // composition. Those must not swallow ordinary Enter.
                        ime_frame |= composing || !text.is_empty();
                        composing = false;
                    }
                    _ => {}
                }
            }
        });
    }
    // Let TextEdit apply this frame's text/paste before evaluating Send, and
    // let it own cursor-aware Shift+Enter insertion. Candidate confirmation
    // belongs to the IME, not Send (nor newline), including its commit frame.
    let response = ui.add(
        egui::TextEdit::multiline(text)
            .id(id)
            .return_key((!ime_frame).then_some(egui::KeyboardShortcut::new(
                egui::Modifiers::SHIFT,
                egui::Key::Enter,
            )))
            .desired_rows(2)
            .desired_width(ui.available_width())
            .margin(Vec2::new(10.0, 8.0))
            .hint_text(theme::tr("输入消息…  Enter 发送，Shift+Enter 换行"))
            .char_limit(2000),
    );
    let focused = response.has_focus();
    ui.ctx()
        .data_mut(|d| d.insert_temp(ime_id, composing && focused));
    let send = response.enabled()
        && focused
        && ui.input_mut(|input| {
            let mut send = false;
            input.events.retain(|event| {
                match event {
                    egui::Event::Key {
                        key: egui::Key::Enter,
                        pressed: true,
                        repeat,
                        modifiers,
                        ..
                    } if *modifiers == egui::Modifiers::NONE => {
                        // consume_key(NONE, Enter) also matches Shift/Alt. Use
                        // each event's exact modifiers, never end-of-frame state.
                        send |= !repeat && !ime_frame;
                        false
                    }
                    _ => true,
                }
            });
            send
        });
    (response, send)
}

#[derive(Clone)]
pub(super) struct Outgoing {
    pub id: String,
    pub chat_id: String,
    pub text: String,
    pub burn: bool,
    pub failed: bool,
}
impl DesktopApp {
    pub(super) fn queue_chat_message(&mut self, ctx: &egui::Context) {
        if self.chat_text.trim().is_empty()
            || self.chat_text.len() > 4000
            || self.chat_outbox.len() >= 32
            || self.session.is_none()
            || self.remote_status.as_ref().is_none_or(|s| {
                !s.chat
                    .channels
                    .iter()
                    .any(|c| c.chat_id == self.chat_selected && c.connected)
            })
        {
            return;
        }
        let mut bytes = [0; 16];
        if getrandom::fill(&mut bytes).is_err() {
            self.notice = Some(("无法生成消息标识，请重试".into(), true));
            return;
        }
        self.chat_outbox.push(Outgoing {
            id: bytes.iter().map(|b| format!("{b:02x}")).collect(),
            chat_id: self.chat_selected.clone(),
            text: std::mem::take(&mut self.chat_text),
            burn: self.chat_burn,
            failed: false,
        });
        self.dispatch_chat_send(ctx);
    }
    pub(super) fn dispatch_chat_send(&mut self, ctx: &egui::Context) {
        if self.chat_send_pending.is_some() {
            return;
        }
        let Some(row) = self.chat_outbox.iter().find(|row| !row.failed).cloned() else {
            return;
        };
        let Some(token) = self.control_token().map(str::to_owned) else {
            return;
        };
        let server = self.config.preferences.server.clone();
        let id = row.id.clone();
        let (sender, receiver) = mpsc::channel();
        let context = ctx.clone();
        let job = Job::ChatSend {
            chat_id: row.chat_id,
            text: row.text,
            burn: row.burn,
            message_id: row.id,
        };
        if std::thread::Builder::new()
            .name("remote-link-chat-send".into())
            .spawn(move || {
                let _ = sender.send(worker::run(&server, Some(&token), job));
                context.request_repaint();
            })
            .is_err()
        {
            if let Some(row) = self.chat_outbox.iter_mut().find(|row| row.id == id) {
                row.failed = true;
            }
        } else {
            self.chat_send_pending = Some((id, receiver));
        }
    }
    pub(super) fn poll_chat_send(&mut self, ctx: &egui::Context) {
        let result = self
            .chat_send_pending
            .as_ref()
            .map(|(id, receiver)| (id.clone(), receiver.try_recv()));
        match result {
            Some((id, Ok(Ok(Reply::ChatUpdated { status, .. })))) => {
                self.chat_outbox.retain(|row| row.id != id);
                self.remote_status = Some(status);
                self.chat_send_pending = None;
                self.dispatch_chat_send(ctx);
            }
            Some((id, Ok(_))) | Some((id, Err(TryRecvError::Disconnected))) => {
                if let Some(row) = self.chat_outbox.iter_mut().find(|row| row.id == id) {
                    row.failed = true;
                }
                self.chat_send_pending = None;
                self.dispatch_chat_send(ctx);
            }
            _ => {}
        }
        if self.chat_send_pending.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
}
