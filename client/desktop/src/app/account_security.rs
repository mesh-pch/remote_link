//! Password drafts never leave memory except in the authenticated TLS request.
use super::*;

#[derive(Default)]
pub(super) struct State {
    pub open: bool,
    pub current: String,
    pub new: String,
    pub confirm: String,
    pub error: Option<String>,
    pub focus: bool,
}

impl State {
    pub fn validation(&self) -> Option<&'static str> {
        if self.current.is_empty() || self.current.len() > 128 {
            Some("请输入原密码")
        } else if !(12..=128).contains(&self.new.len()) {
            Some("新密码须为 12–128 字节")
        } else if self.new == self.current {
            Some("新密码不能与原密码相同")
        } else if self.new != self.confirm {
            Some("两次输入的新密码不一致")
        } else {
            None
        }
    }
}

impl DesktopApp {
    pub(super) fn open_password_change(&mut self) {
        if self.session.is_none() {
            return;
        }
        self.password_change = State {
            open: true,
            focus: true,
            ..Default::default()
        };
    }

    pub(super) fn show_password_change(&mut self, ctx: &egui::Context) {
        if !self.password_change.open || self.session.is_none() {
            return;
        }
        let busy = self.user_action_busy();
        let mut submit = false;
        let frame = egui::Frame::new()
            .fill(theme::palette().bg_card)
            .stroke(Stroke::new(1.0, border()))
            .corner_radius(12)
            .inner_margin(24);
        let response = egui::Modal::new(egui::Id::new("change-account-password"))
            .frame(frame)
            .show(ctx, |ui| {
                ui.set_width(380.0);
                ui.label(RichText::new(theme::tr("修改密码")).font(theme::brand_font(18.0)));
                ui.add_space(12.0);
                for (key, label) in [
                    ("current", "原密码"),
                    ("new", "新密码"),
                    ("confirm", "确认新密码"),
                ] {
                    ui.label(RichText::new(theme::tr(label)).size(12.0).color(muted()));
                    let value = match key {
                        "current" => &mut self.password_change.current,
                        "new" => &mut self.password_change.new,
                        _ => &mut self.password_change.confirm,
                    };
                    let field = ui
                        .push_id(key, |ui| {
                            ui.add_enabled_ui(!busy, |ui| {
                                ui.add_sized(
                                    [ui.available_width(), 38.0],
                                    components::input(
                                        value,
                                        if key == "current" {
                                            "输入原密码"
                                        } else {
                                            "12–128 字节"
                                        },
                                        true,
                                        128,
                                    ),
                                )
                            })
                            .inner
                        })
                        .inner;
                    self.track(&format!("password-{key}"), &field);
                    if self.password_change.focus && key == "current" {
                        field.request_focus();
                        self.password_change.focus = false;
                    }
                    submit |= field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.add_space(8.0);
                }
                ui.label(
                    RichText::new(theme::tr(
                        "修改后所有设备需重新登录，远控及内网连接会结束。",
                    ))
                    .size(12.0)
                    .color(muted()),
                );
                if let Some(error) = &self.password_change.error {
                    ui.add_space(8.0);
                    ui.label(RichText::new(error).size(12.0).color(alert()));
                }
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    let save = components::action(
                        ui,
                        "save-account-password",
                        if busy { "处理中…" } else { "修改密码" },
                        !busy,
                        false,
                    );
                    self.track("password-save", &save);
                    submit |= save.clicked();
                    let cancel = ui.add_enabled(!busy, components::secondary("取消"));
                    self.track("password-cancel", &cancel);
                    if cancel.clicked() {
                        ui.close();
                    }
                });
            });
        if submit && !busy {
            if let Some(error) = self.password_change.validation() {
                self.password_change.error = Some(error.into());
            } else {
                self.password_change.error = None;
                let current_password = std::mem::take(&mut self.password_change.current);
                let new_password = std::mem::take(&mut self.password_change.new);
                self.password_change.confirm.clear();
                self.start(
                    Job::ChangePassword {
                        current_password,
                        new_password,
                    },
                    ctx,
                );
            }
        } else if response.should_close() && !busy {
            self.password_change = State::default();
        }
    }
}
