//! Connection-board transitions use actual agent phases, never a simulated timer.
use super::*;
use crate::illustrations::{self, Illustration};

#[derive(Default)]
pub(super) struct State {
    pub attempt: Option<Attempt>,
}

pub(super) struct Attempt {
    pub id: String,
    pub device_id: String,
    pub mode: Mode,
    pub phase: String,
    pub acknowledged: bool,
    pub observed: bool,
    pub error: Option<String>,
    pub expires_in: u64,
    pub control: bool,
    pub clipboard: bool,
}

impl State {
    pub fn pending(&self) -> bool {
        self.attempt
            .as_ref()
            .is_some_and(|value| matches!(value.phase.as_str(), "verifying" | "secure" | "opening"))
    }
    pub fn update(&mut self, value: Option<remote::DesktopPreparation>) {
        let Some(attempt) = self.attempt.as_mut() else {
            return;
        };
        if let Some(value) = value {
            if attempt.id == value.attempt_id
                && attempt.device_id == value.device_id
                && attempt.mode.name() == value.mode
            {
                // A poll started before the user's Start click may arrive late.
                // It must not return an opening window to the parameters step.
                if attempt.phase != "opening" || value.phase == "error" {
                    attempt.phase = value.phase;
                    attempt.error = value.error;
                    attempt.expires_in = value.expires_in;
                    attempt.observed = true;
                }
            }
        } else if attempt.acknowledged
            && attempt.observed
            && attempt.phase != "opening"
            && attempt.phase != "error"
        {
            attempt.phase = "error".into();
            attempt.error = Some("连接准备已结束，请重新连接".into());
        }
    }
}

impl DesktopApp {
    pub(super) fn prepare_connection(
        &mut self,
        mode: Mode,
        device_id: String,
        code: String,
        ctx: &egui::Context,
    ) {
        let Some(client_id) = self.desktop_client_id.clone() else {
            self.notice = Some(("无法创建安全连接窗口，请重启客户端".into(), true));
            return;
        };
        let mut random = [0_u8; 16];
        if getrandom::fill(&mut random).is_err() {
            self.notice = Some(("无法生成安全连接标识".into(), true));
            return;
        }
        let id: String = random.iter().map(|value| format!("{value:02x}")).collect();
        self.connection.attempt = Some(Attempt {
            id: id.clone(),
            device_id: device_id.clone(),
            mode,
            phase: "verifying".into(),
            acknowledged: false,
            observed: false,
            error: None,
            expires_in: 120,
            control: mode == Mode::Desktop,
            clipboard: mode == Mode::Desktop,
        });
        self.connect_open = true;
        self.start(
            Job::PrepareDesktop {
                attempt_id: id,
                client_id,
                device_id,
                code,
                mode,
            },
            ctx,
        );
    }

    pub(super) fn cancel_connection(&mut self, ctx: &egui::Context) {
        if let Some(attempt) = self.connection.attempt.take() {
            if self.queued.as_ref().is_some_and(|job| match job {
                Job::PrepareDesktop { attempt_id, .. } | Job::OpenDesktop { attempt_id, .. } => {
                    attempt_id == &attempt.id
                }
                _ => false,
            }) {
                self.queued = None;
            }
            // Independent local safety worker: cancellation is not queued
            // behind a login, refresh or a slow network prepare request.
            self.desktop_action = self.desktop_job(Job::CancelDesktop(attempt.id), ctx);
        }
        self.pending_desktop_connect = false;
        self.connect_open = false;
        self.remote_code.clear();
    }

    pub(super) fn connection_completed(&mut self) {
        if let Some(attempt) = self.connection.attempt.take() {
            let name = self
                .remote_status
                .as_ref()
                .and_then(|status| {
                    status
                        .peers
                        .iter()
                        .find(|peer| peer.device_id == attempt.device_id)
                })
                .map(|peer| peer.name.clone())
                .unwrap_or_default();
            if self.remember_device
                && self
                    .config
                    .remember_connection(
                        attempt.device_id,
                        name,
                        self.session.as_ref().map(|session| session.account.id),
                    )
                    .is_err()
            {
                self.notice = Some(("连接已建立，但最近连接未保存".into(), true));
            } else {
                self.notice = None;
            }
        }
        self.pending_desktop_connect = false;
        self.remote_code.clear();
        self.connect_open = false;
    }

    pub(super) fn connection_steps(&mut self, ui: &mut egui::Ui) {
        let Some(attempt) = self.connection.attempt.as_ref() else {
            return;
        };
        let phase = attempt.phase.clone();
        let mode = attempt.mode;
        let error = attempt.error.clone();
        let expires = attempt.expires_in;
        let device_id = remote::format_id(&attempt.device_id);
        if phase == "ready" {
            ui.label(RichText::new(theme::tr("设置会话参数")).font(theme::brand_font(18.0)));
            ui.label(
                RichText::new(format!("连接设备 {device_id}"))
                    .size(12.0)
                    .color(muted()),
            );
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                ui.label(theme::tr("画质预设"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let response = egui::ComboBox::from_id_salt("session-quality")
                        .width(220.0)
                        .selected_text(match self.remote_quality {
                            4 => "极速",
                            9 => "画质优先",
                            _ => "平衡（推荐）",
                        })
                        .show_ui(ui, |ui| {
                            for (value, title) in
                                [(7, "平衡（推荐）"), (9, "画质优先"), (4, "极速")]
                            {
                                ui.selectable_value(&mut self.remote_quality, value, title);
                            }
                        })
                        .response;
                    self.track("session-quality", &response);
                });
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(theme::tr("显示器选择"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(theme::tr("自动选择当前桌面"))
                            .size(13.0)
                            .color(muted()),
                    );
                });
            });
            ui.add_space(12.0);
            components::section(ui, "访问权限");
            if let Some(attempt) = self.connection.attempt.as_mut() {
                let mut control = attempt.control;
                let mut clipboard = attempt.clipboard;
                for (title, key, value, allowed) in [
                    (
                        "允许远程控制",
                        "session-control",
                        &mut control,
                        mode == Mode::Desktop,
                    ),
                    (
                        "允许剪贴板",
                        "session-clipboard",
                        &mut clipboard,
                        mode == Mode::Desktop && attempt.control,
                    ),
                ] {
                    ui.horizontal(|ui| {
                        ui.label(title);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let response = ui
                                .add_enabled_ui(allowed, |ui| components::toggle(ui, value, title))
                                .inner;
                            #[cfg(test)]
                            {
                                self.controls.insert(key.into(), response.rect);
                                self.enabled_controls.insert(key.into(), response.enabled());
                            }
                            #[cfg(not(test))]
                            let _ = key;
                            response
                                .on_disabled_hover_text(theme::tr("只查看连接不允许控制或剪贴板"));
                        });
                    });
                    ui.add_space(4.0);
                }
                attempt.control = control;
                attempt.clipboard = control && clipboard;
            }
            ui.label(
                RichText::new(theme::tr("权限由被控设备验证；只查看连接不能升级为控制。"))
                    .size(11.0)
                    .color(theme::palette().text_muted),
            );
            ui.add_space(16.0);
            let context = ui.ctx().clone();
            ui.columns(2, |columns| {
                let response = columns[0].add_sized(
                    [columns[0].available_width(), 38.0],
                    components::secondary("上一步"),
                );
                self.track("session-back", &response);
                if response.clicked() {
                    self.cancel_connection(&context);
                    self.connect_open = true;
                }
                let response = components::action(
                    &mut columns[1],
                    "session-start",
                    "开始连接",
                    !self.user_action_busy(),
                    true,
                );
                self.track("session-start", &response);
                if response.clicked() {
                    if let Some(attempt) = self.connection.attempt.as_mut() {
                        attempt.phase = "opening".into();
                        let id = attempt.id.clone();
                        let control = attempt.control;
                        let clipboard = attempt.clipboard;
                        self.start(
                            Job::OpenDesktop {
                                attempt_id: id,
                                quality: self.remote_quality,
                                control,
                                clipboard,
                            },
                            &context,
                        );
                    }
                }
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new(format!("请在 {expires} 秒内开始连接"))
                    .size(11.0)
                    .color(theme::palette().text_muted),
            );
            return;
        }
        ui.vertical_centered(|ui| {
            illustrations::show(
                ui,
                if phase == "opening" {
                    Illustration::Devices
                } else {
                    Illustration::Secure
                },
                Vec2::splat(110.0),
            );
            ui.label(
                RichText::new(match phase.as_str() {
                    "verifying" => "正在验证远程设备",
                    "secure" => "正在建立加密通道",
                    "opening" => "正在进入远程桌面",
                    _ => "连接未完成",
                })
                .font(theme::brand_font(18.0)),
            );
            ui.label(RichText::new(device_id).size(12.0).color(muted()));
        });
        ui.add_space(16.0);
        if let Some(error) = error {
            ui.label(RichText::new(error).size(13.0).color(alert()));
        } else {
            for (title, done) in [
                ("验证设备身份与访问权限", phase != "verifying"),
                ("建立端到端加密连接", phase == "opening"),
                ("准备远程画面", false),
            ] {
                ui.horizontal(|ui| {
                    if done {
                        components::icon(ui, Icon::Check, 16.0, green());
                    } else {
                        ui.add(egui::Spinner::new().size(14.0));
                    }
                    ui.label(RichText::new(title).size(13.0).color(if done {
                        ink()
                    } else {
                        muted()
                    }));
                });
            }
        }
        ui.add_space(16.0);
        let response = ui.add_sized(
            [ui.available_width(), 38.0],
            components::secondary(if phase == "error" {
                "返回连接"
            } else {
                "取消"
            }),
        );
        self.track("connect-cancel-preparation", &response);
        if response.clicked() {
            self.cancel_connection(ui.ctx());
            if phase == "error" {
                self.connect_open = true;
            }
        }
    }
}
