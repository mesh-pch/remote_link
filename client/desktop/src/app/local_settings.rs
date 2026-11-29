use super::*;
use crate::config::{Appearance, Language, LocalSettings};

#[derive(Clone, Copy)]
pub(super) enum Change {
    Autostart(bool),
    Notifications(bool),
}

impl DesktopApp {
    pub(super) fn save_local(&mut self, value: LocalSettings) {
        if let Err(error) = self.config.save_local(value) {
            self.notice = Some((format!("设置未保存：{error}"), true));
        }
    }

    fn change_os_setting(&mut self, change: Change, ctx: &egui::Context) {
        if self.local_setting_job.is_some() {
            return;
        }
        let Some(bundle) = self.device_bundle.clone() else {
            self.notice = Some(("请使用完整安装包设置桌面集成".into(), true));
            return;
        };
        let config = self.config.directory.clone();
        let id = self.config.preferences.installation_id.clone();
        let context = ctx.clone();
        let (sender, receiver) = mpsc::channel();
        let title = theme::tr("桌面通知");
        let body = if self.config.local.language == Language::English {
            "Desktop notifications are enabled. Message contents stay private."
        } else {
            "桌面通知已开启；提醒不展示消息正文。"
        };
        let work = std::thread::Builder::new()
            .name("remote-link-desktop-setting".into())
            .spawn(move || {
                let result = match change {
                    Change::Autostart(enabled) => crate::local_desktop::autostart_directory()
                        .and_then(|directory| {
                            crate::local_desktop::set_autostart(
                                &directory,
                                &bundle.root.join("bin/remote-link-desktop"),
                                &config,
                                &id,
                                enabled,
                            )
                        }),
                    Change::Notifications(true) => {
                        crate::local_desktop::notify(&bundle, &title, body)
                    }
                    Change::Notifications(false) => Ok(()),
                };
                let _ = sender.send((change, result));
                context.request_repaint();
            });
        if work.is_ok() {
            self.local_setting_job = Some(receiver);
        } else {
            self.notice = Some(("设置未完成，请重试".into(), true));
        }
    }

    pub(super) fn poll_local_settings(&mut self, ctx: &egui::Context) {
        if let Some(result) = self.local_setting_job.as_ref().map(Receiver::try_recv) {
            match result {
                Ok((change, Ok(()))) => {
                    self.local_setting_job = None;
                    let mut value = self.config.local.clone();
                    match change {
                        Change::Autostart(v) => value.launch_at_login = v,
                        Change::Notifications(v) => value.notifications = v,
                    }
                    if let Err(error) = self.config.save_local(value) {
                        // Reflect no optimistic success; undo our own startup
                        // entry if persistence failed after the OS operation.
                        if let Change::Autostart(_) = change {
                            if let Some(bundle) = &self.device_bundle {
                                if let Ok(dir) = crate::local_desktop::autostart_directory() {
                                    let _ = crate::local_desktop::set_autostart(
                                        &dir,
                                        &bundle.root.join("bin/remote-link-desktop"),
                                        &self.config.directory,
                                        &self.config.preferences.installation_id,
                                        self.config.local.launch_at_login,
                                    );
                                }
                            }
                        }
                        self.notice = Some((format!("设置未保存：{error}"), true));
                    }
                }
                Ok((_, Err(error))) => {
                    self.local_setting_job = None;
                    self.notice = Some((error, true));
                }
                Err(TryRecvError::Disconnected) => {
                    self.local_setting_job = None;
                    self.notice = Some(("设置未完成，请重试".into(), true));
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        theme::apply(ctx, self.config.local.appearance == Appearance::Dark);
        crate::localization::set_language(self.config.local.language);
    }

    pub(super) fn general_local_settings(&mut self, ui: &mut egui::Ui) {
        let enabled = self.local_setting_job.is_none();
        let mut launch = self.config.local.launch_at_login;
        let response = setting(
            ui,
            Icon::Card,
            "开机启动",
            "系统启动时运行 Remote Link",
            &mut launch,
            enabled,
        );
        self.track("local-autostart", &response);
        if response.changed() {
            self.change_os_setting(Change::Autostart(launch), ui.ctx());
        }
        self.notification_setting(ui);
        let mut background = self.config.local.background;
        let response = setting(
            ui,
            Icon::Monitor,
            "后台运行",
            "关闭主窗口后保留设备服务",
            &mut background,
            enabled,
        );
        self.track("local-background", &response);
        if response.changed() {
            let mut value = self.config.local.clone();
            value.background = background;
            self.save_local(value);
        }
    }

    pub(super) fn notification_setting(&mut self, ui: &mut egui::Ui) {
        let mut notify = self.config.local.notifications;
        let response = setting(
            ui,
            Icon::Bell,
            "桌面通知",
            "接收远程请求、消息等通知",
            &mut notify,
            self.local_setting_job.is_none(),
        );
        self.track("local-notifications", &response);
        if response.changed() {
            self.change_os_setting(Change::Notifications(notify), ui.ctx());
        }
    }

    pub(super) fn appearance_settings(&mut self, ui: &mut egui::Ui) {
        let mut value = self.config.local.clone();
        let language = appearance_row(ui, "语言", |ui| {
            let response = egui::ComboBox::from_id_salt("local-language")
                .width(220.0)
                .selected_text(match value.language {
                    Language::Chinese => "中文（简体）",
                    Language::English => "English",
                })
                .show_ui(ui, |ui| {
                    let zh =
                        ui.selectable_value(&mut value.language, Language::Chinese, "中文（简体）");
                    self.track("local-language-chinese", &zh);
                    let en = ui.selectable_value(&mut value.language, Language::English, "English");
                    self.track("local-language-english", &en);
                });
            response.response
        });
        self.track("local-language", &language);
        let appearance = appearance_row(ui, "主题", |ui| {
            let response = egui::ComboBox::from_id_salt("local-theme")
                .width(220.0)
                .selected_text(theme::tr(if value.appearance == Appearance::Light {
                    "浅色"
                } else {
                    "深色"
                }))
                .show_ui(ui, |ui| {
                    let light = ui.selectable_value(
                        &mut value.appearance,
                        Appearance::Light,
                        theme::tr("浅色"),
                    );
                    self.track("local-theme-light", &light);
                    let dark = ui.selectable_value(
                        &mut value.appearance,
                        Appearance::Dark,
                        theme::tr("深色"),
                    );
                    self.track("local-theme-dark", &dark);
                });
            response.response
        });
        self.track("local-theme", &appearance);
        if value != self.config.local {
            self.save_local(value);
            ui.ctx().request_repaint();
        }
    }
}

fn setting(
    ui: &mut egui::Ui,
    icon: Icon,
    title: &str,
    caption: &str,
    value: &mut bool,
    enabled: bool,
) -> egui::Response {
    let response = ui
        .horizontal(|ui| {
            components::icon(ui, icon, 18.0, ink());
            let width = (ui.available_width() - 58.0).max(160.0);
            ui.allocate_ui_with_layout(
                Vec2::new(width, 38.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_width(width);
                    ui.set_max_width(width);
                    ui.label(RichText::new(theme::tr(title)).size(13.0));
                    ui.label(
                        RichText::new(theme::tr(caption))
                            .size(11.0)
                            .color(theme::palette().text_muted),
                    );
                },
            );
            ui.add_enabled_ui(enabled, |ui| components::toggle(ui, value, title))
                .inner
        })
        .inner;
    ui.separator();
    response
}
fn appearance_row(
    ui: &mut egui::Ui,
    title: &str,
    body: impl FnOnce(&mut egui::Ui) -> egui::Response,
) -> egui::Response {
    let response = ui
        .horizontal(|ui| {
            components::list_cell(
                ui,
                (ui.available_width() - 236.0).max(120.0),
                38.0,
                RichText::new(theme::tr(title)).size(13.0),
            );
            body(ui)
        })
        .inner;
    ui.separator();
    response
}
