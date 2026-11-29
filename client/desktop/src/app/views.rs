//! Remote Link v2 boards: UI navigation and presentation only.
//! Every access operation still goes through the existing capability-bound jobs.
use super::*;
use crate::illustrations::{self, Illustration};

#[derive(Clone, Copy, PartialEq, Default)]
pub(super) enum AuthTab {
    #[default]
    Account,
    Providers,
    Recover,
}
#[derive(Clone, Copy, PartialEq, Default)]
pub(super) enum SettingsTab {
    #[default]
    General,
    Notifications,
    Connection,
    Security,
    Lan,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum BillingTab {
    Plans,
    Orders,
}

impl DesktopApp {
    pub(super) fn v2_sidebar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            components::icon(ui, Icon::Brand, 24.0, blue());
            ui.label(RichText::new(theme::tr("Remote Link")).font(theme::brand_font(15.0)));
        });
        ui.add_space(20.0);
        for (page, title, key, icon) in [
            (Page::Connect, "主工作台", "connect", Icon::Home),
            (Page::Devices, "我的设备", "devices", Icon::Monitor),
            (Page::Network, "网络", "network", Icon::Globe),
            (Page::Chat, "聊天", "chat", Icon::Chat),
            (Page::Account, "账户", "account", Icon::Account),
            (Page::Settings, "设置", "settings", Icon::Settings),
        ] {
            let selected = self.page == page || page == Page::Account && self.page == Page::Billing;
            let response = components::sidebar_item(ui, title, icon, selected);
            self.track(key, &response);
            if response.clicked() {
                self.page = page;
            }
        }
        let height = if self.session.is_some() { 148.0 } else { 120.0 };
        let spare = (ui.available_height() - height).max(16.0);
        let promotion_height = crate::promotion::slot_height(spare);
        if promotion_height > 0.0 {
            ui.add_space((spare - promotion_height - 12.0 - ui.spacing().item_spacing.y).max(0.0));
            let remote_desktop_active = self.pending_desktop_connect
                || !self.desktop_sessions.is_empty()
                || self.remote_status.as_ref().is_some_and(|status| {
                    status
                        .connections
                        .iter()
                        .any(|link| matches!(link.mode.as_str(), "desktop" | "desktop-view"))
                });
            let response =
                self.business
                    .promotion
                    .show(ui, promotion_height, !remote_desktop_active);
            self.track("sidebar-promotion", &response.area);
            self.track("promotion-pause", &response.pause);
            ui.add_space(12.0);
        } else {
            ui.add_space(spare);
        }
        let response = ui.add(components::ghost("帮助与工单"));
        self.track("support-open", &response);
        if response.clicked() {
            self.open_support(ui.ctx(), false);
        }
        let response = egui::Frame::new()
            .fill(theme::palette().selection)
            .corner_radius(6)
            .inner_margin(12)
            .show(ui, |ui| {
                ui.set_width((theme::SIDEBAR_WIDTH - 48.0).max(80.0));
                ui.horizontal(|ui| {
                    components::icon(ui, Icon::Crown, 26.0, Color32::WHITE);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(
                            RichText::new(
                                self.session
                                    .as_ref()
                                    .map_or("Guest", |s| s.account.username.as_str()),
                            )
                            .font(theme::brand_font(12.0)),
                        );
                        ui.label(
                            RichText::new(theme::tr(if self.session.is_some() {
                                "已登录"
                            } else {
                                "未登录"
                            }))
                            .size(11.0)
                            .color(muted()),
                        );
                        ui.label(
                            RichText::new(theme::tr(if self.session.is_some() {
                                "查看账户与服务"
                            } else {
                                "体验基础功能"
                            }))
                            .size(10.0)
                            .color(theme::palette().text_muted),
                        );
                    });
                });
            })
            .response;
        if response.interact(egui::Sense::click()).clicked() {
            self.page = Page::Account;
        }
        if self.session.is_some() {
            let response = ui.add_enabled(
                !self.user_action_busy(),
                egui::Button::new(
                    RichText::new(theme::tr("退出登录"))
                        .size(11.0)
                        .color(muted()),
                )
                .frame(false),
            );
            self.track("logout", &response);
            if response.clicked() {
                self.confirmation = Some(Confirmation::Logout);
            }
        }
    }

    pub(super) fn workspace(&mut self, ui: &mut egui::Ui) {
        components::page_header_with_action(
            ui,
            "主工作台",
            if self.session.is_some() {
                "欢迎回来，开始你的远程连接"
            } else {
                "快速连接，安全高效"
            },
            |ui| {
                if let Some(session) = &self.session {
                    let username = session.account.username.clone();
                    components::account_panel(ui, &username, "账户已登录");
                }
            },
        );
        let width = ui.available_width();
        let right = (width * 0.42).clamp(260.0, 350.0);
        let left = (width - right - 16.0).max(290.0);
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            ui.allocate_ui_with_layout(
                Vec2::new(left, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(left);
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let local = components::card().show(ui, |ui| {
                        ui.set_width(left - 28.0);
                        self.local_identity(ui);
                    });
                    self.track("local-panel", &local.response);
                    ui.add_space(8.0);
                    let connect = components::card().show(ui, |ui| {
                        ui.set_width(left - 28.0);
                        components::group_header(ui, "快速连接到远程设备");
                        let response = device_id_field(ui, &mut self.remote_id);
                        self.track("partner-id", &response);
                        let enter =
                            response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        ui.add_space(4.0);
                        let reason = self.connection_target_reason(Mode::Desktop);
                        let response = components::action(
                            ui,
                            "quick-connect",
                            "连接",
                            !self.user_action_busy() && reason.is_none(),
                            true,
                        );
                        self.track("remote-connect", &response);
                        self.track("remote-desktop", &response);
                        if response.clicked()
                            || enter && reason.is_none() && !self.user_action_busy()
                        {
                            self.remote_code.clear();
                            self.connect_open = true;
                        }
                        if let Some(reason) = reason {
                            response.on_disabled_hover_text(reason);
                        }
                        if self.session.is_some() {
                            ui.checkbox(&mut self.remember_device, theme::tr("记住设备 ID"));
                        }
                    });
                    self.track("connect-panel", &connect.response);
                    ui.add_space(8.0);
                    self.recent_connections(ui);
                },
            );
            ui.allocate_ui_with_layout(
                Vec2::new(right, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(right);
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if self.session.is_some() {
                        self.workspace_account(ui);
                    } else {
                        self.login_benefits(ui);
                    }
                },
            );
        });
    }

    pub(super) fn v2_local_identity(&mut self, ui: &mut egui::Ui) {
        components::group_header(ui, "本机设备信息");
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(theme::tr("设备名称"))
                    .size(12.0)
                    .color(muted()),
            );
            let name = self
                .remote_status
                .as_ref()
                .map_or("—", |status| status.name.as_str());
            let width = (ui.available_width() - 52.0).max(0.0);
            ui.add_sized(
                [width, 28.0],
                egui::Label::new(RichText::new(name).size(13.0)).truncate(),
            );
            let response = ui.add_enabled(
                self.session.is_some() && self.remote_status.is_some() && !self.user_action_busy(),
                components::ghost("修改"),
            );
            self.track("edit-device-name", &response);
            if response.clicked() {
                self.device_name_edit = self
                    .remote_status
                    .as_ref()
                    .map(|status| status.name.clone());
                self.device_name_error = None;
            }
        });
        ui.label(
            RichText::new(theme::tr("设备 ID"))
                .size(12.0)
                .color(muted()),
        );
        let status = self.remote_status.clone();
        let id = status
            .as_ref()
            .map(|s| remote::format_id(&s.device_id))
            .unwrap_or_else(|| "— — —".into());
        let frame = egui::Frame::new()
            .fill(theme::palette().bg_card)
            .stroke(Stroke::new(1.0, theme::palette().border_input))
            .corner_radius(5)
            .inner_margin(egui::Margin::symmetric(10, 2));
        let device_width = ui.available_width() - 22.0;
        let id_row = frame.show(ui, |ui| {
            ui.set_width(device_width);
            ui.horizontal(|ui| {
                let w = (ui.available_width() - 38.0).max(200.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(w, 36.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.set_min_width(w);
                        ui.set_max_width(w);
                        ui.label(theme::device_id_text(id.clone()).color(ink()));
                    },
                );
                let feedback = ui.make_persistent_id("copied-device-id");
                let copied = ui
                    .ctx()
                    .data(|d| d.get_temp::<Instant>(feedback))
                    .is_some_and(|t| t.elapsed() < Duration::from_millis(1500));
                let response = components::icon_button(
                    ui,
                    if copied { Icon::Check } else { Icon::Copy },
                    if copied {
                        "已复制"
                    } else {
                        "复制设备 ID"
                    },
                    status.is_some(),
                );
                self.track("copy-device-id", &response);
                if response.clicked() {
                    ui.ctx().copy_text(id);
                    ui.ctx()
                        .data_mut(|d| d.insert_temp(feedback, Instant::now()));
                    ui.ctx().request_repaint_after(Duration::from_millis(1500));
                }
            });
        });
        self.track("local-id-row", &id_row.response);
        ui.add_space(2.0);
        ui.label(
            RichText::new(theme::tr("临时密码"))
                .size(12.0)
                .color(muted()),
        );
        let may_change =
            self.session.is_some() && !self.user_action_busy() && self.remote_error.is_none();
        let code = status
            .as_ref()
            .filter(|s| s.code_enabled)
            .and_then(|s| s.verification_code.as_deref());
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 84.0).max(148.0);
            let code_row = egui::Frame::new()
                .fill(theme::palette().bg_card)
                .stroke(Stroke::new(1.0, theme::palette().border_input))
                .corner_radius(5)
                .inner_margin(egui::Margin::symmetric(10, 2))
                .show(ui, |ui| {
                    ui.set_width(width - 20.0);
                    ui.horizontal(|ui| {
                        let text = match code {
                            Some(c) if self.show_remote_code => c,
                            Some(_) => "••••••••",
                            None => "未开启",
                        };
                        components::list_cell(
                            ui,
                            (width - 58.0).max(88.0),
                            30.0,
                            if code.is_some() {
                                theme::access_code_text(text).color(ink())
                            } else {
                                RichText::new(theme::tr(text))
                                    .size(14.0)
                                    .color(theme::palette().text_muted)
                            },
                        );
                        let response = components::icon_button(
                            ui,
                            Icon::Eye,
                            "显示 / 隐藏临时密码",
                            code.is_some(),
                        );
                        self.track("show-code", &response);
                        if response.clicked() {
                            self.show_remote_code = !self.show_remote_code;
                        }
                    });
                });
            self.track("local-code-row", &code_row.response);
            let response = components::icon_button(
                ui,
                Icon::Refresh,
                "更换临时密码",
                may_change && code.is_some(),
            );
            self.track("rotate-code", &response);
            if response.clicked() {
                self.start(Job::RemoteRotate, ui.ctx());
            }
            if components::icon_button(ui, Icon::Copy, "复制临时密码", code.is_some()).clicked()
            {
                if let Some(c) = code {
                    ui.ctx().copy_text(c.into());
                }
            }
        });
        if code.is_none() {
            let response =
                ui.add_enabled(may_change, egui::Button::new("开启临时密码").frame(false));
            self.track("enable-code", &response);
            if response.clicked() {
                if let Some(s) = &status {
                    self.confirmation = Some(Confirmation::RemotePreferences(Preferences {
                        code_enabled: true,
                        passwordless: s.passwordless,
                        services: s.services,
                        exported_networks: s.exported_networks.clone(),
                    }));
                }
            }
        }
        if let Some(s) = &status {
            ui.label(
                RichText::new(format!("当前访问连接：{}", s.active_connections))
                    .size(10.0)
                    .color(theme::palette().text_muted),
            )
            .on_hover_text(format!("临时密码剩余 {} 秒", s.code_seconds));
        }
        let ready = self.session.as_ref().is_some_and(|s| {
            s.account.enabled
                && s.account
                    .service_expires_at
                    .is_none_or(|t| t > Utc::now().timestamp())
        }) && status
            .as_ref()
            .is_some_and(|s| s.code_enabled || s.passwordless)
            && self.remote_error.is_none();
        components::status_dot(
            ui,
            if ready {
                "可被连接"
            } else if self.session.is_none() {
                "登录后允许他人连接"
            } else {
                "远程访问未开启"
            },
            if ready {
                green()
            } else {
                theme::palette().text_muted
            },
        );
        ui.label(
            RichText::new(if code.is_some() {
                "临时密码仅可使用一次 · 10 分钟有效"
            } else {
                "设备身份已保护；访问权限由你授权"
            })
            .size(10.0)
            .color(theme::palette().text_muted),
        );
    }

    fn recent_connections(&mut self, ui: &mut egui::Ui) {
        let content_width = ui.available_width() - 30.0;
        components::card().show(ui, |ui| {
            ui.set_width(content_width);
            ui.horizontal(|ui| {
                ui.label(RichText::new(theme::tr("最近连接")).font(theme::brand_font(14.0)));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let account = self.session.as_ref().map(|s| s.account.id);
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(theme::tr("清空")).size(11.0).color(blue()),
                            )
                            .frame(false),
                        )
                        .clicked()
                        && self.config.clear_recent(account).is_err()
                    {
                        self.notice = Some(("最近连接未能清空".into(), true));
                    }
                });
            });
            ui.separator();
            let account = self.session.as_ref().map(|s| s.account.id);
            let recent: Vec<_> = self
                .config
                .recent
                .iter()
                .filter(|r| r.account_id == account)
                .take(4)
                .cloned()
                .collect();
            if recent.is_empty() {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(theme::tr("暂无连接记录"))
                        .size(12.0)
                        .color(theme::palette().text_muted),
                );
                ui.add_space(8.0);
            }
            for device in recent {
                ui.horizontal(|ui| {
                    components::icon(ui, Icon::Monitor, 16.0, blue());
                    let title = if device.name.is_empty() {
                        remote::format_id(&device.device_id)
                    } else {
                        device.name.clone()
                    };
                    let width = (ui.available_width() - 60.0).max(120.0);
                    let response = ui.add_sized([width, 28.0], egui::Button::new("").frame(false));
                    #[cfg(test)]
                    self.track(&format!("recent-{}", device.device_id), &response);
                    ui.painter().with_clip_rect(response.rect).text(
                        response.rect.left_center(),
                        egui::Align2::LEFT_CENTER,
                        title,
                        egui::FontId::proportional(12.0),
                        ink(),
                    );
                    if response.clicked() {
                        self.remote_id = remote::format_id(&device.device_id);
                        self.remote_code.clear();
                        self.connect_open = true;
                    }
                    let online = self.remote_error.is_none()
                        && self.remote_status.as_ref().is_some_and(|s| {
                            s.peers.iter().any(|p| p.device_id == device.device_id)
                        });
                    components::status_dot(
                        ui,
                        if online { "在线" } else { "历史" },
                        if online {
                            green()
                        } else {
                            theme::palette().text_muted
                        },
                    );
                });
            }
        });
    }

    fn login_benefits(&mut self, ui: &mut egui::Ui) {
        let width = ui.available_width();
        egui::Frame::new()
            .fill(theme::palette().bg_subtle)
            .corner_radius(6)
            .inner_margin(16)
            .show(ui, |ui| {
                ui.set_width(width - 32.0);
                ui.vertical_centered(|ui| {
                    illustrations::show(ui, Illustration::Premium, Vec2::splat(104.0));
                    ui.label(
                        RichText::new(theme::tr("登录解锁更多功能")).font(theme::brand_font(16.0)),
                    );
                });
                ui.add_space(12.0);
                for text in [
                    "多设备同步与管理",
                    "最近连接与设备记录",
                    "同账户免验证码连接",
                    "安全授权与访问控制",
                    "账户服务与设备额度",
                ] {
                    check_line(ui, text);
                }
                ui.add_space(12.0);
                if components::action(ui, "workspace-sign-in", "登录", true, true).clicked() {
                    self.open_auth(false);
                }
                if ui
                    .add_sized([ui.available_width(), 38.0], components::secondary("注册"))
                    .clicked()
                {
                    self.open_auth(true);
                }
                let response = ui.add_sized(
                    [ui.available_width(), 38.0],
                    egui::Button::new(
                        RichText::new(theme::tr("升级专业版")).color(theme::palette().premium),
                    )
                    .fill(theme::palette().premium_background)
                    .stroke(Stroke::NONE)
                    .corner_radius(5),
                );
                if response.clicked() {
                    self.open_auth(false);
                }
            });
    }

    fn workspace_account(&mut self, ui: &mut egui::Ui) {
        let Some(account) = self.session.as_ref().map(|s| s.account.clone()) else {
            return;
        };
        let content_width = ui.available_width() - 30.0;
        components::card().show(ui, |ui| {
            ui.set_width(content_width);
            ui.vertical_centered(|ui| {
                illustrations::show(ui, Illustration::Account, Vec2::splat(100.0));
                ui.label(RichText::new(&account.username).font(theme::brand_font(16.0)));
                ui.label(
                    RichText::new(format!("账户 {}", public_account_id(&account)))
                        .size(12.0)
                        .color(theme::palette().text_muted),
                );
                ui.add_space(8.0);
                egui::Frame::new()
                    .fill(theme::palette().premium_background)
                    .corner_radius(5)
                    .inner_margin(12)
                    .show(ui, |ui| {
                        ui.set_max_width(content_width - 24.0);
                        ui.label(
                            RichText::new(service_label(&account))
                                .size(12.0)
                                .color(theme::palette().premium),
                        );
                    });
            });
            ui.add_space(12.0);
            if icon_action(ui, Icon::Account, "进入账户中心").clicked() {
                self.page = Page::Account;
            }
            if icon_action(ui, Icon::Monitor, "我的设备").clicked() {
                self.page = Page::Devices;
            }
            if premium_action(ui, "升级套餐").clicked() {
                self.open_billing(BillingTab::Plans);
            }
        });
    }

    pub(super) fn open_auth(&mut self, register: bool) {
        if !self.auth_open {
            self.authentication.invalidate();
        }
        self.register = register;
        self.auth_open = true;
        self.auth_tab = AuthTab::Account;
        self.password.clear();
        self.password_again.clear();
        self.show_password = false;
        self.authentication.error = None;
    }

    pub(super) fn show_auth_dialog(&mut self, ctx: &egui::Context) {
        if !self.auth_open {
            return;
        }
        self.load_auth_options(ctx);
        let response = egui::Modal::new(egui::Id::new("auth-modal"))
            .frame(modal_frame())
            .show(ctx, |ui| {
                ui.set_width(380.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let close = components::icon_button(
                            ui,
                            Icon::Close,
                            "关闭登录窗口",
                            !self.user_action_busy(),
                        );
                        self.track("auth-close", &close);
                        if close.clicked() {
                            ui.close();
                        }
                    });
                });
                self.auth_form(ui);
            });
        if response.should_close() && !self.user_action_busy() {
            self.auth_open = false;
            self.cancel_auth(ctx);
            self.password.clear();
            self.password_again.clear();
            self.show_password = false;
        }
    }

    pub(super) fn show_device_name_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut draft) = self.device_name_edit.clone() else {
            return;
        };
        let busy = self.user_action_busy();
        let response = egui::Modal::new(egui::Id::new("device-name-modal"))
            .frame(modal_frame())
            .show(ctx, |ui| {
                ui.set_width(340.0);
                ui.label(RichText::new(theme::tr("修改设备名称")).font(theme::emphasis(16.0)));
                ui.add_space(8.0);
                ui.label(
                    RichText::new(theme::tr("用于在设备列表中识别这台电脑，不会改变设备 ID。"))
                        .size(12.0)
                        .color(muted()),
                );
                ui.add_space(8.0);
                let input = ui.add_enabled(
                    !busy,
                    egui::TextEdit::singleline(&mut draft)
                        .char_limit(64)
                        .desired_width(f32::INFINITY)
                        .hint_text(theme::tr("例如：办公室电脑")),
                );
                self.track("device-name-input", &input);
                let valid = remote::valid_device_name(draft.trim());
                let enter = input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if let Some(error) = &self.device_name_error {
                    ui.label(
                        RichText::new(error)
                            .size(12.0)
                            .color(theme::palette().state_danger),
                    );
                } else {
                    ui.label(
                        RichText::new(theme::tr("1–64 个字符"))
                            .size(12.0)
                            .color(muted()),
                    );
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let save = components::action(
                        ui,
                        "save-device-name",
                        if busy { "保存中…" } else { "保存" },
                        !busy && valid && self.session.is_some(),
                        false,
                    );
                    self.track("save-device-name", &save);
                    if save.clicked() || enter && !busy && valid && self.session.is_some() {
                        self.device_name_error = None;
                        self.start(Job::RemoteRename(draft.trim().into()), ctx);
                    }
                    let cancel = ui.add_enabled(!busy, components::secondary("取消"));
                    self.track("cancel-device-name", &cancel);
                    if cancel.clicked() {
                        ui.close();
                    }
                });
            });
        self.device_name_edit = Some(draft);
        if response.should_close() && !busy {
            self.device_name_edit = None;
            self.device_name_error = None;
        }
    }

    pub(super) fn v2_auth_body(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new(if self.authentication.native_active() {
                    "安全验证"
                } else if self.authentication.challenge.is_some() {
                    if self.register {
                        "输入验证码"
                    } else {
                        "设置新密码"
                    }
                } else if self.register || self.authentication.external_registration() {
                    "创建你的账户"
                } else if self.auth_tab == AuthTab::Providers {
                    "选择第三方账号登录"
                } else if self.auth_tab == AuthTab::Recover {
                    "找回密码"
                } else {
                    "欢迎回来"
                })
                .font(theme::brand_font(20.0)),
            );
            ui.label(
                RichText::new(
                    if self.register || self.authentication.external_registration() {
                        "加入 Remote Link，开启高效远程协作"
                    } else {
                        "登录 Remote Link，连接更大的世界"
                    },
                )
                .size(12.0)
                .color(theme::palette().text_muted),
            );
        });
        ui.add_space(12.0);
        if self.device_start.is_some() || self.device_start_failed {
            let response = ui.add(
                egui::Label::new(
                    RichText::new(if self.device_start.is_some() {
                        "正在准备设备服务；可先填写账号，准备完成后才能登录或注册。"
                    } else {
                        "设备服务尚未就绪；可先填写账号，请重试启动后再登录或注册。"
                    })
                    .size(12.0)
                    .color(muted()),
                )
                .wrap(),
            );
            self.track("auth-device-status", &response);
            if self.device_start_failed {
                if let Some((message, _)) = &self.notice {
                    ui.add(
                        egui::Label::new(RichText::new(message).size(12.0).color(alert())).wrap(),
                    );
                }
                let retry = ui.add_enabled(
                    self.device_bundle.is_some(),
                    components::secondary("重试启动"),
                );
                self.track("auth-device-retry", &retry);
                if retry.clicked() {
                    if let Some(bundle) = self.device_bundle.clone() {
                        self.start_device_service(bundle, ui.ctx());
                    }
                }
            }
            ui.add_space(8.0);
        }
        if self.authentication.native_active() {
            self.native_verification_form(ui);
            return;
        }
        if self.authentication.external_registration() {
            self.external_registration_form(ui);
            return;
        }
        if self.register && self.authentication.active() {
            ui.label(
                RichText::new(theme::tr(
                    "请在浏览器完成安全验证，完成后会自动发送验证邮件。",
                ))
                .size(12.0)
                .color(muted()),
            );
            let cancel =
                ui.add_enabled(!self.user_action_busy(), components::secondary("取消验证"));
            self.track("auth-cancel-verification", &cancel);
            if cancel.clicked() {
                self.cancel_auth(ui.ctx());
            }
            self.auth_error(ui);
            return;
        }
        if self.authentication.challenge.is_some() {
            self.mail_form(ui);
            return;
        }
        if !self.register && self.auth_tab != AuthTab::Recover {
            ui.columns(2, |columns| {
                for (column, label, tab) in [
                    (0, "邮箱登录", AuthTab::Account),
                    (1, "第三方登录", AuthTab::Providers),
                ] {
                    let selected = self.auth_tab == tab;
                    let response = columns[column].add_enabled(
                        !self.auth_inputs_busy(true) && !self.authentication.active(),
                        egui::Button::new(RichText::new(theme::tr(label)).color(blue()))
                            .fill(if selected {
                                theme::palette().bg_card
                            } else {
                                theme::palette().bg_subtle
                            })
                            .stroke(Stroke::new(
                                1.0,
                                if selected {
                                    theme::palette().border_input
                                } else {
                                    theme::palette().border_weak
                                },
                            ))
                            .corner_radius(5)
                            .min_size(Vec2::new(columns[column].available_width(), 32.0)),
                    );
                    self.track(
                        if tab == AuthTab::Account {
                            "auth-tab-email"
                        } else {
                            "auth-tab-providers"
                        },
                        &response,
                    );
                    if response.clicked() {
                        self.auth_tab = tab;
                        self.authentication.error = None;
                    }
                }
            });
            ui.add_space(8.0);
        }
        if self.auth_tab == AuthTab::Providers {
            self.auth_providers(ui);
            ui.add_space(12.0);
            if self.device_start.is_none() && !self.device_start_failed {
                ui.label(
                    RichText::new(self.authentication.provider_help())
                        .size(12.0)
                        .color(muted()),
                );
            }
            if self.authentication.active() {
                let cancel =
                    ui.add_enabled(!self.user_action_busy(), components::ghost("取消授权"));
                self.track("auth-cancel-provider", &cancel);
                if cancel.clicked() {
                    self.cancel_auth(ui.ctx());
                }
            }
            self.auth_error(ui);
            let back = ui.add_enabled(
                !self.auth_inputs_busy(true) && !self.authentication.active(),
                components::secondary("使用邮箱或用户名登录"),
            );
            self.track("auth-use-email", &back);
            if back.clicked() {
                self.auth_tab = AuthTab::Account;
                self.authentication.error = None;
            }
            return;
        }
        if self.auth_tab == AuthTab::Recover {
            self.mail_form(ui);
            return;
        }
        let form_busy = self.auth_inputs_busy(self.register);
        let enabled = !form_busy && !self.device_start_failed && self.device_start.is_none();
        let mut enter = false;
        ui.add_enabled_ui(!form_busy, |ui| {
            let response = auth_input(
                ui,
                Icon::Account,
                &mut self.username,
                if self.register {
                    "请输入用户名"
                } else {
                    "请输入邮箱地址或用户名"
                },
                false,
                if self.register { 32 } else { 254 },
                None,
            );
            self.track("auth-username", &response);
            if self.register {
                let response = auth_input(
                    ui,
                    Icon::Mail,
                    &mut self.authentication.email,
                    "请输入邮箱地址",
                    false,
                    254,
                    None,
                );
                self.track("auth-email", &response);
            }
            let response = auth_input(
                ui,
                Icon::Lock,
                &mut self.password,
                if self.register {
                    "设置密码（至少 12 字节）"
                } else {
                    "请输入密码"
                },
                !self.show_password,
                128,
                Some(&mut self.show_password),
            );
            self.track("auth-password", &response);
            enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if self.register {
                let response = auth_input(
                    ui,
                    Icon::Lock,
                    &mut self.password_again,
                    "请再次输入密码",
                    !self.show_password,
                    128,
                    None,
                );
                self.track("auth-password-again", &response);
                enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.label(
                    RichText::new(theme::tr("邀请码（可选）"))
                        .size(12.0)
                        .color(muted()),
                );
                let response = auth_input(
                    ui,
                    Icon::Mail,
                    &mut self.invite_code,
                    "请输入邀请码，可留空",
                    false,
                    13,
                    None,
                );
                self.track("registration-invite", &response);
                enter |= response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let response = ui.checkbox(
                    &mut self.authentication.agreed,
                    "我已阅读并同意服务条款与隐私政策",
                );
                self.track("registration-agreement", &response);
            } else {
                ui.horizontal(|ui| {
                    components::icon(ui, Icon::Shield, 14.0, blue());
                    ui.label(
                        RichText::new(theme::tr("安全会话自动续期"))
                            .size(11.0)
                            .color(muted()),
                    )
                    .on_hover_text(
                        "密码和账户令牌不写入磁盘；仅同用户、同安装可恢复有效的后台会话。",
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let recover = ui.add(
                            egui::Button::new(
                                RichText::new(theme::tr("忘记密码？"))
                                    .size(11.0)
                                    .color(blue()),
                            )
                            .frame(false),
                        );
                        self.track("auth-recover", &recover);
                        if recover.clicked() {
                            self.auth_tab = AuthTab::Recover;
                        }
                    });
                });
            }
            ui.add_space(8.0);
            let response = components::action(
                ui,
                "auth-submit-button",
                if self.device_start.is_some() {
                    "正在准备设备…"
                } else if self.user_action_busy() {
                    "正在登录…"
                } else if self.register {
                    "注册"
                } else {
                    "登录"
                },
                enabled,
                true,
            );
            self.track("auth-submit", &response);
            if enabled && (response.clicked() || enter) {
                self.authenticate(ui.ctx());
            }
        });
        if let Some((message, error)) = self
            .notice
            .as_ref()
            .filter(|_| self.device_start.is_none() && !self.device_start_failed)
        {
            ui.add(
                egui::Label::new(RichText::new(message).size(12.0).color(if *error {
                    alert()
                } else {
                    muted()
                }))
                .wrap(),
            );
        }
        self.auth_error(ui);
        ui.add_space(4.0);
        ui.vertical_centered(|ui| {
            let response = ui.add_enabled(
                !self.auth_inputs_busy(true) && !self.authentication.active(),
                egui::Button::new(
                    RichText::new(if self.register {
                        "已有账号？立即登录"
                    } else {
                        "还没有账号？立即注册"
                    })
                    .size(12.0)
                    .color(blue()),
                )
                .frame(false),
            );
            self.track(
                if self.register {
                    "login-tab"
                } else {
                    "register-tab"
                },
                &response,
            );
            if response.clicked() {
                self.register = !self.register;
                self.password_again.clear();
            }
        });
        if !self.register {
            ui.add_space(8.0);
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new(theme::tr("其他登录方式"))
                        .size(11.0)
                        .color(muted()),
                );
            });
            self.auth_providers(ui);
        } else {
            ui.label(
                RichText::new(if self.device_start.is_some() || self.device_start_failed {
                    "设备服务就绪后将读取注册方式。"
                } else if self.authentication.options.verified_registration {
                    "新用户免费试用 14 天；需完成邮箱和防机器人验证。"
                } else {
                    "新用户免费试用 14 天。当前公开注册尚未开放。"
                })
                .size(11.0)
                .color(theme::palette().text_muted),
            );
        }
    }

    pub(super) fn show_connect_dialog(&mut self, ctx: &egui::Context) {
        if !self.connect_open {
            return;
        }
        let response = egui::Modal::new(egui::Id::new("connect-modal"))
            .frame(modal_frame())
            .show(ctx, |ui| {
                ui.set_width(380.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(if self.connection.attempt.is_some() {
                            "远程连接"
                        } else {
                            "连接到设备"
                        })
                        .font(theme::brand_font(18.0)),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let close = components::icon_button(ui, Icon::Close, "关闭连接窗口", true);
                        self.track("connect-close", &close);
                        if close.clicked() {
                            if self.connection.attempt.is_some() {
                                self.cancel_connection(ctx);
                            }
                            ui.close();
                        }
                    });
                });
                ui.add_space(12.0);
                if self.connection.attempt.is_some() {
                    self.connection_steps(ui);
                    return;
                }
                if self.pending_desktop_connect {
                    ui.vertical_centered(|ui| {
                        illustrations::show(ui, Illustration::Secure, Vec2::splat(110.0));
                        ui.label(
                            RichText::new(theme::tr("正在建立加密通道"))
                                .font(theme::brand_font(18.0)),
                        );
                        ui.label(
                            RichText::new(theme::tr("正在验证设备身份"))
                                .size(12.0)
                                .color(muted()),
                        );
                        ui.add_space(12.0);
                        ui.spinner();
                        ui.label(
                            RichText::new(theme::tr("连接建立后即可安全访问对方"))
                                .size(12.0)
                                .color(theme::palette().text_muted),
                        );
                        ui.add_space(12.0);
                        let button = ui.add_enabled(
                            self.desktop_action.is_none(),
                            components::secondary("取消连接"),
                        );
                        if button.clicked() {
                            self.end_control(false, ui.ctx());
                        }
                    });
                    return;
                }
                let response = device_id_field(ui, &mut self.remote_id);
                self.track("dialog-device-id", &response);
                ui.add_space(6.0);
                let response = connection_password_field(
                    ui,
                    "连接密码",
                    &mut self.remote_code,
                    "临时验证码；同账户可信设备可留空",
                );
                self.track("partner-code", &response);
                let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.add_space(10.0);
                ui.label(RichText::new(theme::tr("连接模式")).font(theme::emphasis(13.0)));
                egui::Frame::new()
                    .fill(theme::palette().bg_subtle)
                    .corner_radius(5)
                    .inner_margin(12)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let response = ui.radio(
                                !self.remote_view_only && self.remote_quality == 7,
                                theme::tr("远程控制模式"),
                            );
                            if response.clicked() {
                                self.remote_view_only = false;
                                self.remote_quality = 7;
                            }
                            self.track("connect-mode-control", &response);
                            ui.label(
                                RichText::new(theme::tr("完整控制与剪贴板同步"))
                                    .size(11.0)
                                    .color(theme::palette().text_muted),
                            );
                        });
                        let response = ui
                            .radio_value(&mut self.remote_view_only, true, theme::tr("只查看模式"))
                            .on_hover_text(theme::tr("仅观看画面；被控端拒绝键鼠和剪贴板访问。"));
                        self.track("connect-mode-view", &response);
                        for (title, quality, key) in
                            [("画质优先", 9, "quality"), ("极速模式", 4, "speed")]
                        {
                            let response = ui.radio(
                                !self.remote_view_only && self.remote_quality == quality,
                                theme::tr(title),
                            );
                            self.track(&format!("connect-mode-{key}"), &response);
                            if response.clicked() {
                                self.remote_view_only = false;
                                self.remote_quality = quality;
                            }
                        }
                    });
                ui.checkbox(&mut self.remember_device, theme::tr("记住设备 ID"))
                    .on_hover_text(theme::tr(
                        "只保存连接成功的 ID、设备名和时间，不保存验证码或账户令牌。",
                    ));
                let mode = if self.remote_view_only {
                    Mode::View
                } else {
                    Mode::Desktop
                };
                let reason = self.connection_reason(mode);
                if let Some((message, true)) = &self.notice {
                    ui.label(RichText::new(message).size(12.0).color(alert()));
                }
                if let Some(message) = &reason {
                    ui.label(RichText::new(message).size(12.0).color(muted()));
                }
                ui.add_space(12.0);
                ui.columns(2, |columns| {
                    let cancel = columns[0].add_sized(
                        [columns[0].available_width(), 38.0],
                        components::secondary("取消"),
                    );
                    self.track("connect-cancel", &cancel);
                    if cancel.clicked() {
                        // All dismissal paths use the modal's cleanup below.
                        columns[0].close();
                    }
                    let response = components::action(
                        &mut columns[1],
                        "confirmed-connect",
                        "连接",
                        reason.is_none() && !self.user_action_busy(),
                        true,
                    );
                    self.track("connect-confirm", &response);
                    if response.clicked() || enter && reason.is_none() && !self.user_action_busy() {
                        self.open_remote(
                            mode,
                            remote::compact_id(&self.remote_id),
                            self.remote_code.trim().into(),
                            ctx,
                        );
                    }
                });
            });
        if response.should_close() {
            if self.connection.attempt.is_some() {
                self.cancel_connection(ctx);
            } else if !self.pending_desktop_connect {
                self.connect_open = false;
                self.remote_code.clear();
            }
        }
    }

    pub(super) fn show_info_dialog(&mut self, ctx: &egui::Context) {
        let Some((title, detail)) = self.info_dialog.clone() else {
            return;
        };
        let response = egui::Modal::new(egui::Id::new("info-modal"))
            .frame(modal_frame())
            .show(ctx, |ui| {
                ui.set_width(400.0);
                ui.label(RichText::new(theme::tr(title)).font(theme::brand_font(18.0)));
                ui.add_space(12.0);
                ui.label(detail);
                ui.add_space(16.0);
                if ui
                    .add_sized(
                        [ui.available_width(), 38.0],
                        components::secondary("知道了"),
                    )
                    .clicked()
                {
                    ui.close();
                }
            });
        if response.should_close() {
            self.info_dialog = None;
        }
    }

    pub(super) fn guest_account(&mut self, ui: &mut egui::Ui) {
        self.load_auth_options(ui.ctx());
        heading(ui, "账户", "登录后享受更强大的 Remote Link");
        let width = ui.available_width();
        components::card().show(ui, |ui| {
            ui.set_width(width - 28.0);
            ui.columns(2, |columns| {
                columns[0].vertical_centered(|ui| {
                    illustrations::show(ui, Illustration::Account, Vec2::splat(140.0));
                    ui.label(RichText::new(theme::tr("游客用户")).font(theme::brand_font(18.0)));
                    ui.label(
                        RichText::new(theme::tr("登录后开启你的高效协作之旅"))
                            .size(12.0)
                            .color(theme::palette().text_muted),
                    );
                });
                columns[1].label(
                    RichText::new(theme::tr("登录后你可以：")).font(theme::brand_font(14.0)),
                );
                for text in [
                    "多设备同步与管理",
                    "最近连接与设备记录",
                    "设备协作聊天与加密通信",
                    "安全授权与访问控制",
                    "专属服务与设备额度",
                ] {
                    check_line(&mut columns[1], text);
                }
            });
        });
        ui.add_space(12.0);
        ui.columns(3, |columns| {
            if components::action(&mut columns[0], "guest-account-login", "登录", true, true)
                .clicked()
            {
                self.open_auth(false);
            }
            if columns[1]
                .add_sized(
                    [columns[1].available_width(), 38.0],
                    components::secondary("注册"),
                )
                .clicked()
            {
                self.open_auth(true);
            }
            if premium_action(&mut columns[2], "升级套餐").clicked() {
                self.open_auth(false);
            }
        });
        ui.add_space(16.0);
        components::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            components::group_header(ui, "其他登录方式");
            self.auth_providers(ui);
            if self.device_start.is_none() && !self.device_start_failed {
                ui.label(
                    RichText::new(self.authentication.provider_help())
                        .size(11.0)
                        .color(theme::palette().text_muted),
                );
            }
        });
    }

    pub(super) fn v2_settings(&mut self, ui: &mut egui::Ui) {
        heading(
            ui,
            "设置",
            if self.session.is_some() {
                "个性化应用设置"
            } else {
                "自定义应用偏好"
            },
        );
        if self.session.is_some() {
            ui.horizontal(|ui| {
                for (tab, label, key, icon) in [
                    (SettingsTab::General, "通用", "settings-general", Icon::Card),
                    (
                        SettingsTab::Notifications,
                        "通知",
                        "settings-notifications",
                        Icon::Bell,
                    ),
                    (
                        SettingsTab::Connection,
                        "连接",
                        "settings-connection",
                        Icon::Connect,
                    ),
                    (
                        SettingsTab::Security,
                        "安全",
                        "settings-security",
                        Icon::Lock,
                    ),
                    (SettingsTab::Lan, "LAN", "settings-lan-tab", Icon::Lan),
                ] {
                    let selected = self.settings_tab == tab;
                    let response = components::tab(ui, label, icon, selected);
                    self.track(key, &response);
                    if response.clicked() {
                        if self.session.is_none()
                            && matches!(
                                tab,
                                SettingsTab::Connection | SettingsTab::Security | SettingsTab::Lan
                            )
                        {
                            self.open_auth(false);
                        } else {
                            self.settings_tab = tab;
                        }
                    }
                }
            });
            ui.add_space(16.0);
        } else {
            self.settings_tab = SettingsTab::General;
        }
        match self.settings_tab {
            SettingsTab::General => {
                if self.session.is_some() {
                    components::card().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        components::group_header(ui, "账户与同步");
                        ui.horizontal(|ui| {
                            components::icon(ui, Icon::Shield, 24.0, blue());
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(theme::tr("账户信息与设备列表"))
                                        .font(theme::emphasis(13.0)),
                                );
                                ui.label(
                                    RichText::new(theme::tr("后台自动刷新，不中断现有连接"))
                                        .size(12.0)
                                        .color(theme::palette().text_muted),
                                );
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .add_enabled(
                                            !self.user_action_busy(),
                                            components::secondary("立即同步"),
                                        )
                                        .clicked()
                                    {
                                        self.start(Job::Refresh, ui.ctx());
                                    }
                                },
                            );
                        });
                    });
                    ui.add_space(12.0);
                }
                components::card().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    components::group_header(ui, "通用设置");
                    self.general_local_settings(ui);
                });
                ui.add_space(12.0);
                components::card().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    components::group_header(ui, "外观");
                    self.appearance_settings(ui);
                });
                if self.session.is_none() {
                    ui.add_space(12.0);
                    components::card().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        components::group_header(ui, "账户相关（需登录）");
                        for label in ["同步设置", "隐私与安全"] {
                            let response = locked_setting(ui, label);
                            self.track(
                                if label == "同步设置" {
                                    "guest-sync"
                                } else {
                                    "guest-security"
                                },
                                &response,
                            );
                            if response.clicked() {
                                self.open_auth(false);
                            }
                        }
                    });
                }
            }
            SettingsTab::Notifications => {
                components::card().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    components::group_header(ui, "通知设置");
                    self.notification_setting(ui);
                    components::value_row(ui, "应用内状态", "连接与被控状态始终显示", false);
                });
            }
            SettingsTab::Connection | SettingsTab::Security => {
                components::card().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    self.host_settings(ui);
                });
                ui.add_space(12.0);
                components::card().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    components::group_header(ui, "安全连接");
                    components::value_row(ui, "设备身份", "签名权鉴与短期授权", false);
                    components::value_row(ui, "传输方式", "加密连接", false);
                    components::value_row(ui, "网络策略", "仅物理网卡 · 不修改 VPN", false);
                    components::value_row(ui, "临时密码", "一次性 · 10 分钟有效", false);
                    if self.settings_tab == SettingsTab::Security {
                        egui::CollapsingHeader::new("管理登录会话")
                            .show(ui, |ui| self.login_sessions(ui));
                    }
                });
            }
            SettingsTab::Lan => {
                components::card().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    components::group_header(ui, "LAN 与内网访问");
                    self.lan_settings(ui);
                });
            }
        }
    }

    pub(super) fn v2_network(&mut self, ui: &mut egui::Ui) {
        components::page_header_with_action(
            ui,
            "网络",
            "查看网络状态和连接质量",
            |ui| {
                let response = ui.add_enabled(
                    self.network_diagnostic.is_none(),
                    components::secondary(if self.network_diagnostic.is_some() {
                        "诊断中…"
                    } else if self.session.is_some() {
                        "网络诊断"
                    } else {
                        "网络诊断（需登录）"
                    }),
                );
                self.track("network-diagnose", &response);
                if response.clicked() {
                    if self.session.is_none() {
                        self.open_auth(false);
                    } else {
                        self.last_network_read = None;
                        if let Some(bundle) = self.device_bundle.clone() {
                            let (sender, receiver) = mpsc::channel();
                            let context = ui.ctx().clone();
                            match std::thread::Builder::new()
                                .name("remote-link-network-diagnostic".into())
                                .spawn(move || {
                                    let _ = sender.send(bundle.network_diagnostics());
                                    context.request_repaint();
                                }) {
                                Ok(_) => self.network_diagnostic = Some(receiver),
                                Err(_) => {
                                    self.notice =
                                        Some(("暂时无法启动网络诊断，请重试".into(), true))
                                }
                            }
                        } else {
                            self.notice = Some(("此客户端缺少网络诊断组件".into(), true));
                        }
                    }
                }
            },
        );
        if let Some(bundle) = self.device_bundle.clone().filter(|_| {
            self.network_read.is_none()
                && self
                    .last_network_read
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(30))
        }) {
            self.last_network_read = Some(Instant::now());
            let (sender, receiver) = mpsc::channel();
            let context = ui.ctx().clone();
            match std::thread::Builder::new()
                .name("remote-link-network-info".into())
                .spawn(move || {
                    let _ = sender.send(bundle.network_info());
                    context.request_repaint();
                }) {
                Ok(_) => self.network_read = Some(receiver),
                Err(_) => self.network_read_error = Some("暂时无法读取网络信息".into()),
            }
        }
        let status = self.remote_status.clone();
        let healthy = status.is_some() && self.remote_error.is_none();
        let lan = healthy && status.as_ref().is_some_and(|s| s.lan_active);
        let desktop = !self.desktop_error
            && self
                .desktop_checked
                .is_some_and(|t| t.elapsed() < Duration::from_secs(6))
            && self.desktop_sessions.iter().any(|s| s.state == "active");
        ui.columns(2, |columns| {
            for (index, icon, title, caption, state, ok) in [
                (
                    0,
                    Icon::Direct,
                    "加密连接",
                    "安全连接到其他设备",
                    if desktop || lan {
                        "已连接"
                    } else {
                        "等待连接"
                    },
                    desktop || lan,
                ),
                (
                    1,
                    Icon::Lan,
                    "局域网（LAN）",
                    "在授权范围内直接访问",
                    if lan { "已连接" } else { "未连接" },
                    lan,
                ),
            ] {
                let ui = &mut columns[index];
                let width = ui.available_width();
                egui::Frame::new()
                    .fill(theme::palette().bg_subtle)
                    .stroke(Stroke::new(1.0, border()))
                    .corner_radius(6)
                    .inner_margin(14)
                    .show(ui, |ui| {
                        ui.set_width(width - 28.0);
                        ui.set_min_height(150.0);
                        ui.vertical_centered(|ui| {
                            ui.add_space(8.0);
                            components::icon(ui, icon, 36.0, blue());
                            ui.add_space(6.0);
                            ui.label(RichText::new(theme::tr(title)).font(theme::brand_font(14.0)));
                            state_chip(
                                ui,
                                state,
                                if ok {
                                    green()
                                } else {
                                    theme::palette().text_muted
                                },
                            );
                            ui.label(
                                RichText::new(caption)
                                    .size(11.0)
                                    .color(theme::palette().text_muted),
                            );
                        });
                    });
            }
        });
        ui.add_space(16.0);
        ui.columns(2, |columns| {
            components::card().show(&mut columns[0], |ui| {
                ui.set_width(ui.available_width());
                components::group_header(ui, "本地网络信息");
                if let Some(info) = &self.network_info {
                    components::value_row(ui, "本机 IP", &info.address, true);
                    components::value_row(ui, "网关", info.gateway.as_deref().unwrap_or("—"), true);
                    components::value_row(ui, "物理网卡", &info.interface, true);
                } else {
                    components::value_row(
                        ui,
                        "本机 IP",
                        if self.network_read.is_some() {
                            "正在读取…"
                        } else {
                            "—"
                        },
                        false,
                    );
                }
                let measurement = self.network_measurement.as_ref().filter(|result| {
                    self.network_info
                        .as_ref()
                        .is_some_and(|info| result.is_current(info))
                });
                let nat = if self.network_diagnostic.is_some() {
                    "正在测量…"
                } else if let Some(result) = measurement {
                    result.nat_label.as_str()
                } else if self.network_measurement_error.is_some() {
                    "探测失败，请重试"
                } else if self.network_measurement.is_some() {
                    "结果已过期，请重测"
                } else {
                    "点击网络诊断测量"
                };
                components::value_row(ui, "NAT 类型", nat, false);
                components::value_row(
                    ui,
                    "协调服务",
                    if healthy { "连接正常" } else { "待确认" },
                    false,
                );
            });
            components::card().show(&mut columns[1], |ui| {
                ui.set_width(ui.available_width());
                components::group_header(ui, "网络延迟与访问");
                let rtt = self
                    .network_measurement
                    .as_ref()
                    .filter(|result| {
                        self.network_info
                            .as_ref()
                            .is_some_and(|info| result.is_current(info))
                    })
                    .and_then(|result| result.rtt_ms)
                    .map(|ms| format!("{ms} ms"));
                components::value_row(ui, "协调 UDP 延迟", rtt.as_deref().unwrap_or("—"), true);
                let lan_rtt = status
                    .as_ref()
                    .filter(|_| lan)
                    .and_then(|state| {
                        state.lan_connected_target.as_ref().and_then(|target| {
                            state.connections.iter().find(|link| {
                                link.mode == "lan" && link.device_id == target.device_id
                            })
                        })
                    })
                    .and_then(|link| link.latency_ms())
                    .map(|ms| format!("{ms:.0} ms"));
                components::value_row(ui, "LAN 延迟", lan_rtt.as_deref().unwrap_or("—"), true);
                components::value_row(ui, "LAN 状态", if lan { "已连接" } else { "未连接" }, false);
                components::value_row(ui, "连接策略", "仅物理网卡", false);
                if !lan {
                    ui.label(
                        RichText::new(self.lan_summary())
                            .size(11.0)
                            .color(theme::palette().text_muted),
                    );
                }
                if ui
                    .add_sized(
                        [ui.available_width(), 32.0],
                        components::secondary("内网访问设置"),
                    )
                    .clicked()
                {
                    if self.session.is_none() {
                        self.open_auth(false);
                    } else {
                        self.page = Page::Settings;
                        self.settings_tab = SettingsTab::Lan;
                    }
                }
            });
        });
        ui.add_space(12.0);
        components::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if self.session.is_none() {
                ui.horizontal(|ui| {
                    components::icon(ui, Icon::Lock, 20.0, blue());
                    ui.label(
                        RichText::new(theme::tr("登录后可进行网络诊断与内网访问"))
                            .size(12.0)
                            .color(theme::palette().text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(primary("登录")).clicked() {
                            self.open_auth(false);
                        }
                    });
                });
            } else {
                components::group_header(ui, "内网连接");
                self.lan_target_bar(ui);
                let ranges = status
                    .as_ref()
                    .map(|s| s.exported_networks.join(", "))
                    .unwrap_or_default();
                components::value_row(
                    ui,
                    "共享范围",
                    if ranges.is_empty() {
                        "未共享"
                    } else {
                        &ranges
                    },
                    true,
                );
                ui.label(
                    RichText::new(theme::tr("— 表示尚未测量，不代表网络故障。 "))
                        .size(11.0)
                        .color(theme::palette().text_muted),
                );
            }
        });
    }

    pub(super) fn v2_account(&mut self, ui: &mut egui::Ui) {
        heading(ui, "账户", "管理你的账户信息和订阅服务");
        let Some(account) = self
            .snapshot
            .as_ref()
            .map(|s| s.account.clone())
            .or_else(|| self.session.as_ref().map(|s| s.account.clone()))
        else {
            return;
        };
        components::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                illustrations::show(ui, Illustration::Account, Vec2::splat(76.0));
                ui.vertical(|ui| {
                    ui.label(RichText::new(&account.username).font(theme::brand_font(20.0)));
                    ui.label(
                        RichText::new(format!("账户 ID  {}", public_account_id(&account)))
                            .size(12.0)
                            .color(theme::palette().text_muted),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    self.refresh_button(ui);
                    let response = ui.add(components::secondary("编辑资料"));
                    self.track("profile-open", &response);
                    if response.clicked() {
                        self.business.profile_open = true;
                        self.start(Job::LoadSupport, ui.ctx());
                    }
                });
            });
            ui.add_space(12.0);
            ui.columns(2, |columns| {
                let width = columns[0].available_width();
                egui::Frame::new()
                    .fill(theme::palette().bg_subtle)
                    .corner_radius(5)
                    .inner_margin(12)
                    .show(&mut columns[0], |ui| {
                        ui.set_width(width - 24.0);
                        components::group_header(ui, "账户状态");
                        state_chip(
                            ui,
                            if account.enabled {
                                "正常"
                            } else {
                                "已停用"
                            },
                            if account.enabled { green() } else { alert() },
                        );
                        components::value_row(
                            ui,
                            "设备额度",
                            &format!("{} 台", account.max_devices),
                            false,
                        );
                        components::value_row(ui, "服务期限", &service_label(&account), false);
                    });
                let width = columns[1].available_width();
                egui::Frame::new()
                    .fill(theme::palette().premium_background)
                    .corner_radius(5)
                    .inner_margin(12)
                    .show(&mut columns[1], |ui| {
                        ui.set_width(width - 24.0);
                        ui.label(
                            RichText::new(theme::tr("当前服务"))
                                .font(theme::brand_font(14.0))
                                .color(theme::palette().premium),
                        );
                        ui.label(
                            RichText::new(service_label(&account))
                                .size(12.0)
                                .color(theme::palette().premium),
                        );
                        ui.add_space(8.0);
                        for text in ["设备同步", "安全授权", "加密连接"] {
                            check_line(ui, text);
                        }
                        let response = premium_action(ui, "升级套餐");
                        self.track("billing", &response);
                        if response.clicked() {
                            self.open_billing(BillingTab::Plans);
                        }
                    });
            });
            ui.add_space(12.0);
            ui.columns(3, |columns| {
                let security = icon_action(&mut columns[0], Icon::Shield, "安全设置");
                self.track("account-security", &security);
                if security.clicked() {
                    self.page = Page::Settings;
                    self.settings_tab = SettingsTab::Security;
                }
                let plans = icon_action(&mut columns[1], Icon::Card, "购买套餐");
                self.track("account-plans", &plans);
                if plans.clicked() {
                    self.open_billing(BillingTab::Plans);
                }
                let orders = icon_action(&mut columns[2], Icon::File, "订单记录");
                self.track("account-orders", &orders);
                if orders.clicked() {
                    self.open_billing(BillingTab::Orders);
                }
            });
        });
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(theme::tr("账户安全")).font(theme::emphasis(13.0)));
            let response =
                ui.add_enabled(!self.user_action_busy(), components::secondary("修改密码"));
            self.track("password-open", &response);
            if response.clicked() {
                self.open_password_change();
            }
        });
        ui.add_space(12.0);
        components::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            components::group_header(ui, "邀请朋友");
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(if account.invite_code.is_empty() {
                        "邀请码尚未读取"
                    } else {
                        &account.invite_code
                    })
                    .size(14.0)
                    .monospace(),
                );
                let response = components::icon_button(
                    ui,
                    Icon::Copy,
                    "复制邀请码",
                    !account.invite_code.is_empty(),
                );
                self.track("copy-invite", &response);
                if response.clicked() {
                    ui.ctx().copy_text(account.invite_code.clone());
                    self.notice = Some(("邀请码已复制".into(), false));
                }
                ui.label(
                    RichText::new(format!("已邀请 {} 位朋友", account.invited_count))
                        .size(12.0)
                        .color(muted()),
                );
            });
        });
        ui.add_space(8.0);
        let devices = components::navigation_row(ui, "我的设备");
        self.track("account-devices", &devices);
        if devices.clicked() {
            self.page = Page::Devices;
        }
        let settings = components::navigation_row(ui, "应用设置");
        self.track("account-settings", &settings);
        if settings.clicked() {
            self.page = Page::Settings;
            self.settings_tab = SettingsTab::General;
        }
    }

    pub(super) fn open_billing(&mut self, tab: BillingTab) {
        self.billing_tab = tab;
        self.page = Page::Billing;
    }

    pub(super) fn v2_billing(&mut self, ui: &mut egui::Ui) {
        components::page_header_with_action(
            ui,
            if self.billing_tab == BillingTab::Plans {
                "升级套餐"
            } else {
                "订单记录"
            },
            if self.billing_tab == BillingTab::Plans {
                "选择适合你的设备额度和服务期限"
            } else {
                "查看付款记录，或继续支付待付款订单"
            },
            |ui| self.refresh_button(ui),
        );
        let back = ui.add(
            egui::Button::new(RichText::new(theme::tr("‹ 返回账户")).color(blue())).frame(false),
        );
        self.track("billing-return", &back);
        if back.clicked() {
            self.page = Page::Account;
        }
        ui.horizontal(|ui| {
            for (tab, text, id) in [
                (BillingTab::Plans, "购买套餐", "billing-plans"),
                (BillingTab::Orders, "订单记录", "billing-orders"),
            ] {
                let response = ui.selectable_label(self.billing_tab == tab, theme::tr(text));
                self.track(id, &response);
                if response.clicked() {
                    self.billing_tab = tab;
                }
            }
        });
        ui.add_space(12.0);
        let Some((plans, orders)) = self
            .snapshot
            .as_ref()
            .map(|s| (s.plans.clone(), s.orders.clone()))
        else {
            if self.pending.is_some() || self.queued.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(theme::tr("正在读取套餐与订单…"));
                });
            } else {
                ui.label(RichText::new(theme::tr("套餐与订单未能加载，请重试。")).color(muted()));
                let retry = ui.add(components::secondary("重新加载"));
                self.track("billing-load-retry", &retry);
                if retry.clicked() {
                    self.start(Job::Refresh, ui.ctx());
                }
            }
            return;
        };
        let busy = self.user_action_busy();
        let mut create = None;
        if self.billing_tab == BillingTab::Plans {
            if plans.is_empty() {
                ui.label(RichText::new(theme::tr("暂无可选套餐，请联系管理员。")).color(muted()));
            }
            for plans in plans.chunks(3) {
                let count = plans.len();
                let width =
                    ((ui.available_width() - 12.0 * (count - 1) as f32) / count as f32).min(280.0);
                ui.horizontal_top(|ui| {
                    for plan in plans {
                        egui::Frame::new()
                            .fill(theme::palette().bg_card)
                            .stroke(Stroke::new(1.0, theme::palette().border_input))
                            .corner_radius(6)
                            .inner_margin(16)
                            .show(ui, |ui| {
                                ui.set_width(width - 32.0);
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                    ui.vertical_centered(|ui| {
                                        ui.label(
                                            RichText::new(&plan.name).font(theme::brand_font(18.0)),
                                        );
                                        ui.label(
                                            RichText::new(theme::tr("设备服务套餐"))
                                                .size(12.0)
                                                .color(muted()),
                                        );
                                        ui.add_space(12.0);
                                        ui.label(
                                            RichText::new(format!("¥{}", money(plan.amount_cents)))
                                                .font(theme::brand_font(28.0))
                                                .color(blue()),
                                        );
                                        ui.label(
                                            RichText::new(
                                                match (plan.service_months, plan.service_days) {
                                                    (Some(months), _) => {
                                                        format!("有效期 {months} 个月")
                                                    }
                                                    (_, Some(days)) => format!("有效期 {days} 天"),
                                                    _ => "设备额度套餐".into(),
                                                },
                                            )
                                            .size(12.0)
                                            .color(muted()),
                                        );
                                    });
                                    ui.add_space(16.0);
                                    check_line(ui, &format!("最多 {} 台设备", plan.max_devices));
                                    check_line(ui, "加密连接");
                                    check_line(ui, "远程桌面与内网访问");
                                    ui.add_space(12.0);
                                    let response = components::action(
                                        ui,
                                        &format!("create-plan-{}", plan.id),
                                        "创建订单",
                                        !busy,
                                        true,
                                    );
                                    #[cfg(test)]
                                    {
                                        self.controls.insert(
                                            format!("order-create:{}", plan.id),
                                            response.rect,
                                        );
                                        if create.is_none()
                                            && !self.controls.contains_key("order-create")
                                        {
                                            self.controls
                                                .insert("order-create".into(), response.rect);
                                        }
                                    }
                                    if response.clicked() {
                                        create = Some(plan.clone());
                                    }
                                });
                            });
                    }
                });
                ui.add_space(12.0);
            }
            ui.label(
                RichText::new(theme::tr(
                    "价格与权益以服务器订单为准。在线付款方式由运营者开放，不自动续费。",
                ))
                .size(12.0)
                .color(muted()),
            );
            ui.add_space(12.0);
        }
        let mut pay = None;
        if self.billing_tab == BillingTab::Orders {
            components::group().show(ui, |ui| {
                ui.set_width(ui.available_width());
                components::section(ui, "订单记录");
                if orders.is_empty() {
                    ui.label(
                        RichText::new(theme::tr("暂无订单")).color(theme::palette().text_muted),
                    );
                }
                for order in &orders {
                    components::device_row(ui, &format!("order:{}", order.id), |ui| {
                        components::icon(ui, Icon::File, 18.0, blue());
                        let name = plans
                            .iter()
                            .find(|p| p.id == order.plan_id)
                            .map(|p| p.name.as_str())
                            .unwrap_or(&order.plan_id);
                        ui.allocate_ui_with_layout(
                            Vec2::new((ui.available_width() - 340.0).max(90.0), 44.0),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(name).font(theme::emphasis(13.0)),
                                    )
                                    .truncate(),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&order.id)
                                            .size(10.0)
                                            .color(theme::palette().text_muted),
                                    )
                                    .truncate(),
                                );
                            },
                        );
                        components::list_cell(
                            ui,
                            82.0,
                            36.0,
                            RichText::new(format!("¥{}", money(order.amount_cents))).color(blue()),
                        );
                        state_chip(
                            ui,
                            if order.status == "paid" {
                                "已支付"
                            } else if order.status == "pending" {
                                "待付款"
                            } else {
                                &order.status
                            },
                            if order.status == "paid" {
                                green()
                            } else {
                                theme::palette().state_warning
                            },
                        );
                        ui.label(
                            RichText::new(time(order.created_at))
                                .size(10.0)
                                .color(muted()),
                        );
                        if order.status == "pending" {
                            let response = ui.add_enabled(!busy, components::ghost("去付款"));
                            self.track(&format!("payment-order-{}", order.id), &response);
                            if response.clicked() {
                                pay = Some(order.clone());
                            }
                        }
                    });
                }
            });
        }
        if let Some(plan) = create {
            self.confirmation = Some(Confirmation::Order(plan));
        }
        if let Some(order) = pay {
            self.open_payment(order, ui.ctx());
        }
    }

    pub(super) fn v2_chat(&mut self, ui: &mut egui::Ui) {
        let mut chat = self
            .remote_status
            .as_ref()
            .map(|s| s.chat.clone())
            .unwrap_or_default();
        for row in &self.chat_outbox {
            if !chat
                .messages
                .iter()
                .any(|message| message.id == row.id && message.chat_id == row.chat_id)
            {
                chat.messages.push(remote::ChatMessage {
                    chat_id: row.chat_id.clone(),
                    id: row.id.clone(),
                    text: row.text.clone(),
                    outgoing: true,
                    read: false,
                    burn_seconds: row.burn.then_some(30),
                    expires_in: None,
                });
            }
        }
        if !chat
            .channels
            .iter()
            .any(|c| c.chat_id == self.chat_selected)
        {
            self.chat_selected = chat
                .channels
                .first()
                .map(|c| c.chat_id.clone())
                .unwrap_or_default();
        }
        let names: Vec<_> = chat
            .channels
            .iter()
            .map(|c| {
                let name = self
                    .remote_status
                    .as_ref()
                    .and_then(|s| s.peers.iter().find(|p| p.device_id == c.device_id))
                    .map(|p| p.name.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| remote::format_id(&c.device_id));
                (c.chat_id.clone(), name)
            })
            .collect();
        let width = ui.available_width();
        let side = 210.0;
        let height = (ui.available_height() - 16.0).clamp(460.0, 660.0);
        let selected_chat = self.chat_selected.clone();
        let mut read = None;
        let mut send = false;
        let workspace = egui::Frame::new()
            .fill(theme::palette().bg_card)
            .stroke(Stroke::new(1.0, border()))
            .corner_radius(6)
            .show(ui, |ui| {
                ui.set_width(width);
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.allocate_ui_with_layout(
                        Vec2::new(side, height),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            egui::Frame::new().inner_margin(12).show(ui, |ui| {
                                ui.set_width(side - 24.0);
                                ui.horizontal(|ui| {
                                    let search_width = (ui.available_width() - 38.0).max(120.0);
                                    ui.add_sized(
                                        [search_width, 32.0],
                                        egui::TextEdit::singleline(&mut self.chat_filter)
                                            .hint_text(theme::tr("搜索会话"))
                                            .char_limit(64)
                                            .margin(Vec2::new(8.0, 7.0)),
                                    );
                                    if ui
                                        .add(components::secondary("+").min_size(Vec2::splat(30.0)))
                                        .clicked()
                                    {
                                        self.chat_dialog = true;
                                    }
                                });
                                ui.add_space(8.0);
                                for channel in &chat.channels {
                                    let name = &names
                                        .iter()
                                        .find(|(id, _)| id == &channel.chat_id)
                                        .unwrap()
                                        .1;
                                    if !self.chat_filter.is_empty()
                                        && !name
                                            .to_lowercase()
                                            .contains(&self.chat_filter.to_lowercase())
                                        && !channel
                                            .device_id
                                            .contains(&remote::compact_id(&self.chat_filter))
                                    {
                                        continue;
                                    }
                                    let response = ui.add_sized(
                                        [ui.available_width(), 54.0],
                                        egui::Button::new("")
                                            .fill(if self.chat_selected == channel.chat_id {
                                                theme::palette().selection
                                            } else {
                                                theme::palette().bg_card
                                            })
                                            .stroke(Stroke::NONE)
                                            .corner_radius(5),
                                    );
                                    components::paint_icon(
                                        ui.painter(),
                                        egui::Rect::from_center_size(
                                            response.rect.left_center() + Vec2::new(20.0, 0.0),
                                            Vec2::splat(24.0),
                                        ),
                                        Icon::Monitor,
                                        blue(),
                                    );
                                    ui.painter().text(
                                        response.rect.min + Vec2::new(42.0, 12.0),
                                        egui::Align2::LEFT_TOP,
                                        name,
                                        theme::emphasis(12.0),
                                        ink(),
                                    );
                                    ui.painter().text(
                                        response.rect.min + Vec2::new(42.0, 32.0),
                                        egui::Align2::LEFT_TOP,
                                        if channel.connected {
                                            "加密对话"
                                        } else {
                                            "等待连接"
                                        },
                                        egui::FontId::proportional(11.0),
                                        theme::palette().text_muted,
                                    );
                                    if response.clicked() {
                                        self.chat_selected = channel.chat_id.clone();
                                    }
                                }
                                if chat.channels.is_empty() {
                                    ui.label(
                                        RichText::new(theme::tr("暂无会话"))
                                            .size(12.0)
                                            .color(theme::palette().text_muted),
                                    );
                                }
                            });
                        },
                    );
                    ui.allocate_ui_with_layout(
                        Vec2::new(width - side, height),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            egui::Frame::new().inner_margin(14).show(ui, |ui| {
                                ui.set_width(width - side - 28.0);
                                let channel = chat
                                    .channels
                                    .iter()
                                    .find(|c| c.chat_id == self.chat_selected);
                                ui.horizontal(|ui| {
                                    components::icon(ui, Icon::Chat, 24.0, blue());
                                    ui.vertical(|ui| {
                                        ui.label(
                                            RichText::new(
                                                channel
                                                    .and_then(|c| {
                                                        names
                                                            .iter()
                                                            .find(|(id, _)| id == &c.chat_id)
                                                    })
                                                    .map_or("设备聊天", |(_, name)| {
                                                        name.as_str()
                                                    }),
                                            )
                                            .font(theme::brand_font(15.0)),
                                        );
                                        ui.label(
                                            RichText::new(
                                                if channel.is_some_and(|c| c.connected) {
                                                    "加密连接"
                                                } else {
                                                    "与设备成员进行实时沟通"
                                                },
                                            )
                                            .size(11.0)
                                            .color(theme::palette().text_muted),
                                        );
                                    });
                                });
                                ui.separator();
                                egui::ScrollArea::vertical()
                                    .id_salt("chat-history")
                                    .max_height(height - 172.0)
                                    .min_scrolled_height(220.0)
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        ui.set_min_height(height - 172.0);
                                        if channel.is_none() {
                                            ui.vertical_centered(|ui| {
                                                ui.add_space(28.0);
                                                illustrations::show(
                                                    ui,
                                                    Illustration::Messages,
                                                    Vec2::new(150.0, 110.0),
                                                );
                                                ui.label(
                                                    RichText::new(theme::tr("开始设备协作聊天"))
                                                        .font(theme::brand_font(16.0)),
                                                );
                                                ui.label(
                                                    RichText::new(
                                                        "选择已有会话，或用设备 ID 新建对话",
                                                    )
                                                    .size(12.0)
                                                    .color(theme::palette().text_muted),
                                                );
                                                if ui
                                                    .add(components::secondary("新建对话"))
                                                    .clicked()
                                                {
                                                    self.chat_dialog = true;
                                                }
                                            });
                                        }
                                        for message in chat
                                            .messages
                                            .iter()
                                            .filter(|m| m.chat_id == selected_chat)
                                        {
                                            ui.with_layout(
                                                egui::Layout::top_down(if message.outgoing {
                                                    egui::Align::Max
                                                } else {
                                                    egui::Align::Min
                                                }),
                                                |ui| {
                                                    ui.label(
                                                        RichText::new(if message.outgoing {
                                                            "我"
                                                        } else {
                                                            "对方"
                                                        })
                                                        .size(11.0)
                                                        .color(theme::palette().text_muted),
                                                    );
                                                    let bubble = egui::Frame::new()
                                                        .fill(if message.outgoing {
                                                            theme::palette().selection
                                                        } else {
                                                            theme::palette().bg_subtle
                                                        })
                                                        .corner_radius(6)
                                                        .inner_margin(10)
                                                        .show(ui, |ui| {
                                                            ui.set_max_width(
                                                                ui.available_width().min(350.0),
                                                            );
                                                            ui.label(
                                                                RichText::new(&message.text)
                                                                    .size(13.0)
                                                                    .color(ink()),
                                                            );
                                                        });
                                                    if let Some(seconds) = message.expires_in {
                                                        ui.label(
                                                            RichText::new(format!(
                                                                "{seconds} 秒后焚毁"
                                                            ))
                                                            .size(11.0)
                                                            .color(theme::palette().text_muted),
                                                        );
                                                    } else if message.burn_seconds.is_some() {
                                                        ui.label(
                                                            RichText::new(theme::tr(
                                                                "阅读后 30 秒焚毁",
                                                            ))
                                                            .size(11.0)
                                                            .color(theme::palette().text_muted),
                                                        );
                                                    } else if message.outgoing && message.read {
                                                        ui.label(
                                                            RichText::new(theme::tr("已读"))
                                                                .size(11.0)
                                                                .color(theme::palette().text_muted),
                                                        );
                                                    }
                                                    if self.chat_outbox.iter().any(|row| {
                                                        row.id == message.id && row.failed
                                                    }) {
                                                        let response = ui.add(components::ghost(
                                                            "发送失败 · 重试",
                                                        ));
                                                        self.track(
                                                            &format!("chat-retry-{}", message.id),
                                                            &response,
                                                        );
                                                        if response.clicked() {
                                                            if let Some(row) = self
                                                                .chat_outbox
                                                                .iter_mut()
                                                                .find(|row| row.id == message.id)
                                                            {
                                                                row.failed = false;
                                                            }
                                                            self.dispatch_chat_send(ui.ctx());
                                                        }
                                                    }
                                                    if !message.outgoing
                                                        && !message.read
                                                        && read.is_none()
                                                        && bubble
                                                            .response
                                                            .rect
                                                            .intersects(ui.clip_rect())
                                                        && !self.chat_dialog
                                                        && !self.auth_open
                                                        && !self.connect_open
                                                        && !self.business.profile_open
                                                        && !self.business.support_open
                                                        && self.info_dialog.is_none()
                                                        && self.confirmation.is_none()
                                                        && ui.ctx().input(|i| {
                                                            i.viewport().focused.unwrap_or(false)
                                                        })
                                                    {
                                                        read = Some(message.id.clone());
                                                    }
                                                },
                                            );
                                            ui.add_space(8.0);
                                        }
                                    });
                                ui.separator();
                                let (response, enter) =
                                    conversations::composer(ui, &mut self.chat_text);
                                self.track("chat-input", &response);
                                let can_send = channel.is_some_and(|c| c.connected)
                                    && !self.chat_text.trim().is_empty()
                                    && self.chat_text.len() <= 4000
                                    && self.chat_outbox.len() < 32;
                                send |= can_send && enter;
                                ui.horizontal(|ui| {
                                    components::toggle(ui, &mut self.chat_burn, "阅后即焚");
                                    ui.label(
                                        RichText::new(theme::tr("阅后即焚 · 30 秒"))
                                            .size(11.0)
                                            .color(muted()),
                                    )
                                    .on_hover_text(theme::tr(
                                        "无法阻止对方截图。断开后清空本次会话。",
                                    ));
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            let response =
                                                animated_action(ui, "send-chat", "发送", can_send);
                                            self.track("chat-send", &response);
                                            send |= response.clicked();
                                        },
                                    );
                                });
                            });
                        },
                    );
                });
            });
        ui.painter().line_segment(
            [
                workspace.response.rect.min + Vec2::new(side, 0.0),
                workspace.response.rect.left_bottom() + Vec2::new(side, 0.0),
            ],
            Stroke::new(1.0, border()),
        );
        if send {
            self.queue_chat_message(ui.ctx());
        } else if let Some(id) = read {
            if !self.user_action_busy() {
                self.start(
                    Job::ChatRead {
                        chat_id: self.chat_selected.clone(),
                        id,
                    },
                    ui.ctx(),
                );
            }
        }
    }

    pub(super) fn show_chat_dialog(&mut self, ctx: &egui::Context) {
        if !self.chat_dialog {
            return;
        }
        if self.session.is_none() {
            self.chat_dialog = false;
            self.chat_code.clear();
            return;
        }
        let response = egui::Modal::new(egui::Id::new("new-chat"))
            .frame(modal_frame())
            .show(ctx, |ui| {
                ui.set_width(380.0);
                ui.label(RichText::new(theme::tr("新建设备对话")).font(theme::brand_font(18.0)));
                ui.add_space(12.0);
                device_id_field(ui, &mut self.chat_id_input);
                ui.add_space(8.0);
                connection_password_field(
                    ui,
                    "临时密码",
                    &mut self.chat_code,
                    "8 位大写字母和数字",
                );
                ui.add_space(12.0);
                let id = remote::compact_id(&self.chat_id_input);
                let code = self.chat_code.trim().to_string();
                let enabled = remote::valid_id(&id)
                    && (code.is_empty() || remote::valid_code(&code))
                    && !self.user_action_busy();
                if components::action(ui, "new-chat-confirm", "开始聊天", enabled, true).clicked()
                {
                    self.start(
                        Job::RemoteConnect {
                            device_id: id,
                            code,
                            mode: Mode::Chat,
                            networks: String::new(),
                            quality: 7,
                        },
                        ctx,
                    );
                    self.chat_code.clear();
                    self.chat_dialog = false;
                }
                if ui
                    .add_sized([ui.available_width(), 32.0], components::secondary("取消"))
                    .clicked()
                {
                    ui.close();
                }
            });
        if response.should_close() {
            self.chat_dialog = false;
            self.chat_code.clear();
        }
    }

    pub(super) fn v2_empty_state(&mut self, ui: &mut egui::Ui, title: &str, _detail: &str) {
        let chat = title == "聊天";
        heading(
            ui,
            title,
            if chat {
                "与设备成员进行实时沟通"
            } else {
                "管理和连接你的设备"
            },
        );
        let width = ui.available_width();
        egui::Frame::new().fill(theme::palette().bg_subtle).stroke(Stroke::new(1.0,border())).corner_radius(6).inner_margin(24).show(ui,|ui|{
            ui.set_width(width-48.0);
            ui.set_min_height(332.0);
            ui.vertical_centered(|ui|{
                ui.add_space(12.0);
                illustrations::show(ui,if chat{Illustration::Messages}else{Illustration::Devices},Vec2::new(190.0,138.0));
                ui.label(RichText::new(if chat{"登录后可使用设备协作聊天"}else{"登录后同步你的设备"}).font(theme::brand_font(18.0)));
                ui.label(RichText::new(if chat{"与远程设备进行加密对话"}else{"在所有设备间同步设备列表，连接历史与账户信息"}).size(12.0).color(theme::palette().text_muted));
                ui.label(RichText::new(if chat{"支持文字沟通与阅后即焚"}else{"快速连接你的设备"}).size(12.0).color(theme::palette().text_muted));
                ui.add_space(16.0);
                ui.allocate_ui_with_layout(Vec2::new(272.0,38.0),egui::Layout::left_to_right(egui::Align::Center),|ui|{
                    let response=ui.add_sized([132.0,38.0],primary("登录"));
                    self.track("empty-sign-in",&response);
                    if response.clicked(){self.open_auth(false);}
                    let response=ui.add_sized([132.0,38.0],components::secondary(if chat{"了解更多"}else{"注册"}));
                    self.track("empty-create-account",&response);
                    if response.clicked(){if chat{self.info_dialog=Some(("设备协作聊天".into(),"登录后，使用设备 ID 和验证码建立加密连接。可选择阅读后 30 秒自动焚毁；无法阻止对方截图。".into()));}else{self.open_auth(true);}}
                });
                ui.add_space(12.0);
            });
        });
        ui.add_space(12.0);
        if chat {
            ui.columns(3, |columns| {
                feature_tile(&mut columns[0], Icon::Chat, "实时消息", "即时沟通");
                feature_tile(&mut columns[1], Icon::Lock, "加密对话", "设备间私密连接");
                feature_tile(&mut columns[2], Icon::File, "阅后即焚", "阅读后自动清除");
            });
        } else {
            components::card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                components::group_header(ui, "本地设备（当前设备）");
                ui.horizontal(|ui| {
                    components::icon(ui, Icon::Monitor, 24.0, blue());
                    ui.label(
                        self.remote_status
                            .as_ref()
                            .map_or("正在读取设备…", |s| s.name.as_str()),
                    );
                    if let Some(info) = &self.network_info {
                        ui.label(RichText::new(&info.address).size(12.0).color(muted()));
                    }
                    components::status_dot(ui, "本机", green());
                });
            });
        }
    }
}

fn check_line(ui: &mut egui::Ui, text: &str) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(14.0), egui::Sense::hover());
        ui.painter().circle_filled(r.center(), 7.0, green());
        components::paint_icon(ui.painter(), r.shrink(3.0), Icon::Check, Color32::WHITE);
        ui.label(
            RichText::new(theme::tr(text))
                .size(12.0)
                .color(theme::palette().text_muted),
        );
    });
}
fn modal_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(theme::palette().bg_card)
        .stroke(Stroke::new(1.0, theme::palette().border_input))
        .corner_radius(6)
        .inner_margin(24)
        .shadow(egui::Shadow {
            offset: [0, 8],
            blur: 24,
            spread: 0,
            color: Color32::from_black_alpha(40),
        })
}
fn state_chip(ui: &mut egui::Ui, text: &str, color: Color32) {
    let galley = ui
        .painter()
        .layout_no_wrap(text.into(), egui::FontId::proportional(12.0), color);
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(galley.size().x + 28.0, 24.0),
        egui::Sense::hover(),
    );
    ui.painter()
        .rect_filled(rect, 12, color.gamma_multiply(0.08));
    ui.painter()
        .circle_filled(rect.left_center() + Vec2::new(10.0, 0.0), 3.0, color);
    ui.painter().galley(
        rect.left_center() + Vec2::new(19.0, -galley.size().y / 2.0),
        galley,
        color,
    );
}
fn locked_setting(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let response = ui.add_sized(
        [ui.available_width(), 40.0],
        egui::Button::new("").frame(false),
    );
    components::paint_icon(
        ui.painter(),
        egui::Rect::from_center_size(
            response.rect.left_center() + Vec2::new(10.0, 0.0),
            Vec2::splat(14.0),
        ),
        Icon::Lock,
        muted(),
    );
    ui.painter().text(
        response.rect.left_center() + Vec2::new(28.0, 0.0),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(13.0),
        muted(),
    );
    ui.painter().text(
        response.rect.right_center() - Vec2::new(8.0, 0.0),
        egui::Align2::RIGHT_CENTER,
        "需登录",
        egui::FontId::proportional(11.0),
        theme::palette().text_muted,
    );
    ui.add(egui::Separator::default().spacing(0.0));
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    response
}
pub(super) fn provider_rows(
    ui: &mut egui::Ui,
    state: &authentication::State,
    busy: bool,
    controls: &mut Vec<(&'static str, egui::Response)>,
) -> Option<&'static str> {
    let mut selected = None;
    {
        let (label, icon, provider) = ("Google 授权", Icon::Google, "google");
        let title = format!("使用 {label} 登录");
        let status = state.provider_status(provider);
        let response = ui.add_enabled(
            !busy,
            components::secondary("").min_size(Vec2::new(ui.available_width(), 38.0)),
        );
        components::paint_icon(
            ui.painter(),
            egui::Rect::from_center_size(
                response.rect.left_center() + Vec2::new(20.0, 0.0),
                Vec2::splat(18.0),
            ),
            icon,
            Color32::WHITE,
        );
        // Reserve a real icon column instead of painting over the Button's
        // left-aligned text. Keep one keyboard-focusable/accessible action.
        ui.painter().text(
            response.rect.left_center() + Vec2::new(40.0, 0.0),
            egui::Align2::LEFT_CENTER,
            &title,
            egui::FontId::proportional(13.0),
            if response.enabled() { ink() } else { muted() },
        );
        if !status.is_empty() {
            ui.painter().text(
                response.rect.right_center() - Vec2::new(12.0, 0.0),
                egui::Align2::RIGHT_CENTER,
                status,
                egui::FontId::proportional(11.0),
                muted(),
            );
        }
        response.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::WidgetType::Button,
                response.enabled(),
                format!("{title} {status}"),
            )
        });
        if response.clicked() {
            selected = Some(provider);
        }
        controls.push((provider, response.clone()));
        response.on_disabled_hover_text(theme::tr("正在处理认证请求，可关闭或取消后重试"));
    }
    selected
}
fn public_account_id(account: &remote_link_protocol::Account) -> &str {
    if account.public_id.len() == 12 && account.public_id.bytes().all(|c| c.is_ascii_digit()) {
        &account.public_id
    } else {
        "同步中"
    }
}

pub(super) fn auth_input(
    ui: &mut egui::Ui,
    icon: Icon,
    value: &mut String,
    hint: &str,
    password: bool,
    limit: usize,
    show: Option<&mut bool>,
) -> egui::Response {
    let width = ui.available_width();
    let mut output = None;
    let frame = egui::Frame::new()
        .fill(theme::palette().bg_card)
        .stroke(Stroke::new(1.0, theme::palette().border_input))
        .corner_radius(5)
        .inner_margin(egui::Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.set_width(width - 20.0);
            ui.spacing_mut().interact_size.y = 22.0;
            ui.horizontal(|ui| {
                components::icon(ui, icon, 16.0, ink());
                let w = (ui.available_width() - if show.is_some() { 36.0 } else { 0.0 }).max(140.0);
                let response = ui.add_sized(
                    [w, 22.0],
                    egui::TextEdit::singleline(value)
                        .hint_text(theme::tr(hint))
                        .password(password)
                        .char_limit(limit)
                        .frame(egui::Frame::NONE)
                        .margin(egui::Margin::ZERO),
                );
                output = Some(response);
                if let Some(show) = show {
                    let eye = ui.add_sized([22.0, 22.0], egui::Button::new("").frame(false));
                    components::paint_icon(
                        ui.painter(),
                        egui::Rect::from_center_size(eye.rect.center(), Vec2::splat(16.0)),
                        Icon::Eye,
                        ink(),
                    );
                    let eye = eye.on_hover_text(theme::tr("显示 / 隐藏密码"));
                    if eye.clicked() {
                        *show = !*show;
                    }
                }
            });
        });
    let response = output.unwrap();
    if response.has_focus() {
        ui.painter().rect_stroke(
            frame.response.rect,
            5,
            Stroke::new(1.0, blue()),
            egui::StrokeKind::Inside,
        );
    }
    response
}
fn icon_action(ui: &mut egui::Ui, icon: Icon, text: &str) -> egui::Response {
    let response = ui.add_sized([ui.available_width(), 36.0], components::secondary(text));
    components::paint_icon(
        ui.painter(),
        egui::Rect::from_center_size(
            response.rect.left_center() + Vec2::new(18.0, 0.0),
            Vec2::splat(16.0),
        ),
        icon,
        blue(),
    );
    response
}
fn premium_action(ui: &mut egui::Ui, text: &str) -> egui::Response {
    let response = ui.add_sized(
        [ui.available_width(), 38.0],
        egui::Button::new(RichText::new(theme::tr(text)).color(theme::palette().premium))
            .fill(theme::palette().premium_background)
            .stroke(Stroke::NONE)
            .corner_radius(5),
    );
    components::paint_icon(
        ui.painter(),
        egui::Rect::from_center_size(
            response.rect.left_center() + Vec2::new(20.0, 0.0),
            Vec2::splat(18.0),
        ),
        Icon::Crown,
        Color32::WHITE,
    );
    response
}
fn feature_tile(ui: &mut egui::Ui, icon: Icon, title: &str, caption: &str) {
    let width = ui.available_width();
    egui::Frame::new()
        .fill(theme::palette().bg_subtle)
        .corner_radius(6)
        .inner_margin(14)
        .show(ui, |ui| {
            ui.set_width(width - 28.0);
            ui.vertical_centered(|ui| {
                components::icon(ui, icon, 28.0, blue());
                ui.label(RichText::new(theme::tr(title)).font(theme::emphasis(12.0)));
                ui.label(
                    RichText::new(theme::tr(caption))
                        .size(11.0)
                        .color(theme::palette().text_muted),
                );
            });
        });
}
fn service_label(account: &remote_link_protocol::Account) -> String {
    match account.service_expires_at {
        Some(t) if t <= Utc::now().timestamp() => theme::tr("服务已到期"),
        Some(t) => format!("{} {}", theme::tr("服务有效至"), time(t)),
        None => theme::tr("永久使用"),
    }
}
