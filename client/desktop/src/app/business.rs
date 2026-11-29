//! Account-scoped profile and support UI. No desktop/chat contents enter tickets
//! unless the user explicitly types them here. Drafts remain in memory only.
use super::*;
use remote_link_protocol::{Advertisement, NewTicket, Profile, Ticket, TicketMessage};

#[derive(Default)]
pub(super) struct Business {
    pub loaded: bool,
    pub error: Option<String>,
    pub last_sync: Option<Instant>,
    pub profile_open: bool,
    pub support_open: bool,
    pub new_ticket: bool,
    pub profile: Profile,
    pub tickets: Vec<Ticket>,
    pub ticket: Option<Ticket>,
    pub messages: Vec<TicketMessage>,
    pub category: usize,
    pub subject: String,
    pub body: String,
    pub reply: String,
    pub advertisement: Advertisement,
    pub media: crate::advertisement::Player,
    pub promotion: crate::promotion::Promotion,
}
const CATEGORIES: [(&str, &str); 6] = [
    ("connection", "连接问题"),
    ("account", "账号与登录"),
    ("billing", "套餐与付款"),
    ("bug", "软件问题"),
    ("advertising", "广告合作"),
    ("other", "其他问题"),
];

fn modal_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(theme::palette().bg_card)
        .stroke(Stroke::new(1.0, border()))
        .corner_radius(12)
        .inner_margin(24)
}
impl DesktopApp {
    pub(super) fn open_support(&mut self, ctx: &egui::Context, advertising: bool) {
        if self.session.is_none() {
            self.open_auth(false);
            return;
        }
        self.business.support_open = true;
        self.business.profile_open = false;
        self.business.new_ticket = advertising;
        self.business.category = if advertising { 4 } else { 0 };
        self.business.ticket = None;
        self.business.loaded = false;
        self.business.error = None;
        self.start(Job::LoadSupport, ctx);
    }
    pub(super) fn advertisement_slot(&mut self, ui: &mut egui::Ui) {
        self.business.media.tick(
            ui.ctx(),
            self.session.as_ref().map(|session| session.token.as_str()),
        );
        ui.horizontal(|ui| {
            let value = self
                .business
                .media
                .metadata()
                .unwrap_or(&self.business.advertisement);
            if let Some(texture) = &self.business.media.texture {
                let original = texture.size_vec2();
                let factor = (160.0 / original.x).min(30.0 / original.y).min(1.0);
                let response = ui.add(
                    egui::Image::new((texture.id(), original))
                        .fit_to_exact_size(original * factor)
                        .sense(egui::Sense::click()),
                );
                if response.clicked() && crate::advertisement::safe_link(&value.target_url) {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(&value.target_url));
                }
            } else {
                components::icon(ui, Icon::Globe, 16.0, muted());
            }
            let title = if value.enabled {
                &value.title
            } else {
                "广告位，招租"
            };
            if value.enabled && crate::advertisement::safe_link(&value.target_url) {
                let response = ui.hyperlink_to(
                    RichText::new(title).size(12.0).color(muted()),
                    &value.target_url,
                );
                self.track("advertisement-target", &response);
            } else {
                ui.label(RichText::new(title).size(12.0).color(muted()));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let response = ui.add(components::ghost("广告合作"));
                self.track("advertisement-contact", &response);
                if response.clicked() {
                    self.open_support(ui.ctx(), true);
                }
            });
        });
    }
    pub(super) fn show_business_dialogs(&mut self, ctx: &egui::Context) {
        if self.session.is_none() {
            return;
        }
        let busy = self.user_action_busy();
        let mut job = None;
        if self.business.profile_open {
            let response = egui::Modal::new(egui::Id::new("profile-modal"))
                .frame(modal_frame())
                .show(ctx, |ui| {
                    ui.set_width(380.0);
                    ui.label(RichText::new(theme::tr("个人资料")).font(theme::brand_font(18.0)));
                    ui.add_space(16.0);
                    ui.add_enabled_ui(!busy && self.business.loaded, |ui| {
                        for (title, key, value, limit) in [
                            (
                                "昵称",
                                "profile-name",
                                &mut self.business.profile.display_name,
                                64,
                            ),
                            (
                                "联系邮箱",
                                "profile-email",
                                &mut self.business.profile.contact_email,
                                254,
                            ),
                            (
                                "电话",
                                "profile-phone",
                                &mut self.business.profile.phone,
                                32,
                            ),
                            ("简介", "profile-bio", &mut self.business.profile.bio, 280),
                        ] {
                            ui.label(RichText::new(title).size(12.0).color(muted()));
                            let response = ui
                                .add(components::input(value, "选填", false, limit).id_source(key));
                            #[cfg(test)]
                            {
                                self.controls.insert(key.into(), response.rect);
                                self.enabled_controls.insert(key.into(), response.enabled());
                            }
                            #[cfg(not(test))]
                            let _ = response;
                            ui.add_space(8.0);
                        }
                    });
                    ui.label(
                        RichText::new(theme::tr("联系邮箱不作为登录凭证或验证状态。"))
                            .size(11.0)
                            .color(muted()),
                    );
                    ui.add_space(12.0);
                    if let Some(message) = &self.business.error {
                        ui.label(RichText::new(message).size(12.0).color(alert()));
                        let retry = ui.add_enabled(!busy, components::ghost("重试"));
                        self.track("profile-retry", &retry);
                        if retry.clicked() {
                            job = Some(Job::LoadSupport);
                        }
                    }
                    if let Some((message, true)) = &self.notice {
                        ui.label(RichText::new(message).size(12.0).color(alert()));
                    }
                    ui.horizontal(|ui| {
                        let response = ui.add_enabled(
                            !busy && self.business.loaded,
                            components::primary("保存资料"),
                        );
                        self.track("profile-save", &response);
                        if response.clicked() {
                            job = Some(Job::SaveProfile(self.business.profile.clone()));
                        }
                        if ui.add(components::ghost("取消")).clicked() {
                            self.business.profile_open = false;
                        }
                    });
                });
            if response.should_close() {
                self.business.profile_open = false;
            }
        } else if self.business.support_open {
            let response = egui::Modal::new(egui::Id::new("support-modal"))
                .frame(modal_frame())
                .show(ctx, |ui| {
                    ui.set_width(560.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(theme::tr("帮助与工单")).font(theme::brand_font(18.0)),
                        );
                        if busy {
                            ui.add(egui::Spinner::new().size(14.0));
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(components::ghost("关闭")).clicked() {
                                self.business.support_open = false;
                            }
                        });
                    });
                    ui.add_space(12.0);
                    if let Some((message, true)) = &self.notice {
                        ui.label(RichText::new(message).size(12.0).color(alert()));
                    }
                    if let Some(error) = &self.business.error {
                        ui.label(RichText::new(error).size(12.0).color(alert()));
                        if ui.add(components::ghost("重试读取")).clicked() {
                            job = Some(Job::LoadSupport);
                        }
                    } else if !self.business.loaded {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(theme::tr("正在读取工单…"));
                        });
                    }
                    if let Some(ticket) = self.business.ticket.clone() {
                        ui.horizontal(|ui| {
                            if ui.add(components::ghost("返回工单列表")).clicked() {
                                self.business.ticket = None;
                                job = Some(Job::LoadSupport);
                            }
                            ui.label(
                                RichText::new(if ticket.status == "closed" {
                                    "已关闭"
                                } else {
                                    "待处理"
                                })
                                .size(12.0)
                                .color(muted()),
                            );
                        });
                        ui.label(RichText::new(&ticket.subject).font(theme::brand_font(14.0)));
                        egui::ScrollArea::vertical()
                            .id_salt("ticket-messages")
                            .max_height(280.0)
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                for message in &self.business.messages {
                                    ui.add_space(12.0);
                                    ui.label(
                                        RichText::new(if message.staff {
                                            "支持团队"
                                        } else {
                                            "我"
                                        })
                                        .size(11.0)
                                        .color(muted()),
                                    );
                                    ui.label(RichText::new(&message.body).size(13.0));
                                }
                            });
                        ui.separator();
                        if ticket.status == "open" {
                            let response = ui.add_enabled(
                                !busy,
                                egui::TextEdit::multiline(&mut self.business.reply)
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(3)
                                    .char_limit(2000)
                                    .hint_text(theme::tr("补充信息…")),
                            );
                            self.track("ticket-reply-input", &response);
                            ui.horizontal(|ui| {
                                let response = ui.add_enabled(
                                    !busy && !self.business.reply.trim().is_empty(),
                                    components::primary("发送回复"),
                                );
                                self.track("ticket-reply-send", &response);
                                if response.clicked() {
                                    job = Some(Job::ReplyTicket {
                                        id: ticket.id.clone(),
                                        body: self.business.reply.clone(),
                                    });
                                }
                                let response =
                                    ui.add_enabled(!busy, components::ghost("问题已解决"));
                                self.track("ticket-close", &response);
                                if response.clicked() {
                                    job = Some(Job::CloseTicket(ticket.id.clone()));
                                }
                            });
                        }
                    } else if self.business.new_ticket {
                        ui.add_enabled_ui(!busy && self.business.loaded, |ui| {
                            ui.label(
                                RichText::new(theme::tr("问题分类"))
                                    .size(12.0)
                                    .color(muted()),
                            );
                            egui::ComboBox::from_id_salt("ticket-category")
                                .width(240.0)
                                .selected_text(CATEGORIES[self.business.category].1)
                                .show_ui(ui, |ui| {
                                    for (index, (_, label)) in CATEGORIES.iter().enumerate() {
                                        ui.selectable_value(
                                            &mut self.business.category,
                                            index,
                                            *label,
                                        );
                                    }
                                });
                            ui.add_space(8.0);
                            ui.label(RichText::new(theme::tr("标题")).size(12.0).color(muted()));
                            let response = ui.add(components::input(
                                &mut self.business.subject,
                                "简单描述问题",
                                false,
                                100,
                            ));
                            self.track("ticket-subject", &response);
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new(theme::tr("详细说明"))
                                    .size(12.0)
                                    .color(muted()),
                            );
                            let response = ui.add(
                                egui::TextEdit::multiline(&mut self.business.body)
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(5)
                                    .char_limit(2000)
                                    .hint_text(theme::tr("请勿提交密码、私钥或支付凭据。")),
                            );
                            self.track("ticket-body", &response);
                        });
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            let response = ui.add_enabled(
                                !busy
                                    && self.business.loaded
                                    && !self.business.subject.trim().is_empty()
                                    && !self.business.body.trim().is_empty(),
                                components::primary("提交工单"),
                            );
                            self.track("ticket-submit", &response);
                            if response.clicked() {
                                job = Some(Job::NewTicket(NewTicket {
                                    category: CATEGORIES[self.business.category].0.into(),
                                    subject: self.business.subject.clone(),
                                    body: self.business.body.clone(),
                                }));
                            }
                            if ui.add(components::ghost("返回")).clicked() {
                                self.business.new_ticket = false;
                            }
                        });
                    } else {
                        let response = ui.add_enabled(
                            !busy && self.business.loaded,
                            components::primary("新建工单"),
                        );
                        self.track("ticket-new", &response);
                        if response.clicked() {
                            self.business.new_ticket = true;
                        }
                        ui.add_space(12.0);
                        egui::ScrollArea::vertical()
                            .id_salt("ticket-list")
                            .max_height(320.0)
                            .show(ui, |ui| {
                                if self.business.loaded && self.business.tickets.is_empty() {
                                    ui.label(
                                        RichText::new(theme::tr(
                                            "没有工单。有问题可以联系支持团队。",
                                        ))
                                        .size(13.0)
                                        .color(muted()),
                                    );
                                }
                                for ticket in self.business.tickets.clone() {
                                    let response = ui.add_enabled(
                                        !busy,
                                        components::ghost(&format!(
                                            "{}  ·  {}",
                                            ticket.subject,
                                            if ticket.status == "closed" {
                                                "已关闭"
                                            } else {
                                                "待处理"
                                            }
                                        )),
                                    );
                                    self.track(&format!("ticket-open-{}", ticket.id), &response);
                                    if response.clicked() {
                                        job = Some(Job::TicketDetail(ticket.id));
                                    }
                                }
                            });
                    }
                });
            if response.should_close() {
                self.business.support_open = false;
            }
        }
        if let Some(job) = job {
            self.start(job, ctx);
        }
    }
}
