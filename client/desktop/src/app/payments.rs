//! Account checkout modal. All requests use the existing device-authenticated
//! worker. Closing / a browser return cannot mark an order paid or add time.
use super::*;
use crate::payment::{Checkout, Options, Provider};
use remote_link_client::Result;
use remote_link_protocol::Order;

pub(super) struct State {
    pub order: Option<Order>,
    pub options: Option<Options>,
    pub provider: Provider,
    pub checkout: Option<Checkout>,
    pub manual: Option<crate::payment::ManualCheckout>,
    pub buyer_note: String,
    pub texture: Option<egui::TextureHandle>,
    pub error: Option<String>,
    pub checked: Option<Instant>,
}
impl Default for State {
    fn default() -> Self {
        Self {
            order: None,
            options: None,
            provider: Provider::Wechat,
            checkout: None,
            manual: None,
            buyer_note: String::new(),
            texture: None,
            error: None,
            checked: None,
        }
    }
}
impl State {
    pub fn accept_manual(
        &mut self,
        value: crate::payment::ManualCheckout,
        ctx: &egui::Context,
    ) -> Result<()> {
        let Some(order) = &self.order else {
            return Ok(());
        };
        value.validate(order)?;
        if self
            .manual
            .as_ref()
            .is_none_or(|m| m.image_png != value.image_png)
        {
            self.texture = Some(ctx.load_texture(
                "manual-receipt",
                value.image()?,
                egui::TextureOptions::LINEAR,
            ));
        }
        if self
            .manual
            .as_ref()
            .is_none_or(|m| m.status != value.status)
        {
            self.buyer_note = value.buyer_note.clone();
        }
        self.provider = value.provider;
        self.checkout = None;
        self.manual = Some(value);
        self.error = None;
        self.checked = Some(Instant::now());
        Ok(())
    }
    pub fn accept(&mut self, value: Checkout, now: i64, ctx: &egui::Context) -> Result<()> {
        let Some(order) = self.order.as_ref() else {
            return Ok(());
        };
        value.validate(order, self.provider, now)?;
        if !self
            .options
            .as_ref()
            .is_some_and(|options| options.providers.contains(&value.provider))
        {
            return Err("此付款方式尚未开放，请重新读取付款方式".into());
        }
        self.texture =
            Some(ctx.load_texture("payment-qr", value.qr()?, egui::TextureOptions::NEAREST));
        self.checkout = Some(value);
        self.error = None;
        Ok(())
    }
    pub fn synchronize(&mut self, orders: &[Order]) {
        let Some(order) = &mut self.order else { return };
        if let Some(value) = orders
            .iter()
            .find(|value| value.id == order.id && value.account_id == order.account_id)
        {
            *order = value.clone();
            if order.status != "pending" {
                self.checkout = None;
                self.manual = None;
                self.texture = None;
                self.error = None;
            }
        }
        self.checked = Some(Instant::now());
    }
}

impl DesktopApp {
    fn manual_payment_controls(
        &mut self,
        ui: &mut egui::Ui,
        order: &Order,
        busy: bool,
    ) -> Option<Job> {
        let Some(receipt) = self.payment.manual.clone() else {
            ui.label(
                RichText::new("扫码后提交付款信息，等待管理员核实到账。")
                    .size(12.0)
                    .color(muted()),
            );
            let start = ui.add_enabled(!busy, components::primary("查看收款码"));
            self.track("manual-start", &start);
            return start.clicked().then(|| Job::ManualLoad {
                order: order.clone(),
                provider: Some(self.payment.provider),
            });
        };
        let status = match receipt.status.as_str() {
            "submitted" => "待核款 · 请勿重复付款",
            "rejected" => "已退回 · 请补充付款信息",
            "confirmed" => "已确认 · 正在刷新权益",
            _ => "人工核款 · 管理员确认到账后开通",
        };
        ui.label(RichText::new(status).size(13.0).color(blue()));
        ui.label(RichText::new(format!("收款人：{}", receipt.payee)).size(12.0));
        if receipt.status == "awaiting" {
            if receipt.can_pay {
                if let Some(texture) = &self.payment.texture {
                    ui.vertical_centered(|ui| {
                        ui.add(
                            egui::Image::new((texture.id(), texture.size_vec2()))
                                .max_size(Vec2::splat(180.0)),
                        );
                    });
                }
                ui.label(
                    RichText::new("请核对收款人和金额，备注订单尾号，勿重复支付。")
                        .size(12.0)
                        .color(muted()),
                );
            } else {
                ui.label(
                    RichText::new(
                        "此收款码已停用或更换。未付款请返回重新下单；已付款仍可提交核款。",
                    )
                    .size(12.0)
                    .color(alert()),
                );
            }
        }
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "订单尾号：{}",
                    &order.id[order.id.len().saturating_sub(12)..]
                ))
                .size(12.0),
            );
            let copy = ui.add(components::ghost("复制订单号"));
            self.track("manual-order-copy", &copy);
            if copy.clicked() {
                ui.ctx().copy_text(order.id.clone());
            }
        });
        if !receipt.reviewer_note.is_empty() {
            ui.label(
                RichText::new(&receipt.reviewer_note)
                    .size(12.0)
                    .color(alert()),
            );
        }
        if matches!(receipt.status.as_str(), "awaiting" | "rejected") {
            ui.label(RichText::new("付款信息（交易号、付款人和付款时间）").size(12.0));
            let input = ui.add(
                egui::TextEdit::singleline(&mut self.payment.buyer_note)
                    .char_limit(200)
                    .desired_width(f32::INFINITY)
                    .hint_text("仅用于核款，不要填写密码"),
            );
            self.track("manual-buyer-note", &input);
            let send = ui.add_enabled(
                !busy && self.payment.buyer_note.trim().chars().count() >= 6,
                components::primary("已付款，提交核款"),
            );
            self.track("manual-submit", &send);
            return send.clicked().then(|| Job::ManualSubmit {
                order: order.clone(),
                note: self.payment.buyer_note.trim().to_owned(),
            });
        }
        if receipt.status == "submitted" {
            ui.label(
                RichText::new("已提交付款信息，核实后会更新使用期限。此状态不代表已到账。")
                    .size(12.0)
                    .color(muted()),
            );
        }
        None
    }

    pub(super) fn close_payment(&mut self) {
        // A checkout waiting behind an ordinary background poll should not
        // execute after its window has been closed. In-flight HTTP work has a
        // bounded deadline; its late reply is ignored by State::accept.
        let order = self.payment.order.as_ref().map(|order| order.id.as_str());
        if self.queued.as_ref().is_some_and(|job| match job {
            Job::PaymentOptions => true,
            Job::Checkout { order: value, .. }
            | Job::PaymentCheck { order: value, .. }
            | Job::ManualLoad { order: value, .. }
            | Job::ManualSubmit { order: value, .. } => Some(value.id.as_str()) == order,
            _ => false,
        }) {
            self.queued = None;
        }
        self.payment = Default::default();
    }

    pub(super) fn open_payment(&mut self, order: Order, ctx: &egui::Context) {
        if self
            .session
            .as_ref()
            .is_none_or(|s| s.account.id != order.account_id)
            || order.status != "pending"
            || self.user_action_busy()
        {
            return;
        }
        self.payment = State {
            order: Some(order),
            ..Default::default()
        };
        self.start(Job::PaymentOptions, ctx);
    }

    pub(super) fn show_payment_dialog(&mut self, ctx: &egui::Context) {
        if self.session.is_none() || self.payment.order.is_none() {
            return;
        }
        let busy = self.user_action_busy();
        let mut close = false;
        let mut job = None;
        let response = egui::Modal::new(egui::Id::new("checkout-modal"))
            .frame(
                egui::Frame::new()
                    .fill(theme::palette().bg_card)
                    .stroke(Stroke::new(1.0, border()))
                    .corner_radius(12)
                    .inner_margin(24),
            )
            .show(ctx, |ui| {
                // The modal Area starts with a 400px height. A ScrollArea
                // otherwise keeps that initial viewport even when its form
                // grows; offscreen buttons could be mistaken for backdrop.
                ui.set_width(380.0);
                ui.set_max_height((ctx.content_rect().height() - 96.0).max(300.0));
                egui::ScrollArea::vertical()
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                    .max_height((ctx.content_rect().height() - 96.0).max(300.0))
                    .show(ui, |ui| {
                        ui.set_width(380.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(theme::tr("套餐付款")).font(theme::brand_font(18.0)),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let response = components::icon_button(
                                        ui,
                                        Icon::Close,
                                        "关闭付款窗口",
                                        true,
                                    );
                                    self.track("payment-close", &response);
                                    close |= response.clicked();
                                    if busy {
                                        ui.add(egui::Spinner::new().size(14.0));
                                    }
                                },
                            );
                        });
                        ui.add_space(16.0);
                        let Some(order) = self.payment.order.clone() else {
                            return;
                        };
                        if order.status == "paid" {
                            components::icon(ui, Icon::Check, 32.0, green());
                            ui.label(
                                RichText::new(theme::tr("付款已确认"))
                                    .font(theme::brand_font(18.0)),
                            );
                            ui.label(
                                RichText::new(theme::tr("服务权益已更新。以服务器订单记录为准。"))
                                    .size(12.0)
                                    .color(muted()),
                            );
                            ui.add_space(20.0);
                            let response = ui.add(components::primary("返回账户"));
                            self.track("payment-return", &response);
                            if response.clicked() {
                                self.page = Page::Account;
                                close = true;
                            }
                            return;
                        }
                        if order.status != "pending" {
                            ui.label(
                                RichText::new(theme::tr("此订单不能继续付款，请刷新订单。"))
                                    .color(alert()),
                            );
                            return;
                        }
                        let name = self
                            .snapshot
                            .as_ref()
                            .and_then(|s| s.plans.iter().find(|p| p.id == order.plan_id))
                            .map_or("Remote Link 服务套餐", |p| p.name.as_str());
                        ui.label(RichText::new(name).font(theme::emphasis(14.0)));
                        ui.label(
                            RichText::new(format!(
                                "¥{}.{:02}",
                                order.amount_cents / 100,
                                order.amount_cents % 100
                            ))
                            .font(theme::brand_font(28.0))
                            .color(blue()),
                        );
                        ui.label(
                            RichText::new(theme::tr("一次性付款 · 不自动续费"))
                                .size(12.0)
                                .color(muted()),
                        );
                        ui.add_space(16.0);
                        ui.horizontal(|ui| {
                            for provider in [Provider::Wechat, Provider::Alipay] {
                                let allowed = self
                                    .payment
                                    .options
                                    .as_ref()
                                    .is_some_and(|o| o.available().contains(&provider));
                                let selected = self.payment.provider == provider;
                                let response = ui
                                    .add_enabled(
                                        allowed && !busy && self.payment.manual.is_none(),
                                        egui::Button::new(provider.name())
                                            .fill(if selected {
                                                theme::palette().selection
                                            } else {
                                                theme::palette().bg_subtle
                                            })
                                            .stroke(Stroke::new(
                                                1.0,
                                                if selected { blue() } else { border() },
                                            ))
                                            .corner_radius(7)
                                            .min_size(Vec2::new(176.0, 36.0)),
                                    )
                                    .on_disabled_hover_text(if self.payment.manual.is_some() {
                                        theme::tr("此订单已选定收款方式，更换请重新下单")
                                    } else {
                                        theme::tr("此付款方式尚未开放")
                                    });
                                self.track(&format!("payment-{}", provider.key()), &response);
                                if response.clicked() {
                                    self.payment.provider = provider;
                                    self.payment.checkout = None;
                                    self.payment.texture = None;
                                    self.payment.error = None;
                                }
                            }
                        });
                        ui.add_space(12.0);
                        let configured = self
                            .payment
                            .options
                            .as_ref()
                            .is_some_and(|o| !o.available().is_empty());
                        let manual_mode = self.payment.manual.is_some()
                            || self
                                .payment
                                .options
                                .as_ref()
                                .is_some_and(|o| !o.manual_providers.is_empty());
                        if manual_mode {
                            job = self.manual_payment_controls(ui, &order, busy);
                        } else if !configured {
                            ui.label(
                                RichText::new(if self.payment.options.is_none() && busy {
                                    "正在读取付款方式…"
                                } else {
                                    "在线付款尚未开放。可通过工单联系运营者。"
                                })
                                .size(12.0)
                                .color(muted()),
                            );
                            let response = ui.add_enabled(!busy, components::ghost("重新读取"));
                            self.track("payment-options-refresh", &response);
                            if response.clicked() {
                                job = Some(Job::PaymentOptions);
                            }
                            let history =
                                ui.add_enabled(!busy, components::ghost("查看已提交的人工付款"));
                            self.track("manual-history", &history);
                            if history.clicked() {
                                job = Some(Job::ManualLoad {
                                    order: order.clone(),
                                    provider: None,
                                });
                            }
                        } else if let Some(checkout) = self.payment.checkout.clone() {
                            if checkout.expires_at <= Utc::now().timestamp() {
                                ui.label(
                            RichText::new(theme::tr(
                                "二维码已过期。请先刷新付款状态；未付款可返回套餐重新下单。",
                            ))
                            .size(12.0)
                            .color(alert()),
                        );
                                let response = ui.add(components::ghost("返回套餐"));
                                self.track("payment-expired-return", &response);
                                if response.clicked() {
                                    self.open_billing(views::BillingTab::Plans);
                                    close = true;
                                }
                            } else {
                                if let Some(texture) = &self.payment.texture {
                                    ui.vertical_centered(|ui| {
                                        ui.add(
                                            egui::Image::new((texture.id(), texture.size_vec2()))
                                                .fit_to_exact_size(Vec2::splat(208.0)),
                                        );
                                        ui.label(
                                            RichText::new(theme::tr(
                                                if checkout.provider == Provider::Wechat {
                                                    "使用微信扫一扫"
                                                } else {
                                                    "使用支付宝扫一扫"
                                                },
                                            ))
                                            .size(12.0)
                                            .color(muted()),
                                        );
                                    });
                                }
                            }
                            ui.add_space(12.0);
                            ui.label(
                                RichText::new(theme::tr("支付成功后自动开通，无需提交凭证。"))
                                    .size(12.0)
                                    .color(muted()),
                            );
                        } else {
                            let response = ui.add_enabled(!busy, components::primary("立即支付"));
                            self.track("payment-start", &response);
                            if response.clicked() {
                                job = Some(Job::Checkout {
                                    order: order.clone(),
                                    provider: self.payment.provider,
                                });
                            }
                        }
                        if let Some(error) = &self.payment.error {
                            ui.add_space(8.0);
                            ui.label(RichText::new(error).size(12.0).color(alert()));
                        }
                        ui.add_space(16.0);
                        ui.horizontal(|ui| {
                            let response =
                                ui.add_enabled(!busy, components::secondary("刷新订单状态"));
                            self.track("payment-status-refresh", &response);
                            if response.clicked() {
                                job = Some(if self.payment.manual.is_some() {
                                    Job::ManualLoad {
                                        order: order.clone(),
                                        provider: None,
                                    }
                                } else if configured && !manual_mode {
                                    Job::PaymentCheck {
                                        order: order.clone(),
                                        provider: self.payment.provider,
                                    }
                                } else {
                                    Job::Refresh
                                });
                            }
                            let response = ui.add(components::ghost("返回"));
                            self.track("payment-return", &response);
                            if response.clicked() {
                                close = true;
                            }
                        });
                    });
            });
        if response.should_close() || close {
            self.close_payment();
        } else if let Some(job) = job {
            self.payment.error = None;
            self.start(job, ctx);
        } else if (self.payment.checkout.is_some() || self.payment.manual.is_some())
            && !busy
            && self
                .payment
                .checked
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
        {
            self.payment.checked = Some(Instant::now());
            if let Some(order) = self.payment.order.clone().filter(|o| o.status == "pending") {
                self.start(
                    if self.payment.manual.is_some() {
                        Job::ManualLoad {
                            order,
                            provider: None,
                        }
                    } else {
                        Job::PaymentCheck {
                            order,
                            provider: self.payment.provider,
                        }
                    },
                    ctx,
                );
            }
            self.pending_background = true; // Stable modal, no page banner/poll flicker.
        }
        ctx.request_repaint_after(Duration::from_secs(1));
    }
}
