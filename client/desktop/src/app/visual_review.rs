//! Developer-only, offline native visual review. Never ships in the binary.
//! Synthetic data are not logged-in accounts or P2P acceptance evidence.
use super::*;
use remote_link_protocol::{Account, DeviceSession, Order, Permissions, Plan, Role};
use std::{fs, path::PathBuf};

struct Case {
    name: &'static str,
    page: Page,
    size: [f32; 2],
    signed_in: bool,
}

struct Review {
    app: DesktopApp,
    output: PathBuf,
    cases: Vec<Case>,
    index: usize,
    frames: usize,
    requested: bool,
    case_started: Instant,
    pending_fixture: Option<mpsc::Sender<Result<Reply, Failure>>>,
    mail_input_sent: bool,
}

impl Review {
    fn prepare_case(&mut self, ctx: &egui::Context) {
        if let Some((id, _)) = self.app.main_scroll {
            if let Some(mut state) = egui::scroll_area::State::load(ctx, id) {
                state.offset = Vec2::ZERO;
                state.store(ctx, id);
            }
        }
        let case = &self.cases[self.index];
        self.app.config.local.appearance = if case.name.ends_with("-dark") {
            crate::config::Appearance::Dark
        } else {
            crate::config::Appearance::Light
        };
        self.app.config.local.language = if case.name.ends_with("-english") {
            crate::config::Language::English
        } else {
            crate::config::Language::Chinese
        };
        self.app.clear_session();
        self.app.queued = None;
        self.app.pending = None;
        self.app.pending_lan_toggle = None;
        self.pending_fixture = None;
        self.app.authentication.email.clear();
        self.app.authentication.options_checked = true;
        self.app.authentication.options_loading = false;
        self.app.authentication.options_error = None;
        self.app.authentication.options.providers.clear();
        self.app.billing_tab = if case.name == "billing-orders" {
            super::views::BillingTab::Orders
        } else {
            super::views::BillingTab::Plans
        };
        self.app.remote_enabled = true;
        self.app.page = case.page;
        self.app.register = matches!(
            case.name,
            "register"
                | "mail-code"
                | "mail-code-single"
                | "mail-code-paste"
                | "mail-queued"
                | "mail-failed"
                | "native-captcha"
                | "native-captcha-dark"
                | "native-captcha-expired"
        );
        self.app.auth_open = matches!(
            case.name,
            "login"
                | "login-loading"
                | "register"
                | "providers"
                | "providers-error"
                | "providers-loading"
                | "providers-available"
                | "providers-google-unavailable"
                | "recover"
                | "mail-code"
                | "mail-code-single"
                | "mail-code-paste"
                | "mail-queued"
                | "mail-failed"
                | "new-password"
                | "external-register"
                | "native-captcha"
                | "native-captcha-dark"
                | "native-captcha-expired"
        );
        self.app.auth_tab = match case.name {
            "providers"
            | "providers-error"
            | "providers-loading"
            | "providers-available"
            | "providers-google-unavailable"
            | "external-register" => super::views::AuthTab::Providers,
            "recover" | "new-password" => super::views::AuthTab::Recover,
            _ => super::views::AuthTab::Account,
        };
        if case.name == "providers-error" {
            self.app.authentication.options_error = Some("登录方式读取失败，请重试。".into());
        }
        if case.name == "providers-google-unavailable" {
            self.app.provider_login("google", ctx);
        }
        if matches!(case.name, "providers-loading" | "login-loading") {
            self.app.authentication.options_loading = true;
        }
        if case.name == "providers-available" {
            self.app
                .authentication
                .options
                .providers
                .insert("google".into(), true);
        }
        if case.name == "external-register" {
            self.app.authentication.preview_external_registration();
        }
        if case.name.starts_with("native-captcha") {
            self.app
                .authentication
                .preview_native(case.name.ends_with("-expired"));
        }
        if matches!(
            case.name,
            "mail-code" | "mail-code-single" | "mail-code-paste" | "new-password"
        ) {
            self.app.authentication.email = "preview@example.invalid".into();
            self.app
                .authentication
                .preview_challenge(if case.name == "new-password" {
                    super::authentication::Purpose::Reset
                } else {
                    super::authentication::Purpose::Register
                });
        }
        if matches!(case.name, "mail-queued" | "mail-failed") {
            self.app.authentication.email = "preview@example.invalid".into();
            self.app
                .authentication
                .preview_delivery(case.name.trim_start_matches("mail-"));
        }
        self.app.settings_tab = match case.name {
            "settings-connection" => super::views::SettingsTab::Connection,
            "settings-bottom" => super::views::SettingsTab::Lan,
            "settings-security" => super::views::SettingsTab::Security,
            _ => super::views::SettingsTab::General,
        };
        self.app.connect_open = matches!(
            case.name,
            "connect-dialog"
                | "connecting"
                | "verifying"
                | "session-parameters"
                | "view-parameters"
                | "session-opening"
        );
        self.app.chat_dialog = false;
        self.app.business = Default::default();
        match case.name {
            "promotion-chat" | "promotion-chat-dark" => self.app.business.promotion.preview(5.0),
            "promotion-network" | "promotion-network-dark" => {
                self.app.business.promotion.preview(9.0)
            }
            _ => (),
        }
        self.app.business.loaded = true;
        self.app.business.last_sync = Some(Instant::now());
        self.app.business.profile_open = case.name == "profile";
        self.app.business.support_open = matches!(
            case.name,
            "support-empty" | "support-new" | "support-ticket"
        );
        self.app.business.new_ticket = case.name == "support-new";
        self.app.business.category = 4;
        if case.name == "profile" {
            self.app.business.profile.display_name = "chengpeng".into();
            self.app.business.profile.contact_email = "preview@example.invalid".into();
        }
        if case.name == "support-new" {
            self.app.business.subject = "广告合作咨询".into();
            self.app.business.body = "希望了解广告展示位置与合作方式。".into();
        }
        if case.name == "support-ticket" {
            self.app.business.ticket = Some(remote_link_protocol::Ticket {
                id: "e".repeat(32),
                account_id: 1,
                category: "advertising".into(),
                subject: "广告合作咨询".into(),
                status: "open".into(),
                created_at: 1,
                updated_at: 2,
            });
            self.app.business.messages = vec![
                remote_link_protocol::TicketMessage {
                    id: "a".repeat(32),
                    author_id: 1,
                    staff: false,
                    body: "希望了解广告展示位置与合作方式。".into(),
                    created_at: 1,
                },
                remote_link_protocol::TicketMessage {
                    id: "b".repeat(32),
                    author_id: 2,
                    staff: true,
                    body: "已收到。请提供素材类型和期望投放时间。".into(),
                    created_at: 2,
                },
            ];
        }
        self.app.guest_token = (!case.signed_in).then(|| "offline-fixture-not-a-capability".into());
        self.app.notice = None;
        self.app.remote_error = None;
        self.app.pending_desktop_connect = case.name == "connecting";
        if matches!(
            case.name,
            "connecting"
                | "verifying"
                | "session-parameters"
                | "view-parameters"
                | "session-opening"
        ) {
            let mode = if case.name == "view-parameters" {
                Mode::View
            } else {
                Mode::Desktop
            };
            self.app.connection.attempt = Some(super::connection::Attempt {
                id: "e".repeat(32),
                device_id: "123456789".into(),
                mode,
                phase: match case.name {
                    "verifying" => "verifying",
                    "session-parameters" | "view-parameters" => "ready",
                    "session-opening" => "opening",
                    _ => "secure",
                }
                .into(),
                acknowledged: true,
                observed: true,
                error: None,
                expires_in: 85,
                control: mode == Mode::Desktop,
                clipboard: mode == Mode::Desktop,
            });
        }
        self.app.remote_status = Some(Status {
            device_id: "100000001".into(),
            name: "Home-PC".into(),
            verification_code: Some("ABCD2345".into()),
            code_enabled: case.signed_in,
            passwordless: case.signed_in,
            services: case.signed_in,
            code_seconds: 600,
            exported_networks: vec!["192.168.1.0/24".into()],
            ..Default::default()
        });
        self.app.remote_id = "123 456 789".into();
        self.app.remote_code = "ABCD2345".into();
        self.app.show_remote_code = case.name.starts_with("remote-code-visible");
        if self.app.show_remote_code {
            self.app.remote_status.as_mut().unwrap().verification_code = Some("M8WK2R7Q".into());
        }
        self.app.requested_networks.clear();
        self.app.exported_networks = "192.168.1.0/24".into();
        self.app.networks_initialized = true;
        self.app.config.recent = [
            ("128018332", "Workstation-01"),
            ("394881201", "Jetson-NX"),
            ("456789123", "Home-PC"),
        ]
        .into_iter()
        .map(|(id, name)| crate::config::RecentDevice {
            device_id: id.into(),
            name: name.into(),
            connected_at: Utc::now().timestamp() - 120,
            account_id: case.signed_in.then_some(1),
        })
        .collect();
        self.app.network_info = Some(crate::bootstrap::NetworkInfo {
            interface: "eth0".into(),
            address: "192.168.1.12/24".into(),
            gateway: Some("192.168.1.1".into()),
        });
        if case.signed_in {
            self.app.session = Some(Session {
                token: "offline-visual-fixture-not-a-capability".into(),
                expires_at: i64::MAX,
                account: Account {
                    public_id: "834726190582".into(),
                    id: 1,
                    username: "chengpeng".into(),
                    role: Role::User,
                    enabled: true,
                    permissions: Permissions::default(),
                    max_devices: 3,
                    service_expires_at: None,
                    invite_code: "RL-ABCDEFGHJK".into(),
                    referrer_id: None,
                    invited_count: 0,
                },
            });
            self.app.remote_status.as_mut().unwrap().peers = vec![
                remote::Peer {
                    device_id: "128018332".into(),
                    name: "Workstation-01".into(),
                    passwordless: true,
                    services: true,
                    desktop_available: true,
                    exported_networks: vec!["192.168.1.0/24".into()],
                },
                remote::Peer {
                    device_id: "394881201".into(),
                    name: "Jetson-NX".into(),
                    passwordless: false,
                    services: true,
                    desktop_available: true,
                    exported_networks: vec!["192.168.1.0/24".into()],
                },
            ];
        }
        if case.name.starts_with("devices-lan") {
            let status = self.app.remote_status.as_mut().unwrap();
            status.peers.push(remote::Peer {
                device_id: "456789123".into(),
                name: "Office-PC".into(),
                passwordless: false,
                services: true,
                desktop_available: true,
                exported_networks: vec!["192.168.10.0/24".into()],
            });
            let target = remote::LanTarget {
                device_id: "128018332".into(),
                name: "Workstation-01".into(),
            };
            status.lan_selected_target = Some(target.clone());
            status.lan_active = !case.name.ends_with("-paused");
            status.lan_state = if status.lan_active {
                "connected"
            } else {
                "paused"
            }
            .into();
            status.lan_connected_target = status.lan_active.then_some(target);
            if case.name.ends_with("-working") {
                // An inert channel paints pending state without submitting
                // any job (draw also polls the ordinary worker).
                let (sender, receiver) = mpsc::channel();
                self.pending_fixture = Some(sender);
                self.app.pending = Some(receiver);
                self.app.pending_background = false;
                self.app.pending_lan_toggle = Some(false);
            }
        }
        if case.signed_in {
            self.app.snapshot = Some(worker::Snapshot {
                account: self.app.session.as_ref().unwrap().account.clone(),
                devices: vec![DeviceSession {
                    device_id: self.app.config.preferences.installation_id.clone(),
                    expires_at: Utc::now().timestamp() + 86400,
                }],
                plans: vec![Plan {
                    id: "visual-plan".into(),
                    name: "个人套餐".into(),
                    amount_cents: 990,
                    max_devices: 1,
                    service_days: None,
                    service_months: Some(6),
                    enabled: true,
                }],
                orders: vec![Order {
                    id: "a".repeat(64),
                    account_id: 1,
                    plan_id: "visual-plan".into(),
                    amount_cents: 990,
                    max_devices: 1,
                    currency: "CNY".into(),
                    status: "pending".into(),
                    created_at: Utc::now().timestamp(),
                    paid_at: None,
                    service_days: None,
                    service_months: Some(6),
                }],
            });
        }
        if case.name.starts_with("payment-") {
            self.app.payment = super::payments::State {
                order: Some(self.app.snapshot.as_ref().unwrap().orders[0].clone()),
                options: Some(crate::payment::Options {
                    providers: if case.name == "payment-unconfigured" {
                        vec![]
                    } else {
                        vec![
                            crate::payment::Provider::Wechat,
                            crate::payment::Provider::Alipay,
                        ]
                    },
                    automatic_renewal: false,
                    manual_providers: vec![],
                }),
                checked: Some(Instant::now()),
                ..Default::default()
            };
            if matches!(
                case.name,
                "payment-wechat" | "payment-alipay" | "payment-expired"
            ) {
                let provider = if case.name != "payment-alipay" {
                    crate::payment::Provider::Wechat
                } else {
                    crate::payment::Provider::Alipay
                };
                self.app.payment.provider = provider;
                self.app
                    .payment
                    .accept(
                        crate::payment::Checkout {
                            provider,
                            order_id: "a".repeat(64),
                            amount_cents: 990,
                            currency: "CNY".into(),
                            checkout_url: if provider == crate::payment::Provider::Wechat {
                                "weixin://wxpay/bizpayurl/up?pr=offline-visual-not-payment".into()
                            } else {
                                "https://qr.alipay.com/offline_visual_not_payment".into()
                            },
                            expires_at: Utc::now().timestamp() + 300,
                        },
                        Utc::now().timestamp(),
                        ctx,
                    )
                    .unwrap();
                if case.name == "payment-expired" {
                    self.app.payment.checkout.as_mut().unwrap().expires_at =
                        Utc::now().timestamp() - 1;
                }
            } else if case.name == "payment-success" {
                self.app.payment.order.as_mut().unwrap().status = "paid".into();
            } else if case.name == "payment-error" {
                self.app.payment.error = Some("支付平台暂不可用；未确认收款，请稍后重试。".into());
            } else if case.name.starts_with("payment-manual-") {
                self.app.payment.options = Some(crate::payment::Options {
                    manual_providers: vec![crate::payment::Provider::Alipay],
                    ..Default::default()
                });
                let mut value =
                    crate::payment::manual_fixture(self.app.payment.order.as_ref().unwrap())
                        .unwrap();
                if case.name == "payment-manual-submitted" {
                    value.status = "submitted".into();
                    value.buyer_note = "测试付款信息，不涉及真实支付".into();
                } else if case.name == "payment-manual-rejected" {
                    value.status = "rejected".into();
                    value.reviewer_note = "请补充账单中的完整交易号".into();
                }
                self.app.payment.accept_manual(value, ctx).unwrap();
            }
        }
        if case.name.starts_with("password-change") {
            self.app.open_password_change();
            if case.name.contains("error") {
                self.app.password_change.error = Some("原密码错误或暂时锁定，请稍后重试".into());
            }
        }
        if case.page == Page::Chat && case.name != "chat-empty" {
            self.app.remote_status.as_mut().unwrap().chat = remote::ChatStatus {
                channels: vec![remote::ChatChannel {
                    chat_id: "visual-chat".into(),
                    device_id: "128018332".into(),
                    connected: true,
                }],
                messages: vec![
                    remote::ChatMessage {
                        chat_id: "visual-chat".into(),
                        id: "1".into(),
                        text: "可以远程处理一下吗？".into(),
                        outgoing: true,
                        read: true,
                        ..Default::default()
                    },
                    remote::ChatMessage {
                        chat_id: "visual-chat".into(),
                        id: "2".into(),
                        text: "可以，设备已经准备好了。".into(),
                        outgoing: false,
                        read: true,
                        ..Default::default()
                    },
                ],
            };
        }
        if case.name == "connection-error" {
            self.app.remote_error = Some("offline visual fixture".into());
            self.app.notice = Some(("连接失败，请确认对方在线后重试。".into(), true));
        }
        if case.name == "device-loading" {
            self.app.remote_status = None;
        }
        if case.name == "device-name" {
            self.app.device_name_edit = Some("办公室工作站".into());
        }
        if case.name == "consent" {
            self.app.confirmation = Some(Confirmation::RemotePreferences(Preferences {
                code_enabled: true,
                passwordless: true,
                services: true,
                exported_networks: vec!["192.168.1.0/24".into()],
            }));
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(case.size.into()));
        self.frames = 0;
        self.requested = false;
        self.mail_input_sent = false;
        self.case_started = Instant::now();
    }
}

impl eframe::App for Review {
    fn raw_input_hook(&mut self, ctx: &egui::Context, input: &mut egui::RawInput) {
        // No mouse/keyboard/assistive input can invoke business callbacks here.
        input
            .events
            .retain(|event| matches!(event, egui::Event::Screenshot { .. }));
        input.events.push(egui::Event::PointerGone);
        // Explicit synthetic events only. No clipboard, real mail, account,
        // or verification submission is used by this native regression.
        if self.frames >= 4 && !self.mail_input_sent {
            if let Some(event) = match self.cases.get(self.index).map(|case| case.name) {
                Some("mail-code-single") => Some(egui::Event::Text("1".into())),
                Some("mail-code-paste") => Some(egui::Event::Paste("120456".into())),
                _ => None,
            } {
                ctx.memory_mut(|m| m.request_focus(egui::Id::new(("auth-mail-code", 0_usize))));
                input.events.push(event);
                self.mail_input_sent = true;
            }
        }
        if self
            .cases
            .get(self.index)
            .is_some_and(|case| case.name == "devices-lan-hover")
        {
            if let Some(button) = self.app.controls.get("lan-toggle") {
                input
                    .events
                    .push(egui::Event::PointerMoved(button.center()));
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        if self.index == self.cases.len() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        for event in ui.input(|i| i.events.clone()) {
            if let egui::Event::Screenshot { image, .. } = event {
                let case = &self.cases[self.index];
                let pixels: Vec<_> = image.pixels.iter().flat_map(Color32::to_array).collect();
                let path = self.output.join(format!(
                    "{}-{}x{}.png",
                    case.name, case.size[0] as u32, case.size[1] as u32
                ));
                image::save_buffer(
                    &path,
                    &pixels,
                    image.size[0] as u32,
                    image.size[1] as u32,
                    image::ColorType::Rgba8,
                )
                .unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
                }
                self.index += 1;
                if self.index == self.cases.len() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    return;
                }
                self.prepare_case(ui.ctx());
            }
        }
        // Exercise the real render path, suppressing every network polling timer.
        self.app.last_refresh = Instant::now();
        self.app.last_remote_refresh = Instant::now();
        self.app.payment.checked = Some(Instant::now());
        self.app.desktop_last_poll = Instant::now();
        self.app.desktop_checked = Some(Instant::now());
        self.app.draw(ui);
        if self.mail_input_sent {
            assert_eq!(
                self.app.authentication.code,
                match self.cases[self.index].name {
                    "mail-code-single" => "1",
                    "mail-code-paste" => "120456",
                    _ => unreachable!(),
                }
            );
        }
        assert_eq!(self.app.pending.is_some(), self.pending_fixture.is_some());
        assert!(self.app.desktop_watch.is_none());
        let expected = self.cases[self.index].size;
        let actual = ui
            .input(|i| i.viewport().inner_rect.map(|rect| rect.size()))
            .unwrap_or(ui.max_rect().size());
        // X11 applies resize commands asynchronously; review only settled frames.
        let settled = (actual.x - expected[0]).abs() < 1.0 && (actual.y - expected[1]).abs() < 1.0;
        if settled {
            if let Some(logout) = self.app.controls.get("logout") {
                assert!(logout.max.y <= actual.y - 12.0, "sidebar footer clipped");
            }
            if self.cases[self.index].name.ends_with("-bottom") && self.frames == 0 {
                let id = self.app.main_scroll.unwrap().0;
                let mut state = egui::scroll_area::State::load(ui.ctx(), id).unwrap();
                state.offset.y = 10_000.0;
                state.store(ui.ctx(), id);
            }
            if let Some(button) = self.app.controls.get("remote-connect") {
                assert!(button.max.x <= actual.x);
                assert!(button.max.y <= actual.y);
            }
            self.frames += 1;
        } else {
            assert!(
                self.case_started.elapsed() < Duration::from_secs(10),
                "native resize did not settle"
            );
            self.frames = 0;
        }
        if self.frames >= 6 && !self.requested {
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
            self.requested = true;
        }
        ui.ctx().request_repaint_after(Duration::from_millis(100));
    }
}

#[test]
#[ignore = "explicit developer-only native visual review; requires DISPLAY and REMOTE_LINK_VISUAL_OUTPUT"]
fn native_visual_review() {
    let output = PathBuf::from(
        std::env::var_os("REMOTE_LINK_VISUAL_OUTPUT").expect("private output directory required"),
    );
    assert!(
        !output.exists(),
        "refuse to overwrite earlier review evidence"
    );
    fs::create_dir_all(&output).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&output, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut cases: Vec<_> = [
        ("remote", Page::Connect, true),
        ("devices", Page::Devices, true),
        ("devices-lan", Page::Devices, true),
        ("devices-lan-dark", Page::Devices, true),
        ("devices-lan-english", Page::Devices, true),
        ("devices-lan-paused", Page::Devices, true),
        ("devices-lan-hover", Page::Devices, true),
        ("devices-lan-working", Page::Devices, true),
        ("settings", Page::Settings, true),
        ("settings-dark", Page::Settings, true),
        ("settings-english", Page::Settings, true),
        ("remote-dark", Page::Connect, true),
        ("remote-code-visible", Page::Connect, true),
        ("remote-code-visible-dark", Page::Connect, true),
        ("promotion-chat", Page::Connect, true),
        ("promotion-chat-dark", Page::Connect, true),
        ("promotion-network", Page::Connect, true),
        ("promotion-network-dark", Page::Connect, true),
        ("remote-english", Page::Connect, true),
        ("devices-dark", Page::Devices, true),
        ("network-dark", Page::Network, true),
        ("settings-connection", Page::Settings, true),
        ("settings-security", Page::Settings, true),
        ("settings-bottom", Page::Settings, true),
        ("network", Page::Network, true),
        ("network-bottom", Page::Network, true),
        ("chat", Page::Chat, true),
        ("chat-empty", Page::Chat, true),
        ("account", Page::Account, true),
        ("password-change", Page::Account, true),
        ("password-change-dark", Page::Account, true),
        ("password-change-error", Page::Account, true),
        ("billing", Page::Billing, true),
        ("billing-orders", Page::Billing, true),
        ("login", Page::Account, false),
        ("login-loading", Page::Account, false),
        ("register", Page::Account, false),
        ("mail-code", Page::Account, false),
        ("mail-code-single", Page::Account, false),
        ("mail-code-paste", Page::Account, false),
        ("new-password", Page::Account, false),
        ("external-register", Page::Account, false),
        ("empty-devices", Page::Devices, false),
        ("guest-workspace", Page::Connect, false),
        ("guest-network", Page::Network, false),
        ("guest-chat", Page::Chat, false),
        ("guest-account", Page::Account, false),
        ("guest-settings", Page::Settings, false),
        ("providers", Page::Account, false),
        ("providers-error", Page::Account, false),
        ("providers-loading", Page::Account, false),
        ("providers-available", Page::Account, false),
        ("providers-google-unavailable", Page::Account, false),
        ("native-captcha", Page::Account, false),
        ("native-captcha-dark", Page::Account, false),
        ("native-captcha-expired", Page::Account, false),
        ("mail-queued", Page::Account, false),
        ("mail-failed", Page::Account, false),
        ("recover", Page::Account, false),
        ("connect-dialog", Page::Connect, true),
        ("connecting", Page::Connect, true),
        ("verifying", Page::Connect, true),
        ("session-parameters", Page::Connect, true),
        ("view-parameters", Page::Connect, true),
        ("session-opening", Page::Connect, true),
        ("connection-error", Page::Connect, true),
        ("device-loading", Page::Connect, false),
        ("device-name", Page::Connect, true),
        ("consent", Page::Settings, true),
        ("profile", Page::Account, true),
        ("support-empty", Page::Account, true),
        ("support-new", Page::Account, true),
        ("support-ticket", Page::Account, true),
        ("payment-unconfigured", Page::Billing, true),
        ("payment-ready", Page::Billing, true),
        ("payment-wechat", Page::Billing, true),
        ("payment-alipay", Page::Billing, true),
        ("payment-expired", Page::Billing, true),
        ("payment-success", Page::Billing, true),
        ("payment-error", Page::Billing, true),
        ("payment-manual-awaiting", Page::Billing, true),
        ("payment-manual-submitted", Page::Billing, true),
        ("payment-manual-rejected", Page::Billing, true),
    ]
    .into_iter()
    .map(|(name, page, signed_in)| Case {
        name,
        page,
        size: [1000.0, 880.0],
        signed_in,
    })
    .collect();
    for size in [
        [1280.0, 720.0],
        [1440.0, 900.0],
        [1920.0, 1080.0],
        [960.0, 640.0],
    ] {
        cases.push(Case {
            name: "remote",
            page: Page::Connect,
            size,
            signed_in: true,
        });
    }
    for (name, page, signed_in) in [
        ("remote-code-visible", Page::Connect, true),
        ("remote-code-visible-dark", Page::Connect, true),
        ("settings", Page::Settings, true),
        ("settings-dark", Page::Settings, true),
        ("settings-english", Page::Settings, true),
        ("chat", Page::Chat, true),
        ("register", Page::Account, false),
        ("login", Page::Account, false),
        ("login-loading", Page::Account, false),
        ("providers-error", Page::Account, false),
        ("providers-loading", Page::Account, false),
        ("providers-available", Page::Account, false),
        ("providers-google-unavailable", Page::Account, false),
        ("billing-orders", Page::Billing, true),
        ("native-captcha", Page::Account, false),
        ("mail-code", Page::Account, false),
        ("mail-code-single", Page::Account, false),
        ("mail-code-paste", Page::Account, false),
        ("new-password", Page::Account, false),
        ("external-register", Page::Account, false),
        ("devices", Page::Devices, true),
        ("devices-lan", Page::Devices, true),
        ("devices-lan-english", Page::Devices, true),
        ("devices-lan-paused", Page::Devices, true),
        ("profile", Page::Account, true),
        ("password-change", Page::Account, true),
        ("password-change-error", Page::Account, true),
        ("password-change-dark", Page::Account, true),
        ("support-new", Page::Account, true),
        ("support-ticket", Page::Account, true),
        ("payment-wechat", Page::Billing, true),
        ("payment-ready", Page::Billing, true),
        ("payment-alipay", Page::Billing, true),
        ("payment-manual-awaiting", Page::Billing, true),
        ("payment-manual-submitted", Page::Billing, true),
        ("payment-manual-rejected", Page::Billing, true),
        ("session-parameters", Page::Connect, true),
        ("view-parameters", Page::Connect, true),
    ] {
        cases.push(Case {
            name,
            page,
            size: [960.0, 640.0],
            signed_in,
        });
    }
    let config = Config::load(output.join("isolated-preferences"), None).unwrap();
    if let Ok(selected) = std::env::var("REMOTE_LINK_VISUAL_CASES") {
        cases.retain(|case| selected.split(',').any(|name| name == case.name));
        assert!(!cases.is_empty(), "no visual cases selected");
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 720.0])
            .with_decorations(false),
        renderer: eframe::Renderer::Glow,
        event_loop_builder: Some(Box::new(|builder| {
            winit::platform::x11::EventLoopBuilderExtX11::with_any_thread(builder, true);
        })),
        ..Default::default()
    };
    eframe::run_native(
        "Remote Link — offline visual review",
        options,
        Box::new(move |cc| {
            setup_style(&cc.egui_ctx);
            let mut review = Review {
                app: DesktopApp::new(config),
                output,
                cases,
                index: 0,
                frames: 0,
                requested: false,
                case_started: Instant::now(),
                pending_fixture: None,
                mail_input_sent: false,
            };
            review.prepare_case(&cc.egui_ctx);
            Ok(Box::new(review))
        }),
    )
    .unwrap();
}
