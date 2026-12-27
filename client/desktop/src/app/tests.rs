use super::*;
use remote_link_client::{Client, Result};
use serde_json::json;
use std::{fs, path::PathBuf};

mod oauth_http;

#[test]
fn stale_window_unauthorized_does_not_revoke_device_login() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    h.app.last_remote_refresh = Instant::now();
    h.app.desktop_last_poll = Instant::now();
    let (sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    sender.send(Err(worker::Failure {
        unauthorized: true,
        message: "old window token after device restart".into(),
    })).unwrap();
    h.frame(vec![]);
    assert!(h.app.session.is_none());
    assert!(h.app.pending.is_none(), "stale response must not dispatch logout");
    assert!(!matches!(h.app.queued, Some(Job::RemoteDisconnect)));
    Ok(())
}

struct Harness {
    app: DesktopApp,
    ctx: egui::Context,
    directory: PathBuf,
    live_requests: bool,
    opened_urls: Vec<String>,
}

#[test]
fn mail_code_typing_delivers_each_event_to_only_one_cell() -> Result<()> {
    for purpose in [
        authentication::Purpose::Register,
        authentication::Purpose::Reset,
    ] {
        let mut h = Harness::new(None)?;
        h.app.auth_open = true;
        h.app.register = true;
        h.app.authentication.preview_challenge(purpose);
        h.click("auth-mail-code-0");
        for (index, digit) in "123456".char_indices() {
            h.frame(vec![egui::Event::Text(digit.to_string())]);
            let expected = &"123456"[..=index];
            assert_eq!(h.app.authentication.code, expected);
            assert_eq!(
                h.ctx.memory(|memory| memory.focused()),
                Some(egui::Id::new(("auth-mail-code", (index + 1).min(5))))
            );
            h.frame(vec![]);
            assert_eq!(h.app.authentication.code, expected);
        }
        assert!(h.app.session.is_none() && h.app.pending.is_none());
    }
    Ok(())
}

#[test]
fn mail_code_paste_fills_the_six_cells_once() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.auth_open = true;
    h.app.register = true;
    h.app
        .authentication
        .preview_challenge(authentication::Purpose::Register);
    h.click("auth-mail-code-0");
    h.frame(vec![egui::Event::Paste("120456".into())]);
    assert_eq!(h.app.authentication.code, "120456");
    assert_eq!(
        h.ctx.memory(|memory| memory.focused()),
        Some(egui::Id::new(("auth-mail-code", 5_usize)))
    );
    h.frame(vec![]);
    assert_eq!(h.app.authentication.code, "120456");
    assert!(h.app.session.is_none() && h.app.pending.is_none());
    Ok(())
}

#[test]
fn mail_code_fast_typing_correction_and_deletion_keep_cell_boundaries() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.auth_open = true;
    h.app.register = true;
    h.app
        .authentication
        .preview_challenge(authentication::Purpose::Register);
    h.click("auth-mail-code-0");
    h.frame(vec![
        egui::Event::Text("1".into()),
        egui::Event::Text("2".into()),
    ]);
    assert_eq!(h.app.authentication.code, "12");
    h.frame(vec![egui::Event::Text("x".into())]);
    assert_eq!(h.app.authentication.code, "12");
    assert_eq!(
        h.ctx.memory(|memory| memory.focused()),
        Some(egui::Id::new(("auth-mail-code", 2_usize)))
    );
    h.frame(vec![egui::Event::Text("3".into())]);
    assert_eq!(h.app.authentication.code, "123");
    h.click("auth-mail-code-1");
    // Select/replace only the edited cell; never alter its neighbours.
    let key = |key, modifiers| {
        [true, false]
            .into_iter()
            .map(|pressed| egui::Event::Key {
                key,
                physical_key: None,
                pressed,
                repeat: false,
                modifiers,
            })
            .collect()
    };
    h.frame(key(egui::Key::A, egui::Modifiers::COMMAND));
    h.frame(vec![egui::Event::Text("9".into())]);
    assert_eq!(h.app.authentication.code, "193");
    h.click("auth-mail-code-1");
    h.frame(key(egui::Key::End, egui::Modifiers::NONE));
    h.frame(key(egui::Key::Backspace, egui::Modifiers::NONE));
    assert!(
        h.app.authentication.code.is_empty(),
        "a gap must not turn 1_3 into 13"
    );
    h.frame(vec![egui::Event::Text("4".into())]);
    assert_eq!(h.app.authentication.code, "143");
    assert!(h.app.session.is_none() && h.app.pending.is_none());
    Ok(())
}

#[test]
fn queued_or_failed_mail_cannot_be_submitted_as_sent() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.auth_open = true;
    h.app.register = true;
    for state in ["queued", "failed", "sent"] {
        h.app.authentication.preview_delivery(state);
        h.frame(vec![]);
        assert_eq!(
            h.app.enabled_controls.get("verify-mail-code"),
            Some(&(state == "sent"))
        );
        assert_eq!(
            h.app.enabled_controls.get("auth-mail-code-0"),
            Some(&(state == "sent"))
        );
    }
    Ok(())
}

#[test]
fn native_captcha_has_refresh_cancel_and_expiry_gates_without_browser_navigation() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.auth_open = true;
    h.app.register = true;
    h.app.authentication.preview_native(false);
    h.frame(vec![]);
    for control in [
        "native-challenge-answer",
        "native-challenge-refresh",
        "native-challenge-cancel",
    ] {
        assert!(h.app.controls.contains_key(control));
    }
    assert_eq!(
        h.app.enabled_controls.get("native-challenge-verify"),
        Some(&false)
    );
    h.app.authentication.preview_native(true);
    h.frame(vec![]);
    assert_eq!(
        h.app.enabled_controls.get("native-challenge-answer"),
        Some(&false)
    );
    assert_eq!(
        h.app.enabled_controls.get("native-challenge-refresh"),
        Some(&true)
    );
    assert_eq!(
        h.app.enabled_controls.get("native-challenge-verify"),
        Some(&false)
    );
    h.app.device_start_failed = true; // No service contacted by this offline UI test.
    h.click("native-challenge-cancel");
    assert!(!h.app.authentication.native_active());
    assert!(h.app.session.is_none());
    Ok(())
}

#[test]
fn sidebar_promotion_keeps_help_and_account_visible_and_pause_is_local() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    for size in [
        Vec2::new(1000.0, 880.0),
        Vec2::new(1280.0, 720.0),
        Vec2::new(960.0, 640.0),
    ] {
        for _ in 0..3 {
            h.frame_size(vec![], size);
        }
        let ad = *h.app.controls.get("sidebar-promotion").unwrap_or_else(|| {
            panic!(
                "promotion absent at {size:?}; settings={:?}, help={:?}",
                h.app.controls["settings"], h.app.controls["support-open"]
            )
        });
        let help = h.app.controls["support-open"];
        let settings = h.app.controls["settings"];
        assert!(ad.top() > settings.bottom());
        assert!(ad.bottom() < help.top());
        assert!(h.app.controls["logout"].bottom() <= size.y - 12.0);
        assert!(ad.width() <= theme::SIDEBAR_WIDTH - 24.0);
    }
    assert!(!h.app.business.promotion.is_paused());
    h.click("promotion-pause");
    assert!(h.app.business.promotion.is_paused());
    h.click("promotion-pause");
    assert!(!h.app.business.promotion.is_paused());
    assert!(h.app.pending.is_none() && h.app.queued.is_none());
    assert_eq!(h.app.session.as_ref().unwrap().account.username, "unit");
    Ok(())
}

#[test]
fn general_settings_have_real_enabled_controls_and_background_persists_without_logout() -> Result<()>
{
    let mut h = Harness::new(None)?;
    h.app.page = Page::Settings;
    h.frame(vec![]);
    for key in [
        "local-autostart",
        "local-notifications",
        "local-background",
        "local-language",
        "local-theme",
    ] {
        assert!(
            h.app.enabled_controls.get(key) == Some(&true),
            "disabled local preference: {key}"
        );
    }
    let id = h.app.config.preferences.installation_id.clone();
    h.click("local-background");
    assert!(!h.app.config.local.background);
    assert_eq!(
        Config::load(h.directory.clone(), None)?
            .preferences
            .installation_id,
        id
    );
    assert!(!Config::load(h.directory.clone(), None)?.local.background);
    assert!(h.app.desktop_action.is_none() && !h.app.exit_requested);
    h.click("local-background");
    assert!(h.app.config.local.background);
    Ok(())
}

#[test]
fn appearance_dropdowns_change_the_actual_theme_locale_and_survive_reload() -> Result<()> {
    use crate::config::{Appearance, Language};
    let mut h = Harness::new(None)?;
    h.app.page = Page::Settings;
    h.click("local-theme");
    h.click("local-theme-dark");
    h.frame(vec![]);
    assert!(h.app.config.local.appearance == Appearance::Dark);
    assert_eq!(theme::palette().bg_card, theme::DARK.bg_card);
    assert!(h.ctx.global_style().visuals.dark_mode);
    h.click("local-language");
    h.click("local-language-english");
    h.frame(vec![]);
    assert!(h.app.config.local.language == Language::English);
    assert_eq!(theme::tr("设置"), "Settings");
    h.click("devices");
    assert!(h.app.page == Page::Devices);
    assert!(!h.app.auth_open);
    let loaded = Config::load(h.directory.clone(), None)?;
    assert!(
        loaded.local.language == Language::English && loaded.local.appearance == Appearance::Dark
    );
    h.app.page = Page::Settings;
    h.click("local-theme");
    h.click("local-theme-light");
    h.frame(vec![]);
    h.click("local-language");
    h.click("local-language-chinese");
    h.frame(vec![]);
    assert_eq!(theme::palette().bg_app, theme::LIGHT.bg_app);
    assert_eq!(theme::tr("设置"), "设置");
    Ok(())
}

#[test]
fn failed_os_setting_does_not_save_a_false_success_or_block_retry() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.page = Page::Settings;
    let (sender, receiver) = mpsc::channel();
    h.app.local_setting_job = Some(receiver);
    h.frame(vec![]);
    assert!(h.app.enabled_controls.get("local-notifications") == Some(&false));
    sender
        .send((
            local_settings::Change::Notifications(true),
            Err("unit unavailable".into()),
        ))
        .unwrap();
    h.frame(vec![]);
    assert!(!h.app.config.local.notifications);
    assert!(h.app.local_setting_job.is_none());
    assert!(h.app.enabled_controls.get("local-notifications") == Some(&true));
    assert!(h.app.notice.as_ref().unwrap().1);
    Ok(())
}
impl Harness {
    fn new(server: Option<String>) -> Result<Self> {
        let mut random = [0_u8; 8];
        getrandom::fill(&mut random).map_err(|_| "random unavailable")?;
        let directory = std::env::temp_dir().join(format!(
            "remote-link-ui-{:016x}",
            u64::from_ne_bytes(random)
        ));
        let ctx = egui::Context::default();
        setup_style(&ctx);
        let live_requests = server.is_some();
        Ok(Self {
            app: DesktopApp::new(Config::load(directory.clone(), server)?),
            ctx,
            directory,
            live_requests,
            opened_urls: Vec::new(),
        })
    }
    fn frame(&mut self, events: Vec<egui::Event>) {
        self.frame_size(events, Vec2::new(1120.0, 1100.0));
    }
    fn frame_size(&mut self, mut events: Vec<egui::Event>, size: Vec2) {
        if !self.live_requests {
            // Layout tests have no account/device service. Font rasterization
            // under parallel build load must not accidentally start a real
            // periodic request and replace their explicit fixture state.
            // User-triggered jobs and queued reply processing remain enabled.
            self.app.last_refresh = Instant::now();
            self.app.last_remote_refresh = Instant::now();
            self.app.desktop_last_poll = Instant::now();
            self.app.payment.checked = Some(Instant::now());
        }
        let modifiers = events
            .iter()
            .rev()
            .find_map(|event| match event {
                egui::Event::Key { modifiers, .. } => Some(*modifiers),
                _ => None,
            })
            .unwrap_or_default();
        events.insert(0, egui::Event::ModifiersChanged(modifiers));
        let output = self.ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                events,
                ..Default::default()
            },
            |ui| self.app.draw(ui),
        );
        for command in &output.platform_output.commands {
            if let egui::OutputCommand::OpenUrl(url) = command {
                // Observe the UI's platform request without launching a real
                // browser or sending synthetic credentials to a provider.
                self.opened_urls.push(url.url.clone());
            }
        }
        output.drop_without_applying_deltas();
    }
    fn click(&mut self, control: &str) {
        self.frame(vec![]);
        self.frame(vec![]);
        let position = self
            .app
            .controls
            .get(control)
            .unwrap_or_else(|| panic!("UI control not rendered: {control}"))
            .center();
        for pressed in [true, false] {
            self.frame(vec![
                egui::Event::PointerMoved(position),
                egui::Event::PointerButton {
                    pos: position,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::default(),
                },
            ]);
        }
    }
    fn settle(&mut self) {
        let until = Instant::now() + Duration::from_secs(30);
        while self.app.pending.is_some() {
            assert!(Instant::now() < until, "GUI request timed out");
            std::thread::sleep(Duration::from_millis(10));
            self.frame(vec![]);
        }
    }
    fn login(&mut self, password: &str) {
        self.app.password = password.into();
        self.click("auth-submit");
        self.settle();
        assert!(self.app.session.is_some(), "GUI login did not succeed");
        assert!(self.app.password.is_empty());
        assert!(self.app.snapshot.is_some());
    }
    fn authenticated_unit_state(&mut self) {
        self.app.session = Some(Session {
            token: "unit-memory-token".into(),
            account: remote_link_protocol::Account {
                id: 1,
                public_id: "834726190582".into(),
                username: "unit".into(),
                role: Role::User,
                enabled: true,
                permissions: Default::default(),
                max_devices: 3,
                service_expires_at: None,
                invite_code: "RL-ABCDEFGHJK".into(),
                referrer_id: None,
                invited_count: 0,
            },
            expires_at: i64::MAX,
        });
    }
    fn connection_form_state(&mut self, signed_in: bool) {
        if signed_in {
            self.authenticated_unit_state();
        } else {
            self.app.guest_token = Some("unit-guest-capability".into());
        }
        self.app.remote_enabled = true;
        self.app.remote_id = "222 222 222".into();
        self.app.remote_status = Some(Status {
            device_id: "111111111".into(),
            ..Default::default()
        });
    }
    fn payment_state(&mut self, configured: bool) {
        self.authenticated_unit_state();
        self.app.page = Page::Billing;
        self.app.business.loaded = true;
        self.app.business.last_sync = Some(Instant::now());
        self.app.payment = payments::State {
            order: Some(remote_link_protocol::Order {
                id: "a".repeat(64),
                account_id: 1,
                plan_id: "six-months".into(),
                amount_cents: 990,
                max_devices: 3,
                currency: "CNY".into(),
                status: "pending".into(),
                created_at: 1,
                paid_at: None,
                service_days: None,
                service_months: Some(6),
            }),
            options: Some(crate::payment::Options {
                providers: if configured {
                    vec![
                        crate::payment::Provider::Wechat,
                        crate::payment::Provider::Alipay,
                    ]
                } else {
                    vec![]
                },
                automatic_renewal: false,
                manual_providers: vec![],
            }),
            checked: Some(Instant::now()),
            ..Default::default()
        };
    }
}

fn payment_reply(provider: crate::payment::Provider) -> crate::payment::Checkout {
    crate::payment::Checkout {
        provider,
        order_id: "a".repeat(64),
        amount_cents: 990,
        currency: "CNY".into(),
        checkout_url: match provider {
            crate::payment::Provider::Wechat => "weixin://wxpay/bizpayurl/up?pr=offline-fixture",
            crate::payment::Provider::Alipay => "https://qr.alipay.com/offline_fixture",
        }
        .into(),
        expires_at: Utc::now().timestamp() + 300,
    }
}

#[test]
fn manual_payment_draft_survives_polling_and_submission_never_grants_access() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.payment_state(false);
    h.app.payment.options.as_mut().unwrap().manual_providers =
        vec![crate::payment::Provider::Alipay];
    let mut value = crate::payment::manual_fixture(h.app.payment.order.as_ref().unwrap())?;
    h.app.payment.accept_manual(value.clone(), &h.ctx)?;
    h.app.payment.buyer_note = "测试付款人，交易号123456".into();
    h.app.payment.accept_manual(value.clone(), &h.ctx)?;
    assert_eq!(h.app.payment.buyer_note, "测试付款人，交易号123456");
    h.frame(vec![]);
    h.frame(vec![]);
    assert_eq!(h.app.enabled_controls.get("manual-submit"), Some(&true));
    assert!(!h.app.controls.contains_key("payment-start"));
    // Hold the worker with an ordinary poll so clicking proves the exact queued job.
    let (_sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = true;
    h.click("manual-submit");
    assert!(
        matches!(h.app.queued, Some(Job::ManualSubmit { .. })),
        "submit: open={} pending={} busy={} enabled={:?} queued={} device_failed={} note_len={}",
        h.app.payment.order.is_some(),
        h.app.pending.is_some(),
        h.app.user_action_busy(),
        h.app.enabled_controls.get("manual-submit"),
        h.app.queued.is_some(),
        h.app.device_start_failed,
        h.app.payment.buyer_note.len()
    );
    h.app.queued = None;
    h.app.pending = None;
    value.status = "submitted".into();
    value.buyer_note = h.app.payment.buyer_note.clone();
    h.app.payment.accept_manual(value.clone(), &h.ctx)?;
    h.frame(vec![]);
    assert!(!h.app.controls.contains_key("manual-submit"));
    assert_eq!(h.app.payment.order.as_ref().unwrap().status, "pending");
    value.status = "rejected".into();
    value.reviewer_note = "请补充完整交易号".into();
    h.app.payment.accept_manual(value.clone(), &h.ctx)?;
    h.frame(vec![]);
    assert!(h.app.controls.contains_key("manual-submit"));
    h.app.queued = Some(Job::ManualLoad {
        order: h.app.payment.order.clone().unwrap(),
        provider: None,
    });
    h.app.close_payment();
    h.app.payment.accept_manual(value, &h.ctx)?;
    assert!(
        h.app.payment.order.is_none() && h.app.payment.texture.is_none() && h.app.queued.is_none()
    );
    Ok(())
}

#[test]
fn manual_payment_actions_are_reachable_by_scroll_in_minimum_window() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.payment_state(false);
    h.app.payment.options.as_mut().unwrap().manual_providers =
        vec![crate::payment::Provider::Alipay];
    h.app.payment.accept_manual(
        crate::payment::manual_fixture(h.app.payment.order.as_ref().unwrap())?,
        &h.ctx,
    )?;
    h.app.payment.buyer_note = "布局测试，交易号123456".into();
    let size = Vec2::new(960.0, 640.0);
    for _ in 0..4 {
        h.frame_size(vec![], size);
    }
    h.frame_size(
        vec![
            egui::Event::PointerMoved(egui::pos2(480.0, 400.0)),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: Vec2::new(0.0, -1000.0),
                phase: egui::TouchPhase::Move,
                modifiers: egui::Modifiers::NONE,
            },
        ],
        size,
    );
    for _ in 0..30 {
        h.frame_size(vec![], size);
    }
    for name in ["manual-submit", "payment-status-refresh", "payment-return"] {
        let rect = h.app.controls[name];
        assert!(
            rect.top() > 24.0 && rect.bottom() < 616.0,
            "{name}: {rect:?}"
        );
    }
    let (_sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = true;
    let pos = h.app.controls["manual-submit"].center();
    for pressed in [true, false] {
        h.frame_size(
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            size,
        );
    }
    assert!(matches!(h.app.queued, Some(Job::ManualSubmit { .. })));
    assert!(h.app.payment.order.is_some());
    Ok(())
}

#[test]
fn payment_is_closed_without_configuration_and_cannot_open_other_owners_order() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.payment_state(false);
    h.frame(vec![]);
    assert!(!h.app.controls.contains_key("payment-start"));
    assert!(h.app.controls.contains_key("payment-options-refresh"));
    assert!(h
        .app
        .payment
        .accept(
            payment_reply(crate::payment::Provider::Wechat),
            Utc::now().timestamp(),
            &h.ctx
        )
        .is_err());
    let mut other = h.app.payment.order.clone().unwrap();
    other.account_id = 2;
    h.app.close_payment();
    h.app.open_payment(other, &h.ctx);
    assert!(h.app.payment.order.is_none() && h.app.pending.is_none());
    Ok(())
}

#[test]
fn payment_close_and_logout_discard_queued_work_and_late_checkout_without_claiming_payment(
) -> Result<()> {
    let mut h = Harness::new(None)?;
    h.payment_state(true);
    h.app.queued = Some(Job::Checkout {
        order: h.app.payment.order.clone().unwrap(),
        provider: crate::payment::Provider::Wechat,
    });
    h.app.close_payment();
    assert!(h.app.queued.is_none());
    h.app.payment.accept(
        payment_reply(crate::payment::Provider::Wechat),
        Utc::now().timestamp(),
        &h.ctx,
    )?;
    assert!(
        h.app.payment.order.is_none()
            && h.app.payment.checkout.is_none()
            && h.app.payment.texture.is_none()
    );
    h.payment_state(true);
    h.app.queued = Some(Job::PaymentOptions);
    h.app.clear_session();
    assert!(h.app.queued.is_none() && h.app.payment.order.is_none());
    Ok(())
}

#[test]
fn payment_success_comes_only_from_the_owned_order_snapshot_and_clears_the_qr() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.payment_state(true);
    h.app.payment.accept(
        payment_reply(crate::payment::Provider::Wechat),
        Utc::now().timestamp(),
        &h.ctx,
    )?;
    h.frame(vec![]);
    assert_eq!(h.app.payment.order.as_ref().unwrap().status, "pending");
    assert!(h.app.payment.texture.is_some());
    assert!(!h.app.controls.contains_key("payment-browser-open"));
    let mut receipt = h.app.payment.order.clone().unwrap();
    receipt.status = "paid".into();
    receipt.account_id = 2;
    h.app.payment.synchronize(&[receipt.clone()]);
    assert_eq!(h.app.payment.order.as_ref().unwrap().status, "pending");
    receipt.account_id = 1;
    h.app.payment.synchronize(&[receipt]);
    h.frame(vec![]);
    assert_eq!(h.app.payment.order.as_ref().unwrap().status, "paid");
    assert!(h.app.payment.checkout.is_none() && h.app.payment.texture.is_none());
    assert!(h.app.controls.contains_key("payment-return"));
    assert!(!h.app.controls.contains_key("payment-start"));
    Ok(())
}

#[test]
fn both_providers_show_native_qr_and_expired_or_switched_codes_never_open_a_browser() -> Result<()>
{
    for provider in [
        crate::payment::Provider::Wechat,
        crate::payment::Provider::Alipay,
    ] {
        let mut h = Harness::new(None)?;
        h.payment_state(true);
        h.app.payment.provider = provider;
        h.app
            .payment
            .accept(payment_reply(provider), Utc::now().timestamp(), &h.ctx)?;
        h.frame(vec![]);
        assert!(h.app.payment.texture.is_some());
        assert!(!h.app.controls.contains_key("payment-browser-open"));
        assert_eq!(h.app.payment.order.as_ref().unwrap().status, "pending");
        let wrong = if provider == crate::payment::Provider::Alipay {
            crate::payment::Provider::Wechat
        } else {
            crate::payment::Provider::Alipay
        };
        assert!(h
            .app
            .payment
            .accept(payment_reply(wrong), Utc::now().timestamp(), &h.ctx)
            .is_err());
        let mut expired = payment_reply(provider);
        expired.expires_at = Utc::now().timestamp() - 1;
        assert!(h
            .app
            .payment
            .accept(expired, Utc::now().timestamp(), &h.ctx)
            .is_err());
        h.app.queued = Some(Job::PaymentCheck {
            order: h.app.payment.order.clone().unwrap(),
            provider,
        });
        h.app.close_payment();
        assert!(h.app.payment.texture.is_none() && h.app.queued.is_none());
    }
    Ok(())
}

#[test]
fn payment_modal_is_bounded_at_minimum_window_and_keeps_controls_stable_during_polling(
) -> Result<()> {
    let mut h = Harness::new(None)?;
    h.payment_state(true);
    h.app.payment.accept(
        payment_reply(crate::payment::Provider::Wechat),
        Utc::now().timestamp(),
        &h.ctx,
    )?;
    for size in [Vec2::new(960.0, 640.0), Vec2::new(1280.0, 720.0)] {
        h.frame_size(vec![], size);
        h.frame_size(vec![], size);
        h.frame_size(vec![], size); // Modal measurement settles after a viewport change.
        let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, size);
        for name in [
            "payment-close",
            "payment-wechat",
            "payment-alipay",
            "payment-status-refresh",
            "payment-return",
        ] {
            assert!(
                viewport.contains_rect(h.app.controls[name]),
                "payment control clipped: {name}"
            );
        }
        let before = h.app.controls["payment-close"];
        let (_sender, receiver) = mpsc::channel();
        h.app.pending = Some(receiver);
        h.app.pending_background = true;
        for _ in 0..3 {
            h.frame_size(vec![], size);
            assert_eq!(h.app.controls["payment-close"], before);
        }
        assert!(h.app.notice.is_none());
        h.app.pending = None;
    }
    h.frame(vec![egui::Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    }]);
    assert!(h.app.payment.order.is_none());
    assert!(h.app.pending.is_none());
    Ok(())
}

#[test]
fn expired_checkout_returns_to_plans_without_placing_or_paying_an_order() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.payment_state(true);
    h.app.payment.accept(
        payment_reply(crate::payment::Provider::Wechat),
        Utc::now().timestamp(),
        &h.ctx,
    )?;
    h.app.payment.checkout.as_mut().unwrap().expires_at = Utc::now().timestamp() - 1;
    h.frame(vec![]);
    h.frame(vec![]);
    assert!(!h.app.controls.contains_key("payment-start"));
    h.click("payment-expired-return");
    assert!(h.app.page == Page::Billing);
    assert!(h.app.payment.order.is_none());
    assert!(h.app.pending.is_none() && h.app.queued.is_none());
    assert!(h.app.snapshot.is_none()); // Closing a dialog cannot invent a paid snapshot.
    Ok(())
}

#[test]
fn chat_enter_is_optimistic_shift_enter_is_newline_and_failure_is_local() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.page = Page::Chat;
    h.app.last_refresh = Instant::now();
    h.app.last_remote_refresh = Instant::now();
    h.app.chat_selected = "unit-chat".into();
    h.app.remote_status = Some(Status {
        chat: remote::ChatStatus {
            channels: vec![remote::ChatChannel {
                chat_id: "unit-chat".into(),
                device_id: "222222222".into(),
                connected: true,
            }],
            ..Default::default()
        },
        ..Default::default()
    });
    // Block the independent send worker without network access.
    let (_hold, receiver) = mpsc::channel();
    h.app.chat_send_pending = Some(("held".into(), receiver));
    h.app.chat_text = "first line".into();
    h.click("chat-input");
    h.ctx
        .memory_mut(|memory| memory.request_focus(egui::Id::new("chat-composer")));
    h.frame(chat_enter(egui::Modifiers::SHIFT));
    assert!(h.app.chat_text.contains('\n'));
    assert!(h.app.chat_outbox.is_empty());
    h.frame(chat_enter(egui::Modifiers::NONE));
    assert!(
        h.app.chat_text.is_empty(),
        "draft should clear before transport completes"
    );
    assert_eq!(h.app.chat_outbox.len(), 1);
    assert_eq!(h.app.chat_outbox[0].text.replace('\n', ""), "first line");
    assert!(!h.app.chat_outbox[0].failed);
    let id = h.app.chat_outbox[0].id.clone();
    h.app.chat_text = "next draft must survive".into();
    let (sender, receiver) = mpsc::channel();
    h.app.chat_send_pending = Some((id.clone(), receiver));
    sender
        .send(Err(worker::Failure {
            message: "unit delivery failure".into(),
            unauthorized: false,
        }))
        .unwrap();
    h.frame(vec![]);
    assert!(h.app.chat_outbox[0].failed);
    assert_eq!(h.app.chat_text, "next draft must survive");
    assert!(
        h.app.notice.is_none(),
        "transport failure belongs on its bubble"
    );
    assert!(h.app.controls.contains_key(&format!("chat-retry-{id}")));
    h.app.clear_session();
    assert!(h.app.chat_outbox.is_empty() && h.app.chat_send_pending.is_none());
    Ok(())
}

fn chat_enter(modifiers: egui::Modifiers) -> Vec<egui::Event> {
    [true, false]
        .into_iter()
        .map(|pressed| egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers,
        })
        .collect()
}

fn chat_harness() -> Result<(
    Harness,
    mpsc::Sender<std::result::Result<Reply, worker::Failure>>,
)> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.page = Page::Chat;
    h.app.chat_selected = "unit-chat".into();
    h.app.remote_status = Some(Status {
        chat: remote::ChatStatus {
            channels: vec![remote::ChatChannel {
                chat_id: "unit-chat".into(),
                device_id: "222222222".into(),
                connected: true,
            }],
            ..Default::default()
        },
        ..Default::default()
    });
    let (hold, receiver) = mpsc::channel();
    h.app.chat_send_pending = Some(("held".into(), receiver));
    h.click("chat-input");
    Ok((h, hold))
}

#[test]
fn chat_enter_never_inserts_a_newline_when_sending_is_unavailable() -> Result<()> {
    let (mut h, _hold) = chat_harness()?;
    h.frame(chat_enter(egui::Modifiers::NONE));
    assert_eq!(
        h.app.chat_text, "",
        "Enter on an empty draft is not a newline"
    );
    h.app.chat_text = "unsent draft".into();
    h.app.remote_status.as_mut().unwrap().chat.channels[0].connected = false;
    h.frame(chat_enter(egui::Modifiers::NONE));
    assert_eq!(
        h.app.chat_text, "unsent draft",
        "offline drafts must be preserved"
    );
    assert!(h.app.chat_outbox.is_empty());
    h.frame(chat_enter(egui::Modifiers::SHIFT));
    assert!(
        h.app.chat_text.contains('\n'),
        "Shift+Enter still edits offline drafts"
    );
    Ok(())
}

#[test]
fn chat_enter_sends_text_entered_in_the_same_frame() -> Result<()> {
    let (mut h, _hold) = chat_harness()?;
    let mut events = vec![egui::Event::Text("quick message".into())];
    events.extend(chat_enter(egui::Modifiers::NONE));
    h.frame(events);
    assert!(h.app.chat_text.is_empty());
    assert_eq!(h.app.chat_outbox.len(), 1);
    assert_eq!(h.app.chat_outbox[0].text, "quick message");
    assert!(h
        .ctx
        .memory(|m| m.has_focus(egui::Id::new("chat-composer"))));
    Ok(())
}

#[test]
fn chat_enter_uses_each_key_event_modifiers_not_the_end_of_frame_state() -> Result<()> {
    let (mut h, _hold) = chat_harness()?;
    h.app.chat_text = "keep newline".into();
    let mut events = chat_enter(egui::Modifiers::SHIFT);
    events.push(egui::Event::ModifiersChanged(egui::Modifiers::NONE));
    h.frame(events);
    assert!(
        h.app.chat_outbox.is_empty(),
        "releasing Shift must not turn a newline into Send"
    );
    assert!(h.app.chat_text.contains('\n'));
    let expected = h.app.chat_text.clone();
    let mut events = chat_enter(egui::Modifiers::NONE);
    events.push(egui::Event::ModifiersChanged(egui::Modifiers::SHIFT));
    h.frame(events);
    assert_eq!(h.app.chat_outbox.len(), 1);
    assert_eq!(h.app.chat_outbox[0].text, expected);
    assert!(h.app.chat_text.is_empty());
    Ok(())
}

#[test]
fn chat_enter_commits_ime_without_sending_until_the_next_enter() -> Result<()> {
    let (mut h, _hold) = chat_harness()?;
    h.frame(vec![egui::Event::Ime(egui::ImeEvent::Preedit {
        text: "nihao".into(),
        active_range_chars: Some(0..5),
    })]);
    h.frame(chat_enter(egui::Modifiers::NONE));
    assert!(
        h.app.chat_outbox.is_empty(),
        "candidate selection must not send preedit text"
    );
    let mut events = vec![egui::Event::Ime(egui::ImeEvent::Commit("你好".into()))];
    events.extend(chat_enter(egui::Modifiers::NONE));
    h.frame(events);
    assert!(
        h.app.chat_outbox.is_empty(),
        "candidate commit must not send a message"
    );
    assert_eq!(h.app.chat_text, "你好");
    h.frame(chat_enter(egui::Modifiers::NONE));
    assert_eq!(h.app.chat_outbox.len(), 1);
    assert_eq!(h.app.chat_outbox[0].text, "你好");
    assert!(h.app.chat_text.is_empty());
    Ok(())
}

#[test]
fn chat_empty_ime_notifications_do_not_swallow_normal_enter() -> Result<()> {
    let (mut h, _hold) = chat_harness()?;
    h.app.chat_text = "normal message".into();
    let mut events = vec![
        egui::Event::Ime(egui::ImeEvent::Preedit {
            text: String::new(),
            active_range_chars: None,
        }),
        egui::Event::Ime(egui::ImeEvent::Commit(String::new())),
    ];
    events.extend(chat_enter(egui::Modifiers::NONE));
    h.frame(events);
    assert_eq!(h.app.chat_outbox.len(), 1);
    assert_eq!(h.app.chat_outbox[0].text, "normal message");
    assert!(h.app.chat_text.is_empty());
    Ok(())
}

#[test]
fn chat_cancelled_ime_does_not_leave_send_disabled() -> Result<()> {
    let (mut h, _hold) = chat_harness()?;
    h.frame(vec![egui::Event::Ime(egui::ImeEvent::Preedit {
        text: "nihao".into(),
        active_range_chars: None,
    })]);
    let mut events = vec![egui::Event::Ime(egui::ImeEvent::Preedit {
        text: String::new(),
        active_range_chars: None,
    })];
    events.extend(chat_enter(egui::Modifiers::NONE));
    h.frame(events);
    assert!(h.app.chat_text.is_empty());
    assert!(h.app.chat_outbox.is_empty());
    h.frame(vec![egui::Event::Text("after cancel".into())]);
    h.frame(chat_enter(egui::Modifiers::NONE));
    assert_eq!(h.app.chat_outbox.len(), 1);
    assert_eq!(h.app.chat_outbox[0].text, "after cancel");
    Ok(())
}

#[test]
fn chat_enter_ignores_key_repeat_and_unfocused_drafts() -> Result<()> {
    let (mut h, _hold) = chat_harness()?;
    h.app.chat_text = "first".into();
    let press = chat_enter(egui::Modifiers::NONE)[0].clone();
    h.frame(vec![press.clone()]);
    assert_eq!(h.app.chat_outbox.len(), 1);
    h.app.chat_text = "next draft".into();
    h.frame(vec![press]); // The physical key is still down: egui marks a repeat.
    assert_eq!(h.app.chat_outbox.len(), 1);
    assert_eq!(h.app.chat_text, "next draft");
    h.frame(vec![chat_enter(egui::Modifiers::NONE)[1].clone()]);
    h.ctx
        .memory_mut(|m| m.surrender_focus(egui::Id::new("chat-composer")));
    h.frame(chat_enter(egui::Modifiers::NONE));
    assert_eq!(h.app.chat_outbox.len(), 1);
    assert_eq!(h.app.chat_text, "next draft");
    h.click("chat-input");
    h.frame(chat_enter(egui::Modifiers::NONE));
    assert_eq!(h.app.chat_outbox.len(), 2);
    assert_eq!(h.app.chat_outbox[1].text, "next draft");
    Ok(())
}

#[test]
fn chat_pasted_lines_and_send_button_keep_existing_delivery_behavior() -> Result<()> {
    let (mut h, _hold) = chat_harness()?;
    h.frame(vec![egui::Event::Paste("line one\nline two".into())]);
    assert_eq!(h.app.chat_text, "line one\nline two");
    assert!(h.app.chat_outbox.is_empty());
    h.frame(chat_enter(egui::Modifiers::CTRL));
    h.frame(chat_enter(egui::Modifiers::ALT));
    assert!(h.app.chat_outbox.is_empty());
    assert_eq!(h.app.chat_text, "line one\nline two");
    h.click("chat-send");
    assert_eq!(h.app.chat_outbox.len(), 1);
    assert_eq!(h.app.chat_outbox[0].text, "line one\nline two");
    assert!(h.app.chat_text.is_empty());
    Ok(())
}
impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn a_new_window_restores_the_account_without_saving_secrets() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    let session = h.app.session.take();
    let before = fs::read(h.directory.join("desktop.json"))?;
    h.app.password = "must-not-persist".into();
    h.app.restore_session(session);
    assert_eq!(h.app.session.as_ref().unwrap().account.username, "unit");
    assert!(h.app.page == Page::Connect);
    assert!(h.app.password.is_empty());
    assert_eq!(fs::read(h.directory.join("desktop.json"))?, before);
    assert!(h.app.pending.is_none()); // No login/bind/restart just to restore UI state.
    h.app.restore_session(None);
    assert!(h.app.session.is_none());
    Ok(())
}

#[test]
fn native_startup_is_asynchronous_and_gates_account_requests() -> Result<()> {
    let mut h = Harness::new(None)?;
    let (sender, receiver) = mpsc::channel();
    h.app.device_start = Some(receiver);
    h.app.username = "test-user".into();
    h.app.password = "test-password-not-persisted".into();
    h.click("account");
    h.app.open_auth(false);
    h.click("auth-submit");
    assert!(h.app.pending.is_none());
    assert!(!h.app.enabled_controls["auth-submit"]);
    h.app.last_remote_refresh = Instant::now();
    h.app.last_refresh = Instant::now();
    sender.send(Ok(())).unwrap();
    h.frame(vec![]);
    assert!(h.app.device_start.is_none());
    assert!(h.app.remote_enabled);
    assert!(h.app.enabled_controls["auth-submit"]);
    Ok(())
}

#[test]
fn failed_native_startup_never_falls_back_to_another_account_endpoint() -> Result<()> {
    let mut h = Harness::new(None)?;
    let (sender, receiver) = mpsc::channel();
    h.app.device_start = Some(receiver);
    sender.send(Err("unit startup failure".into())).unwrap();
    h.click("account");
    h.app.open_auth(false);
    h.click("auth-submit");
    assert!(h.app.device_start_failed);
    assert!(h.app.pending.is_none());
    assert!(!h.app.enabled_controls["auth-submit"]);
    assert!(h
        .app
        .notice
        .as_ref()
        .is_some_and(|(message, _)| message == "unit startup failure"));
    Ok(())
}

#[test]
fn device_startup_keeps_auth_inputs_editable_but_never_submits_credentials() -> Result<()> {
    for failed in [false, true] {
        for register in [false, true] {
            let mut h = Harness::new(None)?;
            let before = fs::read(h.directory.join("desktop.json"))?;
            let (_sender, receiver) = mpsc::channel();
            if failed {
                h.app.device_start_failed = true;
                h.app.notice = Some(("unit startup failure".into(), true));
            } else {
                h.app.device_start = Some(receiver);
            }
            h.app.open_auth(false);
            if register {
                h.click("register-tab");
                assert!(h.app.register);
            }
            for (control, text) in [
                ("auth-username", "new-user"),
                ("auth-password", "typed-password-not-persisted"),
            ] {
                h.click(control);
                assert!(h.app.enabled_controls[control]);
                h.frame(vec![egui::Event::Text(text.into())]);
            }
            if register {
                for (control, text) in [
                    ("auth-email", "new-user@example.test"),
                    ("auth-password-again", "typed-password-not-persisted"),
                    ("registration-invite", "RL-ABCDEFGHJK"),
                ] {
                    h.click(control);
                    assert!(h.app.enabled_controls[control]);
                    h.frame(vec![egui::Event::Text(text.into())]);
                }
                h.click("registration-agreement");
                assert_eq!(h.app.authentication.email, "new-user@example.test");
                assert_eq!(h.app.password_again, "typed-password-not-persisted");
                assert_eq!(h.app.invite_code, "RL-ABCDEFGHJK");
                assert!(h.app.authentication.agreed);
            }
            assert_eq!(h.app.username, "new-user");
            assert_eq!(h.app.password, "typed-password-not-persisted");
            assert!(h.app.controls.contains_key("auth-device-status"));
            assert!(!h.app.enabled_controls["auth-submit"]);
            h.click("auth-submit");
            h.click(if register {
                "auth-password-again"
            } else {
                "auth-password"
            });
            for pressed in [true, false] {
                h.frame(vec![egui::Event::Key {
                    key: egui::Key::Enter,
                    physical_key: None,
                    pressed,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }]);
            }
            // Keep the handler guard as well as the button/Enter guard.
            h.app.authenticate(&h.ctx);
            h.app.start(Job::Refresh, &h.ctx);
            assert_eq!(h.app.password, "typed-password-not-persisted");
            assert!(h.app.pending.is_none() && h.app.queued.is_none());
            assert!(!h.app.authentication.busy() && !h.app.authentication.active());
            assert!(h.app.session.is_none() && h.opened_urls.is_empty());
            assert_eq!(fs::read(h.directory.join("desktop.json"))?, before);
        }
    }
    Ok(())
}

#[test]
fn device_startup_gates_google_and_exposes_retry_inside_the_auth_dialog() -> Result<()> {
    for failed in [false, true] {
        let mut h = Harness::new(None)?;
        let (_sender, receiver) = mpsc::channel();
        if failed {
            h.app.device_start_failed = true;
        } else {
            h.app.device_start = Some(receiver);
        }
        // Even previously available metadata must not bypass device readiness.
        h.app.authentication.options_checked = true;
        h.app
            .authentication
            .options
            .providers
            .insert("google".into(), true);
        h.app.open_auth(false);
        h.click("auth-tab-providers");
        assert!(h.app.auth_tab == views::AuthTab::Providers);
        assert!(h.app.controls.contains_key("auth-device-status"));
        assert!(!h.app.enabled_controls["auth-provider-google"]);
        assert!(!h.app.controls.contains_key("auth-options-retry"));
        h.click("auth-provider-google");
        h.app.provider_login("google", &h.ctx);
        assert!(!h.app.authentication.busy() && !h.app.authentication.active());
        assert!(h.app.pending.is_none() && h.app.session.is_none());
        assert!(h.opened_urls.is_empty());
        if failed {
            assert!(!h.app.enabled_controls["auth-device-retry"]);
            h.app.device_bundle = Some(crate::bootstrap::Bundle {
                root: h.directory.clone(),
            });
            h.app.device_recovery_checked = Instant::now();
            h.frame(vec![]);
            assert!(h.app.enabled_controls["auth-device-retry"]);
            h.app.device_bundle = None; // No real service is launched by this UI fixture.
        } else {
            assert!(!h.app.controls.contains_key("auth-device-retry"));
        }
        h.click("auth-use-email");
        assert!(h.app.auth_tab == views::AuthTab::Account);
        h.frame(vec![]);
        assert!(h.app.enabled_controls["auth-username"]);
    }
    Ok(())
}

#[test]
fn device_startup_auth_status_and_inputs_fit_the_minimum_window() -> Result<()> {
    for failed in [false, true] {
        for register in [false, true] {
            let mut h = Harness::new(None)?;
            let (_sender, receiver) = mpsc::channel();
            if failed {
                h.app.device_start_failed = true;
                h.app.notice = Some(("设备服务启动超时，请重试；安装和配置已保留".into(), true));
            } else {
                h.app.device_start = Some(receiver);
            }
            h.app.open_auth(register);
            let size = Vec2::new(960.0, 640.0);
            for _ in 0..3 {
                h.frame_size(vec![], size);
            }
            for key in [
                "auth-device-status",
                "auth-username",
                "auth-password",
                "auth-submit",
            ] {
                let rect = h.app.controls[key];
                assert!(
                    rect.top() >= 0.0 && rect.bottom() <= size.y,
                    "{key}: {rect:?}"
                );
            }
            if failed {
                let rect = h.app.controls["auth-device-retry"];
                assert!(
                    rect.top() >= 0.0 && rect.bottom() <= size.y,
                    "retry: {rect:?}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn device_startup_empty_installed_resume_preserves_only_the_in_memory_auth_draft() -> Result<()> {
    for register in [false, true] {
        let mut h = Harness::new(None)?;
        let before = fs::read(h.directory.join("desktop.json"))?;
        h.app.device_bundle = Some(crate::bootstrap::Bundle {
            root: h.directory.clone(),
        });
        h.app.authentication.options_checked = true; // No capability-fetch worker in this fixture.
        let (startup, receiver) = mpsc::channel();
        h.app.device_start = Some(receiver);
        h.app.open_auth(register);
        h.app.username = "new-user".into();
        h.app.authentication.email = "new-user@example.test".into();
        h.app.authentication.agreed = true;
        h.app.invite_code = "RL-ABCDEFGHJK".into();
        h.click("auth-password");
        h.frame(vec![egui::Event::Text("private-startup-draft".into())]);
        if register {
            h.click("auth-password-again");
            h.frame(vec![egui::Event::Text("private-startup-draft".into())]);
        }
        // Hold a background worker so startup queues the real installed-bundle
        // resume job. Intercept it instead of contacting any local/remote service.
        let (resume, receiver) = mpsc::channel();
        h.app.pending = Some(receiver);
        h.app.pending_background = true;
        startup.send(Ok(())).unwrap();
        h.frame(vec![]);
        match h.app.queued.take() {
            Some(Job::ResumeSession {
                bundle,
                installation_id,
            }) => {
                assert_eq!(bundle.root, h.directory);
                assert_eq!(installation_id, h.app.config.preferences.installation_id);
            }
            _ => panic!("successful installed startup must resume through the native bundle"),
        }
        h.app.pending_background = false;
        resume
            .send(Ok(Reply::SessionResumed(
                crate::bootstrap::RestoredAccess {
                    session: None,
                    guest_token: Some("synthetic-device-capability".into()),
                },
            )))
            .unwrap();
        h.frame(vec![]);
        assert!(h.app.auth_open && h.app.register == register);
        assert_eq!(h.app.username, "new-user");
        assert_eq!(h.app.password, "private-startup-draft");
        assert_eq!(
            h.app.password_again,
            if register {
                "private-startup-draft"
            } else {
                ""
            }
        );
        assert_eq!(h.app.authentication.email, "new-user@example.test");
        assert!(h.app.authentication.agreed);
        assert_eq!(h.app.invite_code, "RL-ABCDEFGHJK");
        assert!(h.app.enabled_controls["auth-submit"]);
        assert!(h.app.remote_enabled && h.app.session.is_none());
        assert!(h.app.pending.is_none() && h.app.queued.is_none());
        assert!(!h.app.authentication.busy() && !h.app.authentication.active());
        assert_eq!(fs::read(h.directory.join("desktop.json"))?, before);
    }
    Ok(())
}

#[test]
fn device_startup_draft_preservation_never_applies_to_account_removal_or_switching() -> Result<()> {
    for current_account in [false, true] {
        for restored_account in [false, true] {
            if !current_account && !restored_account {
                continue;
            }
            let mut h = Harness::new(None)?;
            h.authenticated_unit_state();
            let mut restored = h.app.session.take().unwrap();
            restored.account.id = 2;
            restored.account.username = "another-account".into();
            if current_account {
                h.authenticated_unit_state();
            }
            h.app.open_auth(false);
            h.app.password = "must-clear".into();
            h.app.password_again = "must-clear-again".into();
            h.app.authentication.code = "123456".into();
            h.app.restore_session(restored_account.then_some(restored));
            assert!(!h.app.auth_open);
            assert!(h.app.password.is_empty() && h.app.password_again.is_empty());
            assert!(h.app.authentication.code.is_empty());
            assert_eq!(h.app.session.is_some(), restored_account);
            if let Some(session) = &h.app.session {
                assert_eq!(session.account.id, 2);
            }
        }
    }
    for reply in [
        Ok(Reply::LoggedOut),
        Ok(Reply::PasswordChanged),
        Err(worker::Failure {
            unauthorized: true,
            message: "revoked".into(),
        }),
    ] {
        let mut h = Harness::new(None)?;
        h.authenticated_unit_state();
        h.app.open_auth(false);
        h.app.password = "must-clear".into();
        h.app.password_again = "must-clear-again".into();
        let (sender, receiver) = mpsc::channel();
        h.app.pending = Some(receiver);
        sender.send(reply).unwrap();
        h.frame(vec![]);
        assert!(h.app.session.is_none());
        assert!(h.app.password.is_empty() && h.app.password_again.is_empty());
        assert!(h.app.pending.is_none() && h.app.queued.is_none());
    }
    Ok(())
}

#[test]
fn delayed_native_service_recovery_unblocks_ui_without_fabricating_a_login() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.device_start_failed = true;
    h.app.remote_enabled = false;
    h.app.notice = Some(("startup timeout".into(), true));
    let before = fs::read(h.directory.join("desktop.json"))?;
    let (sender, receiver) = mpsc::channel();
    h.app.device_recovery = Some(receiver);
    h.app.poll(&h.ctx);
    assert!(h.app.device_start_failed);
    assert!(h.app.pending.is_none());
    sender.send(Ok(true)).unwrap();
    h.app.last_remote_refresh = Instant::now();
    h.app.poll(&h.ctx);
    assert!(!h.app.device_start_failed);
    assert!(h.app.remote_enabled);
    assert!(h.app.device_recovery.is_none());
    assert!(h.app.session.is_none()); // Only the verified native resume job may supply it.
    assert!(h.app.pending.is_none()); // Harness has no installed bundle/real service.
    assert_eq!(fs::read(h.directory.join("desktop.json"))?, before);
    Ok(())
}

#[test]
fn absent_invalid_or_failed_recovery_never_unblocks_account_requests() -> Result<()> {
    for reply in [Ok(false), Err("untrusted service".into())] {
        let mut h = Harness::new(None)?;
        h.app.device_start_failed = true;
        h.app.remote_enabled = false;
        h.app.notice = Some(("startup timeout".into(), true));
        let (sender, receiver) = mpsc::channel();
        h.app.device_recovery = Some(receiver);
        sender.send(reply).unwrap();
        h.app.poll(&h.ctx);
        assert!(h.app.device_start_failed);
        assert!(!h.app.remote_enabled);
        assert!(h.app.pending.is_none() && h.app.session.is_none());
        assert!(h.app.device_recovery.is_none());
        assert!(h.app.device_recovery_checked.elapsed() < Duration::from_secs(1));
        assert_eq!(h.app.notice.as_ref().unwrap().0, "startup timeout");
    }
    Ok(())
}

#[test]
fn login_registration_navigation_and_validation() -> Result<()> {
    let mut h = Harness::new(None)?;
    assert!(h.app.page == Page::Connect);
    h.click("account");
    h.app.open_auth(false);
    h.click("register-tab");
    assert!(h.app.register);
    h.app.username = "demo".into();
    h.app.password = "short".into();
    h.app.password_again = "short".into();
    h.click("auth-submit");
    assert!(h.app.pending.is_none());
    assert!(h.app.notice.as_ref().is_some_and(|(_, error)| *error));
    h.frame(vec![egui::Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    }]);
    h.frame(vec![]);
    h.click("settings");
    assert!(h.app.page == Page::Settings);
    Ok(())
}

#[test]
fn first_provider_registration_is_an_explicit_consent_step_not_a_silent_signup() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.open_auth(false);
    h.app.auth_tab = super::views::AuthTab::Providers;
    h.app.authentication.preview_external_registration();
    h.frame(vec![]);
    assert!(h.app.authentication.external_registration());
    assert!(h.app.controls.contains_key("oauth-register-cancel"));
    h.click("oauth-register-verify");
    assert!(!h.app.authentication.agreed);
    assert!(h.app.pending.is_none() && !h.app.authentication.busy() && h.app.session.is_none());
    Ok(())
}

#[test]
fn formatting_is_integer_based() {
    assert_eq!(money(1999), "19.99");
    assert_eq!(money(1), "0.01");
    assert_eq!(icon().rgba.len(), 64 * 64 * 4);
}

#[test]
fn quick_connect_ignores_hidden_password_and_opens_a_clean_authorization_form() -> Result<()> {
    for signed_in in [false, true] {
        for stale_code in ["12345", "abcdef", "ABCD2345", " "] {
            let mut h = Harness::new(None)?;
            h.connection_form_state(signed_in);
            h.app.remote_code = stale_code.into();
            h.frame(vec![]);
            assert!(
                h.app.enabled_controls["remote-connect"],
                "a closed form's password must not disable the device-ID entry"
            );
            h.click("remote-connect");
            h.frame(vec![]);
            assert!(h.app.connect_open && h.app.remote_code.is_empty());
            assert!(!h.app.enabled_controls["connect-confirm"]);
            assert!(h.app.pending.is_none() && !h.app.pending_desktop_connect);
            assert!(h.app.connection.attempt.is_none());
            assert_eq!(h.app.session.is_some(), signed_in);
            h.app.remote_code = "12345".into();
            h.click("connect-confirm");
            assert!(h.app.connect_open && h.app.connection.attempt.is_none());
            assert!(h.app.pending.is_none() && !h.app.pending_desktop_connect);
            h.app.remote_code = "ABCD2345".into();
            h.frame(vec![]);
            assert!(h.app.enabled_controls["connect-confirm"]);
            assert!(h.app.connection.attempt.is_none());
        }
    }
    Ok(())
}

#[test]
fn connection_form_dismissal_clears_password_and_allows_retry_without_a_job() -> Result<()> {
    for signed_in in [false, true] {
        for dismissal in ["connect-cancel", "connect-close", "escape", "backdrop"] {
            let mut h = Harness::new(None)?;
            h.connection_form_state(signed_in);
            h.click("remote-connect");
            h.click("partner-code");
            h.frame(vec![egui::Event::Text("12345".into())]);
            assert_eq!(h.app.remote_code, "12345");
            assert!(!h.app.enabled_controls["connect-confirm"]);
            match dismissal {
                "escape" => h.frame(vec![egui::Event::Key {
                    key: egui::Key::Escape,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }]),
                "backdrop" => {
                    let pos = egui::pos2(1100.0, 1080.0);
                    for pressed in [true, false] {
                        h.frame(vec![
                            egui::Event::PointerMoved(pos),
                            egui::Event::PointerButton {
                                pos,
                                button: egui::PointerButton::Primary,
                                pressed,
                                modifiers: egui::Modifiers::NONE,
                            },
                        ]);
                    }
                }
                button => h.click(button),
            }
            assert!(!h.app.connect_open, "form not dismissed: {dismissal}");
            assert!(
                h.app.remote_code.is_empty(),
                "password retained: {dismissal}"
            );
            h.app.remote_id = "333 333 333".into();
            h.click("remote-connect");
            h.frame(vec![]);
            assert!(h.app.connect_open && h.app.remote_code.is_empty());
            assert!(!h.app.enabled_controls["connect-confirm"]);
            assert!(h.app.pending.is_none() && !h.app.pending_desktop_connect);
            assert!(h.app.connection.attempt.is_none());
            assert_eq!(h.app.session.is_some(), signed_in);
        }
    }
    Ok(())
}

#[test]
fn quick_connect_preserves_target_identity_expiry_and_availability_checks() -> Result<()> {
    for failure in [
        "identity", "service", "status", "error", "id", "self", "desktop", "expiry",
    ] {
        let mut h = Harness::new(None)?;
        h.connection_form_state(failure == "expiry");
        h.app.remote_code = "12345".into();
        match failure {
            "identity" => h.app.guest_token = None,
            "service" => h.app.remote_enabled = false,
            "status" => h.app.remote_status = None,
            "error" => h.app.remote_error = Some("unit agent unavailable".into()),
            "id" => h.app.remote_id = "222 222".into(),
            "self" => h.app.remote_id = "111 111 111".into(),
            "desktop" => h
                .app
                .remote_status
                .as_mut()
                .unwrap()
                .peers
                .push(remote::Peer {
                    device_id: "222222222".into(),
                    desktop_available: false,
                    ..Default::default()
                }),
            "expiry" => h.app.session.as_mut().unwrap().account.service_expires_at = Some(1),
            _ => unreachable!(),
        }
        assert!(h.app.connection_target_reason(Mode::Desktop).is_some());
        assert!(h.app.connection_reason(Mode::Desktop).is_some());
        h.click("remote-connect");
        assert!(
            !h.app.enabled_controls["remote-connect"],
            "unblocked: {failure}"
        );
        assert!(!h.app.connect_open && h.app.connection.attempt.is_none());
        assert!(h.app.pending.is_none() && !h.app.pending_desktop_connect);
    }
    Ok(())
}

#[test]
fn quick_connect_enter_opens_form_without_submitting_or_retaining_password() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.connection_form_state(false);
    h.app.remote_code = "12345".into();
    h.click("partner-id");
    let enter = |pressed| egui::Event::Key {
        key: egui::Key::Enter,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    h.frame(vec![enter(true)]);
    h.frame(vec![enter(false)]);
    assert!(h.app.connect_open && h.app.remote_code.is_empty());
    assert!(!h.app.enabled_controls["connect-confirm"]);
    h.click("partner-code");
    h.frame(vec![egui::Event::Text("12345".into())]);
    h.frame(vec![enter(true)]);
    h.frame(vec![enter(false)]);
    assert!(h.app.connect_open && h.app.connection.attempt.is_none());
    assert!(h.app.pending.is_none() && !h.app.pending_desktop_connect);
    assert!(!h.app.enabled_controls["connect-confirm"]);
    Ok(())
}

#[test]
fn guest_quick_connect_opens_code_modal_but_never_bypasses_authorization() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.remote_enabled = true;
    h.app.guest_token = Some("unit-guest-capability".into());
    h.app.remote_id = "222 222 222".into();
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        ..Default::default()
    });
    h.app.last_remote_refresh = Instant::now();
    h.click("remote-connect");
    assert!(h.app.connect_open && h.app.session.is_none());
    assert!(h.app.pending.is_none() && !h.app.pending_desktop_connect);
    assert!(!h.app.enabled_controls["connect-confirm"]);
    h.app.remote_code = "ABCD2345".into();
    h.frame(vec![]);
    assert!(h.app.enabled_controls["connect-confirm"]);
    assert!(h.app.pending.is_none()); // View state is not the connection itself.
    h.frame(vec![egui::Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    }]);
    assert!(!h.app.connect_open && h.app.remote_code.is_empty());
    assert!(h.app.page == Page::Connect);
    Ok(())
}

#[test]
fn auth_modal_returns_to_the_origin_and_unconfigured_providers_do_not_make_requests() -> Result<()>
{
    let mut h = Harness::new(None)?;
    h.app.page = Page::Devices;
    h.app.open_auth(false);
    h.app.password = "memory-only-password".into();
    h.app.password_again = "memory-only-password".into();
    h.app.auth_tab = super::views::AuthTab::Providers;
    for _ in 0..3 {
        h.frame(vec![]);
    }
    assert!(h.app.pending.is_none() && h.app.session.is_none());
    h.frame(vec![egui::Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    }]);
    assert!(h.app.page == Page::Devices && !h.app.auth_open);
    assert!(h.app.password.is_empty() && h.app.password_again.is_empty());
    assert!(h.app.pending.is_none());
    Ok(())
}

#[test]
fn auth_buttons_navigate_recover_register_and_provider_views_without_hidden_requests() -> Result<()>
{
    let mut h = Harness::new(None)?;
    h.app.authentication.options_checked = true;
    h.app.open_auth(false);
    h.click("auth-tab-providers");
    assert!(h.app.auth_tab == views::AuthTab::Providers);
    assert!(!h.app.controls.contains_key("auth-provider-wechat"));
    for provider in authentication::PROVIDERS {
        let control = format!("auth-provider-{provider}");
        assert_eq!(h.app.enabled_controls.get(&control), Some(&true));
        h.click(&control);
        assert!(h.app.authentication.error.as_ref().is_some_and(|message| {
            message.contains("Google") && message.contains("未开通")
        }));
        assert!(!h.app.authentication.active() && !h.app.authentication.busy());
    }
    h.app.authentication.options_checked = true;
    h.app.authentication.options_error = Some("读取失败".into());
    h.click("auth-options-retry");
    assert!(!h.app.authentication.options_checked && h.app.authentication.options_error.is_none());
    h.click("auth-use-email");
    assert!(h.app.auth_tab == views::AuthTab::Account);
    h.click("auth-recover");
    assert!(h.app.auth_tab == views::AuthTab::Recover);
    h.click("auth-reset-return");
    assert!(h.app.auth_tab == views::AuthTab::Account);
    h.click("register-tab");
    h.frame(vec![]);
    assert!(h.app.register && h.app.controls.contains_key("auth-email"));
    h.click("login-tab");
    assert!(!h.app.register);
    h.click("auth-close");
    assert!(!h.app.auth_open && h.app.session.is_none() && h.app.pending.is_none());
    Ok(())
}

#[test]
fn unavailable_provider_buttons_explain_the_blocker_from_every_visible_entry() -> Result<()> {
    for entry in ["account", "login", "providers"] {
        for provider in authentication::PROVIDERS {
            let mut h = Harness::new(None)?;
            h.app.authentication.options_checked = true;
            h.app.page = Page::Account;
            if entry != "account" {
                h.app.open_auth(false);
                if entry == "providers" {
                    h.app.auth_tab = views::AuthTab::Providers;
                }
            }
            h.click(&format!("auth-provider-{provider}"));
            assert!(h.app.auth_open && h.app.auth_tab == views::AuthTab::Providers);
            assert!(
                h.app.authentication.error.as_ref().is_some_and(|message| {
                    message.contains("Google") && message.contains("未开通")
                }),
                "a visible provider action must explain why authorization cannot start"
            );
            assert!(h.app.session.is_none() && h.app.pending.is_none());
            assert!(!h.app.authentication.active() && !h.app.authentication.busy());
            h.click("auth-use-email");
            assert!(
                h.app.auth_tab == views::AuthTab::Account && h.app.authentication.error.is_none()
            );
            h.click("auth-close");
            assert!(!h.app.auth_open && h.app.authentication.error.is_none());
        }
    }
    Ok(())
}

#[test]
fn removed_wechat_login_has_no_entry_or_request_even_with_stale_options() -> Result<()> {
    for entry in ["account", "login", "register", "providers"] {
        let mut h = Harness::new(None)?;
        h.app.page = Page::Account;
        h.app.authentication.options_checked = true;
        h.app
            .authentication
            .options
            .providers
            .insert("wechat".into(), true);
        if entry != "account" {
            h.app.open_auth(entry == "register");
            if entry == "providers" {
                h.app.auth_tab = views::AuthTab::Providers;
            }
        }
        h.frame(vec![]);
        assert!(!h.app.controls.contains_key("auth-provider-wechat"));
        assert!(!h.app.authentication.provider("wechat"));
        h.app.provider_login("wechat", &h.ctx);
        assert!(!h.app.authentication.active() && !h.app.authentication.busy());
        assert!(h.app.pending.is_none() && h.app.session.is_none());
        assert!(h.opened_urls.is_empty());
    }
    Ok(())
}

#[test]
fn account_buttons_open_the_named_destination_and_billing_tabs_are_distinct() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.business.loaded = true;
    h.app.business.last_sync = Some(Instant::now());
    h.app.page = Page::Account;
    h.click("account-orders");
    assert!(h.app.page == Page::Billing && h.app.billing_tab == views::BillingTab::Orders);
    h.click("billing-plans");
    assert!(h.app.billing_tab == views::BillingTab::Plans);
    h.click("billing-return");
    assert!(h.app.page == Page::Account);
    h.click("account-plans");
    assert!(h.app.billing_tab == views::BillingTab::Plans);
    h.click("billing-orders");
    assert!(h.app.billing_tab == views::BillingTab::Orders);
    h.click("billing-return");
    h.click("billing");
    assert!(
        h.app.billing_tab == views::BillingTab::Plans,
        "upgrade cannot reopen the orders tab"
    );
    h.click("billing-return");
    h.click("account-security");
    assert!(h.app.page == Page::Settings && h.app.settings_tab == views::SettingsTab::Security);
    h.app.page = Page::Account;
    h.click("account-devices");
    assert!(h.app.page == Page::Devices);
    h.app.page = Page::Account;
    h.click("account-settings");
    assert!(h.app.page == Page::Settings && h.app.settings_tab == views::SettingsTab::General);
    assert!(h.app.pending.is_none() && h.app.payment.order.is_none());
    Ok(())
}

#[test]
fn orders_open_only_the_selected_pending_checkout_and_close_cancels_queued_work() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.payment_state(false);
    let order = h.app.payment.order.take().unwrap();
    let mut paid = order.clone();
    paid.id = "b".repeat(64);
    paid.status = "paid".into();
    h.app.snapshot = Some(Snapshot {
        account: h.app.session.as_ref().unwrap().account.clone(),
        devices: vec![],
        plans: vec![],
        orders: vec![order.clone(), paid.clone()],
    });
    h.app.open_billing(views::BillingTab::Orders);
    let (_sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = true; // Queue the real job, but never contact a service.
    h.frame(vec![]);
    assert!(!h
        .app
        .controls
        .contains_key(&format!("payment-order-{}", paid.id)));
    h.click(&format!("payment-order-{}", order.id));
    assert_eq!(h.app.payment.order.as_ref().unwrap().id, order.id);
    assert!(matches!(h.app.queued, Some(Job::PaymentOptions)));
    assert!(h.app.payment.checkout.is_none());
    h.click("payment-close");
    assert!(h.app.payment.order.is_none() && h.app.queued.is_none());
    assert!(h.app.pending.is_some());
    assert_eq!(h.app.snapshot.as_ref().unwrap().orders[0].status, "pending");
    Ok(())
}

#[test]
fn verification_back_returns_to_the_form_and_does_not_keep_a_partial_code() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.open_auth(true);
    h.app
        .authentication
        .preview_challenge(authentication::Purpose::Register);
    h.click("auth-mail-code-0");
    h.frame(vec![egui::Event::Text("1".into())]);
    h.click("auth-change-email");
    h.frame(vec![]);
    assert!(h.app.authentication.challenge.is_none() && h.app.authentication.code.is_empty());
    assert!(h.app.register && h.app.controls.contains_key("auth-email"));
    assert!(h.app.pending.is_none());
    Ok(())
}

#[test]
fn guest_locked_settings_open_auth_without_enabling_host_permissions() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.page = Page::Settings;
    h.click("guest-security");
    assert!(h.app.auth_open && h.app.page == Page::Settings);
    assert!(h.app.confirmation.is_none() && h.app.pending.is_none());
    assert!(h.app.session.is_none());
    Ok(())
}

#[test]
fn recent_connection_navigation_and_clearing_are_scoped_to_the_current_account() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app
        .config
        .remember_connection("222222222".into(), "guest".into(), None)?;
    h.app
        .config
        .remember_connection("333333333".into(), "private".into(), Some(1))?;
    let preferences = fs::read(h.directory.join("desktop.json"))?;
    h.frame(vec![]);
    assert!(h.app.pending.is_none());
    h.authenticated_unit_state();
    h.frame(vec![]);
    h.app.config.clear_recent(Some(1))?;
    assert_eq!(h.app.config.recent.len(), 1);
    assert_eq!(h.app.config.recent[0].account_id, None);
    assert_eq!(fs::read(h.directory.join("desktop.json"))?, preferences);
    assert!(h.app.pending.is_none());
    Ok(())
}

#[test]
fn recent_row_outside_dialog_does_not_immediately_dismiss_the_dialog() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.remote_enabled = false;
    h.authenticated_unit_state();
    h.app.last_refresh = Instant::now();
    h.app.last_remote_refresh = Instant::now();
    h.app
        .config
        .remember_connection("333333333".into(), "unit-peer".into(), Some(1))?;
    let size = Vec2::new(1000.0, 880.0);
    for _ in 0..3 {
        h.frame_size(vec![], size);
    }
    let point = h.app.controls["recent-333333333"].center();
    for pressed in [true, false] {
        h.frame_size(
            vec![
                egui::Event::PointerMoved(point),
                egui::Event::PointerButton {
                    pos: point,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            size,
        );
    }
    assert!(h.app.connect_open);
    assert_eq!(h.app.remote_id, "333 333 333");
    for _ in 0..3 {
        h.frame_size(vec![], size);
        assert!(h.app.connect_open);
    }
    assert!(h.app.pending.is_none());
    h.frame_size(
        vec![egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }],
        size,
    );
    assert!(!h.app.connect_open);
    Ok(())
}

#[test]
fn network_metadata_arrives_without_auth_or_changing_account_configuration() -> Result<()> {
    let mut h = Harness::new(None)?;
    let before = fs::read(h.directory.join("desktop.json"))?;
    let (sender, receiver) = mpsc::channel();
    h.app.network_read = Some(receiver);
    h.app.page = Page::Network;
    sender
        .send(Ok(crate::bootstrap::NetworkInfo {
            interface: "unit-physical".into(),
            address: "192.168.1.10/24".into(),
            gateway: Some("192.168.1.1".into()),
        }))
        .unwrap();
    h.frame_size(vec![], Vec2::new(920.0, 660.0));
    assert_eq!(
        h.app.network_info.as_ref().unwrap().address,
        "192.168.1.10/24"
    );
    assert!(h.app.network_read.is_none());
    assert!(h.app.session.is_none() && h.app.pending.is_none());
    assert_eq!(fs::read(h.directory.join("desktop.json"))?, before);
    Ok(())
}

#[test]
fn explicit_network_probe_has_loading_and_result_without_account_or_business_changes() -> Result<()>
{
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.page = Page::Network;
    let before = fs::read(h.directory.join("desktop.json"))?;
    let (sender, receiver) = mpsc::channel();
    h.app.network_diagnostic = Some(receiver);
    h.frame(vec![]);
    assert!(!h.app.enabled_controls["network-diagnose"]);
    sender.send(Err("出口探测未完成，请重试".into())).unwrap();
    h.frame(vec![]);
    assert!(h.app.network_diagnostic.is_none());
    assert!(h.app.notice.as_ref().unwrap().0.contains("请重试"));
    assert!(h.app.network_measurement.is_none());
    assert!(h.app.network_measurement_error.is_some());
    let (sender, receiver) = mpsc::channel();
    h.app.network_diagnostic = Some(receiver);
    sender
        .send(Ok(crate::bootstrap::NetworkDiagnostics {
            interface: "unit-physical".into(),
            source_ip: "192.168.1.10".into(),
            nat_label: "端点无关映射".into(),
            rtt_ms: Some(31),
            measured_at: chrono::Utc::now().timestamp(),
            report: "真实样本的诊断结果".into(),
        }))
        .unwrap();
    h.frame(vec![]);
    assert!(h.app.network_diagnostic.is_none() && h.app.network_measurement_error.is_none());
    assert_eq!(
        h.app.network_measurement.as_ref().unwrap().nat_label,
        "端点无关映射"
    );
    assert_eq!(h.app.network_measurement.as_ref().unwrap().rtt_ms, Some(31));
    assert_eq!(h.app.info_dialog.as_ref().unwrap().1, "真实样本的诊断结果");
    assert!(h.app.session.is_some() && h.app.pending.is_none());
    assert_eq!(fs::read(h.directory.join("desktop.json"))?, before);
    Ok(())
}

#[test]
fn signed_out_devices_is_an_empty_state_not_an_embedded_auth_form() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.click("devices");
    assert!(h.app.page == Page::Devices);
    assert!(h.app.controls.contains_key("empty-sign-in"));
    assert!(h.app.controls.contains_key("empty-create-account"));
    let actions_center = (h.app.controls["empty-sign-in"].min.x
        + h.app.controls["empty-create-account"].max.x)
        / 2.0;
    let content_width =
        (1120.0 - theme::SIDEBAR_WIDTH - 2.0 * f32::from(theme::PAGE_PADDING)).min(880.0);
    let content_center =
        theme::SIDEBAR_WIDTH + f32::from(theme::PAGE_PADDING) + content_width / 2.0;
    assert!(
        (actions_center - content_center).abs() < 16.0,
        "empty-state actions must stay below their centered description: {actions_center} vs {content_center}"
    );
    assert!(!h.app.controls.contains_key("auth-submit"));
    assert!(!h.app.controls.contains_key("registration-invite"));
    assert!(!h.app.controls.contains_key("billing"));
    h.click("empty-create-account");
    h.frame(vec![]);
    assert!(h.app.page == Page::Devices && h.app.register && h.app.auth_open);
    assert!(h.app.controls.contains_key("registration-invite"));
    h.click("login-tab");
    h.frame(vec![]);
    assert!(!h.app.register);
    assert!(!h.app.controls.contains_key("registration-invite"));
    Ok(())
}

#[test]
fn network_navigation_is_available_without_an_account_and_never_opens_auth() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.click("network");
    assert!(h.app.page == Page::Network);
    assert!(!h.app.controls.contains_key("auth-submit"));
    assert!(h.app.pending.is_none());
    assert!(h.app.session.is_none());
    // v2 reference boards replace the old PDF palette.
    assert_eq!(theme::palette().bg_app, Color32::from_rgb(252, 254, 255));
    assert_eq!(
        theme::palette().brand_primary,
        Color32::from_rgb(0, 94, 255)
    );
    let nav = h.app.controls["network"];
    assert!(nav.max.x <= theme::SIDEBAR_WIDTH && nav.height() <= 40.0);
    Ok(())
}

#[test]
fn anonymous_connection_keeps_device_identity_and_does_not_require_an_account_form() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.remote_enabled = true;
    h.app.guest_token = Some(format!("guest-{}", "c".repeat(64)));
    h.app.remote_id = "222 222 222".into();
    h.app.remote_code = "ABCD2345".into();
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        code_enabled: true,
        verification_code: Some("ABCD2345".into()),
        ..Default::default()
    });
    h.app.last_remote_refresh = Instant::now();
    h.frame_size(vec![], Vec2::new(920.0, 660.0));
    assert!(h.app.controls.contains_key("copy-device-id"));
    assert!(h.app.enabled_controls["show-code"]);
    assert!(!h.app.enabled_controls["rotate-code"]);
    assert!(h.app.enabled_controls["remote-connect"]);
    assert!(!h.app.controls.contains_key("auth-submit"));
    assert!(h.app.controls["remote-connect"].max.x <= 920.0);
    Ok(())
}

#[test]
fn settings_switches_keep_existing_consent_confirmation_and_do_not_call_an_api() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        peers: (0..20)
            .map(|i| remote::Peer {
                device_id: format!("{i:09}"),
                name: format!("Device {i}"),
                services: true,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    });
    h.app.last_remote_refresh = Instant::now();
    h.click("settings");
    h.click("settings-connection");
    let switch_x = h.app.controls["setting-code"].center().x;
    for name in ["setting-passwordless", "setting-services"] {
        assert!(
            (h.app.controls[name].center().x - switch_x).abs() < 1.0,
            "settings switches must share one trailing edge"
        );
    }
    h.click("setting-code");
    let Some(Confirmation::RemotePreferences(settings)) = &h.app.confirmation else {
        panic!("a permission switch must still require consent");
    };
    assert!(settings.code_enabled);
    assert!(!settings.passwordless && !settings.services);
    assert!(!h.app.remote_status.as_ref().unwrap().code_enabled);
    assert!(h.app.pending.is_none());
    Ok(())
}

#[test]
fn billing_is_nested_under_account_and_not_in_workspace_navigation() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.frame(vec![]);
    assert!(!h.app.controls.contains_key("billing"));
    h.click("account");
    h.click("billing");
    assert!(h.app.page == Page::Billing);
    h.frame(vec![]);
    assert!(!h.app.controls.contains_key("billing"));
    Ok(())
}

#[test]
fn invitation_copy_uses_native_clipboard_and_registration_field_is_visible() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.page = Page::Account;
    h.frame(vec![]);
    assert!(h.app.controls.contains_key("copy-invite"));
    h.click("copy-invite");
    assert!(h
        .app
        .notice
        .as_ref()
        .is_some_and(|(text, error)| text == "邀请码已复制" && !error));
    h.app.clear_session();
    h.app.page = Page::Account;
    h.app.open_auth(true);
    h.frame_size(vec![], Vec2::new(920.0, 660.0));
    assert!(h.app.controls.contains_key("registration-invite"));
    assert!(
        h.app.controls["auth-submit"].max.y <= 660.0,
        "registration action clipped: {:?}",
        h.app.controls["auth-submit"]
    );
    Ok(())
}

#[test]
fn pages_keep_separate_scroll_positions_without_resetting_on_poll() -> Result<()> {
    let mut h = Harness::new(None)?;
    // Compact settings fit above the fold; a populated device list actually
    // overflows, and must retain its own scroll position across background polls.
    h.authenticated_unit_state();
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        peers: (0..20)
            .map(|i| remote::Peer {
                device_id: format!("{i:09}"),
                name: format!("Device {i}"),
                services: true,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    });
    h.app.last_remote_refresh = Instant::now();
    let size = Vec2::new(960.0, 640.0);
    h.app.page = Page::Devices;
    h.frame_size(vec![], size);
    let settings_id = h.app.main_scroll.unwrap().0;
    let mut state = egui::scroll_area::State::load(&h.ctx, settings_id).unwrap();
    state.offset.y = 180.0;
    state.store(&h.ctx, settings_id);
    h.frame_size(vec![], size);
    let settings_offset = h.app.main_scroll.unwrap().1.y;
    assert!(settings_offset > 100.0);
    h.app.page = Page::Network;
    h.frame_size(vec![], size);
    assert_ne!(h.app.main_scroll.unwrap().0, settings_id);
    assert_eq!(h.app.main_scroll.unwrap().1.y, 0.0);
    h.app.page = Page::Devices;
    h.frame_size(vec![], size);
    assert_eq!(h.app.main_scroll.unwrap().1.y, settings_offset);
    h.frame_size(vec![], size);
    assert_eq!(h.app.main_scroll.unwrap().1.y, settings_offset);
    Ok(())
}

#[test]
fn ultrawide_windows_keep_desktop_content_compact() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        ..Default::default()
    });
    h.app.last_remote_refresh = Instant::now();
    let size = Vec2::new(3440.0, 1408.0);
    for _ in 0..3 {
        h.frame_size(vec![], size);
    }
    let content_right =
        theme::SIDEBAR_WIDTH + theme::PAGE_PADDING as f32 + theme::CONTENT_MAX_WIDTH;
    let connect = h.app.controls["remote-connect"];
    assert!(
        connect.max.x <= content_right + 1.0,
        "stretched: {connect:?}"
    );
    assert!(connect.width() <= theme::CONTENT_MAX_WIDTH / 2.0);
    h.app.page = Page::Devices;
    h.frame_size(vec![], size);
    assert!(h.app.controls["empty-create-account"].max.x < content_right);
    h.app.page = Page::Account;
    h.app.open_auth(false);
    h.frame_size(vec![], size);
    for _ in 0..3 {
        h.frame_size(vec![], size);
    }
    assert!(
        (h.app.controls["auth-submit"].center().x - size.x / 2.0).abs() < 2.0,
        "{:?}",
        h.app.controls["auth-submit"]
    );
    assert!(
        h.app.controls["auth-submit"].width() <= 400.0,
        "{:?}",
        h.app.controls["auth-submit"]
    );
    h.app.auth_open = false;
    h.authenticated_unit_state();
    h.app.page = Page::Settings;
    h.app.settings_tab = super::views::SettingsTab::Connection;
    h.frame_size(vec![], size);
    assert!(
        h.app.controls["setting-code"].max.x
            <= theme::SIDEBAR_WIDTH + theme::PAGE_PADDING as f32 + 820.0
    );
    Ok(())
}

#[test]
fn compact_home_and_sidebar_footer_fit_all_target_window_sizes() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    h.app.remote_id = "222 222 222".into();
    h.app.remote_code = "ABCD2345".into();
    h.app.remote_status = Some(Status {
        device_id: "100000001".into(),
        code_enabled: true,
        verification_code: Some("ABCD2345".into()),
        ..Default::default()
    });
    for size in [
        Vec2::new(960.0, 640.0),
        Vec2::new(1280.0, 720.0),
        Vec2::new(1440.0, 900.0),
        Vec2::new(1920.0, 1080.0),
    ] {
        h.app.last_remote_refresh = Instant::now();
        h.app.last_refresh = Instant::now();
        for _ in 0..3 {
            h.frame_size(vec![], size);
        }
        assert!(h.app.controls["logout"].max.y <= size.y - 12.0);
        assert!(h.app.controls["remote-connect"].max.y <= size.y);
        assert!(
            h.app.controls["remote-connect"].max.x
                <= theme::SIDEBAR_WIDTH + theme::PAGE_PADDING as f32 + 880.0
        );
        assert_eq!(h.app.controls["copy-device-id"].size(), Vec2::splat(30.0));
        assert_eq!(
            h.app.controls["local-panel"].min.x,
            h.app.controls["connect-panel"].min.x
        );
        assert_eq!(
            h.app.controls["local-panel"].width(),
            h.app.controls["connect-panel"].width(),
            "ID {:?}; code {:?}",
            h.app.controls["local-id-row"],
            h.app.controls["local-code-row"]
        );
        assert!(h.app.controls["connect-panel"].min.y > h.app.controls["local-panel"].max.y);
        assert!(
            h.app.pending.is_none(),
            "layout must not invoke a business action"
        );
    }
    Ok(())
}

#[test]
fn loading_workspace_keeps_stacked_panels_aligned_without_business_actions() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.remote_status = None;
    h.app.last_remote_refresh = Instant::now();
    for _ in 0..3 {
        h.frame_size(vec![], Vec2::new(1280.0, 720.0));
    }
    assert_eq!(
        h.app.controls["local-panel"].min.x,
        h.app.controls["connect-panel"].min.x
    );
    assert_eq!(
        h.app.controls["local-panel"].width(),
        h.app.controls["connect-panel"].width()
    );
    assert!(h.app.session.is_none() && h.app.pending.is_none());
    Ok(())
}

#[test]
fn device_id_copy_feedback_is_inline_and_does_not_start_a_business_action() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.remote_status = Some(Status {
        device_id: "100000001".into(),
        ..Default::default()
    });
    h.app.last_remote_refresh = Instant::now();
    h.click("copy-device-id");
    h.frame(vec![]);
    assert!(h.ctx.data(|data| data
        .get_temp::<egui::TextureHandle>(egui::Id::new(("lucide-vector", Icon::Check)))
        .is_some()));
    assert!(h.app.notice.is_none());
    assert!(h.app.session.is_none() && h.app.pending.is_none());
    assert_eq!(h.app.remote_status.as_ref().unwrap().device_id, "100000001");
    Ok(())
}

#[test]
fn home_has_one_connection_action_visible_at_minimum_window_size() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    h.app.remote_id = "222 222 222".into();
    h.app.remote_code = "ABCD2345".into();
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        requested_networks: vec!["192.168.10.0/24".into()],
        ..Default::default()
    });
    h.app.last_remote_refresh = Instant::now();
    for _ in 0..3 {
        h.frame_size(vec![], Vec2::new(920.0, 660.0));
    }
    assert!(h.app.page == Page::Connect);
    assert!(h.app.enabled_controls["remote-connect"]);
    let rect = h.app.controls["remote-connect"];
    assert!(
        rect.min.x >= 198.0 && rect.max.x <= 920.0 && rect.max.y <= 660.0,
        "connect action clipped: {rect:?}"
    );
    assert!(!h.app.controls.contains_key("remote-ssh"));
    assert!(!h.app.controls.contains_key("remote-web"));
    assert!(!h.app.controls.contains_key("server-save"));
    Ok(())
}

#[test]
fn remote_buttons_have_real_readiness_rules_instead_of_permanent_false() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.remote_id = "222 222 222".into();
    h.app.remote_code = "ABCD2345".into();
    h.app.remote_enabled = false;
    assert!(h.app.connection_reason(Mode::Desktop).is_some());
    h.app.remote_enabled = true;
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        name: "unit-pc".into(),
        verification_code: Some("ABCD2345".into()),
        code_seconds: 600,
        code_enabled: false,
        passwordless: false,
        services: false,
        peers: vec![],
        active_connections: 0,
        ..Default::default()
    });
    // A code cannot substitute for an enrolled native device capability.
    assert!(h.app.connection_reason(Mode::Desktop).is_some());
    h.app.guest_token = Some(format!("guest-{}", "c".repeat(64)));
    assert!(h.app.session.is_none());
    assert!(h.app.connection_reason(Mode::Desktop).is_none());
    h.app.remote_code.clear();
    assert!(h.app.connection_reason(Mode::Desktop).is_some());
    h.app.remote_code = "ABCD2345".into();
    h.authenticated_unit_state();
    assert!(h.app.connection_reason(Mode::Desktop).is_none());
    h.app.last_remote_refresh = Instant::now();
    h.app.page = Page::Connect;
    h.frame(vec![]);
    assert!(h.app.enabled_controls["remote-connect"]);
    assert!(h.app.enabled_controls["remote-desktop"]);
    assert!(!h.app.controls.contains_key("remote-ssh"));
    assert!(!h.app.controls.contains_key("remote-web"));
    h.app.remote_code = "12345".into();
    assert!(h.app.connection_reason(Mode::Desktop).is_some());
    h.frame(vec![]);
    // This opens the form; the final action still validates the password.
    assert!(h.app.enabled_controls["remote-desktop"]);
    h.app.remote_code.clear();
    assert!(h.app.connection_reason(Mode::Desktop).is_some());
    h.app.remote_id = "111 111 111".into();
    h.app.remote_code = "ABCD2345".into();
    assert!(h.app.connection_reason(Mode::Desktop).is_some());
    h.app.remote_id = "222 222 222".into();
    h.app.remote_error = Some("agent offline".into());
    assert!(h.app.connection_reason(Mode::Desktop).is_some());
    Ok(())
}

#[test]
fn same_account_requires_opt_in_and_services_require_separate_consent() -> Result<()> {
    let mut h = Harness::new(None)?;
    let account = remote_link_protocol::Account {
        id: 1,
        public_id: "834726190582".into(),
        username: "unit".into(),
        role: Role::User,
        enabled: true,
        permissions: Default::default(),
        max_devices: 3,
        service_expires_at: None,
        invite_code: "RL-ABCDEFGHJK".into(),
        referrer_id: None,
        invited_count: 0,
    };
    h.app.session = Some(Session {
        token: "test-token-in-memory".into(),
        account,
        expires_at: i64::MAX,
    });
    h.app.remote_enabled = true;
    h.app.remote_id = "222 222 222".into();
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        name: "unit-pc".into(),
        verification_code: None,
        code_seconds: 0,
        code_enabled: false,
        passwordless: false,
        services: false,
        active_connections: 0,
        peers: vec![remote::Peer {
            device_id: "222222222".into(),
            name: "other".into(),
            passwordless: false,
            services: false,
            desktop_available: true,
            ..Default::default()
        }],
        ..Default::default()
    });
    assert!(h.app.connection_reason(Mode::Desktop).is_some());
    h.app.remote_status.as_mut().unwrap().peers[0].passwordless = true;
    assert!(h.app.connection_reason(Mode::Desktop).is_none());
    h.app.requested_networks = "192.168.10.0/24".into();
    assert!(h.app.connection_reason(Mode::Lan).is_some());
    h.app.remote_status.as_mut().unwrap().peers[0].services = true;
    h.app.remote_status.as_mut().unwrap().peers[0].exported_networks =
        vec!["192.168.10.0/24".into()];
    assert!(h.app.connection_reason(Mode::Lan).is_none());
    h.app.clear_session();
    assert!(h.app.remote_status.as_ref().unwrap().peers.is_empty());
    assert!(h.app.remote_code.is_empty());
    Ok(())
}

#[test]
fn background_poll_does_not_move_the_page_or_disable_connection() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    h.app.remote_id = "222 222 222".into();
    h.app.remote_code = "ABCD2345".into();
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        ..Default::default()
    });
    h.app.last_remote_refresh = Instant::now();
    for _ in 0..3 {
        h.frame(vec![]);
    }
    let idle_rect = h.app.controls["remote-connect"];
    let (_sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = true;
    h.app.pending_remote = true;
    for _ in 0..3 {
        h.frame(vec![]);
    }
    assert!(!h.app.user_action_busy());
    assert!(h.app.enabled_controls["remote-connect"]);
    assert_eq!(h.app.controls["remote-connect"], idle_rect);
    Ok(())
}

#[test]
fn user_requests_and_support_submission_never_shift_workspace_controls() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    for _ in 0..3 {
        h.frame(vec![]);
    }
    let original = h.app.controls["remote-connect"];
    for business in [false, true] {
        let (_sender, receiver) = mpsc::channel();
        h.app.pending = Some(receiver);
        h.app.pending_background = false;
        h.app.pending_business = business;
        for _ in 0..3 {
            h.frame(vec![]);
        }
        assert!(h.app.user_action_busy());
        assert_eq!(h.app.controls["remote-connect"], original);
        h.app.pending = None;
    }
    Ok(())
}

fn lan_peer(id: &str) -> remote::Peer {
    remote::Peer {
        device_id: id.into(),
        name: "伙伴电脑".into(),
        passwordless: false,
        services: true,
        desktop_available: true,
        exported_networks: vec!["192.168.10.0/24".into()],
    }
}

#[test]
fn pdf_device_search_is_view_only_and_add_uses_the_existing_connection_page() -> Result<()> {
    let peer = remote::Peer {
        name: "Workstation-01".into(),
        ..lan_peer("222333444")
    };
    assert!(device_matches_filter(&peer, ""));
    assert!(device_matches_filter(&peer, " WORKSTATION "));
    assert!(device_matches_filter(&peer, "222 333 444"));
    assert!(!device_matches_filter(&peer, "Home-PC"));
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        peers: vec![peer, lan_peer("555666777")],
        ..Default::default()
    });
    h.app.last_remote_refresh = Instant::now();
    h.app.page = Page::Devices;
    h.app.device_filter = "222 333".into();
    for _ in 0..3 {
        h.frame_size(vec![], Vec2::new(960.0, 640.0));
    }
    assert!(h.app.controls.contains_key("lan-target:222333444"));
    assert!(!h.app.controls.contains_key("lan-target:555666777"));
    assert!(h.app.controls["add-device"].max.x < 960.0);
    assert!(h.app.pending.is_none());
    h.click("add-device");
    assert!(h.app.page == Page::Connect);
    assert!(h.app.pending.is_none());
    assert_eq!(h.app.remote_status.as_ref().unwrap().peers.len(), 2);
    assert!(h.app.confirmation.is_none());
    Ok(())
}

#[test]
fn three_device_lan_selection_is_visible_without_desktop_consent_or_poll_flicker() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        peers: vec![
            lan_peer("222222222"),
            lan_peer("333333333"),
            lan_peer("444444444"),
        ],
        ..Default::default()
    });
    h.app.last_remote_refresh = Instant::now();
    h.app.page = Page::Devices;
    for _ in 0..3 {
        h.frame(vec![]);
    }
    let rect = h.app.controls["lan-target:222222222"];
    for id in ["222222222", "333333333", "444444444"] {
        assert!(h.app.enabled_controls[&format!("lan-target:{id}")]);
    }
    let (_sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = true;
    h.app.pending_remote = true;
    for _ in 0..3 {
        h.frame(vec![]);
    }
    assert!(h.app.enabled_controls["lan-target:222222222"]);
    assert_eq!(h.app.controls["lan-target:222222222"], rect);
    h.app
        .session
        .as_mut()
        .unwrap()
        .account
        .permissions
        .lan_access = false;
    h.frame(vec![]);
    assert!(!h.app.enabled_controls["lan-target:222222222"]);
    Ok(())
}

fn lan_selection_harness() -> Result<Harness> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    let target = remote::LanTarget {
        device_id: "222222222".into(),
        name: "办公室".into(),
    };
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        peers: ["222222222", "333333333", "444444444"]
            .into_iter()
            .map(lan_peer)
            .collect(),
        lan_active: true,
        lan_state: "connected".into(),
        lan_selected_target: Some(target.clone()),
        lan_connected_target: Some(target),
        ..Default::default()
    });
    h.app.page = Page::Devices;
    Ok(h)
}

#[test]
fn device_name_editor_is_discoverable_validated_cancellable_and_authenticated() -> Result<()> {
    let mut h = lan_selection_harness()?;
    h.app.page = Page::Connect;
    h.app.remote_status.as_mut().unwrap().name = "Old PC".into();
    h.click("edit-device-name");
    assert_eq!(h.app.device_name_edit.as_deref(), Some("Old PC"));
    h.app.device_name_edit = Some("   ".into());
    h.frame(vec![]);
    assert!(!h.app.enabled_controls["save-device-name"]);
    h.click("cancel-device-name");
    assert!(h.app.device_name_edit.is_none() && h.app.pending.is_none());
    h.click("edit-device-name");
    h.app.device_name_edit = Some("My workstation".into());
    let (_sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = true;
    h.click("save-device-name");
    assert!(matches!(&h.app.queued, Some(Job::RemoteRename(name)) if name == "My workstation"));
    assert_eq!(
        h.app.remote_status.as_ref().unwrap().name,
        "Old PC",
        "must wait for service acknowledgement"
    );
    h.app.queued = None;
    h.app.pending = None;
    h.app.clear_session();
    h.frame(vec![]);
    assert!(!h.app.enabled_controls["edit-device-name"]);
    Ok(())
}

#[test]
fn device_name_ack_changes_only_name_and_failure_preserves_the_edit_for_retry() -> Result<()> {
    let mut h = lan_selection_harness()?;
    h.app.remote_status.as_mut().unwrap().name = "Old PC".into();
    h.app.device_name_edit = Some("New PC".into());
    let (sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_device_rename = true;
    sender
        .send(Err(Failure {
            unauthorized: false,
            message: "Name update unavailable".into(),
        }))
        .unwrap();
    h.frame(vec![]);
    assert!(h.app.device_name_error.is_some());
    assert_eq!(h.app.device_name_edit.as_deref(), Some("New PC"));
    assert_eq!(h.app.remote_status.as_ref().unwrap().name, "Old PC");
    let (sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_device_rename = true;
    let mut status = h.app.remote_status.clone().unwrap();
    status.name = "New PC".into();
    sender.send(Ok(Reply::DeviceRenamed(status))).unwrap();
    h.frame(vec![]);
    assert!(h.app.device_name_edit.is_none() && h.app.device_name_error.is_none());
    let status = h.app.remote_status.as_ref().unwrap();
    assert_eq!((&*status.name, &*status.device_id), ("New PC", "111111111"));
    assert!(status.lan_active && h.app.session.is_some());
    assert!(h.app.lan_target_selected("222222222"));
    Ok(())
}

#[test]
fn lan_disconnect_is_a_stable_button_and_background_refresh_does_not_disable_it() -> Result<()> {
    let mut h = lan_selection_harness()?;
    for language in [
        crate::config::Language::Chinese,
        crate::config::Language::English,
    ] {
        h.app.config.local.language = language;
        for width in [960.0, 1000.0, 1280.0] {
            h.app
                .remote_status
                .as_mut()
                .unwrap()
                .lan_connected_target
                .as_mut()
                .unwrap()
                .name = "办公室电脑非常长的设备名称用于检查按钮不会被挤出窗口".repeat(3);
            for _ in 0..3 {
                h.frame_size(vec![], Vec2::new(width, 640.0));
            }
            let rect = h.app.controls["lan-toggle"];
            assert!(rect.height() >= 32.0 && rect.width() >= 82.0);
            assert!(rect.max.x <= width - 12.0, "clipped LAN action: {rect:?}");
            let (_sender, receiver) = mpsc::channel();
            h.app.pending = Some(receiver);
            h.app.pending_background = true;
            h.frame_size(vec![], Vec2::new(width, 640.0));
            assert_eq!(h.app.controls["lan-toggle"], rect);
            assert!(h.app.enabled_controls["lan-toggle"]);
            assert_eq!(h.app.lan_toggle_working(), None);
            h.app.pending = None;
        }
    }
    Ok(())
}

#[test]
fn lan_button_queues_the_original_job_and_only_shows_its_own_progress() -> Result<()> {
    for paused in [false, true] {
        let mut h = lan_selection_harness()?;
        if paused {
            h.app.remote_status.as_mut().unwrap().lan_state = "paused".into();
        }
        let (_sender, receiver) = mpsc::channel();
        h.app.pending = Some(receiver);
        h.app.pending_background = true;
        h.click("lan-toggle");
        assert_eq!(h.app.lan_toggle_working(), Some(paused));
        assert!(matches!(
            (&h.app.queued, paused),
            (Some(Job::RemoteDisconnectLan), false) | (Some(Job::RemoteResumeLan), true)
        ));
        h.frame(vec![]);
        assert!(!h.app.enabled_controls["lan-toggle"]);
        assert!(h.app.lan_target_selected("222222222"));
        h.app.queued = None;
        h.app.pending = None;
        assert_eq!(h.app.lan_toggle_working(), None);
        let (sender, receiver) = mpsc::channel();
        h.app.pending = Some(receiver);
        h.app.pending_background = false;
        h.app.pending_lan_toggle = Some(paused);
        sender
            .send(Err(Failure {
                unauthorized: false,
                message: "unit request failed".into(),
            }))
            .unwrap();
        h.frame(vec![]);
        assert_eq!(h.app.lan_toggle_working(), None);
        assert!(h.app.enabled_controls["lan-toggle"]);
        assert!(h.app.notice.as_ref().unwrap().1);
        assert!(h.app.lan_target_selected("222222222"));
    }
    Ok(())
}

#[test]
fn device_text_actions_fit_small_windows_in_both_languages() -> Result<()> {
    let mut h = lan_selection_harness()?;
    for language in [
        crate::config::Language::Chinese,
        crate::config::Language::English,
    ] {
        h.app.config.local.language = language;
        for width in [960.0, 1000.0, 1280.0] {
            for _ in 0..3 {
                h.frame_size(vec![], Vec2::new(width, 640.0));
            }
            for id in ["222222222", "333333333", "444444444"] {
                let desktop = h.app.controls[&format!("desktop-target:{id}")];
                let lan = h.app.controls[&format!("lan-target:{id}")];
                assert!(desktop.width() >= 60.0 && lan.width() >= 60.0);
                assert!(
                    desktop.max.x < lan.min.x,
                    "overlapping actions: {desktop:?} {lan:?}"
                );
                assert!(
                    lan.max.x <= width - 12.0,
                    "clipped LAN selector at {width}: {lan:?}"
                );
                assert!(lan.max.y < 640.0);
                assert!(h.app.enabled_controls[&format!("lan-target:{id}")]);
            }
        }
    }
    Ok(())
}

#[test]
fn desktop_text_action_opens_existing_dialog_without_changing_lan() -> Result<()> {
    let mut h = lan_selection_harness()?;
    h.app.remote_code = "123456".into();
    h.click("desktop-target:333333333");
    assert!(h.app.connect_open);
    assert_eq!(remote::compact_id(&h.app.remote_id), "333333333");
    assert!(h.app.remote_code.is_empty());
    assert!(h.app.lan_target_selected("222222222"));
    assert!(h.app.pending.is_none() && h.app.confirmation.is_none());
    Ok(())
}

#[test]
fn lan_radio_selection_is_exclusive_and_retained_when_paused_or_switching() -> Result<()> {
    let mut h = lan_selection_harness()?;
    assert!(h.app.lan_target_selected("222222222"));
    assert!(!h.app.lan_target_selected("333333333"));
    h.click("lan-target:222222222");
    assert!(h.app.pending.is_none() && h.app.confirmation.is_none());
    let status = h.app.remote_status.as_mut().unwrap();
    status.lan_selected_target = Some(remote::LanTarget {
        device_id: "333333333".into(),
        name: "另一台电脑".into(),
    });
    status.lan_state = "connecting".into();
    // An old connection can still be draining while selection has changed.
    assert!(!h.app.lan_target_selected("222222222"));
    assert!(h.app.lan_target_selected("333333333"));
    assert!(!h.app.lan_target_selected("444444444"));
    let status = h.app.remote_status.as_mut().unwrap();
    status.lan_active = false;
    status.lan_state = "paused".into();
    h.click("lan-target:333333333");
    assert!(h.app.lan_target_selected("333333333"));
    assert!(h.app.pending.is_none() && h.app.confirmation.is_none());
    assert!(h.app.enabled_controls["lan-toggle"]);
    h.app.remote_status.as_mut().unwrap().lan_selected_target = None;
    assert!(!h.app.lan_target_selected("222222222"));
    h.app.remote_status.as_mut().unwrap().lan_active = true;
    assert!(h.app.lan_target_selected("222222222"));
    Ok(())
}

#[test]
fn lan_radio_switch_can_be_cancelled_and_uses_existing_single_target_job() -> Result<()> {
    let mut h = lan_selection_harness()?;
    h.click("lan-target:333333333");
    assert!(
        matches!(&h.app.confirmation, Some(Confirmation::LanTarget(peer)) if peer.device_id == "333333333")
    );
    assert!(h.app.lan_target_selected("222222222"));
    assert!(!h.app.lan_target_selected("333333333"));
    assert!(h.app.pending.is_none());
    h.click("confirm-cancel");
    assert!(h.app.confirmation.is_none());
    assert!(h.app.lan_target_selected("222222222"));
    assert!(h.app.pending.is_none());
    let (_sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = true;
    h.click("lan-target:333333333");
    h.click("confirm");
    assert!(matches!(&h.app.queued, Some(Job::RemoteLanTarget(id)) if id == "333333333"));
    // Never claim the new target was selected before the service acknowledges it.
    assert!(h.app.lan_target_selected("222222222"));
    assert!(!h.app.lan_target_selected("333333333"));
    h.frame(vec![]);
    assert!(!h.app.enabled_controls["lan-target:444444444"]);
    Ok(())
}

#[test]
fn lan_helper_required_offers_authorize_and_resume_instead_of_disconnect() -> Result<()> {
    let mut h = lan_selection_harness()?;
    let status = h.app.remote_status.as_mut().unwrap();
    status.lan_active = false;
    status.lan_state = "helper_required".into();
    status.lan_connected_target = None;
    let (_sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = true;
    h.click("lan-toggle");
    assert!(matches!(h.app.queued, Some(Job::RemoteResumeLan)));
    assert_eq!(h.app.lan_toggle_working(), Some(true));
    Ok(())
}

#[test]
fn failed_lan_radio_switch_keeps_the_acknowledged_selection() -> Result<()> {
    let mut h = lan_selection_harness()?;
    let (sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    sender
        .send(Err(worker::Failure {
            unauthorized: false,
            message: "unit switch failed".into(),
        }))
        .unwrap();
    h.frame(vec![]);
    assert!(h.app.lan_target_selected("222222222"));
    assert!(!h.app.lan_target_selected("333333333"));
    assert!(h.app.notice.as_ref().unwrap().1);
    assert!(h.app.enabled_controls["lan-target:333333333"]);
    Ok(())
}

#[test]
fn switching_an_active_lan_requires_confirmation_and_preserves_desktop_sessions() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    let old = remote::LanTarget {
        device_id: "222222222".into(),
        name: "办公室".into(),
    };
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        lan_active: true,
        lan_connected_target: Some(old.clone()),
        lan_selected_target: Some(old),
        ..Default::default()
    });
    h.app.desktop_sessions = vec![desktop_session(true)];
    h.app.choose_lan_target(lan_peer("333333333"), &h.ctx);
    assert!(matches!(
        h.app.confirmation,
        Some(Confirmation::LanTarget(_))
    ));
    assert!(h.app.pending.is_none());
    assert!(h.app.desktop_sessions[0].incoming);
    assert!(h.app.lan_summary().contains("222 222 222"));
    h.app.clear_session();
    let status = h.app.remote_status.as_ref().unwrap();
    assert!(
        !status.lan_active
            && status.lan_selected_target.is_none()
            && status.lan_connected_target.is_none()
    );
    Ok(())
}

#[test]
fn offline_lan_target_and_capture_recovery_are_not_reported_as_connected() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    let mut peer = lan_peer("222222222");
    peer.passwordless = true;
    peer.desktop_available = false;
    h.app.remote_id = peer.device_id.clone();
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        lan_state: "target_offline".into(),
        lan_selected_target: Some(remote::LanTarget {
            device_id: "333333333".into(),
            name: "公司".into(),
        }),
        peers: vec![peer.clone()],
        ..Default::default()
    });
    assert!(h.app.lan_summary().contains("目标离线"));
    assert!(h.app.lan_summary().contains("333 333 333"));
    assert!(h
        .app
        .connection_reason(Mode::Desktop)
        .unwrap()
        .contains("正在恢复"));
    assert!(h.app.lan_target_reason(&peer).is_none());
    h.app.remote_error = Some("unit transport unavailable".into());
    assert!(h.app.lan_summary().contains("待确认"));
    assert!(h.app.lan_target_reason(&peer).is_some());
    Ok(())
}

#[test]
fn credential_typography_uses_embedded_medium_sans_and_fits_small_fields() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.frame(vec![]);
    h.ctx.fonts_mut(|fonts| {
        let family = theme::device_id_font(theme::DEVICE_ID_SIZE).family;
        assert_eq!(fonts.definitions().families[&family][0], "inter-medium");
        assert_eq!(
            family,
            theme::device_id_font(theme::CREDENTIAL_INPUT_SIZE).family
        );
        assert_ne!(family, egui::FontFamily::Monospace);
        for (text, size, max_width) in [
            ("888 888 888", theme::DEVICE_ID_SIZE, 220.0),
            ("MWMW8888", theme::ACCESS_CODE_SIZE, 196.0),
            ("••••••••", theme::ACCESS_CODE_SIZE, 196.0),
        ] {
            let galley = fonts.layout_no_wrap(text.into(), theme::device_id_font(size), ink());
            assert!(
                galley.size().x <= max_width,
                "{text} must fit without clipping"
            );
        }
    });
    assert!(h.app.pending.is_none());
    Ok(())
}

#[test]
fn device_id_input_groups_pastes_and_keeps_the_cursor_usable() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.click("partner-id");
    h.frame(vec![egui::Event::Paste("123456789".into())]);
    assert_eq!(h.app.remote_id, "123 456 789");
    h.frame(vec![egui::Event::Key {
        key: egui::Key::Backspace,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Default::default(),
    }]);
    assert_eq!(h.app.remote_id, "123 456 78");
    h.frame(vec![egui::Event::Text("9".into())]);
    assert_eq!(h.app.remote_id, "123 456 789");
    Ok(())
}

#[test]
fn user_action_is_queued_during_background_bind_not_silently_dropped() -> Result<()> {
    let mut h = Harness::new(None)?;
    let (_sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = true;
    h.app.start(Job::RemoteRotate, &h.ctx);
    assert!(matches!(h.app.queued, Some(Job::RemoteRotate)));
    assert!(h.app.user_action_busy());
    // A second click must not overwrite the first action or start another job.
    h.app.start(Job::RemoteDisconnect, &h.ctx);
    assert!(matches!(h.app.queued, Some(Job::RemoteRotate)));
    Ok(())
}

fn desktop_session(incoming: bool) -> remote::DesktopSession {
    remote::DesktopSession {
        session_id: if incoming { "a" } else { "b" }.repeat(64),
        device_id: "222222222".into(),
        name: "伙伴的电脑".into(),
        incoming,
        state: "active".into(),
    }
}

#[test]
fn idle_connection_page_does_not_show_a_disabled_control_toolbar() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    h.app.desktop_checked = Some(Instant::now());
    h.app.desktop_last_poll = Instant::now();
    h.app.last_remote_refresh = Instant::now();
    h.frame_size(vec![], Vec2::new(920.0, 660.0));
    assert!(!h.app.controls.contains_key("end-incoming"));
    assert!(!h.app.controls.contains_key("end-outgoing"));
    h.app.pending_desktop_connect = true;
    h.frame_size(vec![], Vec2::new(920.0, 660.0));
    assert!(h.app.enabled_controls["end-outgoing"]);
    Ok(())
}

#[test]
fn control_bar_is_visible_on_all_pages_and_end_is_not_blocked_by_connect() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    h.app.last_remote_refresh = Instant::now();
    h.app.desktop_checked = Some(Instant::now());
    h.app.desktop_sessions = vec![desktop_session(true), desktop_session(false)];
    let (_sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = false;
    for page in [
        Page::Connect,
        Page::Chat,
        Page::Devices,
        Page::Network,
        Page::Billing,
        Page::Settings,
        Page::Account,
    ] {
        h.app.page = page;
        h.frame_size(vec![], Vec2::new(920.0, 660.0));
        assert!(h.app.enabled_controls["end-incoming"]);
        assert!(h.app.enabled_controls["end-outgoing"]);
        for key in ["end-incoming", "end-outgoing"] {
            let rect = h.app.controls[key];
            assert!(
                rect.min.y >= 0.0 && rect.max.y < 160.0 && rect.max.x <= 920.0,
                "{key}: {rect:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn stale_control_status_is_unknown_not_a_cached_claim_of_being_controlled() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.desktop_sessions = vec![desktop_session(true)];
    h.app.desktop_checked = Some(Instant::now());
    assert_eq!(h.app.control_title(true), "这台电脑正在被控制");
    h.app.desktop_checked = Some(Instant::now() - Duration::from_secs(7));
    assert_eq!(h.app.control_title(true), "被控状态待确认");
    h.app.desktop_checked = Some(Instant::now());
    h.app.desktop_error = true;
    assert_eq!(h.app.control_title(true), "被控状态待确认");
    Ok(())
}

#[test]
fn end_ack_clears_only_its_direction_and_ignores_late_pre_close_snapshot() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.desktop_sessions = vec![desktop_session(true), desktop_session(false)];
    h.app.desktop_checked = Some(Instant::now());
    let (_old_sender, old_receiver) = mpsc::channel();
    h.app.desktop_watch = Some(old_receiver);
    let (sender, receiver) = mpsc::channel();
    sender
        .send(Ok(Reply::DesktopsEnded {
            count: 1,
            incoming: true,
        }))
        .unwrap();
    h.app.desktop_action = Some(receiver);
    h.app.poll_desktops(&h.ctx);
    assert!(h.app.desktop_watch.is_none());
    assert_eq!(h.app.desktop_sessions.len(), 1);
    assert!(!h.app.desktop_sessions[0].incoming);
    assert_eq!(h.app.control_title(true), "本机未被远程控制");
    assert_eq!(h.app.control_title(false), "正在控制伙伴的电脑");
    Ok(())
}

#[test]
fn connecting_desktop_can_be_cancelled_without_stopping_login_or_chat() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    h.app.last_remote_refresh = Instant::now();
    h.app.desktop_checked = Some(Instant::now());
    h.app.pending_desktop_connect = true;
    assert_eq!(h.app.control_title(false), "远程桌面正在连接");
    h.frame(vec![]);
    assert!(h.app.enabled_controls["end-outgoing"]);
    assert!(h.app.session.is_some());
    Ok(())
}

#[test]
fn remote_window_exit_cannot_leave_a_stale_opened_notice_or_active_claim() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.pending_desktop_connect = true;
    let (sender, receiver) = mpsc::channel();
    sender
        .send(Ok(Reply::RemoteOpened(
            "远程桌面窗口已打开，正在连接对方".into(),
        )))
        .unwrap();
    h.app.pending = Some(receiver);
    h.app.poll(&h.ctx);
    assert!(h.app.notice.is_none());
    assert!(!h.app.pending_desktop_connect);
    h.app.desktop_sessions.clear();
    h.app.desktop_checked = Some(Instant::now());
    assert_eq!(h.app.control_title(false), "当前没有远程窗口");
    assert!(h.app.session.is_some());
    Ok(())
}

fn connection_fixture(h: &mut Harness, mode: Mode, phase: &str) {
    h.authenticated_unit_state();
    h.app.connect_open = true;
    h.app.connection.attempt = Some(connection::Attempt {
        id: "a".repeat(32),
        device_id: "123456789".into(),
        mode,
        phase: phase.into(),
        acknowledged: true,
        observed: true,
        error: None,
        expires_in: 85,
        control: mode == Mode::Desktop,
        clipboard: mode == Mode::Desktop,
    });
}

#[test]
fn connection_board_modes_are_real_choices_not_a_static_label() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.connect_open = true;
    h.click("connect-mode-view");
    assert!(h.app.remote_view_only);
    h.click("connect-mode-speed");
    assert!(!h.app.remote_view_only && h.app.remote_quality == 4);
    h.click("connect-mode-quality");
    assert!(!h.app.remote_view_only && h.app.remote_quality == 9);
    h.click("connect-mode-control");
    assert!(!h.app.remote_view_only && h.app.remote_quality == 7);
    assert!(h.app.pending.is_none());
    Ok(())
}

#[test]
fn session_parameters_submit_the_existing_attempt_and_selected_permissions() -> Result<()> {
    let mut h = Harness::new(None)?;
    connection_fixture(&mut h, Mode::Desktop, "ready");
    h.app.remote_quality = 4;
    h.click("session-control");
    h.click("session-clipboard");
    let (_sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = true;
    h.click("session-start");
    assert!(matches!(&h.app.queued, Some(Job::OpenDesktop {
        attempt_id, quality: 4, control: false, clipboard: false,
    }) if attempt_id == &"a".repeat(32)));
    assert_eq!(h.app.connection.attempt.as_ref().unwrap().phase, "opening");
    assert!(h.app.session.is_some());
    Ok(())
}

#[test]
fn read_only_parameters_cannot_escalate_signed_authority_and_fit_a_small_window() -> Result<()> {
    let mut h = Harness::new(None)?;
    connection_fixture(&mut h, Mode::View, "ready");
    for _ in 0..3 {
        h.frame_size(vec![], Vec2::new(960.0, 640.0));
    }
    assert!(!h.app.enabled_controls["session-control"]);
    assert!(!h.app.enabled_controls["session-clipboard"]);
    assert!(h.app.controls["session-start"].max.y <= 640.0);
    assert!(h.app.controls["session-back"].min.x >= 0.0);
    h.click("session-control");
    assert!(!h.app.connection.attempt.as_ref().unwrap().control);
    assert!(h.app.pending.is_none());
    Ok(())
}

#[test]
fn cancelled_connection_and_late_open_reply_never_revive_a_remote_window() -> Result<()> {
    let mut h = Harness::new(None)?;
    connection_fixture(&mut h, Mode::Desktop, "secure");
    let id = h.app.connection.attempt.as_ref().unwrap().id.clone();
    h.app.cancel_connection(&h.ctx);
    let (sender, receiver) = mpsc::channel();
    sender
        .send(Ok(Reply::DesktopOpened {
            attempt_id: id,
            message: "opened".into(),
        }))
        .unwrap();
    h.app.pending = Some(receiver);
    h.app.poll(&h.ctx);
    assert!(!h.app.connect_open && h.app.connection.attempt.is_none());
    assert!(h.app.config.recent.is_empty());
    assert!(h.app.session.is_some());
    Ok(())
}

#[test]
fn progress_uses_verified_identity_and_never_moves_opening_back_to_parameters() -> Result<()> {
    let mut h = Harness::new(None)?;
    connection_fixture(&mut h, Mode::View, "secure");
    let mut state = remote::DesktopPreparation {
        attempt_id: "a".repeat(32),
        device_id: "987654321".into(),
        mode: "desktop-view".into(),
        phase: "ready".into(),
        expires_in: 60,
        error: None,
    };
    h.app.connection.update(Some(state.clone()));
    assert_eq!(h.app.connection.attempt.as_ref().unwrap().phase, "secure");
    state.device_id = "123456789".into();
    h.app.connection.update(Some(state.clone()));
    assert_eq!(h.app.connection.attempt.as_ref().unwrap().phase, "ready");
    h.app.connection.attempt.as_mut().unwrap().phase = "opening".into();
    h.app.connection.update(Some(state));
    assert_eq!(h.app.connection.attempt.as_ref().unwrap().phase, "opening");
    Ok(())
}

#[test]
fn closing_main_window_waits_for_worker_ack_without_blocking_ui_thread() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.remote_enabled = true;
    h.app.exit_requested = true;
    h.app.desktop_sessions = vec![desktop_session(true)];
    let (sender, receiver) = mpsc::channel();
    h.app.desktop_action = Some(receiver);
    h.app.poll_desktops(&h.ctx);
    assert!(!h.app.exit_ready);
    sender.send(Ok(Reply::DesktopClientClosed)).unwrap();
    h.app.poll_desktops(&h.ctx);
    assert!(h.app.exit_ready);
    assert!(h.app.desktop_sessions.is_empty());
    Ok(())
}

#[test]
fn denied_background_shutdown_keeps_window_and_rejoins_with_a_fresh_lease() -> Result<()> {
    let mut h = Harness::new(None)?;
    let old = h.app.desktop_client_id.clone();
    h.app.exit_requested = true;
    let (sender, receiver) = mpsc::channel();
    h.app.device_stop = Some(receiver);
    sender
        .send(Err("another native window is active".into()))
        .unwrap();
    h.app.poll_desktops(&h.ctx);
    assert!(!h.app.exit_requested && !h.app.exit_ready);
    assert!(h.app.device_stop.is_none());
    assert!(h.app.desktop_client_id.is_some() && h.app.desktop_client_id != old);
    assert!(h.app.session.is_none() && h.app.guest_token.is_none());
    assert!(h.app.notice.as_ref().unwrap().1);
    Ok(())
}

fn viewer_navigation(action: remote::ViewerAction) -> remote::ViewerNavigation {
    remote::ViewerNavigation {
        request_id: "c".repeat(32),
        action,
        device_id: "123456789".into(),
        mode: "desktop-view".into(),
        quality: 4,
    }
}

#[test]
fn return_workspace_navigates_home_without_starting_or_discarding_a_connection() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.page = Page::Settings;
    h.app.remote_id = "987 654 321".into();
    h.app.remote_code = "unit-existing-draft".into();
    h.app
        .navigate_from_viewer(viewer_navigation(remote::ViewerAction::Workspace), &h.ctx);
    assert!(matches!(h.app.page, Page::Connect));
    assert!(!h.app.connect_open && h.app.connection.attempt.is_none());
    assert!(h.app.pending.is_none() && h.app.desktop_action.is_none());
    assert_eq!(h.app.remote_id, "987 654 321");
    assert_eq!(h.app.remote_code, "unit-existing-draft");
    Ok(())
}

#[test]
fn reconnect_returns_to_new_authorization_form_not_an_old_grant() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.page = Page::Devices;
    h.app.remote_code = "unit-old-code".into();
    h.app
        .navigate_from_viewer(viewer_navigation(remote::ViewerAction::Reconnect), &h.ctx);
    assert!(matches!(h.app.page, Page::Connect));
    assert!(h.app.connect_open && h.app.remote_view_only);
    assert_eq!(h.app.remote_id, "123 456 789");
    assert_eq!(h.app.remote_quality, 4);
    assert!(h.app.remote_code.is_empty());
    assert!(h.app.connection.attempt.is_none() && h.app.pending.is_none());
    h.app.connect_open = false;
    h.app.page = Page::Devices;
    h.app
        .navigate_from_viewer(viewer_navigation(remote::ViewerAction::Reconnect), &h.ctx);
    assert!(matches!(h.app.page, Page::Devices));
    assert!(!h.app.connect_open); // A repeated polling snapshot cannot reopen it.
    Ok(())
}

#[test]
fn viewer_return_does_not_interrupt_a_login_or_connection_modal() -> Result<()> {
    let mut h = Harness::new(None)?;
    for authentication in [true, false] {
        h.app.page = Page::Account;
        h.app.auth_open = authentication;
        h.app.connect_open = !authentication;
        h.app
            .navigate_from_viewer(viewer_navigation(remote::ViewerAction::Workspace), &h.ctx);
        assert!(matches!(h.app.page, Page::Account));
        assert!(h.app.last_viewer_navigation.is_none());
        assert!(h.app.pending.is_none());
    }
    Ok(())
}

// Runs against an isolated local HTTP fixture.
#[test]
fn password_change_modal_validates_clears_drafts_and_never_saves_secrets() -> Result<()> {
    let mut h = Harness::new(None)?;
    h.authenticated_unit_state();
    h.app.page = Page::Account;
    h.frame(Vec::new());
    h.click("password-open");
    assert!(h.app.password_change.open);
    h.click("password-save");
    assert!(h.app.password_change.error.is_some());
    assert!(h.app.pending.is_none());
    h.app.password_change.current = "old-fixture-password".into();
    h.app.password_change.new = "new-fixture-password".into();
    h.app.password_change.confirm = "different-fixture-password".into();
    h.click("password-save");
    assert_eq!(
        h.app.password_change.error.as_deref(),
        Some("两次输入的新密码不一致")
    );
    assert!(h.app.pending.is_none());
    h.click("password-cancel");
    assert!(!h.app.password_change.open);
    assert!(h.app.password_change.current.is_empty() && h.app.password_change.new.is_empty());
    h.click("password-open");
    h.app.password_change.current = "unsaved-secret".into();
    h.app.clear_session();
    assert!(!h.app.password_change.open && h.app.password_change.current.is_empty());
    Ok(())
}

#[test]
fn requested_networks_syncs_across_login_logout_and_backend_updates_without_clobbering_typing(
) -> Result<()> {
    let mut h = Harness::new(None)?;
    h.app.remote_enabled = true;
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        ..Default::default()
    });
    h.app.last_remote_refresh = Instant::now();
    h.frame(vec![]);
    assert!(h.app.networks_initialized);
    assert_eq!(h.app.requested_networks, "");

    // Login brings account-bound remote status: must populate even after guest init.
    h.authenticated_unit_state();
    let session = h.app.session.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    sender
        .send(Ok(Reply::LoggedIn {
            session,
            remote: Some(Status {
                device_id: "111111111".into(),
                requested_networks: vec!["192.168.10.0/24".into()],
                exported_networks: vec!["10.10.0.0/16".into()],
                ..Default::default()
            }),
            remote_error: None,
        }))
        .unwrap();
    h.frame(vec![]);
    h.app.pending = None;
    assert_eq!(h.app.requested_networks, "192.168.10.0/24");
    assert_eq!(h.app.exported_networks, "10.10.0.0/16");

    // External/backend change updates UI when user has not edited the field.
    let (sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = true;
    sender
        .send(Ok(Reply::RemoteStatus(Status {
            device_id: "111111111".into(),
            requested_networks: vec!["192.168.10.0/24".into(), "10.20.0.0/16".into()],
            exported_networks: vec!["10.10.0.0/16".into()],
            ..Default::default()
        })))
        .unwrap();
    h.frame(vec![]);
    assert_eq!(h.app.requested_networks, "192.168.10.0/24\n10.20.0.0/16");

    // Active user typing is never clobbered by background status polls or external changes.
    h.app.requested_networks = "172.16.0.".into();
    let (sender, receiver) = mpsc::channel();
    h.app.pending = Some(receiver);
    h.app.pending_background = true;
    sender
        .send(Ok(Reply::RemoteStatus(Status {
            device_id: "111111111".into(),
            requested_networks: vec!["192.168.88.0/24".into()],
            exported_networks: vec!["10.10.0.0/16".into()],
            ..Default::default()
        })))
        .unwrap();
    h.frame(vec![]);
    assert_eq!(h.app.requested_networks, "172.16.0.");

    // Logout / clear_session resets initialization and clears stale session networks.
    h.app.clear_session();
    assert!(!h.app.networks_initialized);
    assert!(h.app.requested_networks.is_empty());
    assert!(h.app.exported_networks.is_empty());
    h.app.remote_status = Some(Status {
        device_id: "111111111".into(),
        requested_networks: vec!["10.99.0.0/24".into()],
        ..Default::default()
    });
    h.frame(vec![]);
    assert!(h.app.networks_initialized);
    assert_eq!(h.app.requested_networks, "10.99.0.0/24");
    Ok(())
}

// No test RPC, fake login or automation backdoor is compiled into the shipped binary.
#[test]
#[ignore = "requires explicit REMOTE_LINK_TEST_SERVER and REMOTE_LINK_TEST_PASSWORD integration fixture"]
fn desktop_account_flow() -> Result<()> {
    let server = std::env::var("REMOTE_LINK_TEST_SERVER")?;
    let password = std::env::var("REMOTE_LINK_TEST_PASSWORD")?;
    let mut h = Harness::new(Some(server.clone()))?;
    h.click("account");
    h.app.open_auth(false);
    h.click("register-tab");
    h.app.username = "desktop-smoke".into();
    h.app.password = password.clone();
    h.app.password_again = password.clone();
    h.app.authentication.email = "desktop-smoke@example.invalid".into();
    h.app.authentication.agreed = true;
    h.click("auth-submit");
    h.settle();
    // This private fixture has no real mailer or anti-bot verification. It must
    // not silently fall back to the old unverified registration endpoint.
    assert!(h.app.register && h.app.session.is_none() && h.app.pending.is_none());
    assert!(h.app.authentication.error.is_some());

    let api = Client::new(&server)?;
    let admin = api.request(
        "POST",
        "/v1/login",
        None,
        Some(json!({"username":"admin", "password":password, "device_id":"desktop-test-admin"})),
    )?;
    let token = admin["token"].as_str().ok_or("test admin login failed")?;
    api.request(
        "POST",
        "/v1/admin/accounts",
        Some(token),
        Some(json!({"username":"desktop-smoke", "password":password, "role":"user"})),
    )?;
    h.app.open_auth(false);
    h.login(&password);
    assert_eq!(h.app.snapshot.as_ref().unwrap().devices.len(), 1);
    // Follow the native profile/support callbacks against an isolated HTTP fixture.
    // The fixture supplies data through input state, not a privileged test RPC.
    h.click("account");
    h.click("profile-open");
    h.settle();
    assert!(h.app.business.profile_open && h.app.business.loaded);
    h.app.business.profile.display_name = "桌面验收用户".into();
    h.app.business.profile.contact_email = "ui-smoke@example.invalid".into();
    h.click("profile-save");
    h.settle();
    let user_token = h.app.session.as_ref().unwrap().token.clone();
    let profile = api.request("GET", "/v1/profile", Some(&user_token), None)?;
    assert_eq!(profile["display_name"], "桌面验收用户");
    assert_eq!(profile["contact_email"], "ui-smoke@example.invalid");
    h.app.business.profile_open = false;
    h.click("support-open");
    h.settle();
    h.click("ticket-new");
    h.app.business.category = 4;
    h.app.business.subject = "广告合作验收".into();
    h.app.business.body = "请联系广告合作，不含任何凭据。".into();
    h.click("ticket-submit");
    h.settle();
    let ticket_id = h.app.business.ticket.as_ref().unwrap().id.clone();
    assert_eq!(
        h.app.business.ticket.as_ref().unwrap().category,
        "advertising"
    );
    assert_eq!(h.app.business.messages.len(), 1);
    api.request(
        "POST",
        &format!("/v1/admin/tickets/{ticket_id}/messages"),
        Some(token),
        Some(json!({"body":"支持团队已收到，正在处理。"})),
    )?;
    // Close/reopen through UI to fetch an actual administrative reply.
    h.app.business.support_open = false;
    h.click("support-open");
    h.settle();
    h.click(&format!("ticket-open-{ticket_id}"));
    h.settle();
    assert_eq!(h.app.business.messages.len(), 2);
    assert!(h.app.business.messages[1].staff);
    h.app.business.reply = "问题已解决，谢谢。".into();
    h.click("ticket-reply-send");
    h.settle();
    assert_eq!(h.app.business.messages.len(), 3);
    assert!(h.app.business.reply.is_empty());
    h.click("ticket-close");
    h.settle();
    let ticket = api.request(
        "GET",
        &format!("/v1/tickets/{ticket_id}"),
        Some(&user_token),
        None,
    )?;
    assert_eq!(ticket["ticket"]["status"], "closed");
    assert_eq!(ticket["messages"].as_array().unwrap().len(), 3);
    h.app.business.support_open = false;
    api.request(
        "POST",
        "/v1/admin/plans",
        Some(token),
        Some(json!({"id":"three","name":"三设备测试套餐","amount_cents":1999,"max_devices":3})),
    )?;
    h.click("account");
    h.click("billing");
    h.click("refresh");
    h.settle();
    // Select the plan under test, not the first item in the catalog.
    h.click("order-create:three");
    assert!(matches!(h.app.confirmation, Some(Confirmation::Order(_))));
    assert!(
        h.app.snapshot.as_ref().unwrap().orders.is_empty(),
        "must confirm before order creation"
    );
    h.click("confirm");
    h.settle();
    let snapshot = h.app.snapshot.as_ref().unwrap();
    assert_eq!(snapshot.orders.len(), 1);
    assert_eq!(snapshot.orders[0].plan_id, "three");
    assert_eq!(snapshot.orders[0].amount_cents, 1999);
    assert_eq!(snapshot.orders[0].status, "pending");
    assert_eq!(snapshot.account.max_devices, 1);

    // The real CreateOrder reply opens checkout. This isolated account API
    // deliberately has no merchant adapter; neither the user nor an admin
    // can manufacture a successful purchase. Signed notify/query settlement
    // is exercised separately against an isolated account fixture.
    assert!(h.app.payment.order.is_some());
    assert!(api
        .request(
            "POST",
            &format!("/v1/admin/orders/{}/confirm-payment", snapshot.orders[0].id),
            Some(token),
            Some(json!({})),
        )
        .is_err());
    h.click("payment-return");
    h.click("refresh");
    h.settle();
    assert_eq!(h.app.snapshot.as_ref().unwrap().account.max_devices, 1);
    assert_eq!(h.app.snapshot.as_ref().unwrap().orders[0].status, "pending");

    // Newly supported manual flow: actual native buttons -> worker -> HTTP.
    // This is a synthetic receipt, not a platform transaction or real payment.
    let order = h.app.snapshot.as_ref().unwrap().orders[0].clone();
    let receipt = crate::payment::manual_fixture(&order)?;
    api.request(
        "PUT",
        "/v1/admin/payments/manual-code",
        Some(token),
        Some(json!({
            "provider":"alipay", "enabled":true, "payee":receipt.payee,
            "image_png":receipt.image_png, "revision":""
        })),
    )?;
    h.app.open_billing(views::BillingTab::Orders);
    h.click(&format!("payment-order-{}", order.id));
    h.settle();
    h.click("manual-start");
    h.settle();
    assert_eq!(h.app.payment.manual.as_ref().unwrap().status, "awaiting");
    h.app.payment.buyer_note = "模拟付款，交易号native-manual-123456".into();
    h.click("manual-submit");
    h.settle();
    assert_eq!(h.app.payment.manual.as_ref().unwrap().status, "submitted");
    assert_eq!(h.app.snapshot.as_ref().unwrap().account.max_devices, 1);
    let review_path = format!("/v1/admin/payments/manual-reviews/{}", order.id);
    api.request(
        "POST",
        &review_path,
        Some(token),
        Some(json!({"approve":false,
        "payment_reference":"","amount_cents":0,"note":"请补充完整交易号"})),
    )?;
    h.click("payment-status-refresh");
    h.settle();
    assert_eq!(h.app.payment.manual.as_ref().unwrap().status, "rejected");
    h.app.payment.buyer_note = "补充模拟交易号native-manual-123456".into();
    h.click("manual-submit");
    h.settle();
    api.request(
        "POST",
        &review_path,
        Some(token),
        Some(json!({"approve":true,
        "payment_reference":"native-manual-123456","amount_cents":1999,"note":"模拟账单已核实"})),
    )?;
    h.click("payment-status-refresh");
    h.settle();
    assert_eq!(h.app.payment.order.as_ref().unwrap().status, "paid");
    assert_eq!(h.app.snapshot.as_ref().unwrap().account.max_devices, 3);
    assert!(h.app.payment.texture.is_none());
    h.click("payment-return");

    // Disable an account externally; the GUI must discard all session-owned data on 401.
    api.request(
        "PUT",
        "/v1/admin/accounts/desktop-smoke/enabled",
        Some(token),
        Some(json!({"enabled":false})),
    )?;
    h.click("refresh");
    h.settle();
    assert!(h.app.session.is_none() && h.app.snapshot.is_none());
    api.request(
        "PUT",
        "/v1/admin/accounts/desktop-smoke/enabled",
        Some(token),
        Some(json!({"enabled":true})),
    )?;
    // Revocation closes the old authentication modal. Reopen the normal login
    // UI explicitly; do not bypass the real submit callback in this test.
    h.app.open_auth(false);
    h.login(&password);
    h.click("devices");
    assert!(h.app.page == Page::Devices);
    h.click("logout");
    h.click("confirm");
    h.settle();
    assert!(h.app.session.is_none());
    let devices = api.request(
        "GET",
        "/v1/admin/accounts/desktop-smoke/devices",
        Some(token),
        None,
    )?;
    assert_eq!(devices.as_array().unwrap().len(), 0);
    // Modal -> worker -> account API -> logout -> new login.
    h.app.open_auth(false);
    h.login(&password);
    h.click("account");
    h.settle();
    let before = h.app.session.as_ref().unwrap().account.clone();
    assert_eq!(before.public_id.len(), 12);
    assert!(before.public_id.starts_with('8'));
    h.click("password-open");
    h.app.password_change.current = "incorrect-fixture-password".into();
    h.app.password_change.new = "new-desktop-fixture-password".into();
    h.app.password_change.confirm = "new-desktop-fixture-password".into();
    h.click("password-save");
    h.settle();
    assert!(h.app.session.is_some() && h.app.password_change.error.is_some());
    h.app.password_change.current = password.clone();
    h.app.password_change.new = "new-desktop-fixture-password".into();
    h.app.password_change.confirm = "new-desktop-fixture-password".into();
    h.click("password-save");
    h.settle();
    assert!(h.app.session.is_none() && h.app.auth_open);
    assert!(!h.app.password_change.open && h.app.password_change.new.is_empty());
    assert!(api
        .request(
            "POST",
            "/v1/login",
            None,
            Some(json!({
                "username":"desktop-smoke", "password":password, "device_id":"old-password-rejected"
            }))
        )
        .is_err());
    h.login("new-desktop-fixture-password");
    assert_eq!(
        h.app.session.as_ref().unwrap().account.public_id,
        before.public_id
    );
    assert_eq!(
        h.app.session.as_ref().unwrap().account.max_devices,
        before.max_devices
    );
    h.click("logout");
    h.click("confirm");
    h.settle();
    let prefs = fs::read_to_string(h.directory.join("desktop.json"))?;
    assert!(!prefs.contains("token") && !prefs.contains(&password));
    assert!(!prefs.contains("new-desktop-fixture-password"));
    Ok(())
}
