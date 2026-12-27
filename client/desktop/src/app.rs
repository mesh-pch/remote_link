use crate::{
    components::{self, Icon},
    config::Config,
    remote::{self, Mode, Preferences, Status},
    theme,
    worker::{self, Failure, Job, Reply, Snapshot},
};
use chrono::{DateTime, Local, Utc};
use eframe::egui::{self, Color32, RichText, Stroke, Vec2};
#[cfg(test)]
use remote_link_protocol::Role;
use remote_link_protocol::{Plan, Session};
use std::{
    sync::mpsc::{self, Receiver, TryRecvError},
    time::{Duration, Instant},
};

fn blue() -> Color32 {
    theme::palette().brand_primary
}
fn ink() -> Color32 {
    theme::palette().text_primary
}
fn muted() -> Color32 {
    theme::palette().text_secondary
}
fn border() -> Color32 {
    theme::palette().border_primary
}
fn background() -> Color32 {
    theme::palette().bg_app
}
fn green() -> Color32 {
    theme::palette().state_success
}
fn alert() -> Color32 {
    theme::palette().state_danger
}

mod account_security;
mod authentication;
mod business;
mod connection;
mod conversations;
mod local_settings;
mod oauth_loopback;
mod payments;
#[cfg(test)]
mod tests;
mod views;
#[cfg(test)]
mod visual_review;

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Connect,
    Chat,
    Devices,
    Network,
    Billing,
    Settings,
    Account,
}

enum Confirmation {
    Revoke(String),
    Order(Plan),
    Logout,
    RemotePreferences(Preferences),
    LanTarget(remote::Peer),
}

fn desktop_client_identity() -> Option<String> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random)
        .ok()
        .map(|()| random.iter().map(|b| format!("{b:02x}")).collect())
}

pub struct DesktopApp {
    device_bundle: Option<crate::bootstrap::Bundle>,
    device_start: Option<Receiver<Result<(), String>>>,
    device_start_failed: bool,
    device_recovery: Option<Receiver<Result<bool, String>>>,
    device_recovery_checked: Instant,
    config: Config,
    local_setting_job: Option<Receiver<(local_settings::Change, Result<(), String>)>>,
    device_stop: Option<Receiver<Result<(), String>>>,
    username: String,
    password: String,
    password_again: String,
    invite_code: String,
    show_password: bool,
    register: bool,
    auth_open: bool,
    auth_tab: views::AuthTab,
    authentication: authentication::State,
    connect_open: bool,
    remember_device: bool,
    settings_tab: views::SettingsTab,
    billing_tab: views::BillingTab,
    devices_online_only: bool,
    info_dialog: Option<(String, String)>,
    page: Page,
    remote_id: String,
    remote_code: String,
    show_remote_code: bool,
    device_filter: String,
    remote_enabled: bool,
    remote_status: Option<Status>,
    remote_error: Option<String>,
    requested_networks: String,
    exported_networks: String,
    networks_initialized: bool,
    last_synced_networks: String,
    last_synced_exported_networks: String,
    network_info: Option<crate::bootstrap::NetworkInfo>,
    network_read: Option<Receiver<Result<crate::bootstrap::NetworkInfo, String>>>,
    network_diagnostic: Option<Receiver<Result<crate::bootstrap::NetworkDiagnostics, String>>>,
    network_measurement: Option<crate::bootstrap::NetworkDiagnostics>,
    network_measurement_error: Option<String>,
    network_read_error: Option<String>,
    last_network_read: Option<Instant>,
    pending_remote: bool,
    pending_lan_toggle: Option<bool>,
    pending_device_rename: bool,
    device_name_edit: Option<String>,
    device_name_error: Option<String>,
    pending_desktop_connect: bool,
    pending_background: bool,
    pending_business: bool,
    pending_payment: bool,
    remote_view_only: bool,
    remote_quality: u8,
    connection: connection::State,
    last_viewer_navigation: Option<String>,
    last_remote_refresh: Instant,
    desktop_client_id: Option<String>,
    desktop_sessions: Vec<remote::DesktopSession>,
    desktop_watch: Option<Receiver<Result<Reply, Failure>>>,
    desktop_action: Option<Receiver<Result<Reply, Failure>>>,
    desktop_checked: Option<Instant>,
    desktop_error: bool,
    desktop_last_poll: Instant,
    desktop_ending: Option<bool>,
    exit_requested: bool,
    exit_ready: bool,
    session: Option<Session>,
    guest_token: Option<String>,
    snapshot: Option<Snapshot>,
    pending: Option<Receiver<Result<Reply, Failure>>>,
    queued: Option<Job>,
    confirmation: Option<Confirmation>,
    notice: Option<(String, bool)>,
    chat_id_input: String,
    chat_code: String,
    chat_selected: String,
    chat_text: String,
    chat_burn: bool,
    chat_dialog: bool,
    chat_filter: String,
    chat_outbox: Vec<conversations::Outgoing>,
    chat_send_pending: Option<(String, Receiver<Result<Reply, Failure>>)>,
    business: business::Business,
    password_change: account_security::State,
    pending_password_change: bool,
    payment: payments::State,
    last_refresh: Instant,
    #[cfg(test)]
    controls: std::collections::HashMap<String, egui::Rect>,
    #[cfg(test)]
    enabled_controls: std::collections::HashMap<String, bool>,
    #[cfg(test)]
    main_scroll: Option<(egui::Id, Vec2)>,
}

impl DesktopApp {
    pub fn new(config: Config) -> Self {
        let desktop_client_id = desktop_client_identity();
        Self {
            device_bundle: None,
            device_start: None,
            device_start_failed: false,
            device_recovery: None,
            device_recovery_checked: Instant::now(),
            config,
            local_setting_job: None,
            device_stop: None,
            username: String::new(),
            password: String::new(),
            password_again: String::new(),
            invite_code: String::new(),
            show_password: false,
            register: false,
            auth_open: false,
            auth_tab: views::AuthTab::Account,
            authentication: Default::default(),
            connect_open: false,
            remember_device: true,
            settings_tab: views::SettingsTab::General,
            billing_tab: views::BillingTab::Plans,
            devices_online_only: false,
            info_dialog: None,
            page: Page::Connect,
            remote_id: String::new(),
            remote_code: String::new(),
            show_remote_code: false,
            device_filter: String::new(),
            remote_enabled: remote::available(),
            remote_status: None,
            remote_error: None,
            requested_networks: String::new(),
            exported_networks: String::new(),
            networks_initialized: false,
            last_synced_networks: String::new(),
            last_synced_exported_networks: String::new(),
            network_info: None,
            network_read: None,
            network_diagnostic: None,
            network_measurement: None,
            network_measurement_error: None,
            network_read_error: None,
            last_network_read: None,
            pending_remote: false,
            pending_lan_toggle: None,
            pending_device_rename: false,
            device_name_edit: None,
            device_name_error: None,
            pending_desktop_connect: false,
            pending_background: false,
            pending_business: false,
            pending_payment: false,
            remote_view_only: false,
            remote_quality: 7,
            connection: Default::default(),
            last_viewer_navigation: None,
            last_remote_refresh: Instant::now() - Duration::from_secs(6),
            desktop_client_id,
            desktop_sessions: vec![],
            desktop_watch: None,
            desktop_action: None,
            desktop_checked: None,
            desktop_error: false,
            desktop_last_poll: Instant::now() - Duration::from_secs(2),
            desktop_ending: None,
            exit_requested: false,
            exit_ready: false,
            session: None,
            guest_token: None,
            snapshot: None,
            pending: None,
            queued: None,
            confirmation: None,
            notice: None,
            chat_id_input: String::new(),
            chat_code: String::new(),
            chat_selected: String::new(),
            chat_text: String::new(),
            chat_burn: false,
            chat_dialog: false,
            chat_filter: String::new(),
            chat_outbox: vec![],
            chat_send_pending: None,
            business: Default::default(),
            password_change: Default::default(),
            pending_password_change: false,
            payment: Default::default(),
            last_refresh: Instant::now(),
            #[cfg(test)]
            controls: Default::default(),
            #[cfg(test)]
            enabled_controls: Default::default(),
            #[cfg(test)]
            main_scroll: None,
        }
    }

    pub fn start_device_service(&mut self, bundle: crate::bootstrap::Bundle, ctx: &egui::Context) {
        self.device_bundle = Some(bundle.clone());
        self.device_recovery = None;
        self.device_recovery_checked = Instant::now();
        self.remote_enabled = false;
        self.device_start_failed = false;
        self.notice = Some(("正在准备设备服务…".into(), false));
        let (sender, receiver) = mpsc::channel();
        let context = ctx.clone();
        match std::thread::Builder::new()
            .name("remote-link-device-start".into())
            .spawn(move || {
                let _ = sender.send(bundle.run());
                context.request_repaint();
            }) {
            Ok(_) => self.device_start = Some(receiver),
            Err(_) => {
                self.device_start_failed = true;
                self.notice = Some(("无法准备设备服务，请重试".into(), true));
            }
        }
    }

    fn device_start_ready(&mut self, ctx: &egui::Context) {
        self.remote_enabled = true;
        self.device_start_failed = false;
        self.device_recovery = None;
        self.notice = None;
        if let Some(bundle) = self.device_bundle.clone() {
            self.notice = Some(("正在恢复登录…".into(), false));
            self.start(
                Job::ResumeSession {
                    bundle,
                    installation_id: self.config.preferences.installation_id.clone(),
                },
                ctx,
            );
        }
    }

    fn poll_device_recovery(&mut self, ctx: &egui::Context) {
        match self.device_recovery.as_ref().map(Receiver::try_recv) {
            Some(Ok(Ok(true))) => {
                self.device_start_ready(ctx);
                return;
            }
            Some(Ok(_)) | Some(Err(TryRecvError::Disconnected)) => {
                self.device_recovery = None;
                self.device_recovery_checked = Instant::now();
            }
            _ => {}
        }
        if self.device_recovery.is_none()
            && self.device_recovery_checked.elapsed() >= Duration::from_secs(15)
        {
            self.device_recovery_checked = Instant::now();
            if let Some(bundle) = self.device_bundle.clone() {
                let (sender, receiver) = mpsc::channel();
                let context = ctx.clone();
                if std::thread::Builder::new()
                    .name("remote-link-device-recovery".into())
                    .spawn(move || {
                        let _ = sender.send(bundle.is_service_ready());
                        context.request_repaint();
                    })
                    .is_ok()
                {
                    self.device_recovery = Some(receiver);
                }
            }
        }
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    fn start(&mut self, job: Job, ctx: &egui::Context) {
        if self.device_start.is_some() || self.device_start_failed {
            return; // Never silently fall back to an unauthenticated account endpoint.
        }
        if self.pending.is_some() {
            // Finish background bind/status requests before a user action;
            // never race an old account bind against login/logout/settings.
            if self.pending_background
                && self.queued.is_none()
                && !matches!(job, Job::RemoteStatus { .. })
            {
                self.queued = Some(job);
                ctx.request_repaint();
            }
            return;
        }
        let server = self.config.preferences.server.clone();
        let token = if matches!(
            job,
            Job::Login { .. }
                | Job::AcceptVerifiedSession { .. }
                | Job::Refresh
                | Job::Logout
                | Job::ChangePassword { .. }
                | Job::Revoke(_)
                | Job::CreateOrder(_)
                | Job::PaymentOptions
                | Job::ManualLoad { .. }
                | Job::ManualSubmit { .. }
                | Job::Checkout { .. }
                | Job::PaymentCheck { .. }
                | Job::LoadSupport
                | Job::SaveProfile(_)
                | Job::NewTicket(_)
                | Job::TicketDetail(_)
                | Job::ReplyTicket { .. }
                | Job::CloseTicket(_)
                | Job::ResumeSession { .. }
        ) {
            self.session.as_ref().map(|s| s.token.clone())
        } else {
            self.control_token().map(str::to_owned)
        };
        self.pending_background = matches!(job, Job::RemoteStatus { .. });
        self.pending_password_change = matches!(job, Job::ChangePassword { .. });
        self.pending_device_rename = matches!(job, Job::RemoteRename(_));
        self.pending_lan_toggle = match job {
            Job::RemoteResumeLan => Some(true),
            Job::RemoteDisconnectLan => Some(false),
            _ => None,
        };
        self.pending_payment = matches!(
            job,
            Job::PaymentOptions
                | Job::Checkout { .. }
                | Job::PaymentCheck { .. }
                | Job::ManualLoad { .. }
                | Job::ManualSubmit { .. }
        );
        self.pending_business = matches!(
            job,
            Job::LoadSupport
                | Job::SaveProfile(_)
                | Job::NewTicket(_)
                | Job::TicketDetail(_)
                | Job::ReplyTicket { .. }
                | Job::CloseTicket(_)
        );
        self.pending_desktop_connect = matches!(
            job,
            Job::RemoteConnect {
                mode: Mode::Desktop | Mode::View,
                ..
            } | Job::PrepareDesktop { .. }
                | Job::OpenDesktop { .. }
        ) || self.connection.pending();
        self.pending_remote = matches!(
            job,
            Job::RemoteStatus { .. }
                | Job::RemotePreferences(_)
                | Job::RemoteNetworks(_)
                | Job::RemoteRotate
                | Job::RemoteRename(_)
                | Job::RemoteConnect { .. }
                | Job::PrepareDesktop { .. }
                | Job::OpenDesktop { .. }
                | Job::CancelDesktop(_)
                | Job::RemoteDisconnect
                | Job::RemoteDisconnectLan
                | Job::RemoteResumeLan
                | Job::RemoteLanTarget(_)
                | Job::ChatSend { .. }
                | Job::ChatRead { .. }
        );
        let (sender, receiver) = mpsc::channel();
        let context = ctx.clone();
        match std::thread::Builder::new()
            .name("remote-link-api".into())
            .spawn(move || {
                let result = worker::run(&server, token.as_deref(), job);
                let _ = sender.send(result);
                context.request_repaint();
            }) {
            Ok(_) => self.pending = Some(receiver),
            Err(_) => self.notice = Some(("无法启动请求线程，请稍后重试".into(), true)),
        }
    }

    fn user_action_busy(&self) -> bool {
        self.device_start.is_some()
            || self.queued.is_some()
            || (self.pending.is_some() && !self.pending_background)
    }

    fn lan_toggle_working(&self) -> Option<bool> {
        match self.queued.as_ref() {
            Some(Job::RemoteResumeLan) => Some(true),
            Some(Job::RemoteDisconnectLan) => Some(false),
            _ => self.pending.as_ref().and(self.pending_lan_toggle),
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        match self.device_start.as_ref().map(Receiver::try_recv) {
            Some(Ok(result)) => {
                self.device_start = None;
                match result {
                    Ok(()) => self.device_start_ready(ctx),
                    Err(message) => {
                        self.device_start_failed = true;
                        self.notice = Some((message, true));
                    }
                }
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.device_start = None;
                self.device_start_failed = true;
                self.notice = Some(("设备服务准备失败，请重试".into(), true));
            }
            _ => {}
        }
        if self.device_start.is_some() {
            ctx.request_repaint_after(Duration::from_millis(200));
            return;
        }
        if self.device_start_failed {
            self.poll_device_recovery(ctx);
            if self.device_start_failed {
                return;
            }
        }
        self.poll_desktops(ctx);
        let result = self.pending.as_ref().map(Receiver::try_recv);
        match result {
            Some(Ok(reply)) => {
                self.pending = None;
                self.pending_lan_toggle = None;
                let was_password_change = self.pending_password_change;
                self.pending_password_change = false;
                let was_device_rename = self.pending_device_rename;
                self.pending_device_rename = false;
                let was_desktop_connect = self.pending_desktop_connect;
                self.pending_desktop_connect = false;
                if self.pending_remote {
                    self.last_remote_refresh = Instant::now();
                } else {
                    self.last_refresh = Instant::now();
                }
                match reply {
                    Ok(Reply::LoggedIn {
                        session,
                        remote,
                        remote_error,
                    }) => {
                        self.session = Some(session);
                        self.remote_status = remote;
                        self.remote_error = remote_error;
                        self.reset_networks_sync();
                        self.sync_networks();
                        self.snapshot = None;
                        self.page = Page::Connect;
                        self.auth_open = false;
                        self.password.clear();
                        self.notice = Some(("登录成功。正在读取账户信息…".into(), false));
                        self.start(Job::Refresh, ctx);
                    }
                    Ok(Reply::SessionResumed(access)) => {
                        self.notice = None;
                        self.guest_token = access.guest_token;
                        self.restore_session(access.session);
                        if self.session.is_some() {
                            self.start(Job::Refresh, ctx);
                        }
                    }
                    Ok(Reply::Refreshed(snapshot)) => {
                        self.payment.synchronize(&snapshot.orders);
                        if let Some(session) = &mut self.session {
                            session.account = snapshot.account.clone();
                            // Renewal is owned by the background device service.
                            // Read its server-confirmed deadline without login,
                            // rebinding, clearing UI state or closing viewers.
                            if let Some(device) = snapshot.devices.iter().find(|device| {
                                device.device_id == self.config.preferences.installation_id
                            }) {
                                session.expires_at = device.expires_at;
                            }
                        }
                        self.snapshot = Some(snapshot);
                        if self
                            .notice
                            .as_ref()
                            .is_some_and(|(s, _)| s == "登录成功。正在读取账户信息…")
                        {
                            self.notice = None;
                        }
                        if self
                            .business
                            .last_sync
                            .is_none_or(|time| time.elapsed() > Duration::from_secs(300))
                            && !self.business.profile_open
                            && !self.business.support_open
                        {
                            self.start(Job::LoadSupport, ctx);
                            self.pending_background = true;
                        }
                    }
                    Ok(Reply::LoggedOut) => {
                        self.clear_session();
                        self.notice = Some(("已退出并撤销本机登录会话".into(), false));
                    }
                    Ok(Reply::PasswordChanged) => {
                        self.clear_session();
                        self.open_auth(false);
                        self.notice = Some(("密码已修改，所有设备需重新登录".into(), false));
                    }
                    Ok(Reply::Changed(message)) => {
                        self.notice = Some((message, false));
                        self.start(Job::Refresh, ctx);
                    }
                    Ok(Reply::OrderCreated(order)) => {
                        if let Some(snapshot) = &mut self.snapshot {
                            snapshot.orders.insert(0, order.clone());
                        }
                        self.open_payment(order, ctx);
                    }
                    Ok(Reply::PaymentOptions(options)) => {
                        if self.payment.order.is_some() {
                            if !options.available().contains(&self.payment.provider) {
                                if let Some(provider) = options.available().first() {
                                    self.payment.provider = *provider;
                                }
                            }
                            self.payment.options = Some(options);
                            self.payment.error = None;
                        }
                    }
                    Ok(Reply::Checkout(value)) => {
                        if let Err(error) = self.payment.accept(value, Utc::now().timestamp(), ctx)
                        {
                            self.payment.error = Some(error.to_string());
                        }
                    }
                    Ok(Reply::ManualCheckout(value)) => {
                        let paid = value.order_status == "paid";
                        if let Err(error) = self.payment.accept_manual(value, ctx) {
                            self.payment.error = Some(error.to_string());
                        } else if paid && self.payment.order.is_some() {
                            self.start(Job::Refresh, ctx);
                        }
                    }
                    Ok(Reply::SupportLoaded {
                        profile,
                        tickets,
                        advertisement,
                    }) => {
                        self.business.profile = profile;
                        self.business.tickets = tickets;
                        self.business.advertisement = advertisement;
                        self.business.loaded = true;
                        self.business.error = None;
                        self.business.last_sync = Some(Instant::now());
                    }
                    Ok(Reply::ProfileSaved(profile)) => {
                        self.business.profile = profile;
                        self.business.profile_open = false;
                        self.notice = Some(("资料已保存".into(), false));
                    }
                    Ok(Reply::TicketLoaded { ticket, messages }) => {
                        self.business.ticket = Some(ticket);
                        self.business.messages = messages;
                        self.business.subject.clear();
                        self.business.body.clear();
                        self.business.reply.clear();
                        self.business.new_ticket = false;
                        self.business.support_open = true;
                    }
                    Ok(Reply::RemoteStatus(status)) => {
                        let recovered = self.session.is_none() && status.account_session_ready;
                        self.remote_status = Some(status);
                        self.remote_error = None;
                        self.sync_networks();
                        if recovered && !self.auth_open && self.queued.is_none() {
                            if let Some(bundle) = self.device_bundle.clone() {
                                self.queued = Some(Job::ResumeSession {
                                    bundle,
                                    installation_id: self
                                        .config
                                        .preferences
                                        .installation_id
                                        .clone(),
                                });
                            }
                        }
                        if !self.pending_background {
                            self.notice = Some(("被控端设置／验证码已更新".into(), false));
                        }
                    }
                    Ok(Reply::LanUpdated { status, message }) => {
                        self.remote_status = Some(status);
                        self.remote_error = None;
                        self.sync_networks();
                        self.notice = Some((message, false));
                    }
                    Ok(Reply::RemoteOpened(message)) => {
                        let mut history_error = None;
                        if was_desktop_connect {
                            self.connect_open = false;
                            let id = remote::compact_id(&self.remote_id);
                            let name = self
                                .remote_status
                                .as_ref()
                                .and_then(|s| s.peers.iter().find(|p| p.device_id == id))
                                .map(|p| p.name.clone())
                                .unwrap_or_default();
                            if self.remember_device && remote::valid_id(&id) {
                                let account_id = self.session.as_ref().map(|s| s.account.id);
                                if self
                                    .config
                                    .remember_connection(id, name, account_id)
                                    .is_err()
                                {
                                    history_error =
                                        Some(("连接已建立，但最近连接未保存".into(), true));
                                }
                            }
                        }
                        self.remote_code.clear();
                        // The persistent live banner owns desktop state.
                        // Never leave an "opened / connecting" toast after the
                        // actual viewer has crashed or the lease has ended.
                        self.notice = if was_desktop_connect {
                            history_error
                        } else {
                            Some((message, false))
                        };
                    }
                    Ok(Reply::DesktopPrepared(attempt_id)) => {
                        if let Some(attempt) = self
                            .connection
                            .attempt
                            .as_mut()
                            .filter(|value| value.id == attempt_id)
                        {
                            attempt.acknowledged = true;
                            self.remote_code.clear();
                            self.desktop_last_poll = Instant::now() - Duration::from_secs(2);
                            self.pending_desktop_connect = self.connection.pending();
                        }
                    }
                    Ok(Reply::DesktopOpened {
                        attempt_id,
                        message,
                    }) => {
                        if self
                            .connection
                            .attempt
                            .as_ref()
                            .is_some_and(|value| value.id == attempt_id)
                        {
                            self.connection_completed();
                            // Opening a window is not proof of a rendered frame.
                            // The viewer and live control monitor own that state.
                            let _ = message;
                        }
                    }
                    Ok(Reply::RemoteDisconnected) => {
                        self.remote_status = None;
                        self.networks_initialized = false;
                        self.last_remote_refresh = Instant::now() - Duration::from_secs(6);
                    }
                    Ok(Reply::DeviceRenamed(status)) => {
                        self.remote_status = Some(status);
                        self.sync_networks();
                        self.device_name_edit = None;
                        self.device_name_error = None;
                        self.notice = Some(("设备名称已更新".into(), false));
                    }
                    Ok(Reply::ChatUpdated { status }) => {
                        self.remote_status = Some(status);
                        self.sync_networks();
                    }
                    Ok(
                        Reply::DesktopSessions(_)
                        | Reply::DesktopPreparationCancelled
                        | Reply::DesktopsEnded { .. }
                        | Reply::DesktopClientClosed,
                    ) => {}
                    Err(failure) => {
                        if failure.unauthorized && self.session.is_some() {
                            self.clear_session();
                            self.notice =
                                Some(("登录已过期或被管理员撤销，请重新登录".into(), true));
                            // A stale window token is not an explicit logout.
                            // The worker may have resumed with a fresh token.
                            // Do not revoke its device-bound recovery grant
                            // because an older window request returned 401.
                            // Real revocation is enforced by worker/server.
                            if !self.auth_open {
                                if let Some(bundle) = self.device_bundle.clone() {
                                    // Reattach through owner/executable-checked
                                    // IPC, not the stale guest/account HTTP token.
                                    self.queued = Some(Job::ResumeSession {
                                        bundle,
                                        installation_id: self
                                            .config
                                            .preferences
                                            .installation_id
                                            .clone(),
                                    });
                                }
                            }
                        } else if was_password_change {
                            self.password_change.error = Some(failure.message);
                        } else if was_device_rename {
                            self.device_name_error = Some(failure.message);
                        } else if self.pending_payment && self.payment.order.is_some() {
                            self.payment.error = Some(failure.message);
                        } else if self.pending_business {
                            self.business.error = Some(failure.message);
                            self.business.last_sync = Some(Instant::now());
                        } else if self.pending_background {
                            self.remote_error = Some(failure.message);
                        } else {
                            if was_desktop_connect {
                                if let Some(attempt) = self.connection.attempt.as_mut() {
                                    attempt.phase = "error".into();
                                    attempt.error = Some(failure.message.clone());
                                }
                            }
                            self.notice = Some((failure.message, true));
                        }
                    }
                }
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.pending = None;
                if self.pending_password_change {
                    self.password_change.error =
                        Some("请求中断，请重新登录确认密码是否已修改".into());
                    self.pending_password_change = false;
                }
                self.pending_lan_toggle = None;
                self.pending_device_rename = false;
                self.pending_desktop_connect = false;
                self.notice = Some(("请求线程意外退出，请重试".into(), true));
                self.last_refresh = Instant::now();
            }
            _ => {}
        }
        if self.pending.is_none() {
            if let Some(job) = self.queued.take() {
                self.start(job, ctx);
            }
        }
        if self.pending.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        } else if self.session.is_some() || self.remote_enabled {
            if self.session.is_some() && self.last_refresh.elapsed() >= Duration::from_secs(30) {
                self.start(Job::Refresh, ctx);
                self.pending_background = true;
            } else if self.remote_enabled
                && self.last_remote_refresh.elapsed() >= Duration::from_secs(5)
            {
                self.start(
                    Job::RemoteStatus {
                        installation_id: self.config.preferences.installation_id.clone(),
                    },
                    ctx,
                );
            }
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }

    fn restore_session(&mut self, session: Option<Session>) {
        if self.session.is_none() && session.is_none() {
            // A fresh device has no account to restore. This is not logout:
            // retain the local draft entered while secure startup was pending.
            // Real account removal/switching and explicit logout still clear it.
            return;
        }
        self.clear_session();
        if let Some(session) = session {
            self.session = Some(session);
            self.page = Page::Connect;
            self.last_remote_refresh = Instant::now() - Duration::from_secs(6);
        }
    }

    fn control_token(&self) -> Option<&str> {
        self.session
            .as_ref()
            .map(|s| s.token.as_str())
            .or(self.guest_token.as_deref())
    }

    fn clear_session(&mut self) {
        self.device_name_edit = None;
        self.device_name_error = None;
        self.session = None;
        self.snapshot = None;
        self.confirmation = None;
        self.password.clear();
        self.password_again.clear();
        self.show_password = false;
        self.remote_code.clear();
        self.chat_text.clear();
        self.chat_code.clear();
        self.chat_selected.clear();
        self.chat_dialog = false;
        self.chat_filter.clear();
        self.chat_outbox.clear();
        self.chat_send_pending = None;
        self.business = Default::default();
        self.password_change = Default::default();
        self.pending_password_change = false;
        self.close_payment();
        self.connection = Default::default();
        self.pending_desktop_connect = false;
        self.info_dialog = None;
        self.desktop_sessions.clear();
        self.desktop_watch = None;
        self.desktop_checked = None;
        self.desktop_error = false;
        self.show_remote_code = false;
        self.auth_open = false;
        self.authentication.invalidate();
        self.connect_open = false;
        self.reset_networks_sync();
        if let Some(status) = &mut self.remote_status {
            status.peers.clear();
            status.passwordless = false;
            status.code_enabled = false;
            status.services = false;
            status.lan_active = false;
            status.lan_state = "login_required".into();
            status.lan_selected_target = None;
            status.lan_connected_target = None;
            status.requested_networks.clear();
            status.exported_networks.clear();
            status.chat = Default::default();
        }
    }

    fn reset_networks_sync(&mut self) {
        self.requested_networks.clear();
        self.exported_networks.clear();
        self.last_synced_networks.clear();
        self.last_synced_exported_networks.clear();
        self.networks_initialized = false;
    }

    fn sync_networks(&mut self) {
        let Some(status) = &self.remote_status else {
            return;
        };
        let requested = status.requested_networks.join("\n");
        let exported = status.exported_networks.join("\n");
        if !self.networks_initialized {
            self.requested_networks = requested.clone();
            self.exported_networks = exported.clone();
            self.last_synced_networks = requested;
            self.last_synced_exported_networks = exported;
            self.networks_initialized = true;
            return;
        }
        if requested != self.last_synced_networks {
            if self.requested_networks == self.last_synced_networks
                || remote::parse_networks(&self.requested_networks)
                    .is_ok_and(|parsed| parsed == status.requested_networks)
            {
                self.requested_networks = requested.clone();
            }
            self.last_synced_networks = requested;
        }
        if exported != self.last_synced_exported_networks {
            if self.exported_networks == self.last_synced_exported_networks
                || remote::parse_networks(&self.exported_networks)
                    .is_ok_and(|parsed| parsed == status.exported_networks)
            {
                self.exported_networks = exported.clone();
            }
            self.last_synced_exported_networks = exported;
        }
    }

    fn desktop_job(
        &self,
        job: Job,
        ctx: &egui::Context,
    ) -> Option<Receiver<Result<Reply, Failure>>> {
        let token = self.control_token()?.to_owned();
        let server = self.config.preferences.server.clone();
        let (sender, receiver) = mpsc::channel();
        let context = ctx.clone();
        std::thread::Builder::new()
            .name("remote-link-control-state".into())
            .spawn(move || {
                let _ = sender.send(worker::run(&server, Some(&token), job));
                context.request_repaint();
            })
            .ok()?;
        Some(receiver)
    }

    fn poll_desktops(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.exit_ready {
            self.exit_requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        if let Some(result) = self.device_stop.as_ref().map(Receiver::try_recv) {
            match result {
                Ok(Ok(())) => {
                    self.device_stop = None;
                    self.exit_ready = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Ok(Err(_)) | Err(TryRecvError::Disconnected) => {
                    self.device_stop = None;
                    self.exit_requested = false;
                    // Closing this window already tombstoned its old lease.
                    // If another window prevented service shutdown, rejoin
                    // with a fresh lease instead of permanently polling the
                    // closed one. This does not restore revoked credentials.
                    self.desktop_client_id = desktop_client_identity();
                    self.desktop_watch = None;
                    self.desktop_last_poll = Instant::now() - Duration::from_secs(2);
                    self.notice = Some(("设备服务未确认退出，窗口已保留，请重试。".into(), true));
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if let Some(result) = self.desktop_watch.as_ref().map(Receiver::try_recv) {
            match result {
                Ok(Ok(Reply::DesktopSessions(state))) => {
                    self.desktop_watch = None;
                    self.desktop_sessions = state.sessions;
                    self.connection.update(state.preparation);
                    if let Some(navigation) = state.navigation {
                        self.navigate_from_viewer(navigation, ctx);
                    }
                    self.pending_desktop_connect = self.connection.pending();
                    self.desktop_checked = Some(Instant::now());
                    self.desktop_error = false;
                }
                Ok(_) | Err(TryRecvError::Disconnected) => {
                    self.desktop_watch = None;
                    self.desktop_error = true;
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if let Some(result) = self.desktop_action.as_ref().map(Receiver::try_recv) {
            match result {
                Ok(Ok(Reply::DesktopsEnded { count, incoming })) => {
                    self.desktop_action = None;
                    self.desktop_ending = None;
                    self.desktop_sessions.retain(|s| s.incoming != incoming);
                    if !incoming {
                        self.connection = Default::default();
                        self.connect_open = false;
                        self.pending_desktop_connect = false;
                    }
                    self.desktop_watch = None; // ignore a pre-close snapshot arriving late
                    self.desktop_last_poll = Instant::now() - Duration::from_secs(2);
                    self.notice = Some((
                        if count == 0 {
                            "这类远程控制已经结束".into()
                        } else if incoming {
                            "已结束被控，对方不能继续查看或操作这台电脑".into()
                        } else {
                            "已结束控制，远程会话已断开".into()
                        },
                        false,
                    ));
                }
                Ok(Ok(Reply::DesktopClientClosed)) => {
                    self.desktop_action = None;
                    self.desktop_sessions.clear();
                    self.finish_native_exit(ctx);
                }
                Ok(Ok(Reply::DesktopPreparationCancelled)) => {
                    self.desktop_action = None;
                    self.desktop_ending = None;
                    self.desktop_watch = None;
                    self.desktop_last_poll = Instant::now() - Duration::from_secs(2);
                }
                Ok(Err(failure)) => {
                    self.desktop_action = None;
                    self.desktop_ending = None;
                    self.desktop_error = true;
                    self.notice = Some((
                        format!(
                            "结束控制尚未确认：{}。连接失联后会自动断开。",
                            failure.message
                        ),
                        true,
                    ));
                    if self.exit_requested {
                        self.finish_native_exit(ctx);
                    }
                }
                Ok(_) | Err(TryRecvError::Disconnected) => {
                    self.desktop_action = None;
                    self.desktop_ending = None;
                    self.desktop_error = true;
                    if self.exit_requested {
                        self.finish_native_exit(ctx);
                    }
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if self.exit_requested {
            if !self.exit_ready && self.desktop_action.is_none() && self.device_stop.is_none() {
                self.desktop_action = self.desktop_client_id.clone().and_then(|id| {
                    if self.remote_enabled {
                        self.desktop_job(Job::CloseDesktopClient(id), ctx)
                    } else {
                        None
                    }
                });
                if self.desktop_action.is_none() {
                    self.finish_native_exit(ctx);
                }
            }
        } else if self.remote_enabled
            && remote::available()
            && self.control_token().is_some()
            && self.desktop_watch.is_none()
            && self.desktop_last_poll.elapsed() >= Duration::from_secs(2)
        {
            self.desktop_watch = self
                .desktop_client_id
                .clone()
                .and_then(|id| self.desktop_job(Job::DesktopStatus(id), ctx));
            self.desktop_last_poll = Instant::now();
        }
        if self.desktop_watch.is_some()
            || self.desktop_action.is_some()
            || self.device_stop.is_some()
        {
            ctx.request_repaint_after(Duration::from_millis(100));
        } else if self.control_token().is_some() {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }

    fn finish_native_exit(&mut self, ctx: &egui::Context) {
        if self.config.local.background || self.device_bundle.is_none() {
            self.exit_ready = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        let bundle = self.device_bundle.clone().expect("checked installation");
        let id = self.config.preferences.installation_id.clone();
        let (sender, receiver) = mpsc::channel();
        let context = ctx.clone();
        if std::thread::Builder::new()
            .name("remote-link-native-exit".into())
            .spawn(move || {
                let _ = sender.send(bundle.shutdown_service(&id));
                context.request_repaint();
            })
            .is_ok()
        {
            self.device_stop = Some(receiver);
        } else {
            self.exit_requested = false;
            self.notice = Some(("无法结束设备服务，请重试".into(), true));
        }
    }

    fn navigate_from_viewer(&mut self, navigation: remote::ViewerNavigation, ctx: &egui::Context) {
        if self.last_viewer_navigation.as_ref() == Some(&navigation.request_id)
            || self.connection.attempt.is_some()
            || self.auth_open
            || self.connect_open
        {
            return; // Do not discard an in-progress login or connection draft.
        }
        self.last_viewer_navigation = Some(navigation.request_id);
        self.page = Page::Connect;
        if navigation.action == remote::ViewerAction::Reconnect {
            self.remote_id = remote::format_id(&navigation.device_id);
            self.remote_code.clear();
            self.remote_view_only = navigation.mode == "desktop-view";
            self.remote_quality = navigation.quality;
            self.connect_open = true;
        }
        // Only an explicit, owner-verified viewer action raises the main window.
        // Periodic status updates must never steal another application's focus.
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    fn end_control(&mut self, incoming: bool, ctx: &egui::Context) {
        if self.desktop_action.is_none() && !self.exit_requested {
            self.desktop_action = self.desktop_job(Job::EndDesktops { incoming }, ctx);
            self.desktop_ending = self.desktop_action.as_ref().map(|_| incoming);
        }
    }

    fn control_bar(&mut self, ui: &mut egui::Ui) {
        let fresh = !self.desktop_error
            && self
                .desktop_checked
                .is_some_and(|t| t.elapsed() < Duration::from_secs(6));
        let mut end = None;
        egui::Frame::new()
            .fill(theme::palette().bg_card)
            .stroke(Stroke::new(1.0, border()))
            .corner_radius(10)
            .inner_margin(8)
            .show(ui, |ui| {
                ui.columns(2, |columns| {
                    for (column, incoming, key) in
                        [(0, true, "end-incoming"), (1, false, "end-outgoing")]
                    {
                        let sessions: Vec<_> = self
                            .desktop_sessions
                            .iter()
                            .filter(|s| s.incoming == incoming)
                            .cloned()
                            .collect();
                        let active = fresh && sessions.iter().any(|s| s.state == "active");
                        let title = self.control_title(incoming);
                        let color = if active && incoming {
                            alert()
                        } else if active {
                            blue()
                        } else {
                            muted()
                        };
                        let ui = &mut columns[column];
                        ui.set_min_height(42.0);
                        ui.label(RichText::new(format!("● {title}")).color(color).size(12.0));
                        ui.add_space(2.0);
                        ui.horizontal(|ui| {
                            let label = sessions
                                .first()
                                .map(|s| {
                                    let id = remote::format_id(&s.device_id);
                                    if sessions.len() > 1 {
                                        format!("{id} 等 {} 台", sessions.len())
                                    } else {
                                        id
                                    }
                                })
                                .unwrap_or_else(|| {
                                    if incoming {
                                        "随时可以结束被控".into()
                                    } else {
                                        "只结束桌面连接".into()
                                    }
                                });
                            let response = ui.add_sized(
                                [ui.available_width() - 104.0, 28.0],
                                egui::Label::new(
                                    RichText::new(theme::tr(label)).size(12.0).color(muted()),
                                )
                                .truncate(),
                            );
                            if let Some(s) = sessions.first() {
                                response.on_hover_text(&s.name);
                            }
                            let response = ui.add_enabled(
                                self.control_token().is_some()
                                    && self.remote_enabled
                                    && self.desktop_action.is_none()
                                    && !self.exit_requested
                                    && (!sessions.is_empty()
                                        || !fresh
                                        || !incoming && self.pending_desktop_connect),
                                egui::Button::new(if incoming {
                                    "结束被控"
                                } else {
                                    "结束控制"
                                })
                                .corner_radius(8)
                                .min_size(Vec2::new(96.0, 28.0)),
                            );
                            self.track(key, &response);
                            if response.clicked() {
                                end = Some(incoming);
                            }
                        });
                    }
                });
            });
        ui.add_space(12.0);
        if let Some(incoming) = end {
            self.end_control(incoming, ui.ctx());
        }
    }

    fn control_title(&self, incoming: bool) -> &'static str {
        if self.desktop_ending == Some(incoming) {
            return if incoming {
                "正在结束被控…"
            } else {
                "正在结束控制…"
            };
        }
        if self.session.is_none() {
            return if incoming {
                "登录后查看被控状态"
            } else {
                "登录后连接伙伴"
            };
        }
        if self.desktop_error
            || !self
                .desktop_checked
                .is_some_and(|t| t.elapsed() < Duration::from_secs(6))
        {
            return if incoming {
                "被控状态待确认"
            } else {
                "控制状态待确认"
            };
        }
        if self
            .desktop_sessions
            .iter()
            .any(|s| s.incoming == incoming && s.state == "active")
        {
            return if incoming {
                "这台电脑正在被控制"
            } else {
                "正在控制伙伴的电脑"
            };
        }
        if self.desktop_sessions.iter().any(|s| s.incoming == incoming)
            || !incoming && self.pending_desktop_connect
        {
            return "远程桌面正在连接";
        }
        if incoming {
            "本机未被远程控制"
        } else {
            "当前没有远程窗口"
        }
    }

    fn authenticate(&mut self, ctx: &egui::Context) {
        let busy = if self.register {
            self.auth_busy()
        } else {
            self.password_login_busy()
        };
        if busy
            || self.authentication.active()
            || self.device_start.is_some()
            || self.device_start_failed
        {
            return;
        }
        let username = self.username.trim().to_string();
        if self.register || !username.contains('@') {
            if !(3..=32).contains(&username.len())
                || !username
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                self.notice = Some(("用户名需为 3–32 位字母、数字、下划线或短横线".into(), true));
                return;
            }
        } else if !authentication::email_valid(&username) {
            self.notice = Some(("请输入有效的邮箱地址".into(), true));
            return;
        }
        if self.password.is_empty()
            || self.password.len() > 128
            || (self.register && self.password.len() < 12)
        {
            self.notice = Some(("注册密码需为 12–128 字节；登录密码不能为空".into(), true));
            return;
        }
        if self.register && self.password != self.password_again {
            self.notice = Some(("两次输入的密码不一致".into(), true));
            return;
        }
        if self.register {
            if !self.authentication.agreed {
                self.authentication.error = Some(("请先阅读并同意服务条款与隐私政策").into());
                return;
            }
            self.request_mail(authentication::Purpose::Register, ctx);
            return;
        }
        self.notice = None;
        let password = std::mem::take(&mut self.password);
        self.password_again.clear();
        self.show_password = false;
        let job = Job::Login {
            username,
            password,
            device_id: self.config.preferences.installation_id.clone(),
        };
        self.start(job, ctx);
    }

    pub fn draw(&mut self, ui: &mut egui::Ui) {
        self.poll_local_settings(ui.ctx());
        #[cfg(test)]
        {
            self.controls.clear();
            self.enabled_controls.clear();
        }
        self.poll(ui.ctx());
        self.poll_auth(ui.ctx());
        self.poll_chat_send(ui.ctx());
        if let Some(result) = self.network_diagnostic.as_ref().map(Receiver::try_recv) {
            let result = match result {
                Ok(result) => Some(result),
                Err(TryRecvError::Disconnected) => Some(Err("网络诊断未完成，请重试".into())),
                Err(TryRecvError::Empty) => None,
            };
            if let Some(result) = result {
                self.network_diagnostic = None;
                match result {
                    Ok(measurement) => {
                        self.network_measurement_error = None;
                        self.info_dialog = Some(("网络诊断".into(), measurement.report.clone()));
                        self.network_measurement = Some(measurement);
                    }
                    Err(error) => {
                        self.network_measurement = None;
                        self.network_measurement_error = Some(error.clone());
                        self.notice = Some((error, true));
                    }
                }
            }
        }
        if let Some(result) = self.network_read.as_ref().map(Receiver::try_recv) {
            match result {
                Ok(Ok(info)) => {
                    self.network_info = Some(info);
                    self.network_read_error = None;
                    self.network_read = None;
                }
                Ok(Err(message)) => {
                    self.network_info = None;
                    self.network_read_error = Some(message);
                    self.network_read = None;
                }
                Err(TryRecvError::Disconnected) => {
                    self.network_info = None;
                    self.network_read_error = Some("网络信息暂不可用".into());
                    self.network_read = None;
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        self.sync_networks();
        egui::Panel::top("app-header")
            .exact_size(30.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(theme::palette().bg_header)
                    .inner_margin(egui::Margin {
                        left: 16,
                        right: 16,
                        top: 3,
                        bottom: 3,
                    }),
            )
            .show(ui, |ui| {
                let ready = self.remote_enabled
                    && self.remote_status.is_some()
                    && self.remote_error.is_none();
                let actions = components::top_bar(ui, "Remote Link", ready);
                if actions.settings {
                    self.page = Page::Settings;
                }
                if actions.account {
                    self.page = Page::Account;
                }
                if actions.minimize {
                    ui.ctx()
                        .send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                }
                if actions.drag {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }
                if actions.close {
                    // Same acknowledged cleanup as the OS close event; never
                    // close directly while an incoming controller is active.
                    self.exit_requested = true;
                    ui.ctx().request_repaint();
                }
            });
        egui::Panel::left("identity")
            .exact_size(theme::SIDEBAR_WIDTH)
            .resizable(false)
            .frame(components::sidebar_frame())
            .show(ui, |ui| {
                self.sidebar(ui);
            });
        egui::Panel::bottom("advertisement-slot")
            .exact_size(42.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(theme::palette().bg_card)
                    .inner_margin(egui::Margin {
                        left: 20,
                        right: 20,
                        top: 6,
                        bottom: 6,
                    }),
            )
            .show(ui, |ui| self.advertisement_slot(ui));
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(background())
                    .inner_margin(theme::PAGE_PADDING),
            )
            .show(ui, |ui| {
                // CentralPanel has already reserved the entire window as its
                // minimum rect, so set_max_width there cannot shrink it. Use
                // a bounded child instead, including on ultrawide displays.
                let mut rect = ui.available_rect_before_wrap();
                rect.set_width(rect.width().min(theme::CONTENT_MAX_WIDTH));
                ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
                    self.main_content(ui);
                });
            });
        self.confirm_dialog(ui.ctx());
        self.show_auth_dialog(ui.ctx());
        self.show_device_name_dialog(ui.ctx());
        self.show_connect_dialog(ui.ctx());
        self.show_info_dialog(ui.ctx());
        self.show_chat_dialog(ui.ctx());
        self.show_business_dialogs(ui.ctx());
        self.show_password_change(ui.ctx());
        self.show_payment_dialog(ui.ctx());
    }

    fn main_content(&mut self, ui: &mut egui::Ui) {
        if self.control_token().is_some()
            && (!self.desktop_sessions.is_empty()
                || self.pending_desktop_connect
                || self.desktop_action.is_some()
                || self.session.is_some()
                    && (self.desktop_error
                        || self
                            .desktop_checked
                            .is_some_and(|t| t.elapsed() >= Duration::from_secs(6))))
        {
            self.control_bar(ui);
        }
        if let Some((message, error)) = &self.notice {
            let mut close = false;
            ui.horizontal(|ui| {
                components::status_dot(
                    ui,
                    if *error { "提示" } else { "状态" },
                    if *error { alert() } else { green() },
                );
                ui.add(
                    egui::Label::new(RichText::new(message).size(12.0).color(muted())).truncate(),
                )
                .on_hover_text(message);
                close = components::icon_button(ui, Icon::Close, "关闭提示", true).clicked();
            });
            if close {
                self.notice = None;
            }
            ui.add_space(12.0);
        }
        if self.device_start_failed {
            if ui.button("重试启动").clicked() {
                if let Some(bundle) = self.device_bundle.clone() {
                    self.start_device_service(bundle, ui.ctx());
                }
            }
            ui.add_space(12.0);
        }
        // Progress belongs to the action, never the page's document flow.
        // A business modal owns its own disabled/loading state; inserting a
        // global banner here used to shift every control when submitting it.
        if self.user_action_busy()
            && !self.pending_desktop_connect
            && !self.pending_business
            && self.payment.order.is_none()
            && !self.auth_open
            && !self.connect_open
        {
            egui::Area::new(egui::Id::new("action-progress"))
                .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-24.0, -60.0))
                .interactable(false)
                .show(ui.ctx(), |ui| {
                    egui::Frame::new()
                        .fill(theme::palette().bg_card)
                        .stroke(Stroke::new(1.0, border()))
                        .corner_radius(8)
                        .inner_margin(8)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.add(egui::Spinner::new().size(14.0));
                                ui.label(
                                    RichText::new(if self.pending_remote {
                                        "正在连接…"
                                    } else {
                                        "正在处理…"
                                    })
                                    .size(12.0)
                                    .color(muted()),
                                );
                            });
                        });
                });
        }
        let _scroll = egui::ScrollArea::vertical()
            .id_salt((
                "main-scroll",
                self.page as u8,
                if self.page == Page::Billing {
                    self.billing_tab as u8
                } else {
                    0
                },
            ))
            .show(ui, |ui| {
                let page_width = match self.page {
                    Page::Connect | Page::Devices => 880.0,
                    Page::Chat => 900.0,
                    Page::Account => 720.0,
                    Page::Settings | Page::Network | Page::Billing => 820.0,
                };
                ui.set_width(ui.available_width().min(page_width));
                match self.page {
                    Page::Connect => self.connection(ui),
                    Page::Devices => self.devices(ui),
                    Page::Network => self.network_page(ui),
                    Page::Settings => self.settings(ui),
                    Page::Account if self.session.is_none() => self.guest_account(ui),
                    Page::Account => self.account_page(ui),
                    Page::Billing if self.session.is_some() => self.billing(ui),
                    Page::Chat if self.session.is_some() => self.chat_page(ui),
                    Page::Chat => self.login_empty_state(ui, "聊天", "登录后与其他设备私密对话"),
                    Page::Billing => {
                        self.login_empty_state(ui, "套餐与订单", "登录后查看套餐与账单")
                    }
                }
            });
        #[cfg(test)]
        {
            self.main_scroll = Some((_scroll.id, _scroll.state.offset));
        }
    }

    fn sidebar(&mut self, ui: &mut egui::Ui) {
        self.v2_sidebar(ui);
    }

    fn local_identity(&mut self, ui: &mut egui::Ui) {
        self.v2_local_identity(ui);
    }

    fn auth_form(&mut self, ui: &mut egui::Ui) {
        self.v2_auth_body(ui);
    }

    fn login_empty_state(&mut self, ui: &mut egui::Ui, title: &str, detail: &str) {
        self.v2_empty_state(ui, title, detail);
    }

    fn account_page(&mut self, ui: &mut egui::Ui) {
        self.v2_account(ui);
    }

    fn connection(&mut self, ui: &mut egui::Ui) {
        self.workspace(ui);
    }

    fn chat_page(&mut self, ui: &mut egui::Ui) {
        self.v2_chat(ui);
    }

    // Opening the connection form checks the target, not a password that is
    // only editable inside that form. Submission also checks authorization.
    fn connection_target_reason(&self, mode: Mode) -> Option<String> {
        if self.control_token().is_none() {
            return Some("设备身份尚未就绪，请稍候。".into());
        }
        if self.session.as_ref().is_some_and(|s| {
            s.account
                .service_expires_at
                .is_some_and(|n| n <= Utc::now().timestamp())
        }) {
            return Some("服务已到期，请前往套餐与订单续费。".into());
        }
        if !self.remote_enabled {
            return Some("设备服务未就绪，请检查安装是否完整。".into());
        }
        let Some(status) = &self.remote_status else {
            return Some("正在准备设备，请稍候。".into());
        };
        if self.remote_error.is_some() {
            return Some("连接服务暂不可用，请稍后重试。".into());
        }
        if mode == Mode::Lan
            && remote::parse_networks(&self.requested_networks).map_or(true, |nets| nets.is_empty())
        {
            return Some("请在设置中填写要访问的内网网段。".into());
        }
        let id = remote::compact_id(self.remote_id.trim());
        if !remote::valid_id(&id) {
            return Some("先输入对方的 9 位数字设备 ID。".into());
        }
        if id == status.device_id {
            return Some("请输入另一台电脑的设备 ID。".into());
        }
        if mode.is_desktop()
            && status
                .peers
                .iter()
                .any(|p| p.device_id == id && !p.desktop_available)
        {
            return Some("对方桌面服务正在恢复，请稍后重试。".into());
        }
        None
    }

    fn connection_reason(&self, mode: Mode) -> Option<String> {
        if let Some(reason) = self.connection_target_reason(mode) {
            return Some(reason);
        }
        let Some(status) = &self.remote_status else {
            return Some("正在准备设备，请稍候。".into());
        };
        let id = remote::compact_id(self.remote_id.trim());
        let code = self.remote_code.trim();
        if !code.is_empty() {
            return (!remote::valid_code(code)).then(|| "临时密码需要 8 位大写字母和数字。".into());
        }
        if self.session.is_none() {
            return Some("输入对方的验证码，或登录同一账户使用免验证码连接。".into());
        }
        let Some(peer) = status.peers.iter().find(|peer| peer.device_id == id) else {
            return Some("该 ID 不在同账户在线设备中；请填写验证码。".into());
        };
        if (mode.is_desktop() || mode == Mode::Chat) && !peer.passwordless {
            return Some("被控端尚未开启同账户免验证码连接，请填写验证码。".into());
        }
        if mode == Mode::Lan && !peer.services {
            return Some("对方尚未允许服务与内网访问。".into());
        }
        if mode == Mode::Lan && peer.exported_networks.is_empty() {
            return Some("对方尚未设置允许共享的内网网段。".into());
        }
        None
    }

    fn open_remote(&mut self, mode: Mode, device_id: String, code: String, ctx: &egui::Context) {
        self.notice = None;
        if mode.is_desktop() {
            self.prepare_connection(mode, device_id, code, ctx);
            return;
        }
        self.start(
            Job::RemoteConnect {
                device_id,
                code,
                mode,
                networks: self.requested_networks.clone(),
                quality: self.remote_quality,
            },
            ctx,
        );
    }

    fn remote_peers(&mut self, ui: &mut egui::Ui) {
        components::group().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if self.page == Page::Devices {
                self.device_list_toolbar(ui);
            } else {
                components::group_header(ui, "我的在线设备");
            }
            self.remote_peer_rows(ui);
        });
    }

    fn device_list_toolbar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let search_width = (ui.available_width() - 124.0).max(160.0);
            let search = egui::Frame::new()
                .fill(theme::palette().bg_card)
                .stroke(Stroke::new(1.0, theme::palette().border_input))
                .corner_radius(7)
                .inner_margin(egui::Margin::symmetric(12, 8));
            let mut focused = false;
            let search_frame = search.show(ui, |ui| {
                ui.spacing_mut().interact_size.y = 20.0;
                ui.horizontal(|ui| {
                    components::icon(ui, Icon::Search, 14.0, theme::palette().text_muted);
                    let response = ui.add_sized(
                        [search_width - 50.0, 20.0],
                        egui::TextEdit::singleline(&mut self.device_filter)
                            .hint_text("搜索设备…")
                            .char_limit(64)
                            .font(egui::FontId::proportional(13.0))
                            .frame(egui::Frame::NONE)
                            .margin(egui::Margin::ZERO),
                    );
                    focused = response.has_focus();
                    self.track("device-search", &response);
                });
            });
            if focused {
                ui.painter().rect_stroke(
                    search_frame.response.rect,
                    7,
                    Stroke::new(1.0, blue()),
                    egui::StrokeKind::Inside,
                );
            }
            // Reuse the existing ID/password connection page. This is not a
            // new enrollment/contacts endpoint and does not grant access.
            let response = ui
                .with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    components::action(ui, "add-device", "+ 添加设备", true, false)
                        .on_hover_text("使用设备 ID 和验证码连接另一台电脑")
                })
                .inner;
            self.track("add-device", &response);
            if response.clicked() {
                self.page = Page::Connect;
                self.connect_open = true;
            }
        });
        ui.add_space(12.0);
        let peers = self.remote_status.as_ref().map_or(0, |s| s.peers.len());
        ui.horizontal(|ui| {
            let response =
                ui.selectable_label(!self.devices_online_only, format!("全部（{peers}）"));
            if response.clicked() {
                self.devices_online_only = false;
            }
            if ui
                .selectable_label(self.devices_online_only, format!("在线（{peers}）"))
                .clicked()
            {
                self.devices_online_only = true;
            }
            ui.label(
                RichText::new(theme::tr("离线列表尚未同步"))
                    .size(11.0)
                    .color(theme::palette().text_muted),
            );
        });
        ui.add_space(8.0);
    }

    fn remote_peer_rows(&mut self, ui: &mut egui::Ui) {
        let detailed = self.page == Page::Devices;
        let peers = self
            .remote_status
            .as_ref()
            .map(|s| s.peers.clone())
            .unwrap_or_default();
        // Reserve readable text actions before giving the device name the
        // remaining space. Selection changes must not move the actions.
        let gap = ui.spacing().item_spacing.x;
        let action_width = |labels: &[&str]| {
            labels
                .iter()
                .map(|label| {
                    ui.painter()
                        .layout_no_wrap(theme::tr(label), egui::FontId::proportional(12.0), blue())
                        .size()
                        .x
                })
                .fold(0.0, f32::max)
                .ceil()
                + 2.0 * ui.spacing().button_padding.x
        };
        let desktop_action_width = action_width(&["远程桌面"]);
        let lan_action_width =
            action_width(&["内网访问", "内网（单选）"]) + ui.spacing().icon_width + gap;
        let actions_width = desktop_action_width + gap + lan_action_width;
        let id_width = if detailed { 128.0 } else { 148.0 };
        let state_width = if detailed { 76.0 } else { 80.0 };
        let fixed_width = 16.0 + id_width + state_width + actions_width + 4.0 * gap;
        // Long translations must not push actions outside a small window.
        // The redundant presence time is the first column to omit, not actions.
        let show_last_online =
            detailed && ui.available_width() >= 80.0 + fixed_width + 78.0 + 76.0 + 2.0 * gap;
        let detail_width = if detailed { 78.0 + gap } else { 0.0 }
            + if show_last_online { 76.0 + gap } else { 0.0 };
        let name_width = (ui.available_width() - fixed_width - detail_width).max(80.0);
        if !peers.is_empty() {
            ui.horizontal(|ui| {
                let mut columns = vec![
                    ("设备名称", name_width + 24.0),
                    ("设备 ID", id_width),
                    ("状态", state_width),
                ];
                if detailed {
                    columns.push(("连接方式", 78.0));
                }
                if show_last_online {
                    columns.push(("最后在线", 76.0));
                }
                columns.push(("操作", desktop_action_width));
                columns.push(("内网（单选）", lan_action_width));
                for (title, width) in columns {
                    components::list_cell(
                        ui,
                        width,
                        24.0,
                        RichText::new(theme::tr(title))
                            .font(theme::emphasis(12.0))
                            .color(muted()),
                    );
                }
            });
            ui.add(egui::Separator::default().spacing(0.0));
        }
        if self.session.is_none() {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(theme::tr("登录后同步设备；也可使用上方 ID 和验证码连接。"))
                        .size(12.0)
                        .color(muted()),
                );
                if ui.add(egui::Button::new("登录账户").frame(false)).clicked() {
                    self.page = Page::Account;
                }
            });
        } else if peers.is_empty() {
            ui.label(
                RichText::new(theme::tr(
                    "暂无其他在线设备。在另一台电脑登录此账户后，即可在这里连接。",
                ))
                .size(12.0)
                .color(muted()),
            );
        }
        let mut visible = 0;
        for peer in peers {
            if detailed && !device_matches_filter(&peer, &self.device_filter) {
                continue;
            }
            visible += 1;
            let lan_reason = self.lan_target_reason(&peer);
            let current = self.remote_status.as_ref().is_some_and(|s| {
                s.lan_active
                    && s.lan_connected_target
                        .as_ref()
                        .is_some_and(|t| t.device_id == peer.device_id)
            });
            let selected = self.lan_target_selected(&peer.device_id);
            components::device_row(ui, &format!("peer:{}", peer.device_id), |ui| {
                components::icon(ui, Icon::Monitor, 16.0, muted());
                components::list_cell(
                    ui,
                    name_width,
                    36.0,
                    RichText::new(&peer.name).font(theme::emphasis(13.0)),
                );
                components::list_cell(
                    ui,
                    id_width,
                    36.0,
                    RichText::new(remote::format_id(&peer.device_id))
                        .font(theme::device_id_font(12.0))
                        .color(muted()),
                );
                ui.allocate_ui(Vec2::new(state_width, 32.0), |ui| {
                    ui.set_min_width(state_width);
                    ui.set_max_width(state_width);
                    let (label, color) = if self.remote_error.is_some() {
                        ("状态未知", theme::palette().state_warning)
                    } else if current {
                        ("已连接", blue())
                    } else {
                        ("在线", green())
                    };
                    components::status_dot(ui, label, color);
                });
                if detailed {
                    // Presence is supplied by the existing status snapshot;
                    // only an established session proves a connection mode.
                    let desktop_connected = self
                        .desktop_sessions
                        .iter()
                        .any(|s| s.device_id == peer.device_id && s.state == "active");
                    components::list_cell(
                        ui,
                        78.0,
                        36.0,
                        RichText::new(
                            if self.remote_error.is_none() && (current || desktop_connected) {
                                "加密连接"
                            } else {
                                "—"
                            },
                        )
                        .size(12.0)
                        .color(muted()),
                    );
                }
                if show_last_online {
                    components::list_cell(
                        ui,
                        76.0,
                        36.0,
                        RichText::new(if self.remote_error.is_none() {
                            "现在"
                        } else {
                            "—"
                        })
                        .size(12.0)
                        .color(muted()),
                    );
                }
                {
                    let enabled = peer.desktop_available;
                    let response = ui
                        .add_enabled(
                            enabled && !self.user_action_busy() && self.remote_error.is_none(),
                            components::ghost("远程桌面")
                                .min_size(Vec2::new(desktop_action_width, 32.0)),
                        )
                        .on_hover_text("连接并控制这台电脑的桌面");
                    self.track(&format!("desktop-target:{}", peer.device_id), &response);
                    if response.clicked() {
                        self.remote_id = peer.device_id.clone();
                        self.remote_code.clear();
                        // The same authenticated connection path is submitted
                        // by the modal, after a code/consent check if required.
                        self.connect_open = true;
                    }
                    if !enabled {
                        response.on_disabled_hover_text("对方暂未提供远程桌面");
                    } else if self.remote_error.is_some() {
                        response.on_disabled_hover_text("设备服务暂不可用，请稍后重试");
                    }
                }
                let response = ui
                    .add_enabled_ui(!self.user_action_busy() && lan_reason.is_none(), |ui| {
                        ui.add_sized(
                            Vec2::new(lan_action_width, 32.0),
                            egui::RadioButton::new(
                                selected,
                                RichText::new(theme::tr("内网访问")).size(12.0),
                            ),
                        )
                    })
                    .inner
                    .on_hover_text("一次只能选择一台内网设备。连接后可直接使用 SSH 和浏览器。");
                self.track(&format!("lan-target:{}", peer.device_id), &response);
                if response.clicked() && !selected {
                    self.choose_lan_target(peer.clone(), ui.ctx());
                }
                if let Some(reason) = lan_reason {
                    response.on_disabled_hover_text(reason);
                }
            });
        }
        if detailed && visible == 0 && !self.device_filter.trim().is_empty() {
            ui.add_space(12.0);
            ui.label(
                RichText::new(theme::tr("没有匹配的在线设备"))
                    .size(13.0)
                    .color(muted()),
            );
            ui.add_space(12.0);
        }
    }

    fn lan_target_selected(&self, device_id: &str) -> bool {
        self.remote_status.as_ref().is_some_and(|status| {
            // The service owns this single selection. A connecting/paused
            // target stays selected; never check both the old active target
            // and the new selection during a switch. No optimistic UI state.
            status
                .lan_selected_target
                .as_ref()
                .or_else(|| {
                    status
                        .lan_connected_target
                        .as_ref()
                        .filter(|_| status.lan_active)
                })
                .is_some_and(|target| target.device_id == device_id)
        })
    }

    fn lan_target_reason(&self, peer: &remote::Peer) -> Option<&'static str> {
        let Some(session) = &self.session else {
            return Some("请先登录账户");
        };
        if !session.account.permissions.lan_access {
            return Some("账户没有内网访问权限");
        }
        if !self.remote_enabled || self.remote_status.is_none() || self.remote_error.is_some() {
            return Some("设备服务暂不可用，请稍后重试");
        }
        if !remote::valid_id(&peer.device_id)
            || self
                .remote_status
                .as_ref()
                .is_some_and(|s| s.device_id == peer.device_id)
        {
            return Some("请选择另一台电脑");
        }
        if !peer.services || peer.exported_networks.is_empty() {
            return Some("对方尚未共享内网");
        }
        None
    }

    fn choose_lan_target(&mut self, peer: remote::Peer, ctx: &egui::Context) {
        if self.lan_target_reason(&peer).is_some() || self.user_action_busy() {
            return;
        }
        let switching = self.remote_status.as_ref().is_some_and(|s| {
            s.lan_active
                && s.lan_connected_target
                    .as_ref()
                    .is_none_or(|t| t.device_id != peer.device_id)
        });
        if switching {
            self.confirmation = Some(Confirmation::LanTarget(peer));
        } else {
            self.start(Job::RemoteLanTarget(peer.device_id), ctx);
        }
    }

    fn lan_summary(&self) -> String {
        if self.session.is_none() {
            return "登录后在“我的设备”中选择要访问的内网电脑".into();
        }
        let Some(status) = &self.remote_status else {
            return "正在读取内网连接状态…".into();
        };
        let target = status
            .lan_connected_target
            .as_ref()
            .or(status.lan_selected_target.as_ref());
        let label = target.map(|t| format!("{}（{}）", t.name, remote::format_id(&t.device_id)));
        if self.remote_error.is_some() {
            return label.map_or_else(
                || "内网连接状态待确认".into(),
                |s| format!("{s}：连接状态待确认"),
            );
        }
        if status.lan_active {
            return label.map_or_else(
                || "内网已连接，可直接使用 SSH 和浏览器".into(),
                |s| format!("内网已连接：{s}"),
            );
        }
        let state = match status.lan_state.as_str() {
            "connecting" | "waiting" if label.is_some() => "正在连接内网…",
            "failed" => "内网连接暂不可用，正在重试",
            "target_offline" => "目标离线，等待这台电脑上线",
            "sharing_disabled" => "目标尚未允许内网访问",
            "scope_unavailable" => "访问网段不匹配，请检查内网范围",
            "permission_denied" => "账户没有内网访问权限",
            "paused" => "内网已断开",
            "helper_required" => "内网访问需要完成系统授权",
            "ambiguous" => "多台设备可用，请点选一台电脑的“内网访问”",
            _ => "请点选一台电脑的“内网访问”",
        };
        label.map_or_else(|| state.into(), |s| format!("{s}：{state}"))
    }

    fn lan_target_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let status = self.remote_status.as_ref();
            let paused = status.is_some_and(|s| s.lan_state == "paused");
            let needs_helper = status.is_some_and(|s| s.lan_state == "helper_required");
            let connect_action = paused || needs_helper;
            let selected = status.is_some_and(|s| s.lan_selected_target.is_some() || s.lan_active);
            let actionable = self.session.is_some() && selected;
            // Reserve the action's hit area even with a long device name or
            // English labels. Short summaries stay next to their action.
            let summary_width =
                (ui.available_width() - if actionable { 184.0 } else { 0.0 }).max(0.0);
            let summary = self.lan_summary();
            let text_width = ui
                .painter()
                .layout_no_wrap(summary.clone(), egui::FontId::proportional(12.0), muted())
                .size()
                .x;
            ui.add_sized(
                [summary_width.min(text_width), 32.0],
                egui::Label::new(RichText::new(summary).color(muted()).size(12.0)).truncate(),
            );
            if actionable {
                let working = self.lan_toggle_working();
                let response = components::secondary_action(
                    ui,
                    if needs_helper {
                        "授权并连接"
                    } else if paused {
                        "连接已选内网"
                    } else {
                        "断开内网"
                    },
                    if working.unwrap_or(connect_action) {
                        "正在连接…"
                    } else {
                        "正在断开…"
                    },
                    !self.user_action_busy() && self.remote_error.is_none(),
                    working.is_some(),
                );
                self.track("lan-toggle", &response);
                if response.clicked() {
                    self.start(
                        if connect_action {
                            Job::RemoteResumeLan
                        } else {
                            Job::RemoteDisconnectLan
                        },
                        ui.ctx(),
                    );
                }
            }
        });
    }

    fn host_settings(&mut self, ui: &mut egui::Ui) {
        components::group_header(ui, "远程访问");
        let Some(status) = &self.remote_status else {
            ui.label(
                RichText::new(theme::tr("设备服务未就绪，启动后可以设置访问权限。"))
                    .size(12.0)
                    .color(muted()),
            );
            return;
        };
        let mut settings = Preferences {
            code_enabled: status.code_enabled,
            passwordless: status.passwordless,
            services: status.services,
            exported_networks: status.exported_networks.clone(),
        };
        let mut changed = false;
        let enabled =
            self.session.is_some() && !self.user_action_busy() && self.remote_error.is_none();
        let response = components::setting_row(
            ui,
            "允许验证码远程控制",
            "其他设备需要本机 ID 和一次性验证码。",
            &mut settings.code_enabled,
            enabled,
        );
        self.track("setting-code", &response);
        changed |= response.changed();
        let response = components::setting_row(
            ui,
            "允许可信设备免验证码",
            "仅限登录同一账户的设备。",
            &mut settings.passwordless,
            enabled,
        );
        self.track("setting-passwordless", &response);
        changed |= response.changed();
        let response = components::setting_row(
            ui,
            "允许 SSH、网站和内网访问",
            "共享所选内网范围；目标服务仍需自己的身份验证。",
            &mut settings.services,
            enabled,
        );
        self.track("setting-services", &response);
        changed |= response.changed();
        ui.add_space(8.0);
        if ui
            .add_enabled(enabled, components::secondary("更换临时验证码"))
            .on_hover_text("仅更新新连接使用的密码，不中断已有连接")
            .clicked()
        {
            self.start(Job::RemoteRotate, ui.ctx());
        }
        if self.session.is_none() {
            ui.label(
                RichText::new(theme::tr("登录后可更改本机访问权限。"))
                    .size(11.0)
                    .color(muted()),
            );
        }
        if changed {
            self.confirmation = Some(Confirmation::RemotePreferences(settings));
        }
    }

    fn refresh_button(&mut self, ui: &mut egui::Ui) {
        let response = components::icon_button(ui, Icon::Refresh, "刷新", !self.user_action_busy());
        self.track("refresh", &response);
        if response.clicked() {
            self.notice = None;
            self.start(Job::Refresh, ui.ctx());
        }
    }

    fn devices(&mut self, ui: &mut egui::Ui) {
        if self.session.is_none() {
            self.login_empty_state(ui, "我的设备", "登录后查看你的设备");
            return;
        }
        ui.set_width(ui.available_width().min(880.0));
        components::page_header_with_action(
            ui,
            "我的设备",
            "选择设备，连接远程桌面或访问内网。",
            |ui| self.refresh_button(ui),
        );
        self.remote_peers(ui);
        ui.add_space(8.0);
        self.lan_target_bar(ui);
        ui.add_space(12.0);
        egui::CollapsingHeader::new("登录会话")
            .default_open(false)
            .show(ui, |ui| self.login_sessions(ui));
    }

    fn login_sessions(&mut self, ui: &mut egui::Ui) {
        let mut revoke = None;
        if let Some(snapshot) = &self.snapshot {
            ui.label(
                RichText::new(format!(
                    "已使用 {} / {} 个设备名额",
                    snapshot.devices.len(),
                    snapshot.account.max_devices
                ))
                .size(12.0)
                .color(muted()),
            );
            for device in &snapshot.devices {
                components::device_row(ui, &format!("login:{}", device.device_id), |ui| {
                    let local = device.device_id == self.config.preferences.installation_id;
                    components::icon(
                        ui,
                        Icon::Monitor,
                        18.0,
                        if local { blue() } else { muted() },
                    );
                    let width = (ui.available_width() - 264.0).max(140.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(width, 42.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_min_width(width);
                            ui.set_max_width(width);
                            ui.label(
                                RichText::new(if local {
                                    "本机桌面客户端"
                                } else {
                                    "其他客户端安装"
                                })
                                .strong(),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&device.device_id)
                                        .monospace()
                                        .size(11.0)
                                        .color(muted()),
                                )
                                .truncate(),
                            );
                        },
                    );
                    ui.label(
                        RichText::new(format!("有效至 {}", time(device.expires_at)))
                            .size(11.0)
                            .color(muted()),
                    );
                    if ui
                        .add_enabled(
                            !self.user_action_busy() && !local,
                            components::secondary("撤销会话"),
                        )
                        .clicked()
                    {
                        revoke = Some(device.device_id.clone());
                    }
                });
            }
        } else {
            ui.label(theme::tr("设备信息尚未读取，请点击刷新。"));
        }
        if let Some(id) = revoke {
            self.confirmation = Some(Confirmation::Revoke(id));
        }
        ui.add_space(8.0);
        ui.label(
            RichText::new(theme::tr(
                "登录会话不代表设备在线；本机退出登录请使用侧栏。",
            ))
            .size(12.0)
            .color(muted()),
        );
    }

    fn billing(&mut self, ui: &mut egui::Ui) {
        self.v2_billing(ui);
    }

    fn settings(&mut self, ui: &mut egui::Ui) {
        self.v2_settings(ui);
    }

    fn lan_settings(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new(theme::tr(
                "选择目标后，直接在终端使用 SSH，或用浏览器访问网站。",
            ))
            .size(12.0)
            .color(muted()),
        );
        ui.label(RichText::new(self.lan_summary()).color(muted()).size(12.0));
        if ui.add(components::secondary("选择内网电脑 →")).clicked() {
            self.page = Page::Devices;
        }
        let paused = self
            .remote_status
            .as_ref()
            .is_some_and(|s| s.lan_state == "paused");
        let mut automatic = !paused;
        let response = components::setting_row(
            ui,
            "自动连接已选内网",
            "暂停只断开内网连接，不影响远程桌面。",
            &mut automatic,
            self.session.is_some() && !self.user_action_busy(),
        );
        self.track("setting-lan", &response);
        if response.changed() {
            self.start(
                if paused {
                    Job::RemoteResumeLan
                } else {
                    Job::RemoteDisconnectLan
                },
                ui.ctx(),
            );
        }
        ui.add_space(10.0);
        ui.label(RichText::new(theme::tr("我要访问的网段")).size(12.0));
        ui.add(
            egui::TextEdit::multiline(&mut self.requested_networks)
                .hint_text("留空：自动使用对方已共享的网段")
                .desired_rows(2)
                .margin(Vec2::new(11.0, 9.0))
                .desired_width(ui.available_width())
                .char_limit(512),
        );
        ui.label(
            RichText::new(theme::tr(
                "可每行填写一个网段限制范围；不影响其他上网流量。",
            ))
            .size(11.0)
            .color(muted()),
        );
        if ui
            .add_enabled(
                self.session.is_some() && !self.user_action_busy() && self.remote_status.is_some(),
                components::secondary("保存访问网段"),
            )
            .clicked()
        {
            self.start(
                Job::RemoteNetworks(self.requested_networks.clone()),
                ui.ctx(),
            );
        }
        ui.add_space(14.0);
        ui.label(RichText::new(theme::tr("允许伙伴访问的网段")).size(12.0));
        ui.add(
            egui::TextEdit::multiline(&mut self.exported_networks)
                .hint_text("不共享内网时留空")
                .desired_rows(2)
                .margin(Vec2::new(11.0, 9.0))
                .desired_width(ui.available_width())
                .char_limit(512),
        );
        if ui
            .add_enabled(
                self.session.is_some() && !self.user_action_busy() && self.remote_status.is_some(),
                components::secondary("保存共享范围"),
            )
            .clicked()
        {
            match remote::parse_networks(&self.exported_networks) {
                Ok(exported_networks) => {
                    if let Some(status) = &self.remote_status {
                        self.confirmation = Some(Confirmation::RemotePreferences(Preferences {
                            code_enabled: status.code_enabled,
                            passwordless: status.passwordless,
                            services: status.services,
                            exported_networks,
                        }));
                    }
                }
                Err(error) => self.notice = Some((error.to_string(), true)),
            }
        }
        ui.label(
            RichText::new(theme::tr(
                "每行一个 IPv4 网段，只共享你有权提供访问的网络。",
            ))
            .size(11.0)
            .color(muted()),
        );
    }

    fn network_page(&mut self, ui: &mut egui::Ui) {
        self.v2_network(ui);
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(confirmation) = &self.confirmation else {
            return;
        };
        let (title, detail, action) = match confirmation {
            Confirmation::Revoke(id) => ("撤销设备会话？", format!("设备 {id} 将无法继续调用账户接口，需要重新登录。"), "确认撤销"),
            Confirmation::Order(plan) => ("创建待付订单？", format!("套餐：{}\n金额：¥{}\n设备额度：{} 台\n\n此操作不会扣款。需在独立渠道付款后由管理员核实到账。\n重复创建会产生不同的订单，请核对后操作。", plan.name, money(plan.amount_cents), plan.max_devices), "确认创建"),
            Confirmation::Logout => ("退出当前账户？", "将撤销本机服务端会话并释放一个设备名额。".into(), "退出登录"),
            Confirmation::RemotePreferences(_) => ("更新访问设置？", "新设置会立即生效，并断开此电脑的已有连接。只向可信的人开放访问。".into(), "保存设置"),
            Confirmation::LanTarget(peer) => ("切换内网电脑？", format!("将连接 {}（{}）的内网。\n原内网的 SSH 和网站连接会断开；远程桌面和聊天不受影响。", peer.name, remote::format_id(&peer.device_id)), "切换内网"),
        };
        let mut confirmed = false;
        let response = egui::Modal::new(egui::Id::new("confirmation"))
            .frame(
                egui::Frame::new()
                    .fill(theme::palette().bg_card)
                    .stroke(Stroke::new(1.0, theme::palette().border_primary))
                    .corner_radius(10)
                    .inner_margin(20),
            )
            .show(ctx, |ui| {
                ui.set_width(400.0);
                ui.label(RichText::new(theme::tr(title)).font(theme::emphasis(16.0)));
                ui.add_space(12.0);
                ui.label(detail);
                ui.add_space(20.0);
                ui.horizontal(|ui| {
                    let response = ui.add_enabled(!self.user_action_busy(), primary(action));
                    confirmed = response.clicked();
                    self.track("confirm", &response);
                    let response = ui.button("取消");
                    self.track("confirm-cancel", &response);
                    if response.clicked() {
                        ui.close();
                    }
                });
            });
        if confirmed {
            let Some(confirmation) = self.confirmation.take() else {
                return;
            };
            let job = match confirmation {
                Confirmation::Revoke(id) => Job::Revoke(id),
                Confirmation::Order(plan) => Job::CreateOrder(plan.id),
                Confirmation::Logout => Job::Logout,
                Confirmation::RemotePreferences(settings) => Job::RemotePreferences(settings),
                Confirmation::LanTarget(peer) => Job::RemoteLanTarget(peer.device_id),
            };
            self.start(job, ctx);
        } else if response.should_close() {
            self.confirmation = None;
        }
    }

    fn track(&mut self, key: &str, response: &egui::Response) {
        #[cfg(test)]
        {
            self.controls.insert(key.into(), response.rect);
            self.enabled_controls.insert(key.into(), response.enabled());
        }
        #[cfg(not(test))]
        let _ = (key, response);
    }
}

impl eframe::App for DesktopApp {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        self.draw(ui);
    }
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.poll(ctx);
    }
}

// Local view filtering only: no API query, device enrollment or access change.
fn device_matches_filter(peer: &remote::Peer, filter: &str) -> bool {
    let query = filter.trim().to_lowercase();
    query.is_empty()
        || peer.name.to_lowercase().contains(&query)
        || (!remote::compact_id(&query).is_empty()
            && peer.device_id.contains(&remote::compact_id(&query)))
}

fn heading(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    components::page_header(ui, title, subtitle);
}
fn primary(text: &str) -> egui::Button<'_> {
    components::primary(text)
}
fn animated_action(ui: &mut egui::Ui, salt: &str, text: &str, enabled: bool) -> egui::Response {
    // Only user-triggered hover colors animate; polling never moves or disables controls.
    components::action(ui, salt, text, enabled, false)
}
fn device_id_field(ui: &mut egui::Ui, value: &mut String) -> egui::Response {
    ui.label(RichText::new(theme::tr("设备 ID")).size(12.0));
    ui.add_space(4.0);
    let before = value.clone();
    let mut output = egui::TextEdit::singleline(value)
        .hint_text("123 456 789")
        .font(theme::device_id_font(theme::CREDENTIAL_INPUT_SIZE))
        .char_limit(64)
        .desired_width(ui.available_width())
        .margin(Vec2::new(11.0, 9.0))
        .show(ui);
    if output.response.changed() {
        let raw = value.clone();
        let mut digits = remote::compact_id(&remote::format_id(&raw));
        let range = output.cursor_range;
        let mut primary = range.map_or(digits.len(), |r| {
            raw.chars()
                .take(r.primary.index.into())
                .filter(char::is_ascii_digit)
                .count()
        });
        let secondary = range.map_or(primary, |r| {
            raw.chars()
                .take(r.secondary.index.into())
                .filter(char::is_ascii_digit)
                .count()
        });
        // Backspace/Delete over an inserted separator must remove a digit,
        // rather than repeatedly restoring the same separator.
        if raw.len() < before.len()
            && digits == remote::compact_id(&before)
            && range.is_some_and(|r| r.is_empty())
        {
            if ui.input(|i| i.key_pressed(egui::Key::Backspace)) && primary > 0 {
                primary -= 1;
                digits.remove(primary);
            } else if ui.input(|i| i.key_pressed(egui::Key::Delete)) && primary < digits.len() {
                digits.remove(primary);
            }
        }
        *value = remote::format_id(&digits);
        if value != &raw {
            let position = |count: usize| {
                let count = count.min(digits.len());
                count + count.saturating_sub(1) / 3
            };
            let mut range = range.unwrap_or_default();
            let empty = range.is_empty();
            range.primary.index = position(primary).into();
            range.secondary.index = position(if empty { primary } else { secondary }).into();
            output.state.cursor.set_char_range(Some(range));
            output.state.store(ui.ctx(), output.response.id);
        }
    }
    output.response.response
}
fn connection_password_field(
    ui: &mut egui::Ui,
    label: &str,
    value: &mut String,
    hint: &str,
) -> egui::Response {
    ui.label(RichText::new(theme::tr(label)).size(12.0));
    ui.add_space(4.0);
    ui.add(
        components::input(value, hint, true, 8)
            .font(theme::device_id_font(theme::CREDENTIAL_INPUT_SIZE)),
    )
}
fn money(cents: u32) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}
fn time(timestamp: i64) -> String {
    DateTime::<Utc>::from_timestamp(timestamp, 0)
        .map(|date| date.with_timezone(&Local).format("%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "未知时间".into())
}
pub fn setup_style(ctx: &egui::Context) {
    theme::setup(ctx);
}

pub fn icon() -> egui::IconData {
    crate::icons::window_icon()
}
