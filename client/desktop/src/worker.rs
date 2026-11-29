//! Blocking HTTP lives only on a worker thread, never on the native window thread.
use crate::remote::{self, Mode, Preferences, Status};
use remote_link_client::{ApiFailure, Client, Result};
use remote_link_protocol::{
    Account, Advertisement, DeviceSession, NewTicket, Order, Plan, Profile, Session, Ticket,
    TicketMessage,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

pub enum Job {
    Login {
        username: String,
        password: String,
        device_id: String,
    },
    AcceptVerifiedSession {
        session: Session,
        device_id: String,
    },
    ResumeSession {
        bundle: crate::bootstrap::Bundle,
        installation_id: String,
    },
    Refresh,
    Logout,
    ChangePassword {
        current_password: String,
        new_password: String,
    },
    Revoke(String),
    CreateOrder(String),
    PaymentOptions,
    ManualLoad {
        order: Order,
        provider: Option<crate::payment::Provider>,
    },
    ManualSubmit {
        order: Order,
        note: String,
    },
    Checkout {
        order: Order,
        provider: crate::payment::Provider,
    },
    PaymentCheck {
        order: Order,
        provider: crate::payment::Provider,
    },
    LoadSupport,
    SaveProfile(Profile),
    NewTicket(NewTicket),
    TicketDetail(String),
    ReplyTicket {
        id: String,
        body: String,
    },
    CloseTicket(String),
    RemoteStatus {
        installation_id: String,
    },
    RemotePreferences(Preferences),
    RemoteRotate,
    RemoteRename(String),
    RemoteConnect {
        device_id: String,
        code: String,
        mode: Mode,
        networks: String,
        quality: u8,
    },
    PrepareDesktop {
        attempt_id: String,
        client_id: String,
        device_id: String,
        code: String,
        mode: Mode,
    },
    OpenDesktop {
        attempt_id: String,
        quality: u8,
        control: bool,
        clipboard: bool,
    },
    CancelDesktop(String),
    RemoteDisconnect,
    RemoteDisconnectLan,
    RemoteResumeLan,
    RemoteLanTarget(String),
    ChatSend {
        chat_id: String,
        text: String,
        burn: bool,
        message_id: String,
    },
    ChatRead {
        chat_id: String,
        id: String,
    },
    RemoteNetworks(String),
    DesktopStatus(String),
    EndDesktops {
        incoming: bool,
    },
    CloseDesktopClient(String),
}

pub struct Snapshot {
    pub account: Account,
    pub devices: Vec<DeviceSession>,
    pub plans: Vec<Plan>,
    pub orders: Vec<Order>,
}

pub enum Reply {
    LoggedIn {
        session: Session,
        remote: Option<Status>,
        remote_error: Option<String>,
    },
    SessionResumed(crate::bootstrap::RestoredAccess),
    Refreshed(Snapshot),
    LoggedOut,
    PasswordChanged,
    Changed(String),
    OrderCreated(Order),
    PaymentOptions(crate::payment::Options),
    ManualCheckout(crate::payment::ManualCheckout),
    Checkout(crate::payment::Checkout),
    SupportLoaded {
        profile: Profile,
        tickets: Vec<Ticket>,
        advertisement: Advertisement,
    },
    ProfileSaved(Profile),
    TicketLoaded {
        ticket: Ticket,
        messages: Vec<TicketMessage>,
    },
    RemoteStatus(Status),
    DeviceRenamed(Status),
    LanUpdated {
        status: Status,
        message: String,
    },
    RemoteOpened(String),
    RemoteDisconnected,
    DesktopPrepared(String),
    DesktopOpened {
        attempt_id: String,
        message: String,
    },
    DesktopPreparationCancelled,
    DesktopSessions(remote::DesktopState),
    DesktopsEnded {
        count: usize,
        incoming: bool,
    },
    DesktopClientClosed,
    ChatUpdated {
        status: Status,
    },
}

pub struct Failure {
    pub message: String,
    pub unauthorized: bool,
}

pub fn run(server: &str, token: Option<&str>, job: Job) -> std::result::Result<Reply, Failure> {
    let account_job = !matches!(
        job,
        Job::RemoteStatus { .. }
            | Job::RemotePreferences(_)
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
            | Job::RemoteNetworks(_)
            | Job::DesktopStatus(_)
            | Job::EndDesktops { .. }
            | Job::CloseDesktopClient(_)
    );
    execute(server, token, job).map_err(|error| Failure {
        unauthorized: account_job
            && error
                .downcast_ref::<ApiFailure>()
                .is_some_and(|e| e.status == 401),
        message: error.to_string(),
    })
}

fn execute(server: &str, token: Option<&str>, job: Job) -> Result<Reply> {
    let client = Client::new(server)?;
    let request = |method, path, body| client.request(method, path, token, body);
    match job {
        Job::ResumeSession {
            bundle,
            installation_id,
        } => Ok(Reply::SessionResumed(
            bundle.resume_session(&installation_id)?,
        )),
        Job::Login {
            username,
            password,
            device_id,
        } => {
            let is_email = username.contains('@');
            let body = if is_email {
                json!({ "email": username, "password": password, "device_id": device_id })
            } else {
                json!({ "username": username, "password": password, "device_id": device_id })
            };
            let value = client.request(
                "POST",
                if is_email {
                    "/v1/login/email"
                } else {
                    "/v1/login"
                },
                None,
                Some(body),
            )?;
            let session: Session = parse(value)?;
            Ok(accept_session(session, &device_id))
        }
        Job::AcceptVerifiedSession { session, device_id } => {
            Ok(accept_session(session, &device_id))
        }
        Job::Refresh => Ok(Reply::Refreshed(Snapshot {
            account: parse(request("GET", "/v1/me", None)?)?,
            devices: parse(request("GET", "/v1/devices", None)?)?,
            plans: parse(request("GET", "/v1/plans", None)?)?,
            orders: parse(request("GET", "/v1/orders", None)?)?,
        })),
        Job::Logout => {
            request("POST", "/v1/logout", Some(json!({})))?;
            if remote::available() {
                let _ = remote::unbind();
            }
            Ok(Reply::LoggedOut)
        }
        Job::ChangePassword {
            current_password,
            new_password,
        } => {
            let value = request(
                "POST",
                "/v1/account/password",
                Some(json!({
                    "current_password":current_password,"new_password":new_password
                })),
            )?;
            if value.get("ok") != Some(&Value::Bool(true)) {
                return Err("修改密码响应无效，请重新登录确认".into());
            }
            if remote::available() {
                let _ = remote::unbind();
            }
            Ok(Reply::PasswordChanged)
        }
        Job::Revoke(id) => {
            // Device identifiers returned by a server are still untrusted path input.
            if id.is_empty()
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err("设备标识无效，拒绝发送撤销请求".into());
            }
            request("DELETE", &format!("/v1/devices/{id}"), None)?;
            Ok(Reply::Changed("已撤销该设备会话".into()))
        }
        Job::CreateOrder(plan_id) => {
            let order: Order = parse(request(
                "POST",
                "/v1/orders",
                Some(json!({"plan_id": plan_id})),
            )?)?;
            Ok(Reply::OrderCreated(order))
        }
        Job::PaymentOptions => {
            // Old coordinators may not have manual receipts; only a genuine
            // 404 permits this compatibility path. Authentication failures do not.
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct ManualOptions {
                providers: Vec<crate::payment::Provider>,
            }
            let manual = match request("GET", "/v1/payments/manual-options", None) {
                Ok(value) => parse::<ManualOptions>(value)?.providers,
                Err(error)
                    if error
                        .downcast_ref::<ApiFailure>()
                        .is_some_and(|e| e.status == 404) =>
                {
                    vec![]
                }
                Err(error) => return Err(error),
            };
            if !manual.is_empty() {
                if manual.len() > 2 || manual.len() == 2 && manual[0] == manual[1] {
                    return Err("人工收款方式无效".into());
                }
                return Ok(Reply::PaymentOptions(crate::payment::Options {
                    manual_providers: manual,
                    ..Default::default()
                }));
            }
            let value: crate::payment::Options =
                parse(request("GET", "/v1/payments/options", None)?)?;
            Ok(Reply::PaymentOptions(value.validate()?))
        }
        Job::ManualLoad { order, provider } => {
            if !crate::payment::valid_order(&order.id) {
                return Err("订单标识无效".into());
            }
            let value = if let Some(provider) = provider {
                request(
                    "POST",
                    &format!("/v1/orders/{}/manual-checkout", order.id),
                    Some(json!({"provider":provider.key()})),
                )?
            } else {
                request(
                    "GET",
                    &format!("/v1/orders/{}/manual-payment", order.id),
                    None,
                )?
            };
            let value: crate::payment::ManualCheckout = parse(value)?;
            value.validate(&order)?;
            Ok(Reply::ManualCheckout(value))
        }
        Job::ManualSubmit { order, note } => {
            if !crate::payment::valid_order(&order.id) {
                return Err("订单标识无效".into());
            }
            let value: crate::payment::ManualCheckout = parse(request(
                "POST",
                &format!("/v1/orders/{}/manual-submit", order.id),
                Some(json!({"note":note})),
            )?)?;
            value.validate(&order)?;
            Ok(Reply::ManualCheckout(value))
        }
        Job::Checkout { order, provider } => {
            if !crate::payment::valid_order(&order.id) || order.status != "pending" {
                return Err("此订单不能付款，请刷新订单".into());
            }
            let value: crate::payment::Checkout = parse(request(
                "POST",
                &format!("/v1/orders/{}/checkout", order.id),
                Some(json!({"provider":provider.key()})),
            )?)?;
            value.validate(&order, provider, chrono::Utc::now().timestamp())?;
            Ok(Reply::Checkout(value))
        }
        Job::PaymentCheck { order, provider } => {
            if !crate::payment::valid_order(&order.id) {
                return Err("订单标识无效".into());
            }
            let path = format!("/v1/orders/{}/payment-check", order.id);
            let value = request("POST", &path, Some(json!({"provider":provider.key()})))?;
            if value.get("order_id").and_then(Value::as_str) != Some(&order.id)
                || !matches!(
                    value.get("status").and_then(Value::as_str),
                    Some("pending" | "paid" | "cancelled")
                )
            {
                return Err("订单查单响应无效".into());
            }
            // Polling a platform is NOT the entitlement. Refresh the owned
            // account/order snapshot after the server's atomic settlement.
            Ok(Reply::Refreshed(Snapshot {
                account: parse(request("GET", "/v1/me", None)?)?,
                devices: parse(request("GET", "/v1/devices", None)?)?,
                plans: parse(request("GET", "/v1/plans", None)?)?,
                orders: parse(request("GET", "/v1/orders", None)?)?,
            }))
        }
        Job::LoadSupport => Ok(Reply::SupportLoaded {
            profile: parse(request("GET", "/v1/profile", None)?)?,
            tickets: parse(request("GET", "/v1/tickets", None)?)?,
            advertisement: parse(request("GET", "/v1/advertisement", None)?)?,
        }),
        Job::SaveProfile(profile) => Ok(Reply::ProfileSaved(parse(request(
            "POST",
            "/v1/profile",
            Some(serde_json::to_value(profile)?),
        )?)?)),
        Job::NewTicket(ticket) => {
            let ticket: Ticket = parse(request(
                "POST",
                "/v1/tickets",
                Some(serde_json::to_value(ticket)?),
            )?)?;
            load_ticket(&client, token, &ticket.id)
        }
        Job::TicketDetail(id) => load_ticket(&client, token, &id),
        Job::ReplyTicket { id, body } => {
            ticket_id(&id)?;
            request(
                "POST",
                &format!("/v1/tickets/{id}/messages"),
                Some(json!({"body":body})),
            )?;
            load_ticket(&client, token, &id)
        }
        Job::CloseTicket(id) => {
            ticket_id(&id)?;
            request("POST", &format!("/v1/tickets/{id}/close"), Some(json!({})))?;
            load_ticket(&client, token, &id)
        }
        Job::RemoteStatus { installation_id } => {
            if let Some(token) = token.filter(|token| !token.starts_with("guest-")) {
                remote::bind(token, &installation_id)?;
            }
            Ok(Reply::RemoteStatus(remote::status(token)?))
        }
        Job::RemotePreferences(settings) => {
            Ok(Reply::RemoteStatus(remote::preferences(token, settings)?))
        }
        Job::RemoteRotate => Ok(Reply::RemoteStatus(remote::rotate(token)?)),
        Job::RemoteRename(name) => Ok(Reply::DeviceRenamed(remote::rename_device(token, &name)?)),
        Job::RemoteConnect {
            device_id,
            code,
            mode,
            networks,
            quality,
        } => Ok(Reply::RemoteOpened(remote::connect(
            token, &device_id, &code, mode, &networks, quality,
        )?)),
        Job::PrepareDesktop {
            attempt_id,
            client_id,
            device_id,
            code,
            mode,
        } => Ok(Reply::DesktopPrepared(remote::prepare_desktop(
            token,
            &attempt_id,
            &client_id,
            &device_id,
            &code,
            mode,
        )?)),
        Job::OpenDesktop {
            attempt_id,
            quality,
            control,
            clipboard,
        } => {
            let message = remote::open_desktop(token, &attempt_id, quality, control, clipboard)?;
            Ok(Reply::DesktopOpened {
                attempt_id,
                message,
            })
        }
        Job::CancelDesktop(attempt_id) => {
            remote::cancel_desktop(token, &attempt_id)?;
            Ok(Reply::DesktopPreparationCancelled)
        }
        Job::RemoteDisconnectLan => Ok(Reply::RemoteStatus(remote::disconnect_lan(token)?)),
        Job::RemoteResumeLan => Ok(Reply::RemoteStatus(remote::resume_lan(token)?)),
        Job::RemoteLanTarget(device_id) => Ok(Reply::LanUpdated {
            status: remote::select_lan_target(token, &device_id)?,
            message: "已选择内网目标，连接状态会在下方显示".into(),
        }),
        Job::ChatSend {
            chat_id,
            text,
            burn,
            message_id,
        } => Ok(Reply::ChatUpdated {
            status: remote::chat_send(token, &chat_id, &text, burn, &message_id)?,
        }),
        Job::ChatRead { chat_id, id } => Ok(Reply::ChatUpdated {
            status: remote::chat_read(token, &chat_id, &id)?,
        }),
        Job::RemoteNetworks(text) => Ok(Reply::RemoteStatus(remote::save_networks(token, &text)?)),
        Job::RemoteDisconnect => {
            remote::unbind()?;
            Ok(Reply::RemoteDisconnected)
        }
        Job::DesktopStatus(client_id) => Ok(Reply::DesktopSessions(remote::desktop_sessions(
            token, &client_id,
        )?)),
        Job::EndDesktops { incoming } => Ok(Reply::DesktopsEnded {
            count: remote::end_desktops(token, incoming)?,
            incoming,
        }),
        Job::CloseDesktopClient(client_id) => {
            remote::close_desktop_client(token, &client_id)?;
            Ok(Reply::DesktopClientClosed)
        }
    }
}

fn accept_session(session: Session, device_id: &str) -> Reply {
    let mut remote_status = None;
    let mut remote_error = None;
    if remote::available() {
        match remote::bind(&session.token, device_id)
            .and_then(|()| remote::status(Some(&session.token)))
        {
            Ok(value) => remote_status = Some(value),
            Err(error) => remote_error = Some(error.to_string()),
        }
    }
    Reply::LoggedIn {
        session,
        remote: remote_status,
        remote_error,
    }
}

fn parse<T: DeserializeOwned>(value: Value) -> Result<T> {
    // Don't include malformed payloads (which may contain a token) in errors.
    serde_json::from_value(value).map_err(|_| "服务器返回的数据格式不兼容".into())
}

fn ticket_id(id: &str) -> Result<()> {
    if id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("工单标识无效".into());
    }
    Ok(())
}
fn load_ticket(client: &Client, token: Option<&str>, id: &str) -> Result<Reply> {
    ticket_id(id)?;
    let value = client.request("GET", &format!("/v1/tickets/{id}"), token, None)?;
    Ok(Reply::TicketLoaded {
        ticket: parse(value["ticket"].clone())?,
        messages: parse(value["messages"].clone())?,
    })
}
