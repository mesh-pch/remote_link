//! Native authentication state. Credentials stay in memory. The ordinary,
//! signed device bridge performs every request; the UI does not open an
//! external network socket, inspect a browser profile, or manufacture a login.
use super::*;
use remote_link_client::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Default, Clone, Deserialize)]
pub(super) struct Options {
    #[serde(default)]
    pub providers: BTreeMap<String, bool>,
    #[serde(default)]
    pub oauth_loopback: BTreeMap<String, bool>,
    #[serde(default)]
    pub email: bool,
    #[serde(default)]
    pub verified_registration: bool,
    #[serde(default)]
    pub registration_origin: Option<String>,
    #[serde(default)]
    pub registration_verification: Option<String>,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Purpose {
    Register,
    Reset,
}
impl Purpose {
    fn name(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Reset => "reset",
        }
    }
}

#[derive(Deserialize)]
struct ChallengeReply {
    challenge_id: String,
    expires_in: u64,
    resend_after: u64,
    #[serde(default)]
    delivery_status: MailDelivery,
}
#[derive(Clone, Copy, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum MailDelivery {
    Queued,
    Sending,
    Retrying,
    #[default]
    Sent,
    Failed,
    Expired,
}
impl MailDelivery {
    fn waiting(self) -> bool {
        matches!(self, Self::Queued | Self::Sending | Self::Retrying)
    }
}
#[derive(Deserialize)]
struct MailStatusReply {
    delivery_status: MailDelivery,
    expires_in: u64,
}
pub(super) struct Challenge {
    id: String,
    pub purpose: Purpose,
    pub expires: Instant,
    pub resend_at: Instant,
    delivery: MailDelivery,
    last_delivery_poll: Instant,
}

#[derive(Clone, Deserialize)]
pub(super) struct FlowReply {
    flow_id: String,
    poll_secret: String,
    authorization_url: String,
    expires_in: u64,
    poll_after: u64,
    #[serde(skip)]
    callback: Option<std::sync::Arc<oauth_loopback::Active>>,
}
pub(super) struct Flow {
    reply: FlowReply,
    pub deadline: Instant,
    last_poll: Instant,
    human: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeReply {
    flow_id: String,
    poll_secret: String,
    expires_in: u64,
    method: String,
    image_png: String,
}

struct NativeChallenge {
    flow_id: String,
    secret: String,
    deadline: Instant,
    image: egui::ColorImage,
    texture: Option<egui::TextureHandle>,
    answer: String,
}

fn native_challenge(value: Value) -> Result<NativeChallenge, String> {
    let reply: NativeReply = serde_json::from_value(value).map_err(|_| "图形验证响应无效")?;
    if reply.method != "native_image"
        || !hex_id(&reply.flow_id)
        || !poll_secret(&reply.poll_secret)
        || !(1..=300).contains(&reply.expires_in)
        || reply.image_png.len() > 48000
        || !reply.image_png.len().is_multiple_of(2)
        || !reply.image_png.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err("图形验证响应无效".into());
    }
    let mut bytes = Vec::with_capacity(reply.image_png.len() / 2);
    for offset in (0..reply.image_png.len()).step_by(2) {
        bytes.push(
            u8::from_str_radix(&reply.image_png[offset..offset + 2], 16)
                .map_err(|_| "图形验证图片无效")?,
        );
    }
    // Check encoded dimensions BEFORE decoding; do not trust a compressed
    // image to choose unbounded decoder memory. No SVG, URL or image metadata.
    if bytes.len() < 33
        || &bytes[..8] != b"\x89PNG\r\n\x1a\n"
        || &bytes[12..16] != b"IHDR"
        || bytes[16..20] != 256_u32.to_be_bytes()
        || bytes[20..24] != 80_u32.to_be_bytes()
    {
        return Err("图形验证图片规格无效".into());
    }
    let image = image::load_from_memory_with_format(&bytes, image::ImageFormat::Png)
        .map_err(|_| "图形验证图片无效")?
        .to_rgba8();
    Ok(NativeChallenge {
        flow_id: reply.flow_id,
        secret: reply.poll_secret,
        deadline: Instant::now() + Duration::from_secs(reply.expires_in),
        image: egui::ColorImage::from_rgba_unmultiplied([256, 80], image.as_raw()),
        texture: None,
        answer: String::new(),
    })
}

fn registration_proof(value: &Value, flow_id: &str) -> Result<String, String> {
    let proof = value
        .get("registration_proof")
        .and_then(Value::as_str)
        .ok_or("安全验证结果无效")?;
    if value.get("status").and_then(Value::as_str) != Some("complete")
        || !proof
            .strip_prefix(&format!("rl-human-{flow_id}."))
            .is_some_and(poll_secret)
    {
        return Err("安全验证结果无效".into());
    }
    Ok(proof.into())
}

#[derive(Clone)]
pub(super) enum Request {
    Options,
    SendMail {
        email: String,
        purpose: Purpose,
        device: String,
        bot_token: Option<String>,
    },
    MailFinish {
        challenge: String,
        code: String,
        device: String,
        username: Option<String>,
        password: String,
        invite: Option<String>,
    },
    MailStatus {
        challenge: String,
        device: String,
    },
    OAuthStart {
        provider: String,
        device: String,
        loopback: bool,
    },
    OAuthPoll {
        flow_id: String,
        poll_secret: String,
        device: String,
        bot_token: Option<String>,
        invite: Option<String>,
        callback: Option<std::sync::Arc<oauth_loopback::Active>>,
    },
    OAuthCancel {
        flow_id: String,
        poll_secret: String,
        device: String,
    },
    HumanStart {
        device: String,
        origin: String,
    },
    NativeStart {
        device: String,
    },
    NativeAnswer {
        flow_id: String,
        poll_secret: String,
        device: String,
        answer: String,
    },
    HumanPoll {
        flow_id: String,
        poll_secret: String,
        device: String,
    },
    HumanCancel {
        flow_id: String,
        poll_secret: String,
        device: String,
        oauth: Option<FlowReply>,
    },
    Discard {
        token: String,
        device: String,
    },
}
enum Answer {
    Options(Options),
    Mail(ChallengeReply, Purpose),
    MailStatus(String, MailStatusReply),
    OAuth(FlowReply),
    Human(FlowReply),
    Native(NativeChallenge),
    HumanVerified(String),
    RegistrationRequired,
    Waiting,
    Session(Box<Session>),
    Reset,
    Cancelled,
}

#[derive(Default)]
pub(super) struct State {
    pub options: Options,
    pub options_checked: bool,
    pub options_loading: bool,
    pub options_error: Option<String>,
    pub email: String,
    pub code: String,
    code_digits: [String; 6],
    pub challenge: Option<Challenge>,
    pub flow: Option<Flow>,
    native: Option<NativeChallenge>,
    oauth_resume: Option<Flow>,
    pub error: Option<String>,
    // There is no disk representation of this state, proof or credential.
    pub bot_token: Option<String>,
    pub agreed: bool,
    verified_pending: Option<Session>,
    discard_pending: Option<String>,
    generation: u64,
    pending: Option<(u64, Receiver<Result<Answer, String>>)>,
    cancellations: std::collections::VecDeque<Request>,
}
pub(super) const PROVIDERS: [&str; 1] = ["google"];

impl State {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
            || self.verified_pending.is_some()
            || self.discard_pending.is_some()
            || !self.cancellations.is_empty()
    }
    pub fn active(&self) -> bool {
        self.flow.is_some() || self.oauth_resume.is_some() || self.native.is_some()
    }
    pub fn native_active(&self) -> bool {
        self.native.is_some()
    }
    pub fn external_registration(&self) -> bool {
        self.oauth_resume.is_some() && self.flow.is_none() && self.native.is_none()
    }
    pub fn provider(&self, name: &str) -> bool {
        PROVIDERS.contains(&name) && self.options.providers.get(name).copied().unwrap_or(false)
    }
    pub fn provider_status(&self, name: &str) -> &'static str {
        if self.options_loading {
            "检查中"
        } else if self.options_error.is_some() || !self.options_checked {
            "待检查"
        } else if self.provider(name) {
            ""
        } else {
            "未开通"
        }
    }
    pub fn provider_help(&self) -> &'static str {
        if self.active() {
            "请在浏览器完成 Google 授权，确认后自动登录。"
        } else if self.options_loading {
            "正在读取第三方登录方式…"
        } else if self.options_error.is_some() || !self.options_checked {
            "尚未确认第三方登录是否可用，请刷新登录方式。"
        } else if self.provider("google") {
            "使用 Google 账号授权登录。"
        } else {
            "邮箱注册和登录仍可使用。"
        }
    }
    fn clear_credentials(&mut self) {
        self.code.clear();
        self.code_digits = Default::default();
        self.challenge = None;
        self.flow = None;
        self.native = None;
        self.oauth_resume = None;
        self.bot_token = None;
        self.error = None;
    }
    pub fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.clear_credentials();
        if let Some(session) = self.verified_pending.take() {
            self.discard_pending = Some(session.token);
        }
    }
    #[cfg(test)]
    pub(super) fn preview_native(&mut self, expired: bool) {
        let image = if let Some(path) = std::env::var_os("REMOTE_LINK_CAPTCHA_PREVIEW") {
            let bytes = std::fs::read(path).expect("explicit synthetic preview image");
            assert!(bytes.len() <= 24000);
            let value = image::load_from_memory_with_format(&bytes, image::ImageFormat::Png)
                .unwrap()
                .to_rgba8();
            assert_eq!(value.dimensions(), (256, 80));
            egui::ColorImage::from_rgba_unmultiplied([256, 80], value.as_raw())
        } else {
            egui::ColorImage::filled([256, 80], egui::Color32::WHITE)
        };
        self.native = Some(NativeChallenge {
            flow_id: "a".repeat(64),
            secret: "b".repeat(43),
            deadline: if expired {
                Instant::now() - Duration::from_secs(1)
            } else {
                Instant::now() + Duration::from_secs(300)
            },
            image,
            texture: None,
            answer: String::new(),
        });
    }
    #[cfg(test)]
    pub(super) fn preview_challenge(&mut self, purpose: Purpose) {
        let now = Instant::now();
        self.challenge = Some(Challenge {
            id: "0".repeat(64),
            purpose,
            expires: now + Duration::from_secs(600),
            resend_at: now + Duration::from_secs(60),
            delivery: MailDelivery::Sent,
            last_delivery_poll: now,
        });
    }
    #[cfg(test)]
    pub(super) fn preview_delivery(&mut self, state: &str) {
        self.preview_challenge(Purpose::Register);
        let challenge = self.challenge.as_mut().unwrap();
        challenge.delivery = match state {
            "queued" => MailDelivery::Queued,
            "failed" => MailDelivery::Failed,
            "sent" => MailDelivery::Sent,
            _ => panic!("unknown offline delivery fixture"),
        };
    }
    #[cfg(test)]
    pub(super) fn preview_external_registration(&mut self) {
        let now = Instant::now();
        self.oauth_resume = Some(Flow {
            reply: FlowReply {
                flow_id: "a".repeat(64),
                poll_secret: "b".repeat(43),
                authorization_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
                expires_in: 300,
                poll_after: 2,
                callback: None,
            },
            deadline: now + Duration::from_secs(300),
            last_poll: now,
            human: false,
        });
    }
}

fn hex_id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit())
}
fn poll_secret(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}
pub(super) fn email_valid(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    value.len() <= 254
        && !local.is_empty()
        && local.len() <= 64
        && local
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && domain.contains('.')
        && domain.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn authorization_url(value: &str) -> Result<(), String> {
    let url = url::Url::parse(value).map_err(|_| "授权地址无效")?;
    let allowed = matches!(
        (url.host_str(), url.path()),
        (Some("accounts.google.com"), "/o/oauth2/v2/auth")
    );
    if !allowed
        || url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some_and(|port| port != 443)
        || value.len() > 8192
        || value.chars().any(char::is_control)
    {
        return Err("授权地址未通过安全检查".into());
    }
    Ok(())
}

fn authorization_for_provider(value: &str, provider: &str) -> Result<(), String> {
    authorization_url(value)?;
    let expected = match provider {
        "google" => "accounts.google.com",
        _ => return Err("不支持此登录方式".into()),
    };
    if url::Url::parse(value)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .as_deref()
        != Some(expected)
    {
        return Err("授权地址与所选登录方式不一致".into());
    }
    Ok(())
}

fn human_url(value: &str, origin: &str, flow_id: &str) -> Result<(), String> {
    let url = url::Url::parse(value).map_err(|_| "验证地址无效")?;
    let base = url::Url::parse(origin).map_err(|_| "验证地址无效")?;
    if base.scheme() != "https"
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.path() != "/"
        || base.query().is_some()
        || base.fragment().is_some()
        || url.origin() != base.origin()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != format!("/v1/auth/register/challenge/{flow_id}")
        || url.fragment().is_some()
        || value.len() > 8192
    {
        return Err("安全验证地址未通过检查".into());
    }
    let query: Vec<_> = url.query_pairs().collect();
    if query.len() != 1 || query[0].0 != "secret" || !poll_secret(&query[0].1) {
        return Err("安全验证地址未通过检查".into());
    }
    Ok(())
}

fn execute(server: &str, job: Request) -> Result<Answer, String> {
    let client = Client::new(server).map_err(|e| e.to_string())?;
    let post = |path: &str, value: Value| {
        client
            .request("POST", path, None, Some(value))
            .map_err(|e| e.to_string())
    };
    let parse = |value: Value| {
        serde_json::from_value::<Session>(value)
            .map(Box::new)
            .map(Answer::Session)
            .map_err(|_| "登录响应无效".into())
    };
    match job {
        Request::Options => serde_json::from_value(
            client
                .request("GET", "/v1/auth/options", None, None)
                .map_err(|e| e.to_string())?,
        )
        .map(Answer::Options)
        .map_err(|_| "认证配置响应无效".into()),
        Request::SendMail {
            email,
            purpose,
            device,
            bot_token,
        } => {
            let value = post(
                "/v1/auth/email/request",
                json!({"email":email,"purpose":purpose.name(),
                "installation_id":device,"bot_token":bot_token}),
            )?;
            let reply: ChallengeReply =
                serde_json::from_value(value).map_err(|_| "验证码响应无效")?;
            if !hex_id(&reply.challenge_id)
                || !(1..=600).contains(&reply.expires_in)
                || !(1..=600).contains(&reply.resend_after)
            {
                return Err("验证码响应无效".into());
            }
            Ok(Answer::Mail(reply, purpose))
        }
        Request::MailStatus { challenge, device } => {
            let reply: MailStatusReply = serde_json::from_value(post(
                "/v1/auth/email/status",
                json!({"challenge_id":challenge,"installation_id":device}),
            )?)
            .map_err(|_| "邮件发送状态无效")?;
            if reply.expires_in > 600 {
                return Err("邮件发送状态无效".into());
            }
            Ok(Answer::MailStatus(challenge, reply))
        }
        Request::MailFinish {
            challenge,
            code,
            device,
            username,
            password,
            invite,
        } => {
            let value = post(
                "/v1/auth/email/finish",
                json!({"challenge_id":challenge,"code":code,
                "installation_id":device,"username":username,"password":password,"invite_code":invite}),
            )?;
            if value.get("password_reset") == Some(&Value::Bool(true)) {
                Ok(Answer::Reset)
            } else {
                parse(value)
            }
        }
        Request::OAuthStart {
            provider,
            device,
            loopback,
        } => {
            if !PROVIDERS.contains(&provider.as_str()) {
                return Err("不支持此登录方式".into());
            }
            if loopback && provider != "google" {
                return Err("此登录方式不支持桌面回调".into());
            }
            let listener = loopback.then(oauth_loopback::Pending::bind).transpose()?;
            let mut request = json!({"provider":provider,"installation_id":device});
            if let Some(listener) = &listener {
                request["loopback_port"] = json!(listener.port());
            }
            let mut reply: FlowReply =
                serde_json::from_value(post("/v1/auth/oauth/start", request)?)
                    .map_err(|_| "授权响应无效")?;
            if !hex_id(&reply.flow_id)
                || !poll_secret(&reply.poll_secret)
                || !(1..=300).contains(&reply.expires_in)
                || !(2..=30).contains(&reply.poll_after)
            {
                return Err("授权响应无效".into());
            }
            authorization_for_provider(&reply.authorization_url, &provider)?;
            if let Some(listener) = listener {
                reply.callback = Some(listener.start(
                    server,
                    &device,
                    &reply.flow_id,
                    &reply.poll_secret,
                    &reply.authorization_url,
                    reply.expires_in,
                )?);
            }
            Ok(Answer::OAuth(reply))
        }
        Request::OAuthPoll {
            flow_id,
            poll_secret,
            device,
            bot_token,
            invite,
            callback,
        } => {
            if let Some(callback) = callback {
                callback.check()?;
            }
            let value = post(
                "/v1/auth/oauth/poll",
                json!({"flow_id":flow_id,"poll_secret":poll_secret,
                "installation_id":device,"bot_token":bot_token,"invite_code":invite}),
            )?;
            match value.get("status").and_then(Value::as_str) {
                Some("waiting" | "processing") => Ok(Answer::Waiting),
                Some("registration_required") => Ok(Answer::RegistrationRequired),
                Some("complete") => parse(value.get("session").cloned().ok_or("授权结果无效")?),
                Some("cancelled") => Err("你已取消授权，可重新选择登录方式".into()),
                _ => Err("第三方授权未完成，请重新登录".into()),
            }
        }
        Request::OAuthCancel {
            flow_id,
            poll_secret,
            device,
        } => {
            post(
                "/v1/auth/oauth/cancel",
                json!({"flow_id":flow_id,"poll_secret":poll_secret,
                "installation_id":device}),
            )?;
            Ok(Answer::Cancelled)
        }
        Request::HumanStart { device, origin } => {
            let mut value = post("/v1/auth/human/start", json!({"installation_id":device}))?;
            let address = value
                .as_object_mut()
                .and_then(|object| object.remove("verification_url"))
                .ok_or("安全验证地址无效")?;
            value
                .as_object_mut()
                .ok_or("安全验证响应无效")?
                .insert("authorization_url".into(), address);
            let reply: FlowReply = serde_json::from_value(value).map_err(|_| "安全验证响应无效")?;
            if !hex_id(&reply.flow_id)
                || !poll_secret(&reply.poll_secret)
                || !(1..=300).contains(&reply.expires_in)
                || !(2..=30).contains(&reply.poll_after)
            {
                return Err("安全验证响应无效".into());
            }
            human_url(&reply.authorization_url, &origin, &reply.flow_id)?;
            Ok(Answer::Human(reply))
        }
        Request::NativeStart { device } => native_challenge(post(
            "/v1/auth/human/start",
            json!({"installation_id":device}),
        )?)
        .map(Answer::Native),
        Request::NativeAnswer {
            flow_id,
            poll_secret,
            device,
            answer,
        } => {
            let value = post(
                "/v1/auth/human/answer",
                json!({"flow_id":flow_id,
                "poll_secret":poll_secret,"installation_id":device,"answer":answer}),
            )?;
            Ok(Answer::HumanVerified(registration_proof(&value, &flow_id)?))
        }
        Request::HumanPoll {
            flow_id,
            poll_secret: secret,
            device,
        } => {
            let value = post(
                "/v1/auth/human/poll",
                json!({"flow_id":flow_id,"poll_secret":secret,"installation_id":device}),
            )?;
            match value.get("status").and_then(Value::as_str) {
                Some("waiting" | "processing") => Ok(Answer::Waiting),
                Some("complete") => {
                    Ok(Answer::HumanVerified(registration_proof(&value, &flow_id)?))
                }
                _ => Err("安全验证未通过，请重新尝试".into()),
            }
        }
        Request::HumanCancel {
            flow_id,
            poll_secret,
            device,
            oauth,
        } => {
            let human = post(
                "/v1/auth/human/cancel",
                json!({"flow_id":flow_id,"poll_secret":poll_secret,"installation_id":device}),
            );
            // Cancelling verification also abandons the original, already
            // proved OAuth identity. No second browser authorization needed.
            if let Some(reply) = oauth {
                post(
                    "/v1/auth/oauth/cancel",
                    json!({"flow_id":reply.flow_id,
                    "poll_secret":reply.poll_secret,"installation_id":device}),
                )?;
            }
            human?;
            Ok(Answer::Cancelled)
        }
        Request::Discard { token, device } => {
            post(
                "/v1/auth/result/discard",
                json!({"token":token,"installation_id":device}),
            )?;
            Ok(Answer::Cancelled)
        }
    }
}

impl DesktopApp {
    pub(super) fn auth_busy(&self) -> bool {
        self.device_start.is_some() || self.auth_inputs_busy(true)
    }

    pub(super) fn password_login_busy(&self) -> bool {
        // Provider discovery is optional for an ordinary password login.
        // Keep its independent worker alive without freezing the form. A
        // real verification/cleanup still owns the authentication state.
        self.device_start.is_some() || self.auth_inputs_busy(false)
    }

    pub(super) fn auth_inputs_busy(&self, include_options: bool) -> bool {
        // Device startup gates requests, not local text entry. Preserve the
        // request/verification ordering while letting a new user fill in the form.
        self.queued.is_some()
            || (self.pending.is_some() && !self.pending_background)
            || self.authentication.verified_pending.is_some()
            || self.authentication.discard_pending.is_some()
            || !self.authentication.cancellations.is_empty()
            || self.authentication.pending.is_some()
                && (include_options || !self.authentication.options_loading)
    }

    fn auth_request(&mut self, job: Request, ctx: &egui::Context) -> bool {
        if self.authentication.pending.is_some()
            || self.authentication.verified_pending.is_some()
            || self.device_start_failed
            || self.device_start.is_some()
        {
            return false;
        }
        let options = matches!(job, Request::Options);
        self.authentication.error = None;
        let server = self.config.preferences.server.clone();
        let (sender, receiver) = mpsc::channel();
        let context = ctx.clone();
        match std::thread::Builder::new()
            .name("remote-link-authentication".into())
            .spawn(move || {
                let _ = sender.send(execute(&server, job));
                context.request_repaint();
            }) {
            Ok(_) => {
                self.authentication.pending = Some((self.authentication.generation, receiver));
                self.authentication.options_loading = options;
                true
            }
            Err(_) => {
                self.authentication.error = Some("无法启动认证请求，请重试".into());
                false
            }
        }
    }

    pub(super) fn poll_auth(&mut self, ctx: &egui::Context) {
        match self
            .authentication
            .pending
            .as_ref()
            .map(|(generation, receiver)| (*generation, receiver.try_recv()))
        {
            Some((generation, Ok(result))) => {
                self.authentication.pending = None;
                let was_options = std::mem::take(&mut self.authentication.options_loading);
                if generation != self.authentication.generation {
                    if was_options {
                        self.authentication.options_checked = false;
                        self.authentication.options_error = None;
                    }
                    // A closed dialog cannot open a browser, start a new
                    // challenge or bind a late session. Release server flows
                    // even when cancellation raced their creation response.
                    match result {
                        Ok(Answer::Session(session)) => {
                            self.authentication.discard_pending = Some(session.token);
                        }
                        Ok(Answer::OAuth(reply)) => {
                            self.authentication
                                .cancellations
                                .push_back(Request::OAuthCancel {
                                    flow_id: reply.flow_id,
                                    poll_secret: reply.poll_secret,
                                    device: self.config.preferences.installation_id.clone(),
                                });
                        }
                        Ok(Answer::Human(reply)) => {
                            self.authentication
                                .cancellations
                                .push_back(Request::HumanCancel {
                                    flow_id: reply.flow_id,
                                    poll_secret: reply.poll_secret,
                                    device: self.config.preferences.installation_id.clone(),
                                    oauth: None,
                                });
                        }
                        Ok(Answer::Native(challenge)) => {
                            self.authentication
                                .cancellations
                                .push_back(Request::HumanCancel {
                                    flow_id: challenge.flow_id,
                                    poll_secret: challenge.secret,
                                    device: self.config.preferences.installation_id.clone(),
                                    oauth: None,
                                });
                        }
                        _ => {}
                    }
                    self.discard_auth_result(ctx);
                    return;
                }
                match result {
                    Ok(Answer::Options(value)) => {
                        self.authentication.options = value;
                        self.authentication.options_error = None;
                    }
                    Ok(Answer::Mail(reply, purpose)) => {
                        let now = Instant::now();
                        self.authentication.code.clear();
                        self.authentication.code_digits = Default::default();
                        self.authentication.challenge = Some(Challenge {
                            id: reply.challenge_id,
                            purpose,
                            expires: now + Duration::from_secs(reply.expires_in),
                            resend_at: now + Duration::from_secs(reply.resend_after),
                            delivery: reply.delivery_status,
                            last_delivery_poll: now - Duration::from_secs(5),
                        });
                    }
                    Ok(Answer::MailStatus(id, reply)) => {
                        if let Some(challenge) = self
                            .authentication
                            .challenge
                            .as_mut()
                            .filter(|c| c.id == id)
                        {
                            challenge.delivery = reply.delivery_status;
                            challenge.expires = challenge
                                .expires
                                .min(Instant::now() + Duration::from_secs(reply.expires_in));
                        }
                    }
                    Ok(Answer::Native(challenge)) => {
                        self.authentication.native = Some(challenge);
                    }
                    Ok(answer @ (Answer::OAuth(_) | Answer::Human(_))) => {
                        let (reply, human) = match answer {
                            Answer::Human(reply) => (reply, true),
                            Answer::OAuth(reply) => (reply, false),
                            _ => unreachable!(),
                        };
                        let now = Instant::now();
                        let deadline = now + Duration::from_secs(reply.expires_in);
                        ctx.open_url(egui::OpenUrl::new_tab(reply.authorization_url.clone()));
                        self.authentication.flow = Some(Flow {
                            reply,
                            deadline,
                            last_poll: now,
                            human,
                        });
                    }
                    Ok(Answer::HumanVerified(proof)) => {
                        self.authentication.flow = None;
                        self.authentication.native = None;
                        if let Some(flow) = self.authentication.oauth_resume.take() {
                            let request = Request::OAuthPoll {
                                flow_id: flow.reply.flow_id.clone(),
                                poll_secret: flow.reply.poll_secret.clone(),
                                device: self.config.preferences.installation_id.clone(),
                                bot_token: Some(proof),
                                invite: (!self.invite_code.trim().is_empty())
                                    .then(|| self.invite_code.trim().into()),
                                callback: flow.reply.callback.clone(),
                            };
                            self.authentication.flow = Some(flow);
                            self.auth_request(request, ctx);
                        } else if self.auth_open && self.register {
                            self.authentication.bot_token = Some(proof);
                            self.request_mail(Purpose::Register, ctx);
                        }
                    }
                    Ok(Answer::RegistrationRequired) => {
                        self.authentication.oauth_resume = self.authentication.flow.take();
                        self.authentication.agreed = false;
                    }
                    Ok(Answer::Session(session)) => {
                        self.authentication.clear_credentials();
                        self.password.clear();
                        self.password_again.clear();
                        self.authentication.verified_pending = Some(*session);
                    }
                    Ok(Answer::Reset) => {
                        self.authentication.clear_credentials();
                        self.password.clear();
                        self.password_again.clear();
                        self.auth_tab = views::AuthTab::Account;
                        self.register = false;
                        self.username = self.authentication.email.clone();
                        self.notice =
                            Some(("密码已更新，原登录已撤销。请使用新密码登录".into(), false));
                    }
                    Ok(Answer::Cancelled | Answer::Waiting) => {}
                    Err(message) => {
                        if was_options {
                            self.authentication.options_error = Some(message);
                        } else {
                            self.authentication.error = Some(message);
                        }
                        // Never clear/revive the current account because an
                        // unauthenticated mail/provider attempt was rejected.
                        self.authentication.flow = None;
                    }
                }
            }
            Some((_, Err(TryRecvError::Disconnected))) => {
                self.authentication.pending = None;
                if std::mem::take(&mut self.authentication.options_loading) {
                    self.authentication.options_error = Some("登录方式读取中断，请重试".into());
                } else {
                    self.authentication.error = Some("认证请求意外结束，请重试".into());
                }
            }
            _ => {}
        }
        self.discard_auth_result(ctx);
        if self.pending.is_none() && self.device_start.is_none() && !self.device_start_failed {
            if let Some(session) = self.authentication.verified_pending.take() {
                self.start(
                    Job::AcceptVerifiedSession {
                        session,
                        device_id: self.config.preferences.installation_id.clone(),
                    },
                    ctx,
                );
            }
        }
        if self.authentication.busy() {
            ctx.request_repaint_after(if self.authentication.pending.is_some() {
                Duration::from_millis(100)
            } else {
                Duration::from_secs(1)
            });
            return;
        }
        if self.auth_open {
            if let Some(challenge) = self
                .authentication
                .challenge
                .as_mut()
                .filter(|c| c.delivery.waiting() && Instant::now() < c.expires)
            {
                if challenge.last_delivery_poll.elapsed() >= Duration::from_secs(5) {
                    challenge.last_delivery_poll = Instant::now();
                    let request = Request::MailStatus {
                        challenge: challenge.id.clone(),
                        device: self.config.preferences.installation_id.clone(),
                    };
                    self.auth_request(request, ctx);
                    return;
                }
                ctx.request_repaint_after(Duration::from_secs(1));
            }
            if self
                .authentication
                .oauth_resume
                .as_ref()
                .is_some_and(|flow| Instant::now() >= flow.deadline)
                && !self.authentication.busy()
            {
                self.cancel_auth(ctx);
                self.authentication.error = Some("授权已超时，请重新登录".into());
            }
            if let Some(flow) = self.authentication.flow.as_mut() {
                if Instant::now() >= flow.deadline {
                    self.cancel_auth(ctx);
                    self.authentication.error = Some("授权已超时，请重新登录".into());
                } else if flow.last_poll.elapsed() >= Duration::from_secs(flow.reply.poll_after) {
                    flow.last_poll = Instant::now();
                    let job = if flow.human {
                        Request::HumanPoll {
                            flow_id: flow.reply.flow_id.clone(),
                            poll_secret: flow.reply.poll_secret.clone(),
                            device: self.config.preferences.installation_id.clone(),
                        }
                    } else {
                        Request::OAuthPoll {
                            flow_id: flow.reply.flow_id.clone(),
                            poll_secret: flow.reply.poll_secret.clone(),
                            device: self.config.preferences.installation_id.clone(),
                            bot_token: None,
                            invite: None,
                            callback: flow.reply.callback.clone(),
                        }
                    };
                    self.auth_request(job, ctx);
                }
                ctx.request_repaint_after(Duration::from_secs(1));
            }
        }
    }

    fn discard_auth_result(&mut self, ctx: &egui::Context) {
        if self.authentication.pending.is_some()
            || self.device_start_failed
            || self.device_start.is_some()
        {
            return;
        }
        if let Some(token) = self.authentication.discard_pending.take() {
            self.auth_request(
                Request::Discard {
                    token: token.clone(),
                    device: self.config.preferences.installation_id.clone(),
                },
                ctx,
            );
            // Failure to start the worker must not lose a session scheduled
            // for revocation. Never bind it to the running device instead.
            if self.authentication.pending.is_none() {
                self.authentication.discard_pending = Some(token);
            }
        } else if let Some(request) = self.authentication.cancellations.pop_front() {
            if !self.auth_request(request.clone(), ctx) {
                self.authentication.cancellations.push_front(request);
            }
        }
    }

    pub(super) fn load_auth_options(&mut self, ctx: &egui::Context) {
        if !self.authentication.options_checked
            && !self.authentication.busy()
            && self.device_bundle.is_some()
            && self.remote_enabled
            && self.auth_request(Request::Options, ctx)
        {
            self.authentication.options_checked = true;
        }
    }

    pub(super) fn cancel_auth(&mut self, ctx: &egui::Context) {
        let resume = self.authentication.oauth_resume.take();
        if let Some(challenge) = self.authentication.native.take() {
            self.authentication
                .cancellations
                .push_back(Request::HumanCancel {
                    flow_id: challenge.flow_id,
                    poll_secret: challenge.secret,
                    device: self.config.preferences.installation_id.clone(),
                    oauth: resume.map(|flow| flow.reply),
                });
        } else if let Some(flow) = self.authentication.flow.take() {
            let request = if flow.human {
                Request::HumanCancel {
                    flow_id: flow.reply.flow_id,
                    poll_secret: flow.reply.poll_secret,
                    device: self.config.preferences.installation_id.clone(),
                    oauth: resume.map(|flow| flow.reply),
                }
            } else {
                Request::OAuthCancel {
                    flow_id: flow.reply.flow_id,
                    poll_secret: flow.reply.poll_secret,
                    device: self.config.preferences.installation_id.clone(),
                }
            };
            self.authentication.cancellations.push_back(request);
        } else if let Some(flow) = resume {
            self.authentication
                .cancellations
                .push_back(Request::OAuthCancel {
                    flow_id: flow.reply.flow_id,
                    poll_secret: flow.reply.poll_secret,
                    device: self.config.preferences.installation_id.clone(),
                });
        }
        self.authentication.invalidate();
        self.password.clear();
        self.password_again.clear();
        self.show_password = false;
        self.discard_auth_result(ctx);
    }

    pub(super) fn external_registration_form(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new(theme::tr(
                "首次使用此第三方账号。创建账户可免费试用 14 天。",
            ))
            .size(12.0)
            .color(muted()),
        );
        ui.add_space(12.0);
        ui.add(components::input(
            &mut self.invite_code,
            "邀请码（可选）",
            false,
            32,
        ));
        ui.add_space(12.0);
        ui.checkbox(
            &mut self.authentication.agreed,
            "我已阅读并同意服务条款与隐私政策",
        );
        ui.add_space(12.0);
        let response = components::action(
            ui,
            "oauth-register-verify",
            "验证并创建账户",
            self.authentication.agreed && !self.auth_busy(),
            true,
        );
        self.track("oauth-register-verify", &response);
        if response.clicked() {
            self.start_human(ui.ctx());
        }
        let cancel = ui.add_enabled(!self.user_action_busy(), components::secondary("取消"));
        self.track("oauth-register-cancel", &cancel);
        if cancel.clicked() {
            self.cancel_auth(ui.ctx());
        }
        self.auth_error(ui);
    }

    pub(super) fn provider_login(&mut self, provider: &str, ctx: &egui::Context) {
        if self.auth_busy() || self.authentication.active() {
            return;
        }
        let name = match provider {
            "google" => "Google",
            _ => return,
        };
        if self.device_start_failed {
            self.authentication.error = Some("本机设备服务尚未就绪，请重试启动后再登录。".into());
            return;
        }
        self.auth_open = true;
        self.register = false;
        self.auth_tab = views::AuthTab::Providers;
        // An unavailable provider is still an actionable explanation, not a
        // painted button that silently swallows clicks. Never invent an
        // authorization URL or bypass the server's capability checks.
        if self.authentication.options_error.is_some() || !self.authentication.options_checked {
            self.authentication.error = Some(format!(
                "暂时无法确认 {name} 登录是否可用。请点击“刷新登录方式”重试，或使用邮箱登录。"
            ));
            return;
        }
        if !self.authentication.provider(provider) {
            self.authentication.error = Some(format!(
                "{name} 注册与登录未开通。当前服务尚未接通 {name} 官方授权，无法开始验证；请使用邮箱方式，或联系服务方开通。"
            ));
            return;
        }
        if !self.auth_request(
            Request::OAuthStart {
                provider: provider.into(),
                device: self.config.preferences.installation_id.clone(),
                loopback: self.authentication.options.oauth_loopback.get(provider) == Some(&true),
            },
            ctx,
        ) && self.authentication.error.is_none()
        {
            self.authentication.error = Some("本机设备服务尚未就绪，请稍后重试。".into());
        }
    }

    pub(super) fn auth_providers(&mut self, ui: &mut egui::Ui) {
        let device_unready = self.device_start.is_some() || self.device_start_failed;
        let busy = self.auth_busy() || self.authentication.active() || device_unready;
        let mut controls = Vec::new();
        let choice = views::provider_rows(ui, &self.authentication, busy, &mut controls);
        for (name, response) in controls {
            self.track(&format!("auth-provider-{name}"), &response);
        }
        if let Some(provider) = choice {
            self.provider_login(provider, ui.ctx());
        }
        ui.add_space(8.0);
        if device_unready {
            ui.add(
                egui::Label::new(
                    RichText::new("设备服务尚未就绪，完成安全初始化后才能读取第三方登录方式。")
                        .size(11.0)
                        .color(muted()),
                )
                .wrap(),
            );
            return;
        }
        if self.authentication.options_loading {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(12.0));
                ui.label(RichText::new("正在读取登录方式…").size(11.0).color(muted()));
            });
        } else {
            if let Some(error) = &self.authentication.options_error {
                ui.add(egui::Label::new(RichText::new(error).size(11.0).color(alert())).wrap());
            } else if !self.authentication.options_checked {
                ui.label(
                    RichText::new("尚未读取登录方式，请点击刷新后重试。")
                        .size(11.0)
                        .color(muted()),
                );
            } else if !self.authentication.provider("google") {
                ui.label(
                    RichText::new("第三方登录尚未开放，可使用邮箱登录。")
                        .size(11.0)
                        .color(muted()),
                );
            }
            let response = ui.add_enabled(!busy, components::ghost("刷新登录方式"));
            self.track("auth-options-retry", &response);
            if response.clicked() {
                self.authentication.options_checked = false;
                self.authentication.options_error = None;
                self.authentication.error = None;
                self.load_auth_options(ui.ctx());
            }
        }
    }

    pub(super) fn auth_error(&self, ui: &mut egui::Ui) {
        if let Some(message) = &self.authentication.error {
            ui.add(egui::Label::new(RichText::new(message).size(12.0).color(alert())).wrap());
        }
    }

    pub(super) fn mail_form(&mut self, ui: &mut egui::Ui) {
        let busy = self.auth_busy();
        let has_challenge = self.authentication.challenge.is_some();
        if !has_challenge {
            ui.label(
                RichText::new(theme::tr("验证邮箱后，可重新设置账户密码"))
                    .size(12.0)
                    .color(muted()),
            );
            let response = views::auth_input(
                ui,
                Icon::Mail,
                &mut self.authentication.email,
                "请输入邮箱地址",
                false,
                254,
                None,
            );
            self.track("reset-email", &response);
            let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let response = components::action(ui, "reset-mail-request", "发送验证码", !busy, true);
            self.track("reset-mail-request", &response);
            if response.clicked() || enter {
                self.request_mail(Purpose::Reset, ui.ctx());
            }
            self.auth_error(ui);
            let back = ui.add_enabled(!busy, components::ghost("返回登录"));
            self.track("auth-reset-return", &back);
            if back.clicked() {
                self.auth_tab = views::AuthTab::Account;
            }
            return;
        }
        let purpose = self.authentication.challenge.as_ref().unwrap().purpose;
        let challenge = self.authentication.challenge.as_ref().unwrap();
        let delivery = challenge.delivery;
        let expired = Instant::now() >= challenge.expires || delivery == MailDelivery::Expired;
        let sent = delivery == MailDelivery::Sent && !expired;
        let waiting = delivery.waiting() && !expired;
        let message = if expired {
            "发送任务或验证码已过期，请重新发送。".into()
        } else {
            match delivery {
                MailDelivery::Queued | MailDelivery::Sending => {
                    "验证码邮件正在排队发送，请稍候…".into()
                }
                MailDelivery::Retrying => "邮件服务暂忙，正在重试发送…".into(),
                MailDelivery::Failed => "邮件未发送成功，请稍后重新发送或联系管理员。".into(),
                MailDelivery::Sent => format!(
                    "验证码邮件已发送至 {}，请检查收件箱或垃圾邮件。",
                    self.authentication.email
                ),
                MailDelivery::Expired => unreachable!(),
            }
        };
        ui.label(RichText::new(message).size(12.0).color(muted()));
        ui.add_space(12.0);
        let mut digits = self.authentication.code_digits.clone();
        let mut enter = false;
        let mut next_focus = None;
        ui.add_enabled_ui(!busy && sent, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                for index in 0..6 {
                    let response = ui.add_sized(
                        [48.0, 38.0],
                        egui::TextEdit::singleline(&mut digits[index])
                            .id(egui::Id::new(("auth-mail-code", index)))
                            .char_limit(6)
                            .font(egui::FontId::monospace(22.0))
                            .horizontal_align(egui::Align::Center),
                    );
                    self.track(&format!("auth-mail-code-{index}"), &response);
                    if response.changed() {
                        let incoming: Vec<char> =
                            digits[index].chars().filter(char::is_ascii_digit).collect();
                        if incoming.len() > 1 {
                            let start = if incoming.len() == 6 { 0 } else { index };
                            for (offset, digit) in incoming.iter().take(6 - start).enumerate() {
                                digits[start + offset] = digit.to_string();
                            }
                            next_focus = Some((start + incoming.len()).min(5));
                        } else {
                            digits[index] = incoming.iter().collect();
                            if !digits[index].is_empty() && index < 5 {
                                next_focus = Some(index + 1);
                            }
                        }
                    }
                    enter |= response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                }
            });
        });
        // Every TextEdit reads this frame's input events. Advancing focus
        // inside the loop would deliver the SAME text/paste to the next cell
        // again (one "1" became "111111"). Transfer focus only after all six
        // editors have processed the frame, so it applies to the next input.
        if let Some(index) = next_focus {
            ui.memory_mut(|memory| memory.request_focus(egui::Id::new(("auth-mail-code", index))));
        }
        self.authentication.code = digits.concat();
        // Gaps are invalid, never silently shift later digits into an OTP.
        if digits.iter().take(5).enumerate().any(|(index, value)| {
            value.is_empty() && digits.iter().skip(index + 1).any(|later| !later.is_empty())
        }) {
            self.authentication.code.clear();
        }
        self.authentication.code_digits = digits;
        if purpose == Purpose::Reset {
            ui.add_space(8.0);
            views::auth_input(
                ui,
                Icon::Lock,
                &mut self.password,
                "新密码（至少 12 字节）",
                !self.show_password,
                128,
                Some(&mut self.show_password),
            );
            let response = views::auth_input(
                ui,
                Icon::Lock,
                &mut self.password_again,
                "请再次输入新密码",
                !self.show_password,
                128,
                None,
            );
            enter |= response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        }
        ui.add_space(8.0);
        let response = components::action(
            ui,
            "verify-mail-code",
            if purpose == Purpose::Reset {
                "重置密码"
            } else {
                "验证并完成注册"
            },
            !busy && sent,
            true,
        );
        self.track("verify-mail-code", &response);
        if response.clicked() || enter {
            self.verify_mail(ui.ctx());
        }
        let remaining = self
            .authentication
            .challenge
            .as_ref()
            .map_or(0, |challenge| {
                challenge
                    .resend_at
                    .saturating_duration_since(Instant::now())
                    .as_secs()
            });
        let response = ui.add_enabled(
            !busy && !waiting && remaining == 0,
            components::ghost(&if remaining > 0 {
                format!("{remaining} 秒后重新发送")
            } else {
                "重新发送验证码".into()
            }),
        );
        self.track("resend-mail-code", &response);
        if response.clicked() {
            self.request_mail(purpose, ui.ctx());
        }
        self.auth_error(ui);
        let back = ui.add_enabled(!busy, components::ghost("返回修改邮箱"));
        self.track("auth-change-email", &back);
        if back.clicked() {
            self.authentication.challenge = None;
            self.authentication.code.clear();
            self.authentication.code_digits = Default::default();
        }
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }

    pub(super) fn request_mail(&mut self, purpose: Purpose, ctx: &egui::Context) {
        if self.auth_busy() {
            return;
        }
        let email = self.authentication.email.trim().to_ascii_lowercase();
        if !email_valid(&email) {
            self.authentication.error = Some("请输入有效的邮箱地址".into());
            return;
        }
        if !self.authentication.options.email {
            self.authentication.error = Some("邮箱验证暂未开放，请联系管理员".into());
            return;
        }
        if self
            .authentication
            .challenge
            .as_ref()
            .is_some_and(|c| Instant::now() < c.resend_at)
        {
            return;
        }
        if purpose == Purpose::Register && self.authentication.bot_token.is_none() {
            self.start_human(ctx);
            return;
        }
        self.authentication.email = email.clone();
        let bot_token = self.authentication.bot_token.take();
        self.auth_request(
            Request::SendMail {
                email,
                purpose,
                device: self.config.preferences.installation_id.clone(),
                bot_token,
            },
            ctx,
        );
    }

    fn start_human(&mut self, ctx: &egui::Context) {
        if self.auth_busy() {
            return;
        }
        let options = &self.authentication.options;
        if !options.verified_registration {
            self.authentication.error = Some("公开注册尚未开放".into());
            return;
        }
        let device = self.config.preferences.installation_id.clone();
        let request = if options.registration_verification.as_deref() == Some("native_image") {
            Request::NativeStart { device }
        } else if let Some(origin) = options.registration_origin.clone() {
            Request::HumanStart { device, origin }
        } else {
            self.authentication.error = Some("公开注册尚未配置安全验证".into());
            return;
        };
        self.authentication.native = None;
        self.authentication.bot_token = None;
        self.auth_request(request, ctx);
    }

    pub(super) fn native_verification_form(&mut self, ui: &mut egui::Ui) {
        let busy = self.auth_busy();
        let Some(challenge) = self.authentication.native.as_mut() else {
            return;
        };
        let expired = Instant::now() >= challenge.deadline;
        ui.label(
            RichText::new("输入图中 6 位字符，不区分大小写。")
                .size(12.0)
                .color(muted()),
        );
        ui.add_space(12.0);
        let texture = challenge.texture.get_or_insert_with(|| {
            ui.ctx().load_texture(
                "registration-security-image",
                challenge.image.clone(),
                egui::TextureOptions::LINEAR,
            )
        });
        ui.image((texture.id(), Vec2::new(256.0, 80.0)));
        ui.add_space(12.0);
        let response = ui.add_enabled(
            !busy && !expired,
            components::input(&mut challenge.answer, "图形验证码", false, 6),
        );
        let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let complete = challenge.answer.len() == 6
            && challenge.answer.bytes().all(|c| c.is_ascii_alphanumeric());
        let request = Request::NativeAnswer {
            flow_id: challenge.flow_id.clone(),
            poll_secret: challenge.secret.clone(),
            device: self.config.preferences.installation_id.clone(),
            answer: challenge.answer.trim().to_ascii_uppercase(),
        };
        self.track("native-challenge-answer", &response);
        if expired {
            ui.label(
                RichText::new("验证码已过期，请换一张。")
                    .size(12.0)
                    .color(alert()),
            );
        }
        let verify = components::action(
            ui,
            "native-challenge-verify",
            if self.authentication.oauth_resume.is_some() {
                "验证并继续"
            } else {
                "验证并发送邮件"
            },
            !busy && !expired && complete,
            true,
        );
        self.track("native-challenge-verify", &verify);
        if verify.clicked() || (enter && !busy && !expired && complete) {
            self.auth_request(request, ui.ctx());
        }
        let refresh = ui.add_enabled(!busy, components::ghost("看不清，换一张"));
        self.track("native-challenge-refresh", &refresh);
        if refresh.clicked() {
            self.start_human(ui.ctx());
        }
        let cancel = ui.add_enabled(!self.user_action_busy(), components::ghost("返回修改"));
        self.track("native-challenge-cancel", &cancel);
        if cancel.clicked() {
            self.cancel_auth(ui.ctx());
        }
        self.auth_error(ui);
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }

    pub(super) fn verify_mail(&mut self, ctx: &egui::Context) {
        if self.auth_busy() {
            return;
        }
        let Some(challenge) = self.authentication.challenge.as_ref() else {
            return;
        };
        if Instant::now() >= challenge.expires {
            self.authentication.error = Some("验证码已过期，请重新发送".into());
            return;
        }
        if challenge.delivery != MailDelivery::Sent {
            self.authentication.error = Some("邮件尚未发送成功，请等待或重试".into());
            return;
        }
        if self.authentication.code.len() != 6
            || !self.authentication.code.bytes().all(|c| c.is_ascii_digit())
        {
            self.authentication.error = Some("请输入六位数字验证码".into());
            return;
        }
        if challenge.purpose == Purpose::Reset
            && (!(12..=128).contains(&self.password.len()) || self.password != self.password_again)
        {
            self.authentication.error = Some("密码需为 12–128 字节，且两次输入一致".into());
            return;
        }
        let request = Request::MailFinish {
            challenge: challenge.id.clone(),
            code: self.authentication.code.clone(),
            device: self.config.preferences.installation_id.clone(),
            username: (challenge.purpose == Purpose::Register).then(|| self.username.trim().into()),
            password: self.password.clone(),
            invite: (!self.invite_code.trim().is_empty()).then(|| self.invite_code.trim().into()),
        };
        self.auth_request(request, ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_image_decoder_rejects_oversize_dimensions_bad_tokens_and_non_png() {
        use std::io::Cursor;
        let mut bytes = Cursor::new(Vec::new());
        image::DynamicImage::new_rgb8(256, 80)
            .write_to(&mut bytes, image::ImageFormat::Png)
            .unwrap();
        let png: String = bytes
            .into_inner()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let good = json!({"flow_id":"a".repeat(64),"poll_secret":"b".repeat(43),
            "expires_in":300,"method":"native_image","image_png":png});
        assert!(native_challenge(good.clone()).is_ok());
        for (field, value) in [
            ("flow_id", json!("unknown")),
            ("poll_secret", json!("short")),
            ("expires_in", json!(301)),
            ("method", json!("disabled")),
            ("image_png", json!("aa".repeat(24001))),
            ("image_png", json!("<svg>")),
            ("image_png", json!("00".repeat(33))),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert!(native_challenge(bad).is_err());
        }
        let mut bytes = Cursor::new(Vec::new());
        image::DynamicImage::new_rgb8(512, 80)
            .write_to(&mut bytes, image::ImageFormat::Png)
            .unwrap();
        let mut wrong = good;
        wrong["image_png"] = json!(bytes
            .into_inner()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>());
        assert!(native_challenge(wrong).is_err());
    }

    #[test]
    fn native_security_is_not_a_client_claim_and_proof_is_bound_to_flow() {
        let id = "a".repeat(64);
        let good = json!({"status":"complete","registration_proof":format!("rl-human-{id}.{}","b".repeat(43))});
        assert!(registration_proof(&good, &id).is_ok());
        assert!(registration_proof(&good, &"c".repeat(64)).is_err());
        assert!(registration_proof(&json!({"verified":true}), &id).is_err());
        let mut state = State::default();
        state.preview_native(false);
        assert!(state.active());
        state.invalidate();
        assert!(!state.active() && !state.native_active());
    }
    #[test]
    fn external_browser_only_accepts_exact_https_provider_authorization_pages() {
        for address in [
            "https://accounts.google.com/o/oauth2/v2/auth?state=opaque",
            "https://accounts.google.com/o/oauth2/v2/auth?state=another",
        ] {
            assert!(authorization_url(address).is_ok());
        }
        for address in [
            "https://open.weixin.qq.com/connect/qrconnect#wechat_redirect",
            "https://github.com/login/oauth/authorize?code_challenge=opaque",
            "http://github.com/login/oauth/authorize",
            "file:///home/operator/.config/google-chrome",
            "https://github.com.evil.test/login/oauth/authorize",
            "https://github.com/login/oauth/authorize@evil.test",
            "https://user:password@github.com/login/oauth/authorize",
            "https://github.com:444/login/oauth/authorize",
            "https://accounts.google.com/redirect",
        ] {
            assert!(authorization_url(address).is_err());
        }
    }
    #[test]
    fn only_google_can_be_enabled_even_if_server_advertises_removed_providers() {
        let mut state = State::default();
        for name in ["google", "wechat", "github", "microsoft"] {
            state.options.providers.insert(name.into(), true);
        }
        assert!(state.provider("google"));
        assert!(!state.provider("wechat"));
        assert!(!state.provider("github") && !state.provider("microsoft"));
        let google = "https://accounts.google.com/o/oauth2/v2/auth?state=opaque";
        let wechat = "https://open.weixin.qq.com/connect/qrconnect#wechat_redirect";
        assert!(authorization_for_provider(google, "google").is_ok());
        assert!(authorization_for_provider(wechat, "wechat").is_err());
        assert!(authorization_for_provider(google, "wechat").is_err());
        assert!(authorization_for_provider(wechat, "google").is_err());
        assert!(authorization_for_provider(google, "github").is_err());
    }

    #[test]
    fn provider_status_distinguishes_unchecked_failed_disabled_and_available() {
        let mut state = State::default();
        assert_eq!(state.provider_status("google"), "待检查");
        state.options_checked = true;
        assert_eq!(state.provider_status("google"), "未开通");
        state.options.providers.insert("google".into(), true);
        assert_eq!(state.provider_status("google"), "");
        state.options_error = Some("unavailable".into());
        assert_eq!(state.provider_status("google"), "待检查");
        state.options_loading = true;
        assert_eq!(state.provider_status("google"), "检查中");
    }

    #[test]
    fn provider_help_never_reports_unknown_or_failed_metadata_as_enabled_or_closed() {
        let mut state = State::default();
        assert!(state.provider_help().contains("尚未确认"));
        state.options.providers.insert("google".into(), true);
        assert!(state.provider_help().contains("尚未确认"));
        state.options_checked = true;
        assert_eq!(state.provider_help(), "使用 Google 账号授权登录。");
        state.options_error = Some("temporary fixture failure".into());
        assert!(state.provider_help().contains("尚未确认"));
        state.options_loading = true;
        assert!(state.provider_help().contains("正在读取"));
        state.options_loading = false;
        state.options_error = None;
        state.options.providers.insert("google".into(), false);
        assert_eq!(state.provider_status("google"), "未开通");
        assert_eq!(state.provider_help(), "邮箱注册和登录仍可使用。");
    }

    #[test]
    fn provider_click_reports_unknown_metadata_and_failed_local_start_without_fake_flow() {
        let mut app = offline_app("provider-readiness");
        let ctx = egui::Context::default();
        for provider in PROVIDERS {
            app.device_start_failed = false;
            app.authentication.options_checked = false;
            app.provider_login(provider, &ctx);
            assert!(app
                .authentication
                .error
                .as_ref()
                .unwrap()
                .contains("刷新登录方式"));
            assert!(!app.authentication.busy() && !app.authentication.active());
            app.authentication.options_checked = true;
            app.authentication
                .options
                .providers
                .insert(provider.into(), true);
            app.authentication.error = None;
            app.device_start_failed = true;
            app.provider_login(provider, &ctx);
            assert!(app
                .authentication
                .error
                .as_ref()
                .unwrap()
                .contains("设备服务尚未就绪"));
            assert!(!app.authentication.busy() && !app.authentication.active());
            assert!(app.session.is_none());
        }
    }

    #[test]
    fn failed_device_start_is_not_reported_as_a_disabled_google_provider() {
        let mut app = offline_app("provider-startup-priority");
        let ctx = egui::Context::default();
        for checked in [false, true] {
            for enabled in [false, true] {
                app.authentication.options_checked = checked;
                app.authentication
                    .options
                    .providers
                    .insert("google".into(), enabled);
                app.authentication.error = None;
                app.provider_login("google", &ctx);
                assert!(app
                    .authentication
                    .error
                    .as_ref()
                    .unwrap()
                    .contains("设备服务尚未就绪"));
                assert!(!app.authentication.busy() && !app.authentication.active());
                assert!(app.pending.is_none() && app.session.is_none());
                assert!(ctx.output(|output| output.commands.is_empty()));
            }
        }
    }
    #[test]
    fn email_validation_is_bounded_and_does_not_accept_header_injection() {
        for mail in ["name@example.test", "first.last+test@gmail.com"] {
            assert!(email_valid(mail));
        }
        for mail in [
            "a@b",
            "x\r\n@example.test",
            "a..b@example.test",
            "a@-bad.test",
            " a@example.test",
        ] {
            assert!(!email_valid(mail));
        }
        assert!(!email_valid(&format!("{}@example.test", "a".repeat(65))));
    }

    #[test]
    fn human_browser_address_is_same_origin_exact_path_and_opaque_secret_only() {
        let id = "a".repeat(64);
        let secret = "b".repeat(43);
        let origin = "https://auth.example.test:32117";
        let address = format!("{origin}/v1/auth/register/challenge/{id}?secret={secret}");
        assert!(human_url(&address, origin, &id).is_ok());
        for invalid in [
            address.replace("auth.example.test", "evil.example.test"),
            address.replace("https://", "http://"),
            format!("{address}&redirect=https://evil.test"),
            address.replace("/challenge/", "/redirect/"),
            format!("{address}#fragment"),
        ] {
            assert!(human_url(&invalid, origin, &id).is_err());
        }
        assert!(human_url(&address, "http://auth.example.test:32117", &id).is_err());
    }

    #[test]
    fn invalidation_clears_memory_credentials_but_keeps_nonsecret_options() {
        let mut state = State {
            email: "owned@example.test".into(),
            code: "123456".into(),
            bot_token: Some("synthetic-private-proof".into()),
            ..Default::default()
        };
        state.options.email = true;
        state.preview_challenge(Purpose::Reset);
        let generation = state.generation;
        state.invalidate();
        assert_eq!(state.generation, generation + 1);
        assert!(state.code.is_empty() && state.bot_token.is_none() && state.challenge.is_none());
        assert!(state.options.email);
    }

    #[test]
    fn stale_options_reply_does_not_reenable_a_cancelled_authentication() {
        let root =
            std::env::temp_dir().join(format!("remote-link-auth-layout-{}", std::process::id()));
        let config = Config::load(root, None).unwrap();
        let mut app = DesktopApp::new(config);
        let ctx = egui::Context::default();
        let (sender, receiver) = mpsc::channel();
        app.authentication.pending = Some((0, receiver));
        app.authentication.invalidate();
        sender
            .send(Ok(Answer::Options(Options {
                email: true,
                ..Default::default()
            })))
            .unwrap();
        app.poll_auth(&ctx);
        assert!(!app.authentication.options.email);
        assert!(!app.authentication.busy() && !app.auth_open && app.session.is_none());
    }

    fn fixture_session() -> Session {
        serde_json::from_value(json!({"token":"c".repeat(64),"expires_at":i64::MAX,
            "account":{"id":1,"username":"offline-auth-fixture","role":"user",
                "enabled":true,"permissions":remote_link_protocol::Permissions::default(),
                "max_devices":3,"service_expires_at":null,"invite_code":"RL-ABCDEFGHJK",
                "referrer_id":null,"invited_count":0}}))
        .unwrap()
    }

    fn offline_app(name: &str) -> DesktopApp {
        let root =
            std::env::temp_dir().join(format!("remote-link-auth-{name}-{}", std::process::id()));
        let mut app = DesktopApp::new(Config::load(root, None).unwrap());
        app.device_start_failed = true; // No service contacted by lifecycle fixtures.
        app
    }

    fn fixture_flow() -> FlowReply {
        FlowReply {
            flow_id: "a".repeat(64),
            poll_secret: "b".repeat(43),
            authorization_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            expires_in: 300,
            poll_after: 2,
            callback: None,
        }
    }

    #[test]
    fn options_failure_is_visible_retryable_and_does_not_change_the_current_account() {
        let mut app = offline_app("options-error");
        app.session = Some(fixture_session());
        let (sender, receiver) = mpsc::channel();
        app.authentication.pending = Some((0, receiver));
        app.authentication.options_loading = true;
        app.authentication.options_checked = true;
        sender.send(Err("连接超时，请重试".into())).unwrap();
        app.poll_auth(&egui::Context::default());
        assert_eq!(
            app.authentication.options_error.as_deref(),
            Some("连接超时，请重试")
        );
        assert!(!app.authentication.options_loading && !app.authentication.busy());
        assert!(app.authentication.error.is_none() && app.session.is_some());
    }

    #[test]
    fn options_cancel_during_load_does_not_leave_a_permanent_checked_but_empty_state() {
        let mut app = offline_app("options-cancel");
        let (sender, receiver) = mpsc::channel();
        app.authentication.pending = Some((0, receiver));
        app.authentication.options_loading = true;
        app.authentication.options_checked = true;
        app.cancel_auth(&egui::Context::default());
        sender
            .send(Ok(Answer::Options(Options::default())))
            .unwrap();
        app.poll_auth(&egui::Context::default());
        assert!(!app.authentication.options_checked);
        assert!(!app.authentication.options_loading && !app.authentication.busy());
    }

    #[test]
    fn close_during_provider_start_discards_late_flow_without_opening_the_browser() {
        let mut app = offline_app("provider-start-cancel");
        let ctx = egui::Context::default();
        let (sender, receiver) = mpsc::channel();
        app.authentication.pending = Some((0, receiver));
        app.password = "synthetic-private-draft".into();
        app.password_again = app.password.clone();
        app.cancel_auth(&ctx);
        assert!(app.password.is_empty() && app.password_again.is_empty());
        sender.send(Ok(Answer::OAuth(fixture_flow()))).unwrap();
        app.poll_auth(&ctx);
        assert!(app.session.is_none() && !app.authentication.active());
        assert!(ctx.output(|output| output.commands.is_empty()));
        assert!(matches!(
            app.authentication.cancellations.front(),
            Some(Request::OAuthCancel { .. })
        ));
        assert_eq!(app.authentication.cancellations.len(), 1);
        app.cancel_auth(&ctx);
        assert_eq!(
            app.authentication.cancellations.len(),
            1,
            "repeated close cannot duplicate cancellation"
        );
    }

    #[test]
    fn late_native_challenge_after_close_is_released_without_reviving_registration() {
        let mut app = offline_app("native-start-cancel");
        let mut preview = State::default();
        preview.preview_native(false);
        let challenge = preview.native.take().unwrap();
        let (sender, receiver) = mpsc::channel();
        app.authentication.pending = Some((0, receiver));
        app.cancel_auth(&egui::Context::default());
        sender.send(Ok(Answer::Native(challenge))).unwrap();
        app.poll_auth(&egui::Context::default());
        assert!(!app.authentication.native_active());
        assert!(matches!(
            app.authentication.cancellations.front(),
            Some(Request::HumanCancel { oauth: None, .. })
        ));
        assert!(app.session.is_none());
    }

    #[test]
    fn close_during_external_registration_preserves_both_server_cancellations() {
        let mut app = offline_app("external-cancel");
        app.authentication.preview_external_registration();
        app.authentication.preview_native(false);
        let (sender, receiver) = mpsc::channel();
        app.authentication.pending = Some((0, receiver));
        app.cancel_auth(&egui::Context::default());
        sender
            .send(Ok(Answer::HumanVerified(
                "never-use-this-late-proof".into(),
            )))
            .unwrap();
        app.poll_auth(&egui::Context::default());
        assert!(app.authentication.bot_token.is_none() && !app.authentication.active());
        assert!(matches!(
            app.authentication.cancellations.front(),
            Some(Request::HumanCancel { oauth: Some(_), .. })
        ));
        assert!(app.session.is_none() && app.pending.is_none());
    }

    #[test]
    fn auth_close_remains_clickable_during_network_request_and_clears_the_draft() {
        let mut app = offline_app("click-close");
        app.auth_open = true;
        app.password = "synthetic-private-draft".into();
        let ctx = egui::Context::default();
        setup_style(&ctx);
        let (_sender, receiver) = mpsc::channel();
        app.authentication.pending = Some((0, receiver));
        let mut frame = |events| {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        Vec2::new(960.0, 640.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| app.draw(ui),
            )
            .drop_without_applying_deltas();
        };
        frame(vec![]);
        frame(vec![]);
        let point = app.controls["auth-close"].center();
        assert!(app.enabled_controls["auth-close"]);
        for pressed in [true, false] {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        Vec2::new(960.0, 640.0),
                    )),
                    events: vec![
                        egui::Event::PointerMoved(point),
                        egui::Event::PointerButton {
                            pos: point,
                            button: egui::PointerButton::Primary,
                            pressed,
                            modifiers: egui::Modifiers::NONE,
                        },
                    ],
                    ..Default::default()
                },
                |ui| app.draw(ui),
            )
            .drop_without_applying_deltas();
        }
        assert!(!app.auth_open && app.password.is_empty());
        assert!(app.session.is_none());
    }

    #[test]
    fn provider_discovery_does_not_freeze_password_login_but_verification_does() {
        let mut app = offline_app("options-form");
        app.auth_open = true;
        app.device_start_failed = false;
        app.remote_enabled = false;
        let ctx = egui::Context::default();
        setup_style(&ctx);
        let (_sender, receiver) = mpsc::channel();
        app.authentication.pending = Some((0, receiver));
        app.authentication.options_loading = true;
        for _ in 0..2 {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        Vec2::new(960.0, 640.0),
                    )),
                    ..Default::default()
                },
                |ui| app.draw(ui),
            )
            .drop_without_applying_deltas();
        }
        for control in [
            "auth-username",
            "auth-password",
            "auth-submit",
            "auth-close",
        ] {
            assert_eq!(app.enabled_controls.get(control), Some(&true), "{control}");
        }
        assert!(!app.password_login_busy() && app.auth_busy());
        app.authentication.options_loading = false;
        assert!(
            app.password_login_busy(),
            "verification must not run beside a password login"
        );
        app.authentication.options_loading = true;
        app.authentication.discard_pending = Some("private-cleanup-fixture".into());
        assert!(
            app.password_login_busy(),
            "credential cleanup must remain ordered"
        );
        assert!(app.session.is_none() && app.pending.is_none());
    }

    #[test]
    fn cancelling_a_queued_verified_session_retains_only_its_revocation() {
        let mut state = State {
            verified_pending: Some(fixture_session()),
            ..Default::default()
        };
        state.invalidate();
        assert!(state.verified_pending.is_none());
        assert_eq!(
            state.discard_pending.as_deref(),
            Some("c".repeat(64).as_str())
        );
        state.invalidate();
        assert!(
            state.discard_pending.is_some(),
            "another close must not lose the revocation"
        );
    }

    #[test]
    fn late_session_never_binds_to_the_device_and_waits_for_a_safe_revocation_path() {
        let root =
            std::env::temp_dir().join(format!("remote-link-auth-late-{}", std::process::id()));
        let mut app = DesktopApp::new(Config::load(root, None).unwrap());
        // No network listener or default endpoint may be contacted by this fixture.
        app.device_start_failed = true;
        let (sender, receiver) = mpsc::channel();
        app.authentication.pending = Some((0, receiver));
        app.authentication.invalidate();
        sender
            .send(Ok(Answer::Session(Box::new(fixture_session()))))
            .unwrap();
        app.poll_auth(&egui::Context::default());
        assert!(app.session.is_none() && app.pending.is_none());
        assert!(app.authentication.verified_pending.is_none());
        assert!(app.authentication.discard_pending.is_some());
    }

    #[test]
    fn verified_session_waits_for_the_existing_business_worker_instead_of_being_dropped() {
        let root =
            std::env::temp_dir().join(format!("remote-link-auth-queue-{}", std::process::id()));
        let mut app = DesktopApp::new(Config::load(root, None).unwrap());
        let (_main_sender, main_receiver) = mpsc::channel();
        app.pending = Some(main_receiver);
        let (sender, receiver) = mpsc::channel();
        app.authentication.pending = Some((0, receiver));
        sender
            .send(Ok(Answer::Session(Box::new(fixture_session()))))
            .unwrap();
        app.poll_auth(&egui::Context::default());
        assert!(app.authentication.verified_pending.is_some() && app.authentication.busy());
        assert!(app.session.is_none());
    }
}
