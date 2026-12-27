//! Only the authenticated local device service receives remote-control jobs.
//! Account tokens/codes remain in memory; the agent owns enrollment and transport.
use remote_link_client::{Client, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{net::Ipv4Addr, time::Duration};

const ADDRESS: &str = "http://127.0.0.1:32119/";

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Peer {
    pub device_id: String,
    pub name: String,
    pub passwordless: bool,
    pub services: bool,
    #[serde(default)]
    pub exported_networks: Vec<String>,
    #[serde(default = "desktop_ready_default")]
    pub desktop_available: bool,
}

fn desktop_ready_default() -> bool {
    true // Older agents did not advertise capture recovery yet.
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct LanTarget {
    pub device_id: String,
    pub name: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Status {
    pub device_id: String,
    pub name: String,
    pub verification_code: Option<String>,
    pub code_seconds: u64,
    pub code_enabled: bool,
    pub passwordless: bool,
    pub services: bool,
    pub peers: Vec<Peer>,
    pub active_connections: usize,
    #[serde(default)]
    pub account_session_ready: bool,
    #[serde(default)]
    pub connections: Vec<NetworkLink>,
    #[serde(default)]
    pub exported_networks: Vec<String>,
    #[serde(default)]
    pub requested_networks: Vec<String>,
    #[serde(default)]
    pub lan_active: bool,
    #[serde(default)]
    pub lan_state: String,
    #[serde(default)]
    pub lan_selected_target: Option<LanTarget>,
    #[serde(default)]
    pub lan_connected_target: Option<LanTarget>,
    #[serde(default)]
    pub chat: ChatStatus,
}

#[derive(Clone, Debug, Deserialize)]
pub struct NetworkLink {
    pub device_id: String,
    pub mode: String,
    pub state: String,
    pub encrypted: bool,
    pub peer_heartbeat: Option<NetworkHeartbeat>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct NetworkHeartbeat {
    pub rtt_ms: Option<f64>,
    pub reply_age_seconds: f64,
    pub timeout_seconds: f64,
}

impl NetworkLink {
    pub fn latency_ms(&self) -> Option<f64> {
        let heartbeat = self.peer_heartbeat.as_ref()?;
        let rtt = heartbeat.rtt_ms?;
        (self.encrypted
            && self.state == "p2p"
            && (0.0..=60_000.0).contains(&rtt)
            && (0.0..heartbeat.timeout_seconds).contains(&heartbeat.reply_age_seconds)
            && (1.0..=120.0).contains(&heartbeat.timeout_seconds))
        .then_some(rtt)
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct DesktopSession {
    pub session_id: String,
    pub device_id: String,
    #[serde(default)]
    pub name: String,
    pub incoming: bool,
    pub state: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct DesktopState {
    pub sessions: Vec<DesktopSession>,
    #[serde(default)]
    pub preparation: Option<DesktopPreparation>,
    #[serde(default)]
    pub navigation: Option<ViewerNavigation>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewerNavigation {
    pub request_id: String,
    pub action: ViewerAction,
    pub device_id: String,
    pub mode: String,
    pub quality: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ViewerAction {
    Reconnect,
    Workspace,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DesktopPreparation {
    pub attempt_id: String,
    pub device_id: String,
    pub mode: String,
    pub phase: String,
    pub expires_in: u64,
    pub error: Option<String>,
}

fn valid_attempt(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn lifecycle_client() -> Result<Client> {
    if !available() {
        return Err("本机设备服务尚未就绪".into());
    }
    // Never queue a local safety operation behind a 70-second ICE request.
    Client::with_timeout(ADDRESS, Duration::from_secs(8))
}

pub fn advertisement_frame(token: &str) -> std::result::Result<serde_json::Value, String> {
    lifecycle_client()
        .and_then(|client| client.request("GET", "/v1/lab/advertisement-frame", Some(token), None))
        .map_err(|_| "广告素材暂不可用".into())
}

pub fn desktop_sessions(token: Option<&str>, client_id: &str) -> Result<DesktopState> {
    let value = lifecycle_client()?.request(
        "POST",
        "/v1/lab/desktop-status",
        token,
        Some(json!({"client_id": client_id})),
    )?;
    let result: DesktopState =
        serde_json::from_value(value).map_err(|_| "远控状态返回格式不兼容")?;
    if result.sessions.len() > 6
        || result.sessions.iter().any(|s| {
            !valid_id(&s.device_id)
                || s.session_id.len() != 64
                || !s.session_id.bytes().all(|b| b.is_ascii_hexdigit())
                || !matches!(s.state.as_str(), "active" | "connecting")
                || s.name.chars().count() > 64
                || s.name.chars().any(char::is_control)
        })
    {
        return Err("远控状态无效".into());
    }
    if result.preparation.as_ref().is_some_and(|value| {
        !valid_attempt(&value.attempt_id)
            || !valid_id(&value.device_id)
            || !matches!(value.mode.as_str(), "desktop" | "desktop-view")
            || !matches!(
                value.phase.as_str(),
                "verifying" | "secure" | "ready" | "opening" | "error"
            )
            || value.expires_in > 120
            || value.error.as_ref().is_some_and(|message| {
                message.chars().count() > 256 || message.chars().any(char::is_control)
            })
    }) {
        return Err("连接准备状态无效".into());
    }
    if result.navigation.as_ref().is_some_and(|value| {
        !valid_attempt(&value.request_id)
            || !valid_id(&value.device_id)
            || !matches!(value.mode.as_str(), "desktop" | "desktop-view")
            || !matches!(value.quality, 4 | 7 | 9)
    }) {
        return Err("远程窗口跳转无效".into());
    }
    Ok(result)
}

pub fn prepare_desktop(
    token: Option<&str>,
    attempt_id: &str,
    client_id: &str,
    device_id: &str,
    code: &str,
    mode: Mode,
) -> Result<String> {
    if !valid_attempt(attempt_id)
        || !valid_id(device_id)
        || !mode.is_desktop()
        || !code.is_empty() && !valid_code(code)
    {
        return Err("连接准备参数无效".into());
    }
    let value = lifecycle_client()?.request(
        "POST",
        "/v1/lab/prepare-desktop",
        token,
        Some(json!({"attempt_id": attempt_id, "client_id": client_id,
            "device_id": device_id, "code": code, "mode": mode.name()})),
    )?;
    if value["attempt_id"].as_str() != Some(attempt_id) {
        return Err("连接准备窗口不匹配".into());
    }
    Ok(attempt_id.into())
}

pub fn cancel_desktop(token: Option<&str>, attempt_id: &str) -> Result<()> {
    if !valid_attempt(attempt_id) {
        return Err("连接窗口标识无效".into());
    }
    lifecycle_client()?.request(
        "POST",
        "/v1/lab/cancel-desktop",
        token,
        Some(json!({"attempt_id": attempt_id})),
    )?;
    Ok(())
}

pub fn open_desktop(
    token: Option<&str>,
    attempt_id: &str,
    quality: u8,
    control: bool,
    clipboard: bool,
) -> Result<String> {
    if !valid_attempt(attempt_id) || !matches!(quality, 4 | 7 | 9) {
        return Err("会话参数无效".into());
    }
    let value = lifecycle_client()?.request(
        "POST",
        "/v1/lab/open-desktop",
        token,
        Some(json!({"attempt_id": attempt_id, "quality": quality, "control": control, "clipboard": clipboard})),
    )?;
    value["message"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "远程窗口状态无效".into())
}

pub fn end_desktops(token: Option<&str>, incoming: bool) -> Result<usize> {
    let value = lifecycle_client()?.request(
        "POST",
        "/v1/lab/end-desktops",
        token,
        Some(json!({"direction": if incoming {"incoming"} else {"outgoing"}})),
    )?;
    let count = value["ended"].as_u64().ok_or("结束控制返回格式不兼容")?;
    if count > 6 {
        return Err("结束控制返回数量无效".into());
    }
    Ok(count as usize)
}

pub fn close_desktop_client(token: Option<&str>, client_id: &str) -> Result<()> {
    lifecycle_client()?.request(
        "POST",
        "/v1/lab/desktop-client-close",
        token,
        Some(json!({"client_id": client_id})),
    )?;
    Ok(())
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct ChatStatus {
    pub channels: Vec<ChatChannel>,
    pub messages: Vec<ChatMessage>,
}
#[derive(Clone, Debug, Default, Deserialize)]
pub struct ChatChannel {
    pub chat_id: String,
    pub device_id: String,
    pub connected: bool,
}
#[derive(Clone, Debug, Default, Deserialize)]
pub struct ChatMessage {
    pub chat_id: String,
    pub id: String,
    pub text: String,
    pub outgoing: bool,
    pub read: bool,
    pub burn_seconds: Option<u32>,
    pub expires_in: Option<u32>,
}

#[derive(Clone)]
pub struct Preferences {
    pub code_enabled: bool,
    pub passwordless: bool,
    pub services: bool,
    pub exported_networks: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    Desktop,
    View,
    Lan,
    Chat,
}
impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::View => "desktop-view",
            Self::Lan => "lan",
            Self::Chat => "chat",
        }
    }
    pub fn is_desktop(self) -> bool {
        matches!(self, Self::Desktop | Self::View)
    }
}

pub fn available() -> bool {
    std::env::var("REMOTE_LINK_LAB_AGENT").is_ok_and(|value| value == ADDRESS)
}

pub fn valid_id(value: &str) -> bool {
    value.len() == 9 && value.bytes().all(|b| b.is_ascii_digit())
}

pub fn compact_id(value: &str) -> String {
    value.chars().filter(|c| *c != ' ').collect()
}

pub fn format_id(value: &str) -> String {
    let digits: Vec<char> = value.chars().filter(char::is_ascii_digit).take(9).collect();
    digits
        .chunks(3)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn valid_code(value: &str) -> bool {
    value.len() == 8
        && value
            .bytes()
            .all(|b| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(&b))
        && value.bytes().any(|b| b.is_ascii_uppercase())
        && value.bytes().any(|b| b.is_ascii_digit())
}

fn client() -> Result<Client> {
    if !available() {
        return Err("本机设备服务尚未就绪，请使用完整客户端安装包".into());
    }
    Client::with_timeout(ADDRESS, Duration::from_secs(70))
}

pub fn parse_networks(text: &str) -> Result<Vec<String>> {
    let mut result = Vec::new();
    for item in text
        .split(|c: char| c.is_whitespace() || c == ',' || c == '，')
        .filter(|s| !s.is_empty())
    {
        let (ip, prefix) = item.split_once('/').ok_or("网段格式：192.168.10.0/24")?;
        let address: Ipv4Addr = ip.parse().map_err(|_| "请填写 IPv4 内网网段")?;
        let prefix: u32 = prefix.parse().map_err(|_| "网段前缀无效")?;
        if !address.is_private() || !(16..=32).contains(&prefix) {
            return Err("内网网段只支持私有 IPv4 的 /16 至 /32".into());
        }
        let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
        if u32::from(address) & !mask != 0 {
            return Err("请填写网段地址，例如 192.168.10.0/24".into());
        }
        let net = format!("{address}/{prefix}");
        if !result.contains(&net) {
            result.push(net);
        }
        if result.len() > 16 {
            return Err("最多允许 16 个网段".into());
        }
    }
    Ok(result)
}

pub fn status(token: Option<&str>) -> Result<Status> {
    let value = client()?.request("GET", "/v1/lab/status", token, None)?;
    let status: Status = serde_json::from_value(value).map_err(|_| "远控代理返回格式不兼容")?;
    validate_status(&status)?;
    Ok(status)
}

pub fn valid_device_name(value: &str) -> bool {
    !value.is_empty() && value == value.trim() && value.chars().count() <= 64
        && !value.chars().any(|c| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
}

pub fn rename_device(token: Option<&str>, name: &str) -> Result<Status> {
    if !valid_device_name(name) {
        return Err("设备名称须为 1–64 个可见字符".into());
    }
    lifecycle_client()?.request(
        "POST",
        "/v1/lab/device-name",
        token,
        Some(json!({"name": name})),
    )?;
    status(token)
}

fn validate_status(status: &Status) -> Result<()> {
    if !valid_id(&status.device_id)
        || status
            .verification_code
            .as_ref()
            .is_some_and(|code| !valid_code(code))
        || status.peers.iter().any(|peer| !valid_id(&peer.device_id))
    {
        return Err("远控代理返回了无效设备 ID 或验证码".into());
    }
    for target in [&status.lan_selected_target, &status.lan_connected_target]
        .into_iter()
        .flatten()
    {
        if !valid_id(&target.device_id)
            || target.device_id == status.device_id
            || target.name.is_empty()
            || target.name.chars().count() > 64
            || target.name.chars().any(char::is_control)
        {
            return Err("内网目标设备信息无效".into());
        }
    }
    if status.lan_connected_target.is_some() && !status.lan_active {
        return Err("内网连接状态不一致，请刷新".into());
    }
    Ok(())
}

pub fn bind(token: &str, installation_id: &str) -> Result<()> {
    client()?.request(
        "POST",
        "/v1/lab/bind",
        Some(token),
        Some(json!({"installation_id":installation_id})),
    )?;
    Ok(())
}

pub fn unbind() -> Result<()> {
    client()?.request("POST", "/v1/lab/unbind", None, Some(json!({})))?;
    Ok(())
}

pub fn preferences(token: Option<&str>, settings: Preferences) -> Result<Status> {
    client()?.request(
        "POST",
        "/v1/lab/preferences",
        token,
        Some(json!({
            "code_enabled":settings.code_enabled, "passwordless":settings.passwordless,
            "services":settings.services,
            "exported_networks":settings.exported_networks,
        })),
    )?;
    status(token)
}

pub fn rotate(token: Option<&str>) -> Result<Status> {
    client()?.request("POST", "/v1/lab/rotate-code", token, Some(json!({})))?;
    status(token)
}

pub fn connect(
    token: Option<&str>,
    device_id: &str,
    code: &str,
    mode: Mode,
    networks: &str,
    quality: u8,
) -> Result<String> {
    let device_id = compact_id(device_id);
    if !valid_id(&device_id) || (!code.is_empty() && !valid_code(code)) {
        return Err("设备 ID 需要 9 位数字；临时密码需要 8 位大写字母和数字".into());
    }
    if ![4, 7, 9].contains(&quality) {
        return Err("会话画质无效".into());
    }
    if mode == Mode::Lan {
        let networks = parse_networks(networks)?;
        if networks.is_empty() {
            return Err("请先填写要访问的内网网段".into());
        }
        client()?.request(
            "POST",
            "/v1/lab/networks",
            token,
            Some(json!({"networks":networks})),
        )?;
    }
    let value = client()?.request(
        "POST",
        "/v1/lab/connect",
        token,
        Some(json!({
            "device_id":device_id, "code":code, "mode":mode.name(),
            "quality": quality,
        })),
    )?;
    Ok(value["message"]
        .as_str()
        .unwrap_or("已请求打开连接窗口，请查看实际连接结果")
        .into())
}

pub fn disconnect_lan(token: Option<&str>) -> Result<Status> {
    client()?.request("POST", "/v1/lab/disconnect-lan", token, Some(json!({})))?;
    status(token)
}

pub fn resume_lan(token: Option<&str>) -> Result<Status> {
    Client::with_timeout(ADDRESS, Duration::from_secs(65))?.request(
        "POST",
        "/v1/lab/resume-lan",
        token,
        Some(json!({})),
    )?;
    status(token)
}

pub fn select_lan_target(token: Option<&str>, device_id: &str) -> Result<Status> {
    if token.is_none() || !valid_id(device_id) {
        return Err("登录后请选择一台在线设备".into());
    }
    Client::with_timeout(ADDRESS, Duration::from_secs(65))?.request(
        "POST",
        "/v1/lab/lan-target",
        token,
        Some(json!({"device_id":device_id})),
    )?;
    status(token)
}

pub fn chat_send(
    token: Option<&str>,
    chat_id: &str,
    text: &str,
    burn: bool,
    message_id: &str,
) -> Result<Status> {
    client()?.request(
        "POST",
        "/v1/lab/chat-send",
        token,
        Some(json!({"chat_id": chat_id, "text": text, "burn": burn,"message_id":message_id})),
    )?;
    status(token)
}
pub fn chat_read(token: Option<&str>, chat_id: &str, id: &str) -> Result<Status> {
    client()?.request(
        "POST",
        "/v1/lab/chat-read",
        token,
        Some(json!({"chat_id": chat_id, "id": id})),
    )?;
    status(token)
}

pub fn save_networks(token: Option<&str>, text: &str) -> Result<Status> {
    let networks = parse_networks(text)?;
    client()?.request(
        "POST",
        "/v1/lab/networks",
        token,
        Some(json!({"networks":networks})),
    )?;
    status(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn viewer_navigation_is_a_closed_action_without_access_credentials() {
        let mut value = json!({
            "request_id": "a".repeat(32), "action": "workspace",
            "device_id": "123456789", "mode": "desktop-view", "quality": 4
        });
        let navigation: ViewerNavigation = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(navigation.action, ViewerAction::Workspace);
        assert_eq!(
            serde_json::to_value(ViewerAction::Reconnect).unwrap(),
            "reconnect"
        );
        value["action"] = json!("launch");
        assert!(serde_json::from_value::<ViewerNavigation>(value.clone()).is_err());
        value["action"] = json!("workspace");
        value["token"] = json!("must-never-be-carried-by-navigation");
        assert!(serde_json::from_value::<ViewerNavigation>(value).is_err());
    }
    #[test]
    fn lan_ranges_are_private_canonical_and_bounded() {
        assert_eq!(
            parse_networks("192.168.10.0/24, 10.20.0.0/16\n192.168.10.0/24").unwrap(),
            vec!["192.168.10.0/24", "10.20.0.0/16"]
        );
        for value in [
            "0.0.0.0/0",
            "8.8.8.0/24",
            "192.168.10.55/24",
            "127.0.0.0/24",
            "10.0.0.0/8",
            "::/0",
            "example.com/24",
        ] {
            assert!(parse_networks(value).is_err(), "accepted {value}");
        }
        assert!(parse_networks("").unwrap().is_empty());
        let too_many = (1..=17)
            .map(|n| format!("10.0.{n}.0/24"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(parse_networks(&too_many).is_err());
    }
    #[test]
    fn identifiers_and_codes_are_exact_ascii_not_account_installations() {
        assert!(valid_id("123456789"));
        assert!(valid_code("ABCD2345"));
        for id in [
            "desktop-1234",
            "12345678",
            "1234567890",
            "1234567890123",
            "１２３４５６７８９０１２",
            "123456 789012",
        ] {
            assert!(!valid_id(id));
        }
        for code in [
            "",
            "123456",
            "12345678",
            "ABCDEFGH",
            "abcd2345",
            "ABCD0123",
            "ABCD23456",
            "１２３４５６",
        ] {
            assert!(!valid_code(code));
        }
    }

    #[test]
    fn device_ids_group_without_changing_the_wire_identity() {
        assert_eq!(format_id("123456789"), "123 456 789");
        assert_eq!(format_id("123 456 789"), "123 456 789");
        assert_eq!(format_id("12"), "12");
        assert_eq!(format_id("1234"), "123 4");
        assert_eq!(compact_id("123 456 789"), "123456789");
        assert!(!valid_id(&compact_id("123-456-789")));
        assert!(!valid_id("123456789012"));
    }

    #[test]
    fn lan_target_state_and_peer_readiness_are_validated_without_network_requests() {
        let mut status = Status {
            device_id: "111111111".into(),
            ..Default::default()
        };
        status.lan_selected_target = Some(LanTarget {
            device_id: "222222222".into(),
            name: "办公室".into(),
        });
        assert!(validate_status(&status).is_ok());
        status.lan_connected_target = status.lan_selected_target.clone();
        assert!(validate_status(&status).is_err());
        status.lan_active = true;
        assert!(validate_status(&status).is_ok());
        status.lan_selected_target.as_mut().unwrap().device_id = "111111111".into();
        assert!(validate_status(&status).is_err());
        let peer: Peer = serde_json::from_value(serde_json::json!({
            "device_id":"222222222", "name":"unit", "passwordless":true, "services":true
        }))
        .unwrap();
        assert!(peer.desktop_available); // backwards-compatible status
    }
}
