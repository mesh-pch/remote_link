//! Google Desktop OAuth callback. Only loopback IPC is opened by the UI;
//! completion still traverses the existing signed, physical-NIC TLS bridge.
//! A browser callback is not a session: only the original device may claim it.
use remote_link_client::Client;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub(super) struct Active {
    stopped: Arc<AtomicBool>,
    error: Arc<Mutex<Option<&'static str>>>,
}

impl Active {
    pub fn check(&self) -> Result<(), String> {
        match *self.error.lock().map_err(|_| "授权回调意外结束")? {
            Some(message) => Err(message.into()),
            None => Ok(()),
        }
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
    }
}

pub(super) struct Pending(TcpListener);

impl Pending {
    pub fn bind() -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|_| "无法创建本机授权回调，请重试")?;
        listener
            .set_nonblocking(true)
            .map_err(|_| "无法启动本机授权回调")?;
        Ok(Self(listener))
    }

    pub fn port(&self) -> u16 {
        self.0.local_addr().expect("bound loopback listener").port()
    }

    pub fn start(
        self,
        server: &str,
        device: &str,
        flow_id: &str,
        poll_secret: &str,
        authorization_url: &str,
        expires_in: u64,
    ) -> Result<Arc<Active>, String> {
        let state = authorization_state(authorization_url, self.port())?;
        // Never let this worker silently become a second, unbound external
        // transport. The native UI is installed with a local account bridge.
        let base = url::Url::parse(server).map_err(|_| "本机设备服务地址无效")?;
        if !matches!(base.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")) {
            return Err("桌面授权需要本机设备服务，请更新客户端".into());
        }
        let client = Client::new(server).map_err(|_| "本机设备服务地址无效")?;
        let payload = json!({"flow_id":flow_id,"poll_secret":poll_secret,
            "installation_id":device,"state":state});
        let stopped = Arc::new(AtomicBool::new(false));
        let error = Arc::new(Mutex::new(None));
        let active = Arc::new(Active {
            stopped: stopped.clone(),
            error: error.clone(),
        });
        std::thread::Builder::new()
            .name("oauth-loopback".into())
            .spawn(move || {
                let complete = |value| {
                    client
                        .request("POST", "/v1/auth/oauth/complete", None, Some(value))
                        .map(|_| ())
                        .map_err(|_| ())
                };
                if run(self.0, &state, payload, expires_in, &stopped, complete).is_err() {
                    if let Ok(mut error) = error.lock() {
                        *error = Some("授权回调未能提交，请重新登录");
                    }
                }
            })
            .map_err(|_| "无法启动本机授权回调")?;
        Ok(active)
    }
}

fn secret(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}

fn unique_query(url: &url::Url) -> Result<BTreeMap<String, String>, String> {
    let mut values = BTreeMap::new();
    for (name, value) in url.query_pairs() {
        if values.len() >= 16
            || values
                .insert(name.into_owned(), value.into_owned())
                .is_some()
        {
            return Err("授权参数重复或过多".into());
        }
    }
    Ok(values)
}

fn authorization_state(value: &str, port: u16) -> Result<String, String> {
    let url = url::Url::parse(value).map_err(|_| "授权地址无效")?;
    if value.len() > 8192
        || url.scheme() != "https"
        || url.host_str() != Some("accounts.google.com")
        || url.path() != "/o/oauth2/v2/auth"
        || url.port().is_some_and(|p| p != 443)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("授权地址未通过检查".into());
    }
    let fields = unique_query(&url)?;
    let field = |name| fields.get(name).map(String::as_str).unwrap_or_default();
    if field("redirect_uri") != format!("http://127.0.0.1:{port}/")
        || field("response_type") != "code"
        || field("code_challenge_method") != "S256"
        || !secret(field("code_challenge"))
        || !secret(field("state"))
        || !secret(field("nonce"))
        || field("client_id").is_empty()
    {
        return Err("授权回调未绑定本机，请重试".into());
    }
    Ok(field("state").into())
}

// Bounded HTTP/1.1 navigation only. Host + state are required, not cookies,
// browser identity claims or CORS. Never reflect supplied values into HTML.
fn callback(request: &[u8], port: u16, expected_state: &str) -> Result<(String, String), ()> {
    if request.len() > 8192 || !request.ends_with(b"\r\n\r\n") {
        return Err(());
    }
    let text = std::str::from_utf8(request).map_err(|_| ())?;
    let mut lines = text.split("\r\n");
    let mut start = lines.next().ok_or(())?.split(' ');
    if start.next() != Some("GET") {
        return Err(());
    }
    let target = start.next().ok_or(())?;
    if !target.starts_with("/?")
        || target.contains('#')
        || target.bytes().any(|c| c.is_ascii_control())
        || start.next() != Some("HTTP/1.1")
        || start.next().is_some()
    {
        return Err(());
    }
    let mut host = None;
    let mut headers = 0;
    for line in lines {
        if line.is_empty() {
            break;
        }
        headers += 1;
        let (name, value) = line.split_once(':').ok_or(())?;
        if headers > 40
            || name.is_empty()
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            || value.bytes().any(|c| c.is_ascii_control() && c != b'\t')
            || name.eq_ignore_ascii_case("transfer-encoding")
            || (name.eq_ignore_ascii_case("content-length") && value.trim() != "0")
        {
            return Err(());
        }
        if name.eq_ignore_ascii_case("host") && host.replace(value.trim()).is_some() {
            return Err(());
        }
    }
    if host != Some(format!("127.0.0.1:{port}").as_str()) {
        return Err(());
    }
    let url = url::Url::parse(&format!("http://127.0.0.1:{port}{target}")).map_err(|_| ())?;
    let query = unique_query(&url).map_err(|_| ())?;
    if query.get("state").map(String::as_str) != Some(expected_state)
        || query.contains_key("code") == query.contains_key("error")
    {
        return Err(());
    }
    let name = if query.contains_key("code") {
        "code"
    } else {
        "error"
    };
    let value = &query[name];
    if value.is_empty()
        || value.len() > if name == "code" { 2048 } else { 128 }
        || !value.bytes().all(|c| c.is_ascii_graphic())
    {
        return Err(());
    }
    Ok((name.into(), value.clone()))
}

fn read_request(
    stream: &mut TcpStream,
    stopped: &AtomicBool,
    deadline: Instant,
) -> Result<Vec<u8>, ()> {
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|_| ())?;
    let deadline = deadline.min(Instant::now() + Duration::from_secs(2));
    let mut bytes = Vec::with_capacity(2048);
    while !stopped.load(Ordering::Acquire) && Instant::now() < deadline {
        let mut part = [0; 1024];
        match stream.read(&mut part) {
            Ok(0) => return Err(()),
            Ok(size) => {
                bytes.extend_from_slice(&part[..size]);
                if bytes.len() > 8192 {
                    return Err(());
                }
                if bytes.windows(4).any(|part| part == b"\r\n\r\n") {
                    return Ok(bytes);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => return Err(()),
        }
    }
    Err(())
}

fn respond(stream: &mut TcpStream, valid: bool) {
    let (status, message) = if valid {
        (
            "200 OK",
            "授权已返回 Remote Link。请返回应用继续；你可以关闭此页面。",
        )
    } else {
        (
            "400 Bad Request",
            "此授权回调无效。请返回 Remote Link 重新登录。",
        )
    };
    let body = format!("<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\"><title>Remote Link</title><h1>Remote Link</h1><p>{message}</p></html>");
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'\r\nConnection: close\r\n\r\n{body}", body.len());
}

fn run(
    listener: TcpListener,
    state: &str,
    mut payload: Value,
    expires: u64,
    stopped: &AtomicBool,
    complete: impl FnOnce(Value) -> Result<(), ()>,
) -> Result<(), ()> {
    let port = listener.local_addr().map_err(|_| ())?.port();
    let deadline = Instant::now() + Duration::from_secs(expires.min(300));
    let mut attempts = 0;
    while !stopped.load(Ordering::Acquire) && Instant::now() < deadline {
        match listener.accept() {
            Ok((mut stream, peer)) => {
                attempts += 1;
                if attempts > 64 {
                    return Err(());
                }
                if !peer.ip().is_loopback() {
                    continue;
                }
                let parsed = read_request(&mut stream, stopped, deadline)
                    .and_then(|bytes| callback(&bytes, port, state));
                if let Ok((name, value)) = parsed {
                    if stopped.load(Ordering::Acquire) || Instant::now() >= deadline {
                        return Ok(());
                    }
                    payload[name] = Value::String(value);
                    // Close the listening socket BEFORE the one-shot exchange.
                    // Invalid requests do not consume the legitimate flow.
                    drop(listener);
                    let result = complete(payload);
                    respond(&mut stream, result.is_ok());
                    return result;
                }
                respond(&mut stream, false);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(port: u16) -> String {
        let mut url = url::Url::parse("https://accounts.google.com/o/oauth2/v2/auth").unwrap();
        url.query_pairs_mut().extend_pairs([
            ("client_id", "synthetic.apps.googleusercontent.com".into()),
            ("redirect_uri", format!("http://127.0.0.1:{port}/")),
            ("response_type", "code".into()),
            ("state", "s".repeat(43)),
            ("nonce", "n".repeat(43)),
            ("code_challenge", "c".repeat(43)),
            ("code_challenge_method", "S256".into()),
        ]);
        url.into()
    }

    fn request(query: &str) -> Vec<u8> {
        format!(
            "GET /?state={}&{query} HTTP/1.1\r\nHost: 127.0.0.1:54321\r\n\r\n",
            "s".repeat(43)
        )
        .into_bytes()
    }

    #[test]
    fn authorization_is_exactly_bound_to_official_host_pkce_and_owned_port() {
        let good = auth(54321);
        assert_eq!(authorization_state(&good, 54321).unwrap(), "s".repeat(43));
        assert!(authorization_state(&good, 54322).is_err());
        for bad in [
            good.replace("accounts.google.com", "accounts.google.com.example.org"),
            good.replace("S256", "plain"),
            good.replace("127.0.0.1", "localhost"),
            good.replace("response_type=code", "response_type=token"),
            format!("{good}&state={}", "x".repeat(43)),
            format!("{good}#ignored"),
        ] {
            assert!(authorization_state(&bad, 54321).is_err());
        }
    }

    #[test]
    fn callback_accepts_code_or_denial_but_never_identity_claims() {
        let state = "s".repeat(43);
        assert_eq!(
            callback(
                &request("code=4%2Fvalid&scope=openid+email&authuser=0"),
                54321,
                &state
            ),
            Ok(("code".into(), "4/valid".into()))
        );
        assert_eq!(
            callback(&request("error=access_denied"), 54321, &state),
            Ok(("error".into(), "access_denied".into()))
        );
        for query in [
            "email=a%40example.org",
            "code=",
            "code=c&code=d",
            "code=c&error=denied",
            "code=c&state=wrong",
            "code=%0a",
            "error=%00",
        ] {
            assert!(callback(&request(query), 54321, &state).is_err());
        }
        assert!(callback(&request("code=c"), 54322, &state).is_err());
        assert!(callback(&request("code=c"), 54321, &"x".repeat(43)).is_err());
    }

    #[test]
    fn rejects_cross_host_methods_bodies_duplicate_headers_and_oversized_input() {
        let good = String::from_utf8(request("code=valid")).unwrap();
        for bad in [
            good.replace("GET ", "POST "),
            good.replace("GET /?", "GET /other?"),
            good.replace("Host: 127.0.0.1:54321", "Host: attacker.test:54321"),
            good.replace("Host:", "Host: 127.0.0.1:54321\r\nHost:"),
            good.replace("\r\n\r\n", "\r\nContent-Length: 1\r\n\r\n"),
            good.replace("\r\n\r\n", "\r\nTransfer-Encoding: chunked\r\n\r\n"),
            format!("{good}body"),
            String::from_utf8(request(&format!("code={}", "a".repeat(8200)))).unwrap(),
        ] {
            assert!(callback(bad.as_bytes(), 54321, &"s".repeat(43)).is_err());
        }
    }

    #[test]
    fn last_flow_owner_drop_cancels_listener() {
        let stopped = Arc::new(AtomicBool::new(false));
        let active = Arc::new(Active {
            stopped: stopped.clone(),
            error: Default::default(),
        });
        let second = active.clone();
        drop(active);
        assert!(!stopped.load(Ordering::Acquire));
        drop(second);
        assert!(stopped.load(Ordering::Acquire));
    }

    #[test]
    #[ignore = "explicit isolated loopback socket acceptance; no real OAuth provider"]
    fn real_socket_invalid_then_valid_one_shot_and_cancel() {
        let pending = Pending::bind().unwrap();
        let port = pending.port();
        let stopped = Arc::new(AtomicBool::new(false));
        let flag = stopped.clone();
        let worker = std::thread::spawn(move || {
            run(
                pending.0,
                &"s".repeat(43),
                json!({"installation_id":"synthetic"}),
                5,
                &flag,
                |value| {
                    assert_eq!(value["code"], "4/valid");
                    assert_eq!(value["installation_id"], "synthetic");
                    Ok(())
                },
            )
        });
        for (query, status) in [("code=bad&state=wrong", "400"), ("code=4%2Fvalid", "200")] {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let bytes = String::from_utf8(request(query))
                .unwrap()
                .replace("54321", &port.to_string());
            stream.write_all(bytes.as_bytes()).unwrap();
            let mut reply = String::new();
            stream.read_to_string(&mut reply).unwrap();
            assert!(reply.starts_with(&format!("HTTP/1.1 {status}")));
            assert!(!reply.contains("4/valid") && !reply.contains(&"s".repeat(43)));
        }
        worker.join().unwrap().unwrap();
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err());

        let pending = Pending::bind().unwrap();
        let port = pending.port();
        let flag = stopped.clone();
        let worker = std::thread::spawn(move || {
            run(pending.0, &"s".repeat(43), json!({}), 5, &flag, |_| {
                panic!("cancelled callback")
            })
        });
        stopped.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err());
    }
}
