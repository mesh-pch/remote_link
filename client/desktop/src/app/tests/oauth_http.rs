//! Opt-in widget -> authentication worker -> SDK -> loopback HTTP contract.
//! The responses are synthetic, not Google acceptance evidence. No
//! production agent, account, browser, TLS policy or provider is contacted.
use super::*;
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};

struct Endpoint {
    listener: TcpListener,
    address: String,
}

impl Endpoint {
    fn new() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = format!("http://{}", listener.local_addr()?);
        Ok(Self { listener, address })
    }

    fn request(&self, path: &str) -> Result<(TcpStream, Value)> {
        self.request_method("POST", path)
    }

    fn request_method(&self, method: &str, path: &str) -> Result<(TcpStream, Value)> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "expected request: {path}");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error.into()),
            }
        };
        read_request(stream, method, path)
    }

    fn no_extra_request(&self) {
        assert!(matches!(
            self.listener.accept(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
    }

    fn drive_request(&self, h: &mut Harness, path: &str) -> Result<(TcpStream, Value)> {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            assert!(Instant::now() < deadline, "UI did not issue {path}");
            h.frame(Vec::new());
            match self.listener.accept() {
                Ok((stream, _)) => return read_request(stream, "POST", path),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

fn read_request(stream: TcpStream, method: &str, path: &str) -> Result<(TcpStream, Value)> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    assert_eq!(line.trim(), format!("{method} {path} HTTP/1.1"));
    let mut length = None;
    let mut headers = 0;
    loop {
        line.clear();
        assert!(reader.read_line(&mut line)? > 0, "truncated headers");
        headers += line.len();
        assert!(headers < 8192, "fixture headers too large");
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = Some(value.trim().parse::<usize>()?);
            }
        }
    }
    let length = if method == "GET" {
        assert!(length.is_none() || length == Some(0));
        0
    } else {
        length.ok_or("fixture request missing content length")?
    };
    assert!(length <= 8192);
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body)?
    };
    Ok((reader.into_inner(), body))
}

fn respond(mut stream: TcpStream, status: u16, body: Value) -> Result<()> {
    let body = serde_json::to_vec(&body)?;
    write!(stream, "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())?;
    stream.write_all(&body)?;
    stream.flush()?;
    Ok(())
}

fn flow(url: &str) -> Value {
    json!({"flow_id":"a".repeat(64),"poll_secret":"b".repeat(43),
        "authorization_url":url,"expires_in":300,"poll_after":30})
}

fn provider_url(provider: &str) -> &'static str {
    match provider {
        "wechat" => "https://open.weixin.qq.com/connect/qrconnect?appid=synthetic-fixture",
        "google" => "https://accounts.google.com/o/oauth2/v2/auth?client_id=synthetic-fixture",
        _ => unreachable!(),
    }
}

fn harness(endpoint: &Endpoint, entry: &str) -> Result<Harness> {
    let mut h = Harness::new(Some(endpoint.address.clone()))?;
    h.live_requests = false; // Only explicit auth actions may issue HTTP.
    h.app.page = Page::Account;
    h.app.authentication.options_checked = true;
    for provider in authentication::PROVIDERS {
        h.app
            .authentication
            .options
            .providers
            .insert(provider.into(), true);
    }
    if entry != "account" {
        h.app.open_auth(entry == "register-return");
        if entry == "register-return" {
            // The supplied sign-up design is email-only. The social buttons
            // belong to the account page behind this modal, not the form.
            h.click("auth-provider-google");
            assert!(!h.app.authentication.busy());
            endpoint.no_extra_request();
            h.click("login-tab");
            assert!(!h.app.register);
        }
        if entry == "providers" {
            h.app.auth_tab = views::AuthTab::Providers;
        }
    }
    Ok(h)
}

fn settle(h: &mut Harness) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while h.app.authentication.busy() {
        assert!(
            Instant::now() < deadline,
            "authentication UI did not settle"
        );
        std::thread::sleep(Duration::from_millis(10));
        h.frame(Vec::new());
    }
    assert!(
        h.app.session.is_none(),
        "a fixture URL must never create a login"
    );
}

#[test]
#[ignore = "explicit isolated loopback HTTP test; not real provider acceptance"]
fn provider_buttons_issue_matching_requests_open_once_and_cancel() -> Result<()> {
    for entry in ["account", "login", "register-return", "providers"] {
        for provider in authentication::PROVIDERS {
            eprintln!("isolated provider click: entry={entry}, provider={provider}");
            let endpoint = Endpoint::new()?;
            let mut h = harness(&endpoint, entry)?;
            let control = format!("auth-provider-{provider}");
            h.click(&control);
            assert!(
                h.app.authentication.busy(),
                "{entry}/{provider} did not start: {:?}",
                h.app.authentication.error
            );
            let (stream, request) = endpoint.request("/v1/auth/oauth/start")?;
            assert_eq!(request["provider"], provider);
            assert_eq!(
                request["installation_id"],
                h.app.config.preferences.installation_id
            );
            assert_eq!(request.as_object().unwrap().len(), 2);
            assert!(h.app.authentication.busy());
            assert!(h.opened_urls.is_empty(), "no URL before server response");
            h.click(&control); // A repeated click while pending cannot start another flow.
            endpoint.no_extra_request();
            respond(stream, 200, flow(provider_url(provider)))?;
            settle(&mut h);
            assert!(h.app.authentication.active());
            assert_eq!(h.opened_urls, [provider_url(provider)]);
            h.frame(Vec::new());
            assert_eq!(h.opened_urls.len(), 1, "repaint must not reopen browser");
            h.click("auth-cancel-provider");
            let (stream, request) = endpoint.request("/v1/auth/oauth/cancel")?;
            assert_eq!(request["flow_id"], "a".repeat(64));
            assert_eq!(
                request["installation_id"],
                h.app.config.preferences.installation_id
            );
            respond(stream, 200, json!({"status":"cancelled"}))?;
            settle(&mut h);
            assert!(!h.app.authentication.active());
            h.click("auth-use-email");
            assert!(h.app.auth_tab == views::AuthTab::Account);
            endpoint.no_extra_request();
        }
    }
    Ok(())
}

#[test]
#[ignore = "explicit isolated loopback HTTP test; not real provider acceptance"]
fn provider_rejection_and_wrong_provider_url_are_visible_and_retryable() -> Result<()> {
    for provider in authentication::PROVIDERS {
        for wrong_url in [false, true] {
            let endpoint = Endpoint::new()?;
            let mut h = harness(&endpoint, "providers")?;
            h.click(&format!("auth-provider-{provider}"));
            let (stream, _) = endpoint.request("/v1/auth/oauth/start")?;
            if wrong_url {
                respond(stream, 200, flow(provider_url("wechat")))?;
            } else {
                respond(
                    stream,
                    503,
                    json!({"error":"fixture authorization unavailable"}),
                )?;
            }
            settle(&mut h);
            assert!(h.app.authentication.error.is_some());
            assert!(!h.app.authentication.active() && h.opened_urls.is_empty());
            h.click(&format!("auth-provider-{provider}"));
            let (stream, _) = endpoint.request("/v1/auth/oauth/start")?;
            // Closing with the retry in flight must cancel its eventual
            // server flow, never reopen the browser or authentication dialog.
            h.click("auth-close");
            respond(stream, 200, flow(provider_url(provider)))?;
            let (stream, request) = endpoint.drive_request(&mut h, "/v1/auth/oauth/cancel")?;
            assert_eq!(request["flow_id"], "a".repeat(64));
            respond(stream, 200, json!({"status":"cancelled"}))?;
            settle(&mut h);
            assert!(!h.app.auth_open && !h.app.authentication.active());
            assert!(h.opened_urls.is_empty());
            endpoint.no_extra_request();
        }
    }
    Ok(())
}

#[test]
#[ignore = "explicit isolated loopback HTTP test; not real provider acceptance"]
fn provider_poll_rejection_and_first_signup_cannot_silently_create_a_login() -> Result<()> {
    for provider in authentication::PROVIDERS {
        for outcome in ["cancelled", "failed", "registration_required"] {
            let endpoint = Endpoint::new()?;
            let mut h = harness(&endpoint, "providers")?;
            h.click(&format!("auth-provider-{provider}"));
            let (stream, _) = endpoint.request("/v1/auth/oauth/start")?;
            let mut reply = flow(provider_url(provider));
            reply["poll_after"] = json!(2);
            respond(stream, 200, reply)?;
            settle(&mut h);
            let (stream, request) = endpoint.drive_request(&mut h, "/v1/auth/oauth/poll")?;
            assert_eq!(request["flow_id"], "a".repeat(64));
            assert_eq!(request["poll_secret"], "b".repeat(43));
            assert_eq!(
                request["installation_id"],
                h.app.config.preferences.installation_id
            );
            respond(stream, 200, json!({"status":outcome}))?;
            settle(&mut h);
            assert!(h.app.pending.is_none());
            assert_eq!(h.opened_urls, [provider_url(provider)]);
            if outcome == "registration_required" {
                assert!(h.app.authentication.external_registration());
                assert!(!h.app.authentication.agreed);
                h.click("oauth-register-verify");
                assert_eq!(
                    h.app.enabled_controls.get("oauth-register-verify"),
                    Some(&false)
                );
                assert!(!h.app.authentication.agreed && !h.app.authentication.busy());
                endpoint.no_extra_request();
                h.click("oauth-register-cancel");
                let (stream, _) = endpoint.request("/v1/auth/oauth/cancel")?;
                respond(stream, 200, json!({"status":"cancelled"}))?;
                settle(&mut h);
                assert!(!h.app.authentication.active());
            } else {
                assert!(h.app.authentication.error.is_some());
                assert!(!h.app.authentication.active());
            }
            assert!(h.app.session.is_none());
            endpoint.no_extra_request();
        }
    }
    Ok(())
}

#[test]
#[ignore = "explicit isolated native callback + signed-bridge contract; not official Google acceptance"]
fn desktop_google_button_loopback_completion_poll_and_cancel() -> Result<()> {
    for cancel in [false, true] {
        let endpoint = Endpoint::new()?;
        let mut h = harness(&endpoint, "providers")?;
        // Exercise the installed UI's discovery path, including a failed
        // fetch followed by an explicit retry; do not inject capabilities.
        h.app.device_bundle = Some(crate::bootstrap::Bundle {
            root: h.directory.clone(),
        });
        h.app.remote_enabled = true;
        h.app.authentication.options_checked = false;
        h.app.authentication.options = Default::default();
        h.frame(vec![]);
        let (stream, body) = endpoint.request_method("GET", "/v1/auth/options")?;
        assert!(body.is_null());
        respond(
            stream,
            503,
            json!({"error":"fixture options temporarily unavailable"}),
        )?;
        settle(&mut h);
        assert!(h.app.authentication.options_error.is_some());
        assert!(h.app.authentication.provider_help().contains("尚未确认"));
        h.click("auth-provider-google");
        assert!(h.opened_urls.is_empty() && !h.app.authentication.active());
        endpoint.no_extra_request();
        h.click("auth-options-retry");
        let (stream, _) = endpoint.request_method("GET", "/v1/auth/options")?;
        respond(
            stream,
            200,
            json!({
                "providers":{"google":true},"oauth_loopback":{"google":true},
                "email":true,"verified_registration":true,
                "registration_verification":"native_image"
            }),
        )?;
        settle(&mut h);
        assert!(h.app.authentication.options_error.is_none());
        assert_eq!(
            h.app.authentication.provider_help(),
            "使用 Google 账号授权登录。"
        );
        h.click("auth-provider-google");
        let (stream, request) = endpoint.request("/v1/auth/oauth/start")?;
        assert_eq!(request["provider"], "google");
        let port = u16::try_from(request["loopback_port"].as_u64().unwrap())?;
        assert!(port >= 1024);
        let mut url = url::Url::parse(provider_url("google"))?;
        url.query_pairs_mut().extend_pairs([
            ("redirect_uri", format!("http://127.0.0.1:{port}/")),
            ("response_type", "code".into()),
            ("state", "s".repeat(43)),
            ("nonce", "n".repeat(43)),
            ("code_challenge", "c".repeat(43)),
            ("code_challenge_method", "S256".into()),
        ]);
        let mut reply = flow(url.as_str());
        reply["poll_after"] = json!(2);
        respond(stream, 200, reply)?;
        settle(&mut h);
        assert_eq!(h.opened_urls, [url.as_str()]);
        assert!(h.app.authentication.active());
        if !cancel {
            let browser = std::thread::spawn(move || -> std::io::Result<String> {
                let mut socket = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))?;
                socket.set_read_timeout(Some(Duration::from_secs(5)))?;
                write!(
                    socket,
                    "GET /?code=4%2Fsynthetic&state={} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
                    "s".repeat(43)
                )?;
                let mut reply = String::new();
                socket.read_to_string(&mut reply)?;
                Ok(reply)
            });
            let (stream, request) = endpoint.request("/v1/auth/oauth/complete")?;
            assert_eq!(request["code"], "4/synthetic");
            assert_eq!(request["state"], "s".repeat(43));
            assert_eq!(request["flow_id"], "a".repeat(64));
            assert_eq!(request["poll_secret"], "b".repeat(43));
            assert_eq!(
                request["installation_id"],
                h.app.config.preferences.installation_id
            );
            respond(stream, 200, json!({"accepted":true}))?;
            let page = browser.join().unwrap()?;
            assert!(page.starts_with("HTTP/1.1 200"));
            assert!(!page.contains("synthetic") && !page.contains(&"b".repeat(43)));
            assert!(TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).is_err());
            let (stream, _) = endpoint.drive_request(&mut h, "/v1/auth/oauth/poll")?;
            respond(stream, 200, json!({"status":"registration_required"}))?;
            settle(&mut h);
            assert!(h.app.authentication.external_registration());
            assert!(h.app.session.is_none());
            h.click("oauth-register-cancel");
        } else {
            h.click("auth-cancel-provider");
        }
        let (stream, _) = endpoint.request("/v1/auth/oauth/cancel")?;
        respond(stream, 200, json!({"cancelled":true}))?;
        settle(&mut h);
        let deadline = Instant::now() + Duration::from_secs(2);
        while TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).is_ok() {
            assert!(
                Instant::now() < deadline,
                "cancelled callback port stayed open"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!h.app.authentication.active());
        endpoint.no_extra_request();
    }
    Ok(())
}
