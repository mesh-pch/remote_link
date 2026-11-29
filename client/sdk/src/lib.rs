//! Reusable account API client. No desktop control or network tunnelling yet.
use serde_json::Value;
use std::{io::Read, net::IpAddr, time::Duration};
use url::Url;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// A server rejection, distinct from transport errors (e.g. for expiring a GUI session).
#[derive(Debug)]
pub struct ApiFailure {
    pub status: u16,
    message: String,
}
impl std::fmt::Display for ApiFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.status, self.message)
    }
}
impl std::error::Error for ApiFailure {}

pub struct Client {
    base: Url,
    agent: ureq::Agent,
}

impl Client {
    pub fn new(address: &str) -> Result<Self> {
        Self::with_timeout(address, Duration::from_secs(20))
    }
    pub fn with_timeout(address: &str, timeout: Duration) -> Result<Self> {
        let base = Url::parse(address)?;
        let host = base.host_str().ok_or("服务器地址缺少主机")?;
        let local = host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if (base.scheme() != "https" && !(base.scheme() == "http" && local))
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || base.path() != "/"
        {
            return Err(
                "服务器必须是 HTTPS 根地址；仅回环地址允许 HTTP。地址中不能包含凭据".into(),
            );
        }
        // Never follow a redirect with a password or bearer token.
        let agent = ureq::AgentBuilder::new()
            .try_proxy_from_env(false)
            .redirects(0)
            .timeout(timeout)
            .build();
        Ok(Self { base, agent })
    }
    pub fn address(&self) -> &str {
        self.base.as_str()
    }
    pub fn request(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Result<Value> {
        if !path.starts_with("/v1/") && path != "/health" {
            return Err("无效 API 路径".into());
        }
        let url = self.base.join(path)?;
        if url.origin() != self.base.origin() {
            return Err("拒绝跨来源请求".into());
        }
        let mut request = self
            .agent
            .request(method, url.as_str())
            .set("Accept", "application/json");
        if let Some(token) = token {
            request = request.set("Authorization", &format!("Bearer {token}"));
        }
        let result = match body {
            Some(body) => request.send_json(body),
            None => request.call(),
        };
        match result {
            Ok(response) if (200..300).contains(&response.status()) => decode(response),
            Ok(_) => Err("服务器返回意外状态或重定向".into()),
            Err(ureq::Error::Status(status, response)) => {
                let message = decode(response)
                    .ok()
                    .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_else(|| "请求失败".into());
                Err(ApiFailure { status, message }.into())
            }
            Err(ureq::Error::Transport(_)) => Err(self.transport_error().into()),
        }
    }

    fn transport_error(&self) -> &'static str {
        if self.base.scheme() == "http" {
            // Plain HTTP was restricted to loopback when constructing Client.
            "本机设备服务连接中断，请稍后重试；不是服务器证书错误"
        } else {
            "连接失败，请检查服务地址、证书与网络"
        }
    }
}
fn decode(response: ureq::Response) -> Result<Value> {
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(1_048_577)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 1_048_576 {
        return Err("服务器响应过大".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_disconnect_is_not_reported_as_a_server_certificate_error() {
        let local = Client::new("http://127.0.0.1:32119").unwrap();
        assert!(local.transport_error().contains("本机设备服务"));
        let server = Client::new("https://example.com").unwrap();
        assert!(server.transport_error().contains("服务地址、证书与网络"));
    }
    #[test]
    fn credentials_require_a_secure_origin() {
        assert!(Client::new("http://127.0.0.1:32116").is_ok());
        assert!(Client::new("http://[::1]:32116").is_ok());
        assert!(Client::new("https://example.com").is_ok());
        for address in [
            "http://example.com",
            "http://127.0.0.1.evil.example",
            "https://user:pass@example.com",
            "https://example.com/path",
            "file:///tmp/demo",
            "https://example.com?secret=x",
        ] {
            assert!(Client::new(address).is_err());
        }
    }
}
