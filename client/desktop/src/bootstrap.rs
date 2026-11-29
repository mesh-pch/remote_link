//! Native Linux bundle startup. No shell, downloads, boot enablement or VPN edits.
//! The GUI is shown immediately; only a worker waits for the bundled device service.
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct Bundle {
    pub root: PathBuf,
}

/// Read-only UI metadata from the existing owner-only health operation.
/// No credentials, additional wire fields or new backend endpoints.
#[derive(Clone)]
pub struct NetworkInfo {
    pub interface: String,
    pub address: String,
    pub gateway: Option<String>,
}

#[derive(Clone)]
pub struct NetworkDiagnostics {
    pub interface: String,
    pub source_ip: String,
    pub nat_label: String,
    pub rtt_ms: Option<u64>,
    pub measured_at: i64,
    pub report: String,
}

impl NetworkDiagnostics {
    pub fn is_current(&self, info: &NetworkInfo) -> bool {
        self.interface == info.interface
            && info.address.split('/').next() == Some(self.source_ip.as_str())
            && (0..=300).contains(&(chrono::Utc::now().timestamp() - self.measured_at))
    }
}

// No Debug: the local guest capability is private, just like an account bearer.
pub struct RestoredAccess {
    pub session: Option<remote_link_protocol::Session>,
    pub guest_token: Option<String>,
}

pub fn discover(executable: &Path) -> Result<Option<Bundle>, String> {
    let executable = executable.canonicalize().map_err(|_| "找不到客户端程序")?;
    let Some(bin) = executable
        .parent()
        .filter(|p| p.file_name().is_some_and(|s| s == "bin"))
    else {
        return Ok(None); // Developer UI, not a complete installation bundle.
    };
    let root = bin.parent().ok_or("客户端安装目录无效")?;
    if !root.join("client/config.json").exists() {
        return Ok(None);
    }
    let bundle = Bundle { root: root.into() };
    bundle.validate()?;
    Ok(Some(bundle))
}

impl Bundle {
    pub fn directory(&self) -> PathBuf {
        self.root.join("client/desktop")
    }

    pub fn validate(&self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let uid = std::fs::metadata("/proc/self")
                .map_err(|_| "无法校验客户端权限")?
                .uid();
            if uid == 0 {
                return Err("请用普通桌面用户打开客户端，不要使用 root".into());
            }
            for (relative, directory, private) in [
                ("", true, false),
                ("bin", true, false),
                ("client", true, true),
                ("client/config.json", false, true),
                ("client/state", true, true),
                ("bin/remote-link-agent", true, false),
                ("bin/remote-link-agent/remote-link-agent", false, false),
                ("tools", true, false),
                ("tools/usr/lib/x86_64-linux-gnu", true, false),
            ] {
                let path = self.root.join(relative);
                let meta = std::fs::symlink_metadata(&path).map_err(|_| "客户端安装包不完整")?;
                if meta.file_type().is_symlink()
                    || meta.uid() != uid
                    || (directory && !meta.is_dir())
                    || (!directory && !meta.is_file())
                    || meta.mode() & 0o022 != 0
                    || (private && meta.mode() & 0o077 != 0)
                {
                    return Err("客户端文件权限或安装路径不安全，请保留文件并联系维护者".into());
                }
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err("此安装包仅支持 Linux，其他平台的设备组件尚未交付".into())
        }
    }

    pub fn prepare_environment(&self) {
        // Called once in main(), BEFORE any UI or background thread exists.
        std::env::set_var("REMOTE_LINK_LAB_AGENT", "http://127.0.0.1:32119/");
    }

    pub fn run(&self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            linux::run(self)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err("此安装包的设备组件仅支持 Linux".into())
        }
    }

    /// Observe the original service after a slow/offline startup. This must
    /// never restart it or disturb a connection that recovered meanwhile.
    pub fn is_service_ready(&self) -> Result<bool, String> {
        #[cfg(target_os = "linux")]
        {
            linux::is_service_ready(self)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(false)
        }
    }

    // Only the installed native process can recover an existing in-memory
    // login. No password/token file or unauthenticated HTTP endpoint is used.
    pub fn resume_session(&self, installation_id: &str) -> Result<RestoredAccess, String> {
        #[cfg(target_os = "linux")]
        {
            linux::resume_session(self, installation_id)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = installation_id;
            Err("此安装包尚不支持本平台的登录恢复".into())
        }
    }

    pub fn shutdown_service(&self, installation_id: &str) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            linux::shutdown_service(self, installation_id)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = installation_id;
            Err("本平台尚未提供设备服务退出组件".into())
        }
    }

    pub fn network_info(&self) -> Result<NetworkInfo, String> {
        #[cfg(target_os = "linux")]
        {
            linux::network_info(self)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err("本平台尚未提供网卡信息".into())
        }
    }

    /// An explicit, bounded probe through the same physical-interface device
    /// transport as the product. Never guesses a NAT type from one response.
    pub fn network_diagnostics(&self) -> Result<NetworkDiagnostics, String> {
        #[cfg(target_os = "linux")]
        {
            linux::network_diagnostics(self)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err("本平台尚未提供网络诊断组件".into())
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::{
        fs::{self, File, OpenOptions, TryLockError},
        io::{Read, Write},
        os::unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    const MAX_OUTPUT: u64 = 8192;

    pub(super) fn shutdown_service(bundle: &Bundle, installation_id: &str) -> Result<(), String> {
        bundle.validate()?;
        if service_pid(bundle, &unit(bundle))?.is_none() {
            return Ok(()); // An acknowledged shutdown may already have completed.
        }
        let value = native_request(bundle, installation_id, "shutdown-native")?;
        if value["ok"] != true || value["stopping"] != true {
            return Err("设备服务未确认退出，请重试".into());
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if service_pid(bundle, &unit(bundle))?.is_none() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err("设备服务退出超时，请重试".into());
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn capture(mut command: Command, limit: Duration) -> Result<(bool, Vec<u8>), String> {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "无法启动包内设备组件")?;
        let stdout = child.stdout.take().ok_or("无法检查设备组件")?;
        let reader = thread::spawn(move || {
            let mut output = Vec::new();
            stdout
                .take(MAX_OUTPUT + 1)
                .read_to_end(&mut output)
                .map(|_| output)
        });
        let deadline = Instant::now() + limit;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(30)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let output = reader
            .join()
            .map_err(|_| "设备组件检查失败")?
            .map_err(|_| "设备组件检查失败")?;
        if output.len() > MAX_OUTPUT as usize {
            return Err("设备组件响应超出限制".into());
        }
        Ok((status.is_some_and(|s| s.success()), output))
    }

    fn environment(command: &mut Command, bundle: &Bundle) {
        let uid = fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0);
        command
            .current_dir(&bundle.root)
            .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path=/run/user/{uid}/bus"),
            )
            .env(
                "LD_LIBRARY_PATH",
                bundle.root.join("tools/usr/lib/x86_64-linux-gnu"),
            )
            .env(
                "PATH",
                format!(
                    "{}:{}:/usr/bin:/bin",
                    bundle.root.join("tools/usr/bin").display(),
                    bundle.root.join("tools/usr/sbin").display()
                ),
            );
    }

    pub(super) fn unit(bundle: &Bundle) -> String {
        let digest = Sha256::digest(bundle.root.as_os_str().as_encoded_bytes());
        format!(
            "remote-link-test-client-{}",
            digest[..6]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    }

    fn systemctl(bundle: &Bundle, args: &[&str]) -> Result<(bool, Vec<u8>), String> {
        let mut command = Command::new("/usr/bin/systemctl");
        command.arg("--user").args(args);
        environment(&mut command, bundle);
        capture(command, Duration::from_secs(5))
    }

    fn service_pid(bundle: &Bundle, name: &str) -> Result<Option<u32>, String> {
        let (ok, value) = systemctl(bundle, &["show", name, "--property=MainPID", "--value"])?;
        if !ok {
            return Err("无法连接桌面用户的设备服务管理器".into());
        }
        let pid = std::str::from_utf8(&value)
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .ok_or("设备服务状态无效")?;
        if pid == 0 {
            return Ok(None);
        }
        verified_process_pid(bundle, pid, Path::new("/proc"))
    }

    pub(super) fn verified_process_pid(
        bundle: &Bundle,
        pid: u32,
        proc_root: &Path,
    ) -> Result<Option<u32>, String> {
        let process = proc_root.join(pid.to_string());
        let uid = fs::metadata("/proc/self")
            .map_err(|_| "无法校验设备服务")?
            .uid();
        // MainPID can still name a process that exits between systemctl and
        // /proc. Only ENOENT is normal completion; manager/permission errors
        // and a reused PID with another executable remain hard failures.
        let executable = match fs::read_link(process.join("exe")) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("无法校验设备服务".into()),
        };
        let expected = bundle.root.join("bin/remote-link-agent/remote-link-agent");
        let command = match fs::read(process.join("cmdline")) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("无法校验设备服务".into()),
        };
        let metadata = match fs::metadata(&process) {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("无法校验设备服务".into()),
        };
        let expected_deleted = format!("{} (deleted)", expected.display());
        if metadata.uid() != uid
            || (executable != expected && executable != Path::new(&expected_deleted))
            || !command
                .split(|b| *b == 0)
                .any(|arg| arg == b"client/config.json")
        {
            return Err("发现其他设备服务，拒绝停止或接管它".into());
        }
        Ok(Some(pid))
    }

    fn health(bundle: &Bundle) -> Result<Option<Value>, String> {
        let mut command = Command::new(bundle.root.join("bin/remote-link-agent/remote-link-agent"));
        command
            .args(["--control"])
            .arg(bundle.root.join("client"))
            .arg(r#"{"op":"health"}"#);
        environment(&mut command, bundle);
        let (ok, value) = capture(command, Duration::from_secs(3))?;
        if !ok {
            return Ok(None);
        }
        let value: Value = serde_json::from_slice(&value).map_err(|_| "设备服务响应无效")?;
        if value["ok"] != true {
            return Ok(None);
        }
        Ok(Some(value))
    }

    pub(super) fn is_service_ready(bundle: &Bundle) -> Result<bool, String> {
        bundle.validate()?;
        let Some(pid) = service_pid(bundle, &unit(bundle))? else {
            return Ok(false);
        };
        let Some(value) = health(bundle)? else {
            return Ok(false);
        };
        Ok(health_decision(&value, pid)? == ServiceState::Ready)
    }

    pub(super) fn network_info(bundle: &Bundle) -> Result<NetworkInfo, String> {
        bundle.validate()?;
        let pid = service_pid(bundle, &unit(bundle))?.ok_or("设备服务未就绪")?;
        let value = health(bundle)?.ok_or("设备服务未响应")?;
        if health_decision(&value, pid)? != ServiceState::Ready {
            return Err("设备服务未就绪".into());
        }
        let physical = &value["physical"];
        let interface = physical["name"].as_str().ok_or("未提供物理网卡")?;
        if interface.is_empty()
            || interface.len() > 64
            || !interface
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            || physical["simulated"] != false
            || !Path::new("/sys/class/net")
                .join(interface)
                .join("device")
                .exists()
        {
            return Err("无法验证物理网卡".into());
        }
        let address: std::net::Ipv4Addr = physical["host"]
            .as_str()
            .ok_or("未提供本机 IP")?
            .parse()
            .map_err(|_| "本机 IP 无效")?;
        let prefix = physical["prefixlen"]
            .as_u64()
            .filter(|p| (1..=32).contains(p))
            .ok_or("网卡前缀无效")?;
        let gateway = fs::read_to_string("/proc/net/route")
            .ok()
            .and_then(|table| {
                table.lines().find_map(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    if fields.len() < 4 || fields[0] != interface || fields[1] != "00000000" {
                        return None;
                    }
                    let flags = u32::from_str_radix(fields[3], 16).ok()?;
                    let gateway = u32::from_str_radix(fields[2], 16).ok()?;
                    (flags & 3 == 3 && gateway != 0)
                        .then(|| std::net::Ipv4Addr::from(gateway.to_le_bytes()).to_string())
                })
            });
        Ok(NetworkInfo {
            interface: interface.into(),
            address: format!("{address}/{prefix}"),
            gateway,
        })
    }

    pub(super) fn network_diagnostics(bundle: &Bundle) -> Result<NetworkDiagnostics, String> {
        let info = network_info(bundle)?;
        let mut command = Command::new(bundle.root.join("bin/remote-link-agent/remote-link-agent"));
        command
            .arg("--control")
            .arg(bundle.root.join("client"))
            .arg(r#"{"op":"network-diagnostics"}"#);
        environment(&mut command, bundle);
        let (ok, output) = capture(command, Duration::from_secs(14))?;
        if !ok {
            return Err("物理网卡出口探测未完成，请检查网络后重试".into());
        }
        let value: Value = serde_json::from_slice(&output).map_err(|_| "网络诊断响应无效")?;
        diagnostic_result(info, value)
    }

    pub(super) fn diagnostic_result(
        info: NetworkInfo,
        value: Value,
    ) -> Result<NetworkDiagnostics, String> {
        if value["ok"] != true
            || value["version"] != 1
            || value["nic"].as_str() != Some(info.interface.as_str())
        {
            return Err("出口探测与当前物理网卡不一致".into());
        }
        let endpoint = |value: &Value| -> Result<(String, u64), String> {
            let items = value
                .as_array()
                .filter(|items| items.len() == 2)
                .ok_or("出口地址响应无效")?;
            let ip: std::net::Ipv4Addr = items[0]
                .as_str()
                .ok_or("出口地址无效")?
                .parse()
                .map_err(|_| "出口地址无效")?;
            let port = items[1]
                .as_u64()
                .filter(|p| (1..=65535).contains(p))
                .ok_or("出口端口无效")?;
            if ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_link_local()
            {
                return Err("出口地址无效".into());
            }
            Ok((ip.to_string(), port))
        };
        let local = endpoint(&value["source_address"])?;
        if info.address.split('/').next() != Some(local.0.as_str()) {
            return Err("探测源地址已变化，请重试".into());
        }
        let samples = value["samples"]
            .as_array()
            .filter(|s| s.len() == 3)
            .ok_or("探测样本不完整")?;
        let mut mapped = Vec::new();
        for sample in samples {
            if sample.is_null() {
                mapped.push(None);
            } else {
                let address = endpoint(&sample["address"])?;
                let rtt = sample["rtt_ms"]
                    .as_u64()
                    .filter(|v| *v <= 10_000)
                    .ok_or("探测时间无效")?;
                mapped.push(Some((address, rtt)));
            }
        }
        let (mapping, label, explanation) = match (&mapped[0], &mapped[1], &mapped[2]) {
            (Some(a), Some(b), Some(again)) if a.0 == again.0 => {
                if a.0 == b.0 && a.0 == local {
                    (
                        "no_translation",
                        "未发现地址转换",
                        "两个探测端点均观测到本机地址。",
                    )
                } else if a.0 == b.0 {
                    (
                        "endpoint_independent",
                        "端点无关映射",
                        "同一 UDP 端口访问两个探测端点，出口映射相同。",
                    )
                } else {
                    (
                        "endpoint_dependent",
                        "端点相关映射",
                        "同一 UDP 端口访问不同探测端点，出口映射不同。",
                    )
                }
            }
            (Some(_), Some(_), Some(_)) => (
                "unknown",
                "出口变化，需重测",
                "往返复测的出口发生变化，本次不能确定映射类型。",
            ),
            _ => (
                "unknown",
                "探测未完成",
                "部分探测端点没有有效响应；不能据此判定 NAT 类型或 UDP 被封锁。",
            ),
        };
        if value["mapping"].as_str() != Some(mapping) || value["filtering"] != "not_measured" {
            return Err("NAT 结论与探测样本不一致".into());
        }
        let measured_at = value["measured_at"]
            .as_i64()
            .filter(|t| (0..=300).contains(&(chrono::Utc::now().timestamp() - *t)))
            .ok_or("探测结果已过期，请重试")?;
        let first = mapped[0].as_ref().or(mapped[2].as_ref());
        let public = first
            .map(|v| format!("{}:{}", v.0 .0, v.0 .1))
            .unwrap_or_else(|| "未收到响应".into());
        let rtt_ms = first.map(|v| v.1);
        let samples_text = mapped
            .iter()
            .enumerate()
            .map(|(i, sample)| {
                let name = ["协调服务", "独立 STUN", "协调服务复测"][i];
                sample
                    .as_ref()
                    .map(|v| format!("{name}：{}:{}，{} ms", v.0 .0, v.0 .1, v.1))
                    .unwrap_or_else(|| format!("{name}：未收到有效响应"))
            })
            .collect::<Vec<_>>()
            .join("\n");
        let report = format!("物理网卡：{}\n本机地址：{}\n网关：{}\n实际出口：{public}\nNAT 映射：{label}\n\n{samples_text}\n\n{explanation}\n过滤行为未测定，不能区分完全锥形／受限锥形；结果仅代表当前采样，不保证对端可达。\n探测绑定物理网卡，不使用 VPN 或代理，不影响现有连接。",
            info.interface, info.address, info.gateway.as_deref().unwrap_or("未读取到"));
        Ok(NetworkDiagnostics {
            interface: info.interface,
            source_ip: local.0,
            nat_label: label.into(),
            rtt_ms,
            measured_at,
            report,
        })
    }

    pub(super) fn parse_session(
        value: Value,
    ) -> Result<Option<remote_link_protocol::Session>, String> {
        if value["ok"] != true {
            return Err("暂时无法恢复登录，请稍后重新打开或登录".into());
        }
        let value = value.get("session").ok_or("登录状态返回格式不兼容")?;
        if value.is_null() {
            return Ok(None);
        }
        let session: remote_link_protocol::Session =
            serde_json::from_value(value.clone()).map_err(|_| "登录状态返回格式不兼容")?;
        if session.token.len() != 64
            || !session.token.bytes().all(|c| c.is_ascii_hexdigit())
            || session.expires_at <= chrono::Utc::now().timestamp()
            || !session.account.enabled
            || session.account.id <= 0
        {
            return Err("登录状态无效，请重新登录".into());
        }
        Ok(Some(session))
    }

    pub(super) fn resume_session(
        bundle: &Bundle,
        installation_id: &str,
    ) -> Result<RestoredAccess, String> {
        parse_access(native_request(bundle, installation_id, "resume-session")?)
    }

    pub(super) fn native_request(
        bundle: &Bundle,
        installation_id: &str,
        operation: &str,
    ) -> Result<Value, String> {
        use rustix::{net::sockopt::socket_peercred, process::geteuid};
        bundle.validate()?;
        let pid = service_pid(bundle, &unit(bundle))?.ok_or("设备服务尚未就绪")?;
        let path = bundle.root.join("client/state/control.sock");
        let metadata = fs::symlink_metadata(&path).map_err(|_| "设备登录接口尚未就绪")?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != geteuid().as_raw()
            || metadata.mode() & 0o077 != 0
        {
            return Err("设备登录接口权限不安全".into());
        }
        let mut stream = UnixStream::connect(path).map_err(|_| "无法连接设备登录接口")?;
        let peer = socket_peercred(&stream).map_err(|_| "无法验证设备服务身份")?;
        if peer.uid != geteuid() || peer.pid.as_raw_nonzero().get() as u32 != pid {
            return Err("设备登录接口身份不匹配".into());
        }
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(3))))
            .map_err(|_| "无法设置登录检查超时")?;
        let request = serde_json::to_vec(&serde_json::json!({
            "op":operation, "installation_id":installation_id
        }))
        .map_err(|_| "无法准备登录检查")?;
        stream
            .write_all(&(request.len() as u32).to_be_bytes())
            .and_then(|()| stream.write_all(&request))
            .map_err(|_| "设备登录检查失败")?;
        let mut header = [0_u8; 4];
        stream
            .read_exact(&mut header)
            .map_err(|_| "设备登录检查超时")?;
        let size = u32::from_be_bytes(header) as usize;
        if size == 0 || size > 65536 {
            return Err("登录状态响应超出限制".into());
        }
        let mut response = vec![0_u8; size];
        stream
            .read_exact(&mut response)
            .map_err(|_| "设备登录检查未完成")?;
        let value = serde_json::from_slice(&response).map_err(|_| "登录状态返回格式不兼容")?;
        Ok(value)
    }

    pub(super) fn parse_access(value: Value) -> Result<RestoredAccess, String> {
        let session = parse_session(value.clone())?;
        let guest_token = match value.get("guest_token") {
            None | Some(Value::Null) => None,
            Some(Value::String(token))
                if token.strip_prefix("guest-").is_some_and(|secret| {
                    secret.len() == 64 && secret.bytes().all(|b| b.is_ascii_hexdigit())
                }) =>
            {
                Some(token.clone())
            }
            _ => return Err("本机访问凭据无效".into()),
        };
        Ok(RestoredAccess {
            session,
            guest_token,
        })
    }

    #[derive(Debug, PartialEq)]
    pub(super) enum ServiceState {
        Ready,
        ExpiredIdle,
    }

    pub(super) fn health_decision(value: &Value, pid: u32) -> Result<ServiceState, String> {
        if value["process_id"].as_u64() != Some(u64::from(pid)) {
            return Err("设备服务身份不匹配，拒绝接管".into());
        }
        if value["credential_valid"] == true {
            return Ok(ServiceState::Ready);
        }
        if value["credential_valid"] == false && value["active_connections"].as_u64() == Some(0) {
            return Ok(ServiceState::ExpiredIdle);
        }
        Err("设备服务正在使用或组件版本不兼容，不会中断现有连接".into())
    }

    fn lock(bundle: &Bundle, deadline: Instant) -> Result<File, String> {
        let path = bundle.root.join("client/state/native-start.lock");
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err("设备启动锁路径不安全".into());
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(|_| "无法取得设备启动锁")?;
        let owner = fs::metadata("/proc/self")
            .map_err(|_| "无法校验启动权限")?
            .uid();
        if file.metadata().map_err(|_| "无法校验启动锁")?.uid() != owner
            || file.metadata().map_err(|_| "无法校验启动锁")?.mode() & 0o077 != 0
        {
            return Err("设备启动锁权限不安全".into());
        }
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(50))
                }
                _ => return Err("另一窗口正在启动设备服务，请稍后重试".into()),
            }
        }
    }

    pub(super) fn run(bundle: &Bundle) -> Result<(), String> {
        bundle.validate()?;
        let deadline = Instant::now() + Duration::from_secs(35);
        let _lock = lock(bundle, deadline)?;
        let name = unit(bundle);
        if let Some(pid) = service_pid(bundle, &name)? {
            if let Some(value) = health(bundle)? {
                if health_decision(&value, pid)? == ServiceState::Ready {
                    return Ok(());
                }
                // Recovery after a HARD-expired credential only, and never
                // while a desktop/SSH/chat/LAN link exists. Normal rollover
                // does not restart either this service or its live streams.
                if !systemctl(bundle, &["stop", &name])?.0 {
                    return Err("无法恢复已过期的设备服务，现有文件已保留".into());
                }
            } else {
                return Err("已有设备服务未响应，不会自动中断它；请稍后重试".into());
            }
        }
        let mut command = Command::new("/usr/bin/systemd-run");
        let mut tool_path = std::ffi::OsString::from("PATH=");
        tool_path.push(format!(
            "{}:{}:/usr/bin:/bin",
            bundle.root.join("tools/usr/bin").display(),
            bundle.root.join("tools/usr/sbin").display()
        ));
        let mut libraries = std::ffi::OsString::from("LD_LIBRARY_PATH=");
        libraries.push(bundle.root.join("tools/usr/lib/x86_64-linux-gnu"));
        command
            .args(["--user", "--collect", "--quiet", "--unit"])
            .arg(&name)
            .arg("--working-directory")
            .arg(&bundle.root)
            .arg("--description=Remote Link 设备服务")
            .args([
                "--property=Restart=on-failure",
                "--property=RestartSec=3",
                "--property=RestartPreventExitStatus=78",
                "/usr/bin/env",
            ])
            .arg(libraries)
            .arg(tool_path)
            .arg(bundle.root.join("bin/remote-link-agent/remote-link-agent"))
            .arg("client/config.json");
        environment(&mut command, bundle);
        if !capture(command, Duration::from_secs(6))?.0 {
            return Err("设备服务未能启动，未修改原有网络和配置".into());
        }
        while Instant::now() < deadline {
            if let Some(value) = health(bundle)? {
                if value["credential_valid"] == true
                    && value["process_id"].as_u64() == service_pid(bundle, &name)?.map(u64::from)
                {
                    return Ok(());
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
        Err("设备服务启动超时，请重试；安装和配置已保留".into())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
    };
    #[test]
    fn service_exit_races_are_complete_but_reused_or_unreadable_pids_are_not() {
        let root = fixture();
        let bundle = Bundle { root: root.clone() };
        let proc_root = root.join("unit-proc");
        let process = proc_root.join("123");
        assert_eq!(
            linux::verified_process_pid(&bundle, 123, &proc_root).unwrap(),
            None
        );
        fs::create_dir_all(&process).unwrap();
        let image = root.join("bin/remote-link-agent/remote-link-agent");
        symlink(&image, process.join("exe")).unwrap();
        // A process disappearing after its executable was checked is normal.
        assert_eq!(
            linux::verified_process_pid(&bundle, 123, &proc_root).unwrap(),
            None
        );
        fs::write(process.join("cmdline"), b"agent\0client/config.json\0").unwrap();
        assert_eq!(
            linux::verified_process_pid(&bundle, 123, &proc_root).unwrap(),
            Some(123)
        );
        fs::remove_file(process.join("exe")).unwrap();
        symlink("/another/application", process.join("exe")).unwrap();
        assert!(linux::verified_process_pid(&bundle, 123, &proc_root).is_err());
        fs::remove_file(process.join("exe")).unwrap();
        symlink(&image, process.join("exe")).unwrap();
        fs::remove_file(process.join("cmdline")).unwrap();
        fs::create_dir(process.join("cmdline")).unwrap();
        assert!(linux::verified_process_pid(&bundle, 123, &proc_root).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn network_diagnostic_rejects_wrong_interface_invalid_mapping_and_fabricated_nat() {
        use serde_json::json;
        let info = || NetworkInfo {
            interface: "unit-physical".into(),
            address: "192.168.1.10/24".into(),
            gateway: Some("192.168.1.1".into()),
        };
        let sample = json!({"address":["203.0.113.42",43210],"rtt_ms":135});
        let valid = json!({"ok":true,"version":1,"nic":"unit-physical",
            "source_address":["192.168.1.10",12345], "samples":[sample,sample,sample],
            "mapping":"endpoint_independent", "filtering":"not_measured",
            "measured_at":chrono::Utc::now().timestamp()});
        let result = linux::diagnostic_result(info(), valid.clone()).unwrap();
        assert!(result.report.contains("203.0.113.42:43210") && result.report.contains("135 ms"));
        assert_eq!(result.nat_label, "端点无关映射");
        assert!(result.report.contains("过滤行为未测定"));
        assert!(result.is_current(&info()));
        for (key, replacement) in [
            ("nic", json!("tun0")),
            ("ok", json!(false)),
            ("mapping", json!("full_cone")),
            ("mapping", json!("endpoint_dependent")),
            ("source_address", json!(["10.0.0.1", 12345])),
            ("filtering", json!("unrestricted")),
            ("measured_at", json!(0)),
            ("samples", json!([sample, sample])),
        ] {
            let mut value = valid.clone();
            value[key] = replacement;
            assert!(linux::diagnostic_result(info(), value).is_err());
        }
        for mapped in [
            json!(["127.0.0.1", 1234]),
            json!(["203.0.113.42", 0]),
            json!(["203.0.113.42", 65536]),
            json!(["203.0.113.42", true]),
            json!("203.0.113.42:1234"),
        ] {
            let mut value = valid.clone();
            value["samples"][0]["address"] = mapped;
            assert!(linux::diagnostic_result(info(), value).is_err());
        }
        let mut partial = valid.clone();
        partial["samples"][1] = serde_json::Value::Null;
        partial["mapping"] = json!("unknown");
        assert_eq!(
            linux::diagnostic_result(info(), partial).unwrap().nat_label,
            "探测未完成"
        );
        let mut dependent = valid.clone();
        dependent["samples"][1]["address"][1] = json!(43211);
        dependent["mapping"] = json!("endpoint_dependent");
        assert_eq!(
            linux::diagnostic_result(info(), dependent)
                .unwrap()
                .nat_label,
            "端点相关映射"
        );
        let mut stale = result;
        stale.measured_at -= 301;
        assert!(!stale.is_current(&info()));
    }
    #[test]
    fn session_restore_requires_an_explicit_valid_server_checked_session() {
        use linux::parse_session;
        use serde_json::json;
        assert!(parse_session(json!({"ok":true,"session":null}))
            .unwrap()
            .is_none());
        assert!(parse_session(json!({"ok":true})).is_err());
        assert!(
            parse_session(json!({"ok":false,"error":"secret-must-not-reach-logs"}))
                .err()
                .unwrap()
                .to_string()
                .find("secret")
                .is_none()
        );
        let mut value = json!({"ok":true,"session":{
            "token":"a".repeat(64), "expires_at":i64::MAX,
            "account":{"id":1,"username":"unit","role":"user","enabled":true,
                "permissions":{"desktop":true,"input":true,"file_transfer":true,"lan_access":true},
                "max_devices":3}
        }});
        assert!(parse_session(value.clone()).unwrap().is_some());
        value["session"]["expires_at"] = json!(0);
        assert!(parse_session(value.clone()).is_err());
        value["session"]["expires_at"] = json!(i64::MAX);
        value["session"]["account"]["enabled"] = json!(false);
        assert!(parse_session(value.clone()).is_err());
        value["session"]["account"]["enabled"] = json!(true);
        value["session"]["token"] = json!("short-token");
        assert!(parse_session(value).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn guest_access_is_a_private_capability_not_a_fake_account_session() {
        use linux::parse_access;
        use serde_json::json;
        let token = format!("guest-{}", "a".repeat(64));
        let access = parse_access(json!({"ok":true,"session":null,"guest_token":token})).unwrap();
        assert!(access.session.is_none());
        assert!(access.guest_token.is_some());
        for invalid in [
            json!("123456"),
            json!(true),
            json!("guest-short"),
            json!("a".repeat(64)),
        ] {
            assert!(parse_access(json!({"ok":true,"session":null,"guest_token":invalid})).is_err());
        }
        assert!(parse_access(json!({"ok":false,"session":null,"guest_token":token})).is_err());
    }
    fn fixture() -> PathBuf {
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).unwrap();
        let path =
            std::env::temp_dir().join(format!("remote-link-bundle-{}", u64::from_ne_bytes(nonce)));
        for dir in [
            "bin/remote-link-agent",
            "client/state",
            "tools/usr/lib/x86_64-linux-gnu",
        ] {
            fs::create_dir_all(path.join(dir)).unwrap();
        }
        for dir in [
            "",
            "bin",
            "bin/remote-link-agent",
            "client",
            "client/state",
            "tools",
            "tools/usr",
            "tools/usr/lib",
            "tools/usr/lib/x86_64-linux-gnu",
        ] {
            fs::set_permissions(path.join(dir), fs::Permissions::from_mode(0o700)).unwrap();
        }
        for file in [
            "bin/remote-link-desktop",
            "client/config.json",
            "bin/remote-link-agent/remote-link-agent",
        ] {
            fs::write(path.join(file), b"unit-fixture").unwrap();
            fs::set_permissions(path.join(file), fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }
    #[test]
    fn direct_binary_discovers_its_own_bundle_and_keeps_existing_config() {
        let root = fixture();
        let bundle = discover(&root.join("bin/remote-link-desktop"))
            .unwrap()
            .unwrap();
        assert_eq!(bundle.directory(), root.join("client/desktop"));
        assert_eq!(
            fs::read(root.join("client/config.json")).unwrap(),
            b"unit-fixture"
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn developer_binary_does_not_launch_a_host_service() {
        let root = fixture();
        fs::write(root.join("remote-link-desktop"), b"fixture").unwrap();
        assert!(discover(&root.join("remote-link-desktop"))
            .unwrap()
            .is_none());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn missing_runtime_and_symlink_config_are_rejected_before_startup() {
        let root = fixture();
        fs::remove_file(root.join("bin/remote-link-agent/remote-link-agent")).unwrap();
        assert!(discover(&root.join("bin/remote-link-desktop")).is_err());
        fs::write(
            root.join("bin/remote-link-agent/remote-link-agent"),
            b"fixture",
        )
        .unwrap();
        fs::remove_file(root.join("client/config.json")).unwrap();
        symlink("/etc/passwd", root.join("client/config.json")).unwrap();
        assert!(discover(&root.join("bin/remote-link-desktop")).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn broadly_readable_credentials_are_not_accepted() {
        let root = fixture();
        fs::set_permissions(
            root.join("client/config.json"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(discover(&root.join("bin/remote-link-desktop")).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn unit_name_matches_retained_script_without_executing_it() {
        let bundle = Bundle {
            root: PathBuf::from("/owned/remote-link/client-pc1"),
        };
        assert_eq!(linux::unit(&bundle), "remote-link-test-client-8da75721912a");
    }

    #[test]
    fn valid_credentials_are_reused_and_live_streams_never_trigger_a_restart() {
        use linux::{health_decision, ServiceState};
        use serde_json::json;
        assert_eq!(
            health_decision(
                &json!({"process_id":123,"credential_valid":true,"active_connections":2}),
                123
            )
            .unwrap(),
            ServiceState::Ready
        );
        assert_eq!(
            health_decision(
                &json!({"process_id":123,"credential_valid":false,"active_connections":0}),
                123
            )
            .unwrap(),
            ServiceState::ExpiredIdle
        );
        for value in [
            json!({"process_id":123,"credential_valid":false,"active_connections":1}),
            json!({"process_id":123}),
            json!({"process_id":124,"credential_valid":false,"active_connections":0}),
        ] {
            assert!(health_decision(&value, 123).is_err());
        }
    }
}
