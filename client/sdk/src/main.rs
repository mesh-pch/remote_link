use remote_link_client::{Client, Result};
use remote_link_protocol::Session;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

#[derive(Serialize, Deserialize)]
struct State {
    server: String,
    device_id: String,
    session: Option<Session>,
}
fn main() {
    if let Err(error) = run() {
        eprintln!("错误：{error}");
        std::process::exit(1);
    }
}
fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut server = "http://127.0.0.1:32116".to_owned();
    let mut directory = "data/client".to_owned();
    let mut stdin_password = false;
    let mut positional = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--server" => server = args.next().ok_or("--server 缺少地址")?,
            "--state-dir" => directory = args.next().ok_or("--state-dir 缺少路径")?,
            "--password-stdin" => stdin_password = true,
            "--help" | "-h" => {
                help();
                return Ok(());
            }
            _ if arg.starts_with('-') => return Err("未知参数，使用 --help 查看帮助".into()),
            _ => positional.push(arg),
        }
    }
    if positional.is_empty() {
        help();
        return Ok(());
    }
    let client = Client::new(&server)?;
    let path = Path::new(&directory).join("session.json");
    let mut state = load(&path, client.address())?;
    match positional[0].as_str() {
        "register" | "login" if positional.len() == 2 => {
            if state.session.is_some() {
                return Err("本客户端已有会话，请先执行 logout 再切换账户".into());
            }
            // Persist the installation ID before allocating a remote device slot.
            // A failed local write must not leave an unrecoverable new session.
            save(&path, &state)?;
            let password = if stdin_password {
                let mut value = String::new();
                std::io::stdin().take(130).read_to_string(&mut value)?;
                value.trim_end_matches(['\r', '\n']).to_owned()
            } else {
                rpassword::prompt_password("密码（不回显）：")?
            };
            if positional[0] == "register" {
                client.request(
                    "POST",
                    "/v1/register",
                    None,
                    Some(json!({"username":positional[1],"password":password})),
                )?;
                println!("注册成功，请执行 login 登录。新账户默认最多登录 1 台设备。");
            } else {
                let value=client.request("POST","/v1/login",None,Some(json!({"username":positional[1],"password":password,"device_id":state.device_id})))?;
                let session: Session = serde_json::from_value(value)?;
                state.session = Some(session);
                if let Err(error) = save(&path, &state) {
                    if let Some(session) = state.session.as_ref() {
                        let _ = client.request(
                            "POST",
                            "/v1/logout",
                            Some(&session.token),
                            Some(json!({})),
                        );
                    }
                    return Err(error);
                }
                let account = &state.session.as_ref().ok_or("会话保存失败")?.account;
                println!(
                    "登录成功：{}，设备上限 {}。令牌保存到本机私有文件，不会打印。",
                    account.username, account.max_devices
                );
            }
        }
        "me" | "devices" | "plans" | "orders" if positional.len() == 1 => {
            let token = &state.session.as_ref().ok_or("请先登录")?.token;
            let value =
                client.request("GET", &format!("/v1/{}", positional[0]), Some(token), None)?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        "order" if positional.len() == 2 => {
            let token = &state.session.as_ref().ok_or("请先登录")?.token;
            let value = client.request(
                "POST",
                "/v1/orders",
                Some(token),
                Some(json!({"plan_id":positional[1]})),
            )?;
            println!(
                "待核验订单（没有自动扣款）：\n{}",
                serde_json::to_string_pretty(&value)?
            );
        }
        "logout" if positional.len() == 1 => {
            if let Some(session) = state.session.as_ref() {
                if let Err(error) =
                    client.request("POST", "/v1/logout", Some(&session.token), Some(json!({})))
                {
                    eprintln!("警告：服务端注销未确认（{error}）。请在后台撤销该设备，会话也会在 8 小时后过期。");
                }
            }
            state.session = None;
            save(&path, &state)?;
            println!("本机登录信息已清除");
        }
        _ => return Err("命令不正确，使用 --help 查看帮助".into()),
    }
    Ok(())
}
fn help() {
    println!("Remote Link 客户端（账户 CLI 原型）\n\nremote-link-client [--server URL] [--state-dir PATH] register USER\nremote-link-client [--server URL] [--state-dir PATH] login USER\nremote-link-client me|devices|plans|orders|logout\nremote-link-client order PLAN_ID\n\n密码交互输入；--password-stdin 仅供自动化测试。尚未实现远程桌面或内网隧道。");
}
fn random_id() -> Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "无法获取系统随机数")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
fn load(path: &Path, server: &str) -> Result<State> {
    if !path.exists() {
        return Ok(State {
            server: server.into(),
            device_id: random_id()?,
            session: None,
        });
    }
    if !fs::symlink_metadata(path)?.is_file() {
        return Err("会话路径必须是普通文件".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
            return Err("会话文件权限过宽，请设置 chmod 600".into());
        }
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(16385).read_to_end(&mut bytes)?;
    if bytes.len() > 16384 {
        return Err("会话文件过大".into());
    }
    let state: State = serde_json::from_slice(&bytes)?;
    if state.server != server {
        return Err("状态目录属于其他服务器，请使用不同的 --state-dir".into());
    }
    Ok(state)
}
fn save(path: &Path, state: &State) -> Result<()> {
    let parent = path.parent().ok_or("无效状态目录")?;
    if !parent.exists() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }
    let temporary = parent.join(format!(".{}.session.json", random_id()?));
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<()> {
        let mut file = options.open(&temporary)?;
        file.write_all(&serde_json::to_vec(state)?)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
