#[cfg(target_os = "linux")]
fn run() -> remote_link_capture::Result<()> {
    use remote_link_capture::{invalid, rfb, x11::Capture, Desktop};
    use rustix::{net::sockopt::socket_peercred, process::geteuid};
    use std::{
        env, fs,
        os::unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::UnixListener,
        },
        path::PathBuf,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--check" {
        let mut capture = Capture::new()?;
        capture.dimensions()?;
        capture.cursor()?;
        println!("[桌面] 本机 X11 采集和输入接口检查通过");
        return Ok(());
    }
    if !(1..=2).contains(&args.len()) {
        return Err(invalid("expected an owner-only Unix socket path").into());
    }
    let path = PathBuf::from(&args[0]);
    let view_path = args.get(1).map(PathBuf::from);
    let parent = path
        .parent()
        .ok_or_else(|| invalid("socket requires a private parent"))?;
    let metadata = fs::symlink_metadata(parent)?;
    if !path.is_absolute()
        || !metadata.is_dir()
        || metadata.uid() != geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
        || fs::canonicalize(parent)? != parent
    {
        return Err(invalid("unsafe capture socket directory").into());
    }
    if let Ok(metadata) = fs::symlink_metadata(&path) {
        if !metadata.file_type().is_socket() || metadata.uid() != geteuid().as_raw() {
            return Err(invalid("unsafe existing capture socket").into());
        }
        return Err(invalid("capture socket already exists").into());
    }
    Capture::new()?.dimensions()?;
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let active = Arc::new(AtomicUsize::new(0));
    if let Some(view_path) = view_path {
        if !view_path.is_absolute()
            || view_path.parent() != Some(parent)
            || view_path == path
            || fs::symlink_metadata(&view_path).is_ok()
        {
            return Err(invalid("unsafe read-only capture socket").into());
        }
        let view_listener = UnixListener::bind(&view_path)?;
        fs::set_permissions(&view_path, fs::Permissions::from_mode(0o600))?;
        let active = active.clone();
        std::thread::Builder::new()
            .name("remote-link-view-capture".into())
            .spawn(move || {
                for stream in view_listener.incoming().flatten() {
                    if !socket_peercred(&stream)
                        .is_ok_and(|credentials| credentials.uid == geteuid())
                    {
                        continue;
                    }
                    if active
                        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                            (count < 2).then_some(count + 1)
                        })
                        .is_err()
                    {
                        continue;
                    }
                    let count = active.clone();
                    std::thread::spawn(move || {
                        // Server-side enforcement cannot be bypassed by changing
                        // a controller toggle or sending crafted RFB messages.
                        if Capture::new()
                            .and_then(|capture| rfb::serve_with_access(stream, capture, true))
                            .is_err()
                        {
                            eprintln!("[桌面] 只查看会话已结束；采集服务继续运行");
                        }
                        count.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            })?;
    }
    println!("[桌面] 原生 X11 采集已就绪；仅本机专用 Unix 接口");
    for stream in listener.incoming().flatten() {
        if !socket_peercred(&stream).is_ok_and(|credentials| credentials.uid == geteuid())
            || active
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                    (count < 2).then_some(count + 1)
                })
                .is_err()
        {
            continue;
        }
        let count = Arc::clone(&active);
        std::thread::spawn(move || {
            // Each authorized desktop owns its X connection, frame buffers,
            // clipboard window and held keys; closing it drops all resources.
            if let Err(error) = Capture::new().and_then(|capture| rfb::serve(stream, capture)) {
                eprintln!(
                    "[桌面] 单个会话已结束 ({})；采集服务继续运行",
                    remote_link_capture::session_error(error.as_ref())
                );
            }
            count.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn run() -> remote_link_capture::Result<()> {
    Err(
        remote_link_capture::invalid("native capture backend currently supports Linux X11 only")
            .into(),
    )
}

fn main() {
    if run().is_err() {
        eprintln!("[桌面] 原生采集启动失败；请检查本机图形会话和专用 socket 权限");
        std::process::exit(1);
    }
}
