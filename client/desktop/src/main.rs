mod advertisement;
mod app;
mod bootstrap;
mod components;
mod config;
mod icons;
mod illustrations;
mod local_desktop;
mod localization;
mod payment;
mod promotion;
mod remote;
mod theme;
mod viewer;
mod worker;

use config::Config;
use eframe::egui;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut directory = None;
    let mut viewer_socket = None;
    let mut peer_id = None;
    let mut viewer_read_only = false;
    let mut viewer_quality = 7;
    let mut viewer_no_clipboard = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("Remote Link 桌面客户端\n用法: remote-link-desktop [--config-dir PATH]\n服务地址由发布者在编译时配置。登录后查看我的设备，或用设备 ID 和验证码连接伙伴。");
                return Ok(());
            }
            "--version" => {
                println!(
                    "Remote Link {} · {}",
                    env!("CARGO_PKG_VERSION"),
                    option_env!("REMOTE_LINK_BUILD_ID").unwrap_or("development")
                );
                return Ok(());
            }
            "--config-dir" => {
                directory = Some(PathBuf::from(args.next().ok_or("--config-dir 缺少路径")?))
            }
            "--viewer-socket" => {
                viewer_socket = Some(PathBuf::from(args.next().ok_or("缺少远控窗口通道")?))
            }
            "--peer-id" => peer_id = Some(args.next().ok_or("缺少目标设备 ID")?),
            "--viewer-read-only" => viewer_read_only = true,
            "--viewer-no-clipboard" => viewer_no_clipboard = true,
            "--viewer-quality" => {
                viewer_quality = args.next().ok_or("缺少画质参数")?.parse()?;
                if ![4, 7, 9].contains(&viewer_quality) {
                    return Err("会话画质无效".into());
                }
            }
            _ => return Err("未知参数，请使用 --help".into()),
        }
    }
    if let Some(socket) = viewer_socket {
        return viewer::run(
            socket,
            peer_id.ok_or("缺少目标设备 ID")?,
            viewer_read_only,
            viewer_quality,
            !viewer_no_clipboard,
        );
    }
    if peer_id.is_some() || viewer_read_only || viewer_quality != 7 || viewer_no_clipboard {
        return Err("远控窗口参数无效".into());
    }
    let bundle = bootstrap::discover(&std::env::current_exe()?)?;
    if let Some(bundle) = &bundle {
        bundle.prepare_environment();
    }
    let directory = match directory {
        Some(path) => path,
        None => match &bundle {
            Some(bundle) => bundle.directory(),
            None => Config::default_directory()?,
        },
    };
    let config = Config::load(directory, None)?;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 880.0])
            .with_min_inner_size([960.0, 640.0])
            .with_decorations(false)
            .with_maximize_button(false)
            .with_app_id("remote-link")
            .with_icon(app::icon()),
        renderer: eframe::Renderer::Glow,
        centered: true,
        persist_window: false,
        ..Default::default()
    };
    eframe::run_native(
        "Remote Link · 远程协作",
        options,
        Box::new(move |cc| {
            app::setup_style(&cc.egui_ctx);
            let mut app = app::DesktopApp::new(config);
            if let Some(bundle) = bundle {
                app.start_device_service(bundle, &cc.egui_ctx);
            }
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| format!("桌面窗口启动失败：{e}。请检查图形会话和显卡驱动。").into())
}
