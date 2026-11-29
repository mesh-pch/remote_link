//! Per-user desktop integration, scoped to this installation. No shell,
//! privilege escalation, service enablement, VPN edits or remote credentials.
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub fn autostart_directory() -> Result<PathBuf, String> {
    let root = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config")
        });
    if !root.is_absolute() {
        return Err("无法确定用户启动目录".into());
    }
    Ok(root.join("autostart"))
}

fn quoted_exec(path: &Path) -> Result<String, String> {
    let text = path
        .to_str()
        .filter(|s| !s.chars().any(char::is_control))
        .ok_or("启动路径无效")?;
    let escaped = text
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('`', "\\`")
        .replace('$', "\\$")
        .replace('%', "%%");
    // Desktop Entry string unescaping precedes the Exec argument parser.
    Ok(format!("\"{}\"", escaped.replace('\\', "\\\\")))
}

fn entry(executable: &Path, config: &Path, id: &str) -> Result<String, String> {
    entry_with_command(
        &format!(
            "{} --config-dir {}",
            quoted_exec(executable)?,
            quoted_exec(config)?
        ),
        id,
    )
}

fn entry_with_command(command: &str, id: &str) -> Result<String, String> {
    if !id
        .strip_prefix("desktop-")
        .is_some_and(|v| v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("安装身份无效".into());
    }
    Ok(format!("[Desktop Entry]\nType=Application\nName=Remote Link\nExec={command}\nTerminal=false\nStartupWMClass=remote-link\nX-GNOME-Autostart-enabled=true\nX-Remote-Link-Installation={id}\n"))
}

/// A system launcher has no --config-dir argument: it resolves the registered
/// private installation itself and applies package updates before starting it.
#[cfg(target_os = "linux")]
fn package_managed(
    home: &Path,
    executable: &Path,
    config: &Path,
    system_root: &Path,
    system_uid: u32,
) -> Result<bool, String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Registration {
        format: u8,
        bundle: PathBuf,
    }
    if !home.is_absolute() {
        return Ok(false);
    }
    let parent = home.join(".local/share/remote-link");
    let record = parent.join("installation.json");
    let mut file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(&record)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err("无法安全读取安装位置记录".into()),
    };
    let uid = rustix::process::geteuid().as_raw();
    let meta = file.metadata().map_err(|_| "无法检查安装位置记录")?;
    let parent_meta = fs::symlink_metadata(&parent).map_err(|_| "无法检查安装位置记录")?;
    if !meta.is_file()
        || meta.uid() != uid
        || meta.mode() & 0o077 != 0
        || meta.len() > 8192
        || !parent_meta.is_dir()
        || parent_meta.uid() != uid
        || parent_meta.mode() & 0o077 != 0
    {
        return Err("安装位置记录不安全".into());
    }
    for path in parent.ancestors() {
        if fs::symlink_metadata(path)
            .map_err(|_| "无法检查安装位置记录")?
            .file_type()
            .is_symlink()
        {
            return Err("安装位置记录不安全".into());
        }
    }
    let mut data = String::new();
    (&mut file)
        .take(8193)
        .read_to_string(&mut data)
        .map_err(|_| "无法读取安装位置记录")?;
    if data.len() > 8192 {
        return Err("安装位置记录无效".into());
    }
    let registration: Registration = serde_json::from_str(&data).map_err(|_| "安装位置记录无效")?;
    if registration.format != 1
        || !registration.bundle.is_absolute()
        || registration.bundle.components().any(|part| {
            matches!(
                part,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err("安装位置记录无效".into());
    }
    if registration.bundle.join("bin/remote-link-desktop") != executable
        || registration.bundle.join("client/desktop") != config
    {
        return Ok(false);
    }
    let launcher = system_root.join("usr/bin/remote-link");
    let target = system_root.join("usr/lib/remote-link/bin/remote-link-agent/remote-link-agent");
    let link_meta = fs::symlink_metadata(&launcher).map_err(|_| "系统安装包启动入口不可用")?;
    let target_meta = fs::symlink_metadata(&target).map_err(|_| "系统安装包启动入口不可用")?;
    if !link_meta.file_type().is_symlink()
        || link_meta.uid() != system_uid
        || !target_meta.is_file()
        || target_meta.uid() != system_uid
        || target_meta.mode() & 0o022 != 0
        || target_meta.mode() & 0o111 == 0
        || fs::canonicalize(&launcher).map_err(|_| "系统安装包启动入口不可用")? != target
    {
        return Err("系统安装包启动入口不安全".into());
    }
    for directory in [launcher.parent().unwrap(), target.parent().unwrap()] {
        for path in directory.ancestors() {
            let meta = fs::symlink_metadata(path).map_err(|_| "无法检查系统安装包启动入口")?;
            if !meta.is_dir() || meta.uid() != system_uid || meta.mode() & 0o022 != 0 {
                return Err("系统安装包启动入口不安全".into());
            }
            if path == system_root {
                break;
            }
        }
    }
    Ok(true)
}

pub fn set_autostart(
    directory: &Path,
    executable: &Path,
    config: &Path,
    id: &str,
    enabled: bool,
) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (directory, executable, config, id, enabled);
        return Err("本平台启动管理尚未交付".into());
    }
    #[cfg(target_os = "linux")]
    {
        // Removing our exact entry never launches the package. It must remain
        // possible even when the package launcher or registration is damaged.
        if !enabled {
            return set_autostart_entry(directory, executable, config, id, false, true);
        }
        let managed = package_managed(
            &PathBuf::from(std::env::var_os("HOME").unwrap_or_default()),
            executable,
            config,
            Path::new("/"),
            0,
        )?;
        set_autostart_entry(directory, executable, config, id, enabled, managed)
    }
}

#[cfg(target_os = "linux")]
fn safe_autostart_directory(meta: &fs::Metadata, uid: u32, egid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    if !meta.is_dir() || meta.file_type().is_symlink() || meta.uid() != uid {
        return false;
    }
    if meta.mode() & 0o002 != 0 {
        return false;
    }
    if meta.mode() & 0o020 != 0 {
        return uid != 0 && meta.gid() == uid && meta.gid() == egid;
    }
    true
}

#[cfg(target_os = "linux")]
fn set_autostart_entry(
    directory: &Path,
    executable: &Path,
    config: &Path,
    id: &str,
    enabled: bool,
    managed: bool,
) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    let uid = rustix::process::geteuid().as_raw();
    let egid = rustix::process::getegid().as_raw();
    let legacy = entry(executable, config, id)?;
    let content = if managed {
        entry_with_command("/usr/bin/remote-link", id)?
    } else {
        legacy.clone()
    };
    for path in [directory, directory.parent().ok_or("启动目录无效")?] {
        match fs::symlink_metadata(path) {
            Ok(meta) if !safe_autostart_directory(&meta, uid, egid) => {
                return Err("用户启动目录不安全".into())
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("无法检查用户启动目录".into()),
        }
    }
    let name = format!("remote-link-{}.desktop", &id[8..]);
    let path = directory.join(name);
    let mut migrate = None;
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !meta.is_file()
                || meta.file_type().is_symlink()
                || meta.uid() != uid
                || meta.mode() & 0o022 != 0
                || meta.len() > 8192
            {
                return Err("启动位置已有其他文件，未覆盖".into());
            }
            let existing = fs::read_to_string(&path).map_err(|_| "无法检查启动文件")?;
            if existing != content && !(managed && existing == legacy) {
                return Err("启动位置已有其他文件，未覆盖".into());
            }
            if !enabled {
                fs::remove_file(&path).map_err(|_| "无法关闭开机启动")?;
                return Ok(());
            }
            if existing == content {
                return Ok(());
            }
            migrate = Some(meta);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("无法检查启动文件".into()),
    }
    if !enabled {
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(|_| "无法创建用户启动目录")?;
    let meta = fs::symlink_metadata(directory).map_err(|_| "无法检查用户启动目录")?;
    if !safe_autostart_directory(&meta, uid, egid) {
        return Err("用户启动目录不安全".into());
    }
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| "随机数不可用")?;
    let temp = directory.join(format!(
        ".remote-link-{}.tmp",
        random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));
    let result = (|| -> Result<(), String> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|_| "无法创建启动文件")?;
        file.write_all(content.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|_| "无法保存启动文件")?;
        if let Some(original) = &migrate {
            let current = fs::symlink_metadata(&path).map_err(|_| "启动位置发生变化，未覆盖")?;
            if current.dev() != original.dev()
                || current.ino() != original.ino()
                || fs::read_to_string(&path).map_err(|_| "无法检查启动文件")? != legacy
            {
                return Err("启动位置发生变化，未覆盖".into());
            }
            // Only remove the exact old entry. The following exclusive link
            // must never overwrite a newly-created foreign entry.
            fs::remove_file(&path).map_err(|_| "无法迁移开机启动")?;
        }
        // link refuses a concurrent foreign entry; rename could overwrite it.
        fs::hard_link(&temp, &path).map_err(|_| "启动位置发生变化，未覆盖")?;
        Ok(())
    })();
    let _ = fs::remove_file(temp);
    result
}

fn variant_string(value: &str) -> String {
    format!(
        "'{}'",
        value
            .replace('\\', "\\\\")
            .replace('\'', "\\'")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
    )
}

/// Only app-generated generic events: never message text, codes or tokens.
pub fn notify(bundle: &crate::bootstrap::Bundle, title: &str, body: &str) -> Result<(), String> {
    let tool = bundle.root.join("tools/usr/bin/gdbus");
    if !tool.is_file() || tool.is_symlink() {
        return Err("安装包缺少通知组件，请更新安装包".into());
    }
    if title.chars().count() > 128 || body.chars().count() > 256 {
        return Err("通知内容超出限制".into());
    }
    let mut child = Command::new(tool)
        .args([
            "call",
            "--session",
            "--timeout",
            "3",
            "--dest",
            "org.freedesktop.Notifications",
            "--object-path",
            "/org/freedesktop/Notifications",
            "--method",
            "org.freedesktop.Notifications.Notify",
            "Remote Link",
            "0",
            "",
            &variant_string(title),
            &variant_string(body),
            "[]",
            "{}",
            "4000",
        ])
        .env(
            "LD_LIBRARY_PATH",
            bundle.root.join("tools/usr/lib/x86_64-linux-gnu"),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "无法启动系统通知")?;
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(())
                } else {
                    Err("桌面通知服务不可用，请检查系统通知权限".into())
                }
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("系统通知超时，请重试".into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "desktop-0123456789abcdef0123456789abcdef";
    #[test]
    fn desktop_exec_is_not_shell_and_escapes_paths_and_field_codes() {
        let row = entry(
            Path::new("/private/a $`%\"/app"),
            Path::new("/private/config"),
            ID,
        )
        .unwrap();
        assert!(row.contains("\\\\$\\\\`%%\\\\\""));
        assert!(!row.contains("sh -c"));
        assert!(entry(Path::new("/a\n/evil"), Path::new("/b"), ID).is_err());
        assert!(entry(Path::new("/a"), Path::new("/b"), "foreign").is_err());
    }
    #[test]
    fn notification_strings_are_quoted_not_interpreted_as_variant_data() {
        assert_eq!(variant_string("a'\\b\nc"), "'a\\'\\\\b\\nc'");
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn autostart_creates_and_removes_only_this_installation_and_keeps_foreign_entries() {
        let root = std::env::temp_dir().join(format!(
            "remote-link-autostart-{}",
            getrandom::u64().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let dir = root.join("autostart");
        let exe = Path::new("/private/app");
        let cfg = Path::new("/private/config");
        set_autostart(&dir, exe, cfg, ID, true).unwrap();
        let file = dir.join(format!("remote-link-{}.desktop", &ID[8..]));
        assert!(fs::read_to_string(&file)
            .unwrap()
            .contains("Exec=\"/private/app\""));
        set_autostart(&dir, exe, cfg, ID, true).unwrap();
        set_autostart(&dir, exe, cfg, ID, false).unwrap();
        assert!(!file.exists());
        fs::write(&file, "foreign entry").unwrap();
        assert!(set_autostart(&dir, exe, cfg, ID, false).is_err());
        assert!(set_autostart(&dir, exe, cfg, ID, true).is_err());
        assert_eq!(fs::read_to_string(file).unwrap(), "foreign entry");
        fs::remove_dir_all(root).unwrap();
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn autostart_rejects_symlinks_and_never_changes_other_applications() {
        let root = std::env::temp_dir().join(format!(
            "remote-link-autostart-{}",
            getrandom::u64().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let actual = root.join("other");
        fs::create_dir(&actual).unwrap();
        let dir = root.join("autostart");
        std::os::unix::fs::symlink(&actual, &dir).unwrap();
        assert!(set_autostart(&dir, Path::new("/app"), Path::new("/config"), ID, true).is_err());
        assert_eq!(fs::read_dir(actual).unwrap().count(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    fn managed_fixture() -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = std::env::temp_dir().join(format!(
            "remote-link-managed-autostart-{}",
            getrandom::u64().unwrap()
        ));
        let home = root.join("home");
        let bundle = home.join("private-installation");
        let system = root.join("system");
        let parent = home.join(".local/share/remote-link");
        fs::create_dir_all(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let record = parent.join("installation.json");
        fs::write(
            &record,
            serde_json::to_vec(&serde_json::json!({"format": 1, "bundle": bundle})).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
        let target = system.join("usr/lib/remote-link/bin/remote-link-agent/remote-link-agent");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::create_dir_all(system.join("usr/bin")).unwrap();
        for directory in [
            parent.as_path(),
            target.parent().unwrap(),
            system.join("usr/bin").as_path(),
        ] {
            for path in directory.ancestors() {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
                if path == root {
                    break;
                }
            }
        }
        fs::write(&target, "test launcher").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(
            "../lib/remote-link/bin/remote-link-agent/remote-link-agent",
            system.join("usr/bin/remote-link"),
        )
        .unwrap();
        (root, home, bundle, system)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_autostart_requires_exact_private_registration_and_trusted_launcher() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let (root, home, bundle, system) = managed_fixture();
        let exe = bundle.join("bin/remote-link-desktop");
        let config = bundle.join("client/desktop");
        let uid = rustix::process::geteuid().as_raw();
        let check = || package_managed(&home, &exe, &config, &system, uid);
        assert_eq!(check(), Ok(true));
        assert_eq!(
            package_managed(&home, Path::new("/other/app"), &config, &system, uid),
            Ok(false)
        );
        assert_eq!(
            package_managed(&home, &exe, Path::new("/other/config"), &system, uid),
            Ok(false)
        );
        assert!(package_managed(&home, &exe, &config, &system, uid.wrapping_add(1)).is_err());
        let record = home.join(".local/share/remote-link/installation.json");
        let original = fs::read(&record).unwrap();
        fs::set_permissions(&record, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(check().is_err());
        fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(
            &record,
            serde_json::to_vec(
                &serde_json::json!({"format": 1, "bundle": bundle, "foreign": true}),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(check().is_err());
        fs::remove_file(&record).unwrap();
        assert_eq!(check(), Ok(false));
        let saved = root.join("saved-registration");
        fs::write(&saved, original).unwrap();
        symlink(&saved, &record).unwrap();
        assert!(check().is_err());
        fs::remove_file(&record).unwrap();
        fs::rename(&saved, &record).unwrap();
        fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
        let launcher = system.join("usr/bin/remote-link");
        fs::remove_file(&launcher).unwrap();
        symlink(&exe, &launcher).unwrap();
        assert!(check().is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_autostart_rejects_writable_and_symlinked_package_target_parents() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let (root, home, bundle, system) = managed_fixture();
        let check = || {
            package_managed(
                &home,
                &bundle.join("bin/remote-link-desktop"),
                &bundle.join("client/desktop"),
                &system,
                rustix::process::geteuid().as_raw(),
            )
        };
        let parent = system.join("usr/lib/remote-link/bin");
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(check().is_err());
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(check(), Ok(true));
        let moved = system.join("saved-bin");
        fs::rename(&parent, &moved).unwrap();
        symlink(&moved, &parent).unwrap();
        assert!(check().is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_autostart_migrates_or_removes_exact_owned_entries_without_enabling_absent_entries() {
        use std::os::unix::fs::PermissionsExt;
        let (root, home, bundle, _) = managed_fixture();
        let dir = home.join("autostart");
        let exe = bundle.join("bin/remote-link-desktop");
        let config = bundle.join("client/desktop");
        let file = dir.join(format!("remote-link-{}.desktop", &ID[8..]));
        let set = |enabled, managed| set_autostart_entry(&dir, &exe, &config, ID, enabled, managed);
        set(false, true).unwrap();
        assert!(!dir.exists());
        set(true, false).unwrap();
        let legacy = fs::read_to_string(&file).unwrap();
        assert_eq!(legacy, entry(&exe, &config, ID).unwrap());
        set(true, true).unwrap();
        let managed = fs::read_to_string(&file).unwrap();
        assert_eq!(
            managed,
            entry_with_command("/usr/bin/remote-link", ID).unwrap()
        );
        assert!(!managed.contains("--config-dir"));
        set(true, true).unwrap();
        assert!(set(false, false).is_err());
        // The public removal path needs neither the fixture's system launcher
        // nor its registration to be installed in the running user's HOME.
        set_autostart(&dir, &exe, &config, ID, false).unwrap();
        assert!(!file.exists());
        fs::write(&file, &legacy).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        set_autostart(&dir, &exe, &config, ID, false).unwrap();
        assert!(!file.exists());
        for foreign in [
            legacy.replace("Terminal=false", "Terminal=true"),
            managed.replace(ID, "desktop-ffffffffffffffffffffffffffffffff"),
        ] {
            fs::write(&file, &foreign).unwrap();
            assert!(set(true, true).is_err());
            assert!(set(false, true).is_err());
            assert_eq!(fs::read_to_string(&file).unwrap(), foreign);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn autostart_allows_0775_user_private_group_and_rejects_world_or_shared_group_write() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = std::env::temp_dir().join(format!(
            "remote-link-autostart-0775-{}",
            getrandom::u64().unwrap()
        ));
        let config_home = root.join(".config");
        let dir = config_home.join("autostart");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&config_home, fs::Permissions::from_mode(0o775)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o775)).unwrap();

        let meta = fs::symlink_metadata(&dir).unwrap();
        assert!(!safe_autostart_directory(&meta, 0, 0));
        assert!(!safe_autostart_directory(
            &meta,
            meta.uid(),
            meta.gid().wrapping_add(1)
        ));
        assert!(!safe_autostart_directory(
            &meta,
            meta.uid().wrapping_add(1),
            meta.gid()
        ));

        let uid = rustix::process::geteuid().as_raw();
        let egid = rustix::process::getegid().as_raw();
        let exe = Path::new("/private/app");
        let cfg = Path::new("/private/config");
        let file = dir.join(format!("remote-link-{}.desktop", &ID[8..]));
        if uid != 0 && uid == egid && meta.gid() == uid {
            assert!(safe_autostart_directory(&meta, uid, egid));
            set_autostart(&dir, exe, cfg, ID, true).unwrap();
            assert_eq!(fs::symlink_metadata(&file).unwrap().mode() & 0o777, 0o600);
            assert_eq!(fs::symlink_metadata(&dir).unwrap().mode() & 0o777, 0o775);
            set_autostart(&dir, exe, cfg, ID, false).unwrap();
            assert!(!file.exists());
        }

        // World-writable directories must always be rejected even for private groups.
        for bad_mode in [0o777, 0o757, 0o702] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(!safe_autostart_directory(
                &fs::symlink_metadata(&dir).unwrap(),
                uid,
                egid
            ));
            assert_eq!(
                set_autostart(&dir, exe, cfg, ID, true),
                Err("用户启动目录不安全".into())
            );
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&config_home, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            set_autostart(&dir, exe, cfg, ID, true),
            Err("用户启动目录不安全".into())
        );
        fs::set_permissions(&config_home, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
