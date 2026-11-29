//! Non-secret preferences and account-scoped recent IDs. No access credentials.
use remote_link_client::{Client, Result};
use serde::{Deserialize, Serialize};
use std::{env, fs, io::Write, path::PathBuf};

// Product builds bake their service URL into the executable. The loopback
// default is the local authenticated account agent, not a UI setting.
pub const DEFAULT_SERVER: &str = match option_env!("REMOTE_LINK_SERVER_URL") {
    Some(value) => value,
    None => "http://127.0.0.1:32116/",
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    #[serde(skip_serializing, default)]
    pub server: String, // accepts legacy files, but never uses their server URL
    pub installation_id: String,
}

pub struct Config {
    pub directory: PathBuf,
    pub preferences: Preferences,
    pub recent: Vec<RecentDevice>,
    pub local: LocalSettings,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    #[default]
    Chinese,
    English,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Appearance {
    #[default]
    Light,
    Dark,
}

/// User-selected OS/UI preferences. Never an authentication or network policy.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LocalSettings {
    pub launch_at_login: bool,
    pub notifications: bool,
    pub background: bool,
    pub language: Language,
    pub appearance: Appearance,
}

impl Default for LocalSettings {
    fn default() -> Self {
        Self {
            launch_at_login: false,
            notifications: false,
            background: true,
            language: Language::Chinese,
            appearance: Appearance::Light,
        }
    }
}

/// Local history is navigation, never an access capability. No passwords,
/// verification codes, private keys or session tokens can be serialized here.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecentDevice {
    pub device_id: String,
    pub name: String,
    pub connected_at: i64,
    pub account_id: Option<i64>,
}

impl Config {
    pub fn default_directory() -> Result<PathBuf> {
        #[cfg(target_os = "windows")]
        {
            return Ok(PathBuf::from(
                env::var_os("APPDATA").ok_or("找不到用户配置目录，请使用 --config-dir")?,
            )
            .join("RemoteLink"));
        }
        #[cfg(target_os = "macos")]
        {
            return Ok(PathBuf::from(
                env::var_os("HOME").ok_or("找不到用户配置目录，请使用 --config-dir")?,
            )
            .join("Library/Application Support/RemoteLink"));
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            if let Some(path) = env::var_os("XDG_CONFIG_HOME").filter(|p| !p.is_empty()) {
                let path = PathBuf::from(path);
                if path.is_absolute() {
                    return Ok(path.join("remote-link"));
                }
            }
            Ok(
                PathBuf::from(
                    env::var_os("HOME").ok_or("找不到用户配置目录，请使用 --config-dir")?,
                )
                .join(".config/remote-link"),
            )
        }
    }

    pub fn load(directory: PathBuf, server: Option<String>) -> Result<Self> {
        match fs::symlink_metadata(&directory) {
            Ok(meta) if !meta.is_dir() || meta.file_type().is_symlink() => {
                return Err("配置目录不能是符号链接或普通文件".into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir_all(&directory)?,
            Err(e) => return Err(e.into()),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        }
        let path = directory.join("desktop.json");
        let mut preferences: Preferences = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 8192 {
                    return Err("客户端配置不是普通文件或文件过大".into());
                }
                serde_json::from_slice(&fs::read(path)?)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Preferences {
                server: DEFAULT_SERVER.into(),
                installation_id: format!("desktop-{}", random_id()?),
            },
            Err(e) => return Err(e.into()),
        };
        if !preferences.installation_id.starts_with("desktop-")
            || preferences.installation_id.len() != 40
            || !preferences.installation_id[8..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err("客户端安装 ID 已损坏；请保留文件并使用新的 --config-dir".into());
        }
        preferences.server = DEFAULT_SERVER.into();
        #[cfg(test)]
        if let Some(server) = server {
            preferences.server = server;
        }
        #[cfg(not(test))]
        if server.is_some() {
            return Err("服务地址固定在编译配置中，不支持运行时修改".into());
        }
        preferences.server = Client::new(preferences.server.trim())?.address().into();
        let config = Self {
            recent: Self::load_recent(&directory)?,
            local: Self::load_local(&directory)?,
            directory,
            preferences,
        };
        config.save()?;
        Ok(config)
    }

    pub fn load_local(directory: &std::path::Path) -> Result<LocalSettings> {
        let path = directory.join("ui-settings.json");
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LocalSettings::default())
            }
            Err(e) => return Err(e.into()),
        };
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 4096 {
            return Err("应用偏好文件不安全".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != fs::metadata(directory)?.uid() || meta.mode() & 0o077 != 0 {
                return Err("应用偏好文件权限不安全".into());
            }
        }
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    }

    pub fn save_local(&mut self, settings: LocalSettings) -> Result<()> {
        let path = self.directory.join("ui-settings.json");
        if fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file() || m.file_type().is_symlink()) {
            return Err("应用偏好路径不安全".into());
        }
        let temp = self.directory.join(format!(".ui-{}.tmp", random_id()?));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let result = (|| -> Result<()> {
            let mut file = options.open(&temp)?;
            file.write_all(&serde_json::to_vec_pretty(&settings)?)?;
            file.sync_all()?;
            fs::rename(&temp, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result?;
        self.local = settings;
        Ok(())
    }

    fn load_recent(directory: &std::path::Path) -> Result<Vec<RecentDevice>> {
        let path = directory.join("recent-devices.json");
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e.into()),
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 16384 {
            return Err("最近连接文件不是安全的普通文件".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o077 != 0 || meta.uid() != fs::metadata(directory)?.uid() {
                return Err("最近连接文件的权限不安全".into());
            }
        }
        let recent: Vec<RecentDevice> = serde_json::from_slice(&fs::read(path)?)?;
        if recent.len() > 24
            || recent.iter().any(|d| {
                !crate::remote::valid_id(&d.device_id)
                    || d.name.chars().count() > 64
                    || d.name.chars().any(char::is_control)
            })
        {
            return Err("最近连接记录无效".into());
        }
        Ok(recent)
    }

    pub fn remember_connection(
        &mut self,
        device_id: String,
        name: String,
        account_id: Option<i64>,
    ) -> Result<()> {
        if !crate::remote::valid_id(&device_id) {
            return Err("设备 ID 无效".into());
        }
        let before = self.recent.clone();
        self.recent
            .retain(|r| r.device_id != device_id || r.account_id != account_id);
        self.recent.insert(
            0,
            RecentDevice {
                device_id,
                name: name.chars().filter(|c| !c.is_control()).take(64).collect(),
                connected_at: chrono::Utc::now().timestamp(),
                account_id,
            },
        );
        self.recent.truncate(24);
        if let Err(error) = self.save_recent() {
            self.recent = before;
            return Err(error);
        }
        Ok(())
    }

    pub fn clear_recent(&mut self, account_id: Option<i64>) -> Result<()> {
        let before = self.recent.clone();
        self.recent.retain(|r| r.account_id != account_id);
        if let Err(error) = self.save_recent() {
            self.recent = before;
            return Err(error);
        }
        Ok(())
    }

    fn save_recent(&self) -> Result<()> {
        let path = self.directory.join("recent-devices.json");
        if fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file() || m.file_type().is_symlink()) {
            return Err("最近连接路径不安全".into());
        }
        let temp = self.directory.join(format!(".recent-{}.tmp", random_id()?));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let result = (|| -> Result<()> {
            let mut file = options.open(&temp)?;
            file.write_all(&serde_json::to_vec(&self.recent)?)?;
            file.sync_all()?;
            fs::rename(&temp, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }

    fn save(&self) -> Result<()> {
        let temp = self
            .directory
            .join(format!(".desktop-{}.tmp", random_id()?));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let result = (|| -> Result<()> {
            let mut file = options.open(&temp)?;
            file.write_all(&serde_json::to_vec_pretty(&self.preferences)?)?;
            file.sync_all()?;
            fs::rename(&temp, self.directory.join("desktop.json"))?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}

fn random_id() -> Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "系统随机数不可用")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_preferences_persist_without_identity_or_account_credentials() -> Result<()> {
        let directory = env::temp_dir().join(format!("remote-link-local-{}", random_id()?));
        let mut config = Config::load(directory.clone(), None)?;
        let identity = config.preferences.installation_id.clone();
        let settings = LocalSettings {
            notifications: true,
            background: false,
            appearance: Appearance::Dark,
            language: Language::English,
            ..Default::default()
        };
        config.save_local(settings.clone())?;
        let loaded = Config::load(directory.clone(), None)?;
        assert!(loaded.local == settings);
        assert_eq!(loaded.preferences.installation_id, identity);
        let row: serde_json::Value =
            serde_json::from_slice(&fs::read(directory.join("ui-settings.json"))?)?;
        assert_eq!(row.as_object().unwrap().len(), 5);
        assert!(row.get("token").is_none() && row.get("password").is_none());
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn local_preferences_reject_symlinks_unknown_values_and_unsafe_permissions() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let directory = env::temp_dir().join(format!("remote-link-local-{}", random_id()?));
        let mut config = Config::load(directory.clone(), None)?;
        let path = directory.join("ui-settings.json");
        std::os::unix::fs::symlink("/dev/null", &path)?;
        assert!(config.save_local(LocalSettings::default()).is_err());
        assert!(Config::load_local(&directory).is_err());
        fs::remove_file(&path)?;
        fs::write(&path, br#"{"language":"invented"}"#)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert!(Config::load_local(&directory).is_err());
        fs::write(&path, b"{}")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(Config::load_local(&directory).is_err());
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[test]
    fn recent_devices_are_bounded_account_scoped_navigation_without_credentials() -> Result<()> {
        let directory = env::temp_dir().join(format!("remote-link-recent-{}", random_id()?));
        let mut config = Config::load(directory.clone(), None)?;
        config.remember_connection("123456789".into(), "Guest device".into(), None)?;
        config.remember_connection("123456789".into(), "Account device".into(), Some(1))?;
        config.remember_connection("123456789".into(), "Updated\nname".into(), Some(1))?;
        assert_eq!(config.recent.len(), 2);
        assert_eq!(config.recent[0].name, "Updatedname");
        config.clear_recent(Some(1))?;
        assert_eq!(config.recent.len(), 1);
        assert_eq!(config.recent[0].account_id, None);
        for i in 0..30 {
            config.remember_connection(format!("{:09}", 900000000 + i), "x".repeat(90), Some(2))?;
        }
        let loaded = Config::load(directory.clone(), None)?;
        assert_eq!(loaded.recent.len(), 24);
        assert!(loaded.recent.iter().all(|r| r.name.chars().count() <= 64));
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(directory.join("recent-devices.json"))?)?;
        for item in value.as_array().unwrap() {
            let fields = item.as_object().unwrap();
            assert_eq!(fields.len(), 4);
            assert!(
                fields
                    .keys()
                    .all(|k| ["device_id", "name", "connected_at", "account_id"]
                        .contains(&k.as_str()))
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(directory.join("recent-devices.json"))?
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn recent_devices_reject_unsafe_files_and_failed_save_keeps_memory_state() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let directory = env::temp_dir().join(format!("remote-link-recent-{}", random_id()?));
        let mut config = Config::load(directory.clone(), None)?;
        let path = directory.join("recent-devices.json");
        std::os::unix::fs::symlink("/dev/null", &path)?;
        assert!(Config::load(directory.clone(), None).is_err());
        assert!(config
            .remember_connection("123456789".into(), "test".into(), None)
            .is_err());
        assert!(config.recent.is_empty());
        fs::remove_file(&path)?;
        fs::write(&path, b"[]")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(Config::load(directory.clone(), None).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        fs::write(&path, br#"[{"device_id":"123456789","name":"test","connected_at":0,"account_id":null,"password":"forbidden"}]"#)?;
        assert!(Config::load(directory.clone(), None).is_err());
        fs::write(&path, vec![b' '; 16385])?;
        assert!(Config::load(directory.clone(), None).is_err());
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[test]
    fn preferences_keep_identity_without_credentials() -> Result<()> {
        let directory = env::temp_dir().join(format!("remote-link-config-{}", random_id()?));
        let first = Config::load(directory.clone(), None)?;
        let id = first.preferences.installation_id.clone();
        assert_eq!(first.preferences.server, DEFAULT_SERVER);
        let second = Config::load(directory.clone(), None)?;
        assert_eq!(second.preferences.installation_id, id);
        assert_eq!(second.preferences.server, DEFAULT_SERVER);
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(directory.join("desktop.json"))?)?;
        assert_eq!(value.as_object().unwrap().len(), 1);
        assert!(value.get("server").is_none());
        assert!(value.get("token").is_none() && value.get("password").is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(directory.join("desktop.json"))?
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_config() -> Result<()> {
        let directory = env::temp_dir().join(format!("remote-link-config-{}", random_id()?));
        fs::create_dir(&directory)?;
        std::os::unix::fs::symlink("/dev/null", directory.join("desktop.json"))?;
        assert!(Config::load(directory.clone(), None).is_err());
        fs::remove_dir_all(directory)?;
        Ok(())
    }

    #[test]
    fn legacy_server_is_ignored_and_removed_without_changing_installation() -> Result<()> {
        let directory = env::temp_dir().join(format!("remote-link-legacy-{}", random_id()?));
        fs::create_dir(&directory)?;
        let id = format!("desktop-{}", random_id()?);
        fs::write(
            directory.join("desktop.json"),
            serde_json::to_vec(
                &serde_json::json!({"server":"https://untrusted.example/", "installation_id":id}),
            )?,
        )?;
        let config = Config::load(directory.clone(), None)?;
        assert_eq!(config.preferences.server, DEFAULT_SERVER);
        assert_eq!(config.preferences.installation_id, id);
        assert!(!fs::read_to_string(directory.join("desktop.json"))?.contains("server"));
        fs::remove_dir_all(directory)?;
        Ok(())
    }
}
