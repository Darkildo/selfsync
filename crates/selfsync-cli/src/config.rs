//! Настройки клиента: `.selfsync/config.toml` внутри синхронизируемой папки.
//! Там же индекс, кэш базовых версий, временные файлы и (по желанию) ключ.

use selfsync_core::{tr, trs};
use std::path::{Path, PathBuf};

use anyhow::Context;
use selfsync_core::engine::EngineConfig;
use selfsync_core::path::NameRules;
use serde::{Deserialize, Serialize};

/// Заголовок `x-selfsync-client`: сервер показывает его в списке устройств.
pub const CLIENT: &str = concat!("cli/", env!("CARGO_PKG_VERSION"));

/// Служебный каталог внутри папки (исключается из синка всегда).
pub const STATE_DIR: &str = ".selfsync";
/// Локальная корзина — как у Obsidian, чтобы папка оставалась vault'ом.
pub const TRASH_DIR: &str = ".trash";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: String,
    pub token: String,
    pub vault: String,
    pub device_name: String,
    pub excludes: Vec<String>,
    /// Сервер работает постоянно (socket/serve): long-poll вместо частого опроса.
    pub use_wait: bool,
    pub debounce_ms: u64,
    pub poll_active_ms: u64,
    pub poll_idle_max_ms: u64,
    /// Не скачивать файлы больше, байт (0 — без лимита): пропущенные — `skipped`,
    /// скачать один — `download PATH`.
    #[serde(skip_serializing_if = "is_zero")]
    pub max_download_size: u64,
    /// Команда после каждого цикла, который что-то изменил (как `run --exec`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec: Option<String>,
    /// Таймаут хука (`humantime`, по умолчанию 10m).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_timeout: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server: String::new(),
            token: String::new(),
            vault: String::new(),
            device_name: hostname(),
            // `.git/` — для папок, которые хук коммитит в git: репозиторий не должен
            // уезжать на телефоны. Старые конфиги с явным списком не меняются.
            excludes: vec![".obsidian/workspace*.json".into(), ".git/".into()],
            use_wait: false,
            debounce_ms: 2500,
            poll_active_ms: 15_000,
            poll_idle_max_ms: 300_000,
            max_download_size: 0,
            exec: None,
            exec_timeout: None,
        }
    }
}

impl Config {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join(STATE_DIR).join("config.toml")
    }

    pub fn load(dir: &Path) -> anyhow::Result<Config> {
        let p = Self::path(dir);
        let text = std::fs::read_to_string(&p).with_context(|| {
            tr!(
                "no settings at {}: run selfsync-cli init or connect first",
                "нет настроек {}: сначала selfsync-cli init или connect",
                p.display()
            )
        })?;
        toml::from_str(&text)
            .with_context(|| tr!("cannot parse {}", "{} не разбирается", p.display()))
    }

    /// Сохранить (токен внутри — только владельцу).
    pub fn save(&self, dir: &Path) -> anyhow::Result<()> {
        let p = Self::path(dir);
        ensure_state_dir(p.parent().unwrap_or(dir))?;
        write_private(&p, toml::to_string_pretty(self)?.as_bytes())
    }

    pub fn engine(&self) -> EngineConfig {
        EngineConfig {
            device_name: self.device_name.clone(),
            client: CLIENT.to_owned(),
            excludes: self.excludes.clone(),
            hard_excludes: vec![format!("{STATE_DIR}/"), format!("{TRASH_DIR}/")],
            // Настройки Obsidian — JSON: при расхождении побеждает поздняя версия.
            no_merge: vec![".obsidian/**".into()],
            case_insensitive: cfg!(any(target_os = "macos", target_os = "windows")),
            name_rules: if cfg!(target_os = "windows") {
                NameRules::Windows
            } else {
                NameRules::Any
            },
            debounce_ms: self.debounce_ms,
            poll_active_ms: self.poll_active_ms,
            poll_idle_max_ms: self.poll_idle_max_ms,
            use_wait: self.use_wait,
            max_download_size: self.max_download_size,
            tz_offset_min: local_offset_min(),
            ..EngineConfig::default()
        }
    }
}

/// Служебный каталог: только владельцу, и `git add -A` в папке (хук `--exec`
/// с коммитом в git) не заберёт из него токен и ключ — внутри `.gitignore` с `*`.
pub fn ensure_state_dir(state: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(state)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Не везде получится (vfat, exFAT, CIFS): это страховка, а не условие запуска.
        let _ = std::fs::set_permissions(state, std::fs::Permissions::from_mode(0o700));
    }
    let ignore = state.join(".gitignore");
    if !ignore.exists() {
        let _ = std::fs::write(
            &ignore,
            trs!(
                "# selfsync: the token and the key are not for git\n*\n",
                "# selfsync: токен и ключ не для git\n*\n"
            ),
        );
    }
    Ok(())
}

/// Файл с правами 0600 (токен, ключ).
pub fn write_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    // Файл новый: права 0600 действуют только при создании, а по ссылке на этом
    // имени токен ушёл бы в чужой файл.
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| tr!("writing {}", "запись {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "cli".to_owned())
}

/// Смещение местного времени, минуты (для дат в именах конфликтных копий).
fn local_offset_min() -> i32 {
    #[cfg(unix)]
    {
        // localtime_r знает часовой пояс системы; без внешних крейтов.
        let now = unsafe { libc::time(std::ptr::null_mut()) };
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if unsafe { !libc::localtime_r(&now, &mut tm).is_null() } {
            return i32::try_from(tm.tm_gmtoff / 60).unwrap_or(0);
        }
    }
    0
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}
