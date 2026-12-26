//! `selfsync` — сервер синхронизации заметок.

use selfsync_core::{tr, trs};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use selfsync_server::config::parse_duration;
use selfsync_server::gc::GcOptions;
use selfsync_server::modes::{self, cgi};
use selfsync_server::{AppState, Config, Mode, cmd, init_logging};

#[derive(Parser)]
#[command(
    name = "selfsync",
    version,
    about = trs!("Self-hosted server for syncing notes", "Self-hosted сервер синхронизации заметок")
)]
struct Cli {
    #[arg(help = trs!("Data directory (default: SELFSYNC_DATA_DIR, $STATE_DIRECTORY or /var/lib/selfsync)", "Каталог данных (по умолчанию SELFSYNC_DATA_DIR, $STATE_DIRECTORY или \
         /var/lib/selfsync)"))]
    #[arg(long, global = true)]
    data: Option<PathBuf>,
    #[arg(help = trs!("TOML config (environment variables take precedence)", "TOML-конфиг (переменные окружения приоритетнее)"))]
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    #[command(about = trs!("Regular process (Docker, development)", "Обычный процесс (Docker, разработка)"))]
    Serve {
        #[arg(help = trs!("`127.0.0.1:8085` or `unix:/path/to.sock`", "`127.0.0.1:8085` или `unix:/path/to.sock`"))]
        #[arg(long, default_value = "127.0.0.1:8085")]
        listen: String,
        #[arg(help = trs!("Exit after being idle this long (`0`: never), for example `10m`", "Выход после простоя (`0` — выключено), например `10m`"))]
        #[arg(long)]
        idle_timeout: Option<String>,
    },
    #[command(about = trs!("systemd socket activation, exits when idle", "systemd socket activation с выходом по простою"))]
    Socket {
        #[arg(long)]
        idle_timeout: Option<String>,
    },
    #[command(about = trs!("A single CGI request (also chosen automatically when GATEWAY_INTERFACE is set)", "Один CGI-запрос (включается и автоматически по GATEWAY_INTERFACE)"))]
    Cgi,
    #[command(about = trs!("Bring database schemas up to the current version", "Привести схемы БД к текущей версии"))]
    Migrate {
        #[arg(long)]
        vault: Option<String>,
    },
    #[command(about = trs!("Vaults", "Vault'ы"))]
    #[command(subcommand)]
    Vault(VaultCmd),
    #[command(about = trs!("Device tokens", "Токены устройств"))]
    #[command(subcommand)]
    Token(TokenCmd),
    #[command(about = trs!("One-time link to connect the first device (with a QR code in the terminal)", "Одноразовая ссылка подключения первого устройства (и QR в терминале)"))]
    Link {
        #[arg(long)]
        vault: String,
        #[arg(help = trs!("Public address of the server (default: SELFSYNC_PUBLIC_URL)", "Внешний адрес сервера (иначе SELFSYNC_PUBLIC_URL)"))]
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(help = trs!("Read-only device: receives changes, never sends its own", "Устройство только для чтения: получает изменения, своих не отправляет"))]
        #[arg(long)]
        read_only: bool,
    },
    #[command(about = trs!("Load an existing folder (as plaintext)", "Загрузить существующую папку (открытым текстом)"))]
    Import {
        #[arg(long)]
        vault: String,
        #[arg(long)]
        from: PathBuf,
    },
    #[command(about = trs!("Garbage collection. Only shows the plan by default", "Сборка мусора. По умолчанию только показывает план"))]
    Gc {
        #[arg(long)]
        vault: Option<String>,
        #[arg(help = trs!("Only show the plan (the default)", "Только показать план (поведение по умолчанию)"))]
        #[arg(long)]
        dry_run: bool,
        #[arg(help = trs!("Do the deletion", "Выполнить удаление"))]
        #[arg(long, conflicts_with = "dry_run")]
        yes: bool,
        #[arg(help = trs!("How many of the latest revisions of a file to always keep", "Сколько последних ревизий файла хранить всегда"))]
        #[arg(long, default_value_t = 20)]
        keep_revisions: u64,
        #[arg(help = trs!("Revisions younger than this many days are not deleted", "Ревизии моложе стольких дней не удаляются"))]
        #[arg(long, default_value_t = 30)]
        keep_days: u64,
    },
    #[command(about = trs!("Erase deleted files whose retention window has ended (for the systemd timer)", "Стереть удалённые файлы с истёкшим окном хранения (для systemd-таймера)"))]
    Sweep,
    #[command(about = trs!("Consistent copy of the data in a directory", "Консистентная копия данных в каталог"), long_about = trs!("Consistent copy of the data in a directory\n\nWithout `--copy`, blobs are hard links \
         to the store (fast, takes no space, but a byte corrupted on disk affects the copy \
         too). `--rotate ROOT --keep N` makes the copy in `ROOT/<time>` and deletes the \
         oldest extra ones.", "Консистентная копия данных в каталог\n\nБез `--copy` блобы — жёсткие ссылки на \
         хранилище (быстро, без места, но порча байта на диске затронет и копию). `--rotate \
         ROOT --keep N` — копия в `ROOT/<время>`, лишние старые удаляются"))]
    Backup {
        #[arg(help = trs!("Empty directory for the copy (or use `--rotate`)", "Пустой каталог для копии (или `--rotate`)"))]
        #[arg(required_unless_present = "rotate", conflicts_with = "rotate")]
        dir: Option<PathBuf>,
        #[arg(help = trs!("Copy blobs instead of sharing inodes with the store", "Копировать блобы, не делить inode с хранилищем"))]
        #[arg(long)]
        copy: bool,
        #[arg(help = trs!("Directory with copies named by time (rotation)", "Каталог с копиями по времени (ротация)"))]
        #[arg(long, value_name = "ROOT")]
        rotate: Option<PathBuf>,
        #[arg(help = trs!("How many of the latest copies to keep when rotating", "Сколько последних копий оставить при ротации"))]
        #[arg(long, requires = "rotate", default_value_t = 7)]
        keep: usize,
    },
    #[command(about = trs!("Integrity check: databases, blob hashes, missing blobs. Exit code: 0 clean, 1 \
         problems found, 2 could not run", "Проверка целостности: базы, хэши блобов, отсутствующие блобы. Код выхода: 0 — чисто, \
         1 — найдены проблемы, 2 — ошибка запуска"))]
    Verify {
        #[arg(long)]
        vault: Option<String>,
        #[arg(help = trs!("Restore corrupt and missing blobs from a backup (`selfsync backup`)", "Восстановить битые и отсутствующие блобы из бэкапа (`selfsync backup`)"))]
        #[arg(long)]
        repair_from: Option<PathBuf>,
        #[arg(help = trs!("Print only problems (for the timer)", "Печатать только проблемы (для таймера)"))]
        #[arg(long)]
        quiet: bool,
    },
    #[command(about = trs!("Check the installation: data directory and disk space, databases, public address and \
         proxy, timers, backups on another disk, the last verify, quotas. Exit code: 0 no \
         failures (warnings are allowed), 1 failures", "Проверка установки: каталог данных и место, базы, внешний адрес и прокси, таймеры, \
         бэкапы на другом диске, итог verify, квоты. Код выхода: 0 — без отказов \
         (предупреждения допустимы), 1 — есть отказы"))]
    Doctor {
        #[arg(help = trs!("Directory of `selfsync backup --rotate` backups", "Каталог бэкапов `selfsync backup --rotate`"))]
        #[arg(long, default_value = "/var/lib/selfsync-backups")]
        backup_dir: PathBuf,
    },
    #[command(about = trs!("Liveness check (exit code 0/1), for HEALTHCHECK", "Проверка живости (код 0/1), для HEALTHCHECK"))]
    Healthcheck {
        #[arg(
            long,
            env = "SELFSYNC_HEALTHCHECK_URL",
            default_value = "http://127.0.0.1:8085/v1/health"
        )]
        url: String,
    },
}

#[derive(Subcommand)]
enum VaultCmd {
    #[command(about = trs!("List vaults", "Список vault'ов"))]
    List,
    #[command(about = trs!("Vault quota: shows it when no flags are given. `0` means no limit, `default` means \
         as in the server's configuration", "Квота vault'а: без флагов — показать. Значение `0` — без ограничения, `default` — \
         как в конфигурации сервера"))]
    Quota {
        #[arg(long)]
        vault: String,
        #[arg(help = trs!("Warn when this much space is used (`5GiB`)", "Предупреждение о месте (`5GiB`)"))]
        #[arg(long)]
        soft: Option<String>,
        #[arg(help = trs!("Accept no new files above this", "Больше новых файлов не принимается"))]
        #[arg(long)]
        hard: Option<String>,
        #[arg(help = trs!("Active devices", "Активных устройств"))]
        #[arg(long)]
        devices: Option<String>,
        #[arg(help = trs!("Largest file (at most SELFSYNC_MAX_BLOB_SIZE)", "Наибольший файл (не больше SELFSYNC_MAX_BLOB_SIZE)"))]
        #[arg(long)]
        max_file: Option<String>,
    },
    #[command(about = trs!("New database generation: after rolling back a file system snapshot (or another copy \
         not made by `selfsync backup`), devices will run a full reconciliation. Without \
         --vault: all vaults", "Новое поколение базы: после отката снимка ФС (или другой копии, сделанной не \
         `selfsync backup`) устройства сделают полную сверку. Без --vault — все vault'ы"))]
    Regenerate {
        #[arg(long)]
        vault: Option<String>,
    },
    #[command(about = trs!("Quarantine of data erased for good (trash, history, sweep): what was erased, when \
         and by which device. Without --vault: all vaults", "Карантин окончательно удалённого (корзина, история, sweep): что, когда и каким \
         устройством стёрто. Без --vault — все vault'ы"))]
    Purges {
        #[arg(long)]
        vault: Option<String>,
    },
    #[command(about = trs!("Bring an erase back from the quarantine. Devices will run a full reconciliation", "Вернуть стирание из карантина. Устройства сделают полную сверку"))]
    RestorePurge {
        #[arg(long)]
        vault: String,
        #[arg(help = trs!("Number from `selfsync vault purges`", "Номер из `selfsync vault purges`"))]
        #[arg(long)]
        id: i64,
    },
    #[command(about = trs!("Erase the quarantine now instead of waiting for its term (to free space)", "Стереть карантин сразу, не дожидаясь срока (освободить место)"))]
    DropPurges {
        #[arg(long)]
        vault: String,
        #[arg(help = trs!("Number from `selfsync vault purges`; without it, the vault's whole quarantine", "Номер из `selfsync vault purges`; без него — весь карантин vault'а"))]
        #[arg(long)]
        id: Option<i64>,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    #[command(about = trs!("Issue a token for a new device (the vault is created on first use)", "Выдать токен новому устройству (vault создаётся при первом использовании)"))]
    Add {
        #[arg(long)]
        vault: String,
        #[arg(long)]
        name: String,
        #[arg(help = trs!("Read-only device: receives changes, never sends its own", "Устройство только для чтения: получает изменения, своих не отправляет"))]
        #[arg(long)]
        read_only: bool,
    },
    #[command(about = trs!("List devices", "Список устройств"))]
    List {
        #[arg(long)]
        vault: Option<String>,
    },
    #[command(about = trs!("Revoke a device (without --vault: in all vaults)", "Отозвать устройство (без --vault — во всех vault'ах)"))]
    Revoke {
        #[arg(long)]
        name: String,
        #[arg(long)]
        vault: Option<String>,
    },
}

fn idle(flag: Option<String>, config: &Config, default: Duration) -> anyhow::Result<Duration> {
    match flag {
        Some(s) => parse_duration(&s),
        None => Ok(config.idle_timeout.unwrap_or(default)),
    }
}

fn run() -> anyhow::Result<ExitCode> {
    // fcgiwrap запускает бинарь без аргументов: CGI определяется по окружению.
    let args: Vec<String> = std::env::args().collect();
    if args.len() <= 1 && cgi::detected() {
        let config = Config::load(None, None)?;
        init_logging(&config.log);
        cgi::run(AppState::new(config, Mode::Cgi))?;
        return Ok(ExitCode::SUCCESS);
    }
    let cli = Cli::parse();
    let config = match Config::load(cli.config.as_deref(), cli.data.clone()) {
        Ok(c) => c,
        // У verify код 1 занят под «найдены проблемы»: ошибка запуска — 2.
        Err(e) if matches!(cli.cmd, Some(Cmd::Verify { .. })) => {
            eprintln!("{}", tr!("error: {e:#}", "ошибка: {e:#}"));
            return Ok(ExitCode::from(2));
        }
        Err(e) => return Err(e),
    };
    let Some(command) = cli.cmd else {
        use clap::CommandFactory;
        Cli::command().print_help()?;
        return Ok(ExitCode::from(2));
    };
    init_logging(&config.log);
    match command {
        Cmd::Cgi => cgi::run(AppState::new(config, Mode::Cgi))?,
        Cmd::Serve {
            listen,
            idle_timeout,
        } => {
            let idle = idle(idle_timeout, &config, Duration::ZERO)?;
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                let l = modes::bind(&listen).await?;
                modes::run(AppState::new(config, Mode::Serve), l, idle).await
            })?;
        }
        Cmd::Socket { idle_timeout } => {
            let idle = idle(idle_timeout, &config, Duration::from_secs(600))?;
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                let l = modes::from_systemd()?;
                modes::run(AppState::new(config, Mode::Socket), l, idle).await
            })?;
        }
        Cmd::Migrate { vault } => cmd::migrate(&config, vault.as_deref())?,
        Cmd::Vault(VaultCmd::List) => cmd::vault_list(&config)?,
        Cmd::Vault(VaultCmd::Regenerate { vault }) => {
            cmd::vault_regenerate(&config, vault.as_deref())?
        }
        Cmd::Vault(VaultCmd::Purges { vault }) => cmd::vault_purges(&config, vault.as_deref())?,
        Cmd::Vault(VaultCmd::RestorePurge { vault, id }) => {
            cmd::vault_restore_purge(&config, &vault, id)?
        }
        Cmd::Vault(VaultCmd::DropPurges { vault, id }) => {
            cmd::vault_drop_purges(&config, &vault, id)?
        }
        Cmd::Vault(VaultCmd::Quota {
            vault,
            soft,
            hard,
            devices,
            max_file,
        }) => cmd::vault_quota(
            &config,
            &vault,
            &cmd::QuotaPatch {
                soft,
                hard,
                devices,
                max_file,
            },
        )?,
        Cmd::Token(TokenCmd::Add {
            vault,
            name,
            read_only,
        }) => cmd::token_add(&config, &vault, &name, read_only)?,
        Cmd::Token(TokenCmd::List { vault }) => cmd::token_list(&config, vault.as_deref())?,
        Cmd::Token(TokenCmd::Revoke { name, vault }) => {
            cmd::token_revoke(&config, vault.as_deref(), &name)?
        }
        Cmd::Link {
            vault,
            url,
            name,
            read_only,
        } => cmd::link(&config, &vault, url.as_deref(), &name, read_only)?,
        Cmd::Import { vault, from } => {
            let r = cmd::import(&config, &vault, &from, config.max_blob_size)
                .with_context(|| tr!("import from {}", "импорт из {}", from.display()))?;
            println!(
                "{}",
                tr!(
                    "files imported: {}, unchanged: {}, folders: {}",
                    "импортировано файлов: {}, без изменений: {}, папок: {}",
                    r.files,
                    r.unchanged,
                    r.folders
                )
            );
            for (p, why) in &r.skipped {
                println!("{}", tr!("skipped: {p}: {why}", "пропущено: {p} — {why}"));
            }
        }
        Cmd::Gc {
            vault,
            dry_run: _,
            yes,
            keep_revisions,
            keep_days,
        } => cmd::gc(
            &config,
            vault.as_deref(),
            GcOptions {
                keep_revisions,
                keep_days,
            },
            yes,
        )?,
        Cmd::Sweep => cmd::sweep(&config)?,
        Cmd::Backup {
            dir,
            copy,
            rotate,
            keep,
        } => match (dir, rotate) {
            (_, Some(root)) => cmd::backup_rotate(&config, &root, keep, copy)?,
            (Some(dir), None) => cmd::backup(
                &config,
                &dir,
                cmd::BlobSource {
                    copy,
                    previous: None,
                },
            )?,
            (None, None) => unreachable!("clap requires DIR or --rotate"),
        },
        Cmd::Verify {
            vault,
            repair_from,
            quiet,
        } => {
            return Ok(
                match cmd::verify(&config, vault.as_deref(), repair_from.as_deref(), quiet) {
                    Ok(true) => ExitCode::SUCCESS,
                    Ok(false) => ExitCode::from(1),
                    Err(e) => {
                        eprintln!("{}", tr!("error: {e:#}", "ошибка: {e:#}"));
                        ExitCode::from(2)
                    }
                },
            );
        }
        Cmd::Doctor { backup_dir } => {
            use selfsync_server::doctor::{self, Level, Options};
            let now = i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis()),
            )
            .unwrap_or(i64::MAX);
            let opts = Options {
                backup_dir,
                ..Options::new(now)
            };
            let report = doctor::doctor(&config, &opts);
            for f in &report.findings {
                let mark = match f.level {
                    Level::Ok => "✓",
                    Level::Warn => "⚠",
                    Level::Fail => "✗",
                    Level::Skip => "–",
                };
                println!("{mark} {}: {}", f.what, f.text);
            }
            return Ok(if report.failed() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            });
        }
        Cmd::Healthcheck { url } => {
            return Ok(if cmd::healthcheck(&url) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            });
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    // До разбора аргументов: справка тоже на языке процесса.
    selfsync_core::lang::init();
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{}", tr!("error: {e:#}", "ошибка: {e:#}"));
            ExitCode::FAILURE
        }
    }
}
