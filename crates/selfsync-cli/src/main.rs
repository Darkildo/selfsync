use selfsync_core::{tr, trs};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context;
use clap::{Args, Parser, Subcommand, ValueEnum};
use selfsync_cli::config::{Config, STATE_DIR};
use selfsync_cli::handoff;
use selfsync_cli::runner::{self, Options, Outcome, Session, VaultCommand};
use selfsync_core::engine::{
    ConflictChoice, DiagCheck, DiagLevel, Event, QuotaStatus, StorageHealth, UiCommand, UiResult,
};
use selfsync_core::index::Index;

#[derive(Parser)]
#[command(
    name = "selfsync-cli",
    version,
    about = trs!("Sync a folder with a selfsync server", "Синхронизация папки с сервером selfsync")
)]
struct Cli {
    #[arg(help = trs!("Folder to sync", "Синхронизируемая папка"))]
    #[arg(long, global = true, default_value = ".")]
    dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    #[command(about = trs!("Connect the folder with a token (`selfsync token add` on the server)", "Подключить папку токеном (`selfsync token add` на сервере)"))]
    Init {
        #[arg(long)]
        server: String,
        #[arg(long, env = "SELFSYNC_TOKEN")]
        token: String,
        #[arg(help = trs!("Device name (default: the name of this machine)", "Имя устройства (по умолчанию — имя машины)"))]
        #[arg(long)]
        name: Option<String>,
        #[arg(help = trs!("The server is always running (socket/serve): long-poll instead of polling", "Сервер работает постоянно (socket/serve): long-poll вместо опроса"))]
        #[arg(long)]
        use_wait: bool,
    },
    #[command(about = trs!("Connect the folder with a one-time code (`selfsync link`, “Connect a new device” or \
         `selfsync-cli join`). If the device showing the code sends the encryption key, it \
         arrives here and no password is needed (only with a terminal)", "Подключить папку одноразовым кодом (`selfsync link`, «Подключить новое устройство» \
         или `selfsync-cli join`). Если устройство с кодом передаёт ключ шифрования, ключ \
         приходит сюда — пароль не нужен (только с терминалом)"))]
    Connect {
        #[arg(long, required_unless_present = "link")]
        server: Option<String>,
        #[arg(long, required_unless_present = "link")]
        code: Option<String>,
        #[arg(help = trs!("Connect link instead of --server and --code: the server's page \
             (`https://…/join/<code>`) or `obsidian://selfsync-connect?…` from the QR code", "Ссылка подключения вместо --server и --code: страница сервера \
             (`https://…/join/<код>`) или `obsidian://selfsync-connect?…` из QR"))]
        #[arg(long, conflicts_with_all = ["server", "code"])]
        link: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        use_wait: bool,
        #[arg(help = trs!("Do not wait for the encryption key from the device showing the code (the password is \
             asked at `run`)", "Не ждать ключ шифрования от устройства с кодом (пароль — при `run`)"))]
        #[arg(long)]
        no_handoff: bool,
    },
    #[command(about = trs!("Connect a new device: one-time code, link and QR code. If the encryption key is here \
         (remembered or from --password-file), the command waits for the new device and sends \
         it the key with your consent (only with a terminal). The QR code with the exchange \
         secret stays in the terminal history: the secret is one-time and gives no key \
         without your consent, but do not show the screen or the terminal log to others", "Подключить новое устройство: одноразовый код, ссылка и QR. Если ключ шифрования \
         здесь есть (запомнен или --password-file), окно ждёт новое устройство и с вашего \
         согласия передаёт ему ключ (только с терминалом). QR с секретом обмена остаётся в \
         истории терминала: секрет одноразовый и без вашего согласия ключа не даёт, но экран \
         и журнал терминала лучше не показывать"))]
    Join {
        #[arg(help = trs!("Name of the new device (it can be changed when connecting)", "Имя будущего устройства (можно изменить при подключении)"))]
        #[arg(long, default_value = "new device")]
        name: String,
        #[arg(help = trs!("Connect the device as read-only", "Подключить устройство только для чтения"))]
        #[arg(long)]
        read_only: bool,
        #[arg(help = trs!("File with the encryption password (or SELFSYNC_PASSWORD), if the key is not \
             remembered", "Файл с паролем шифрования (или SELFSYNC_PASSWORD), если ключ не запомнен"))]
        #[arg(long)]
        password_file: Option<PathBuf>,
        #[arg(help = trs!("Do not send the encryption key, only the code", "Не передавать ключ шифрования: только код"))]
        #[arg(long)]
        no_handoff: bool,
    },
    #[command(about = trs!("Sync: watch the folder until Ctrl-C (or run one cycle with --once)", "Синхронизировать: следить за папкой до Ctrl-C (или один цикл с --once)"))]
    Run {
        #[arg(long)]
        once: bool,
        #[arg(help = trs!("File with the encryption password (or the SELFSYNC_PASSWORD variable)", "Файл с паролем шифрования (или переменная SELFSYNC_PASSWORD)"))]
        #[arg(long)]
        password_file: Option<PathBuf>,
        #[arg(help = trs!("Do not remember the key in .selfsync/key", "Не запоминать ключ в .selfsync/key"))]
        #[arg(long)]
        no_remember: bool,
        #[arg(help = trs!("Shell command to run after every cycle that changed something (in the folder, with \
             SELFSYNC_DIR, SELFSYNC_PULLED, SELFSYNC_PUSHED, SELFSYNC_CHANGES_FILE). Default: \
             `exec` from .selfsync/config.toml", "Команда оболочки после каждого цикла, который что-то изменил (в папке, с \
             SELFSYNC_DIR, SELFSYNC_PULLED, SELFSYNC_PUSHED, SELFSYNC_CHANGES_FILE). По умолчанию \
             — `exec` из .selfsync/config.toml"))]
        #[arg(long)]
        exec: Option<String>,
        #[arg(help = trs!("Stop the hook if it runs longer than this (default: 10m)", "Хук дольше этого останавливается (по умолчанию 10m)"))]
        #[arg(long)]
        exec_timeout: Option<String>,
        #[arg(help = trs!("Send the deletions that sync stopped at: many files that used to be in the folder \
             were not found (protection against file system failures)", "Отправить удаления, на которых синк остановился: в папке не нашлось многих файлов, \
             которые здесь были (страховка от сбоя ФС)"))]
        #[arg(long)]
        allow_deletes: bool,
        #[arg(help = trs!("Read and compare the contents of all files instead of trusting their size and \
             modification time (for edits that change neither: `cp -p`, `rsync -t`, coarse times \
             on FAT); any differences are sent as ordinary edits", "Перечитать и сверить содержимое всех файлов, не доверяя размеру и времени изменения \
             (правки, которые их не изменили: `cp -p`, `rsync -t`, грубое время на FAT): \
             найденные отличия уходят как обычные правки"))]
        #[arg(long)]
        verify_content: bool,
    },
    #[command(about = trs!("Turn on end-to-end encryption of the vault (all devices will need the password)", "Включить сквозное шифрование vault'а (пароль понадобится всем устройствам)"))]
    Encrypt {
        #[arg(help = trs!("File with the password (or the SELFSYNC_PASSWORD variable)", "Файл с паролем (или переменная SELFSYNC_PASSWORD)"))]
        #[arg(long)]
        password_file: Option<PathBuf>,
        #[arg(help = trs!("Also create a recovery phrase (24 words to stdout, once). The key record moves to \
             format 2, which plugin and CLI 0.1.x cannot open: update all devices", "Создать и фразу восстановления (24 слова в stdout, один раз). Запись ключа станет \
             формата 2: плагин и CLI 0.1.x её не откроют — обновите все устройства"))]
        #[arg(long)]
        recovery: bool,
    },
    #[command(about = trs!("Recovery phrase of an encrypted vault", "Фраза восстановления зашифрованного vault'а"))]
    #[command(subcommand)]
    Recovery(RecoveryCmd),
    #[command(about = trs!("Forgot the password: unlock the vault with the recovery phrase and set a new \
         password", "Забыли пароль: раскрыть vault фразой восстановления и задать новый пароль"))]
    Recover {
        #[arg(help = trs!("File with the 24 words (otherwise typed in the terminal)", "Файл с 24 словами (иначе — ввод с терминала)"))]
        #[arg(long)]
        phrase_file: Option<PathBuf>,
        #[arg(help = trs!("File with the new password (otherwise typed in the terminal)", "Файл с новым паролем (иначе — ввод с терминала)"))]
        #[arg(long)]
        new_password_file: Option<PathBuf>,
        #[arg(help = trs!("Do not remember the key in .selfsync/key", "Не запоминать ключ в .selfsync/key"))]
        #[arg(long)]
        no_remember: bool,
    },
    #[command(about = trs!("Change the encryption key (after revoking a device): the vault is re-encrypted with \
         a new key under the same password, and other devices ask for the password again", "Сменить ключ шифрования (после отзыва устройства): vault перешифровывается новым \
         ключом под тем же паролем, другие устройства попросят пароль заново"))]
    Rekey {
        #[arg(help = trs!("File with the password (or the SELFSYNC_PASSWORD variable)", "Файл с паролем (или переменная SELFSYNC_PASSWORD)"))]
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    #[command(about = trs!("Status: connection, queue, conflicts", "Состояние: подключение, очередь, конфликты"))]
    Status,
    #[command(about = trs!("Check the connection step by step: address and certificate, proxy, version, clock, \
         token, request size limit, long-poll. Does not sync; exit code 1 on failure", "Проверить соединение по шагам: адрес и сертификат, прокси, версия, часы, токен, \
         лимит размера запроса, long-poll. Без синка; код выхода 1 при отказе"))]
    Check,
    #[command(about = trs!("File history: revisions on the server (number, date, size, device)", "История файла: ревизии на сервере (номер, дата, размер, устройство)"))]
    History {
        #[arg(help = trs!("Path inside the folder", "Путь внутри папки"))]
        path: String,
        #[command(flatten)]
        v: VaultArgs,
    },
    #[command(about = trs!("Server trash: deleted files and when they will be erased for good", "Корзина сервера: удалённые файлы и когда они сотрутся окончательно"))]
    Trash {
        #[arg(help = trs!("Also show those whose time has run out (erased at the next sweep)", "Показать и те, чей срок уже вышел (сотрутся при ближайшем sweep)"))]
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        v: VaultArgs,
    },
    #[command(about = trs!("Bring files back from the server's trash", "Вернуть файлы из корзины сервера"))]
    Restore {
        #[arg(required = true)]
        paths: Vec<String>,
        #[command(flatten)]
        v: VaultArgs,
    },
    #[command(about = trs!("Erase files from the server's trash for good (with their history)", "Стереть файлы из корзины сервера окончательно (вместе с историей)"))]
    Purge {
        #[arg(required = true)]
        paths: Vec<String>,
        #[arg(help = trs!("Confirmation: nothing is erased without it", "Подтверждение: без него ничего не стирается"))]
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        v: VaultArgs,
    },
    #[command(about = trs!("Erase old versions of a file on the server (to free space). The current version and \
         the last one before a deletion are kept", "Стереть старые версии файла на сервере (освободить место). Текущая версия и \
         последняя перед удалением остаются"))]
    PurgeHistory {
        path: String,
        #[arg(help = trs!("Erase revisions older than this one (default: all old ones)", "Стереть ревизии старше этой (по умолчанию — все старые)"))]
        #[arg(long)]
        before: Option<u64>,
        #[arg(help = trs!("Confirmation: nothing is erased without it", "Подтверждение: без него ничего не стирается"))]
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        v: VaultArgs,
    },
    #[command(about = trs!("Roll a file back to a revision (an unsent current version is kept as a copy next to \
         it)", "Откатить файл к ревизии (неотправленная текущая версия остаётся копией рядом)"))]
    Revert {
        path: String,
        #[arg(long)]
        rev: u64,
        #[command(flatten)]
        v: VaultArgs,
    },
    #[command(about = trs!("Unresolved conflicts", "Нерешённые конфликты"))]
    Conflicts {
        #[command(flatten)]
        v: VaultArgs,
    },
    #[command(about = trs!("Files not downloaded because of the `max_download_size` limit", "Файлы, не скачанные из-за лимита `max_download_size`"))]
    Skipped {
        #[command(flatten)]
        v: VaultArgs,
    },
    #[command(about = trs!("Download a skipped file despite the limit (it is synced from then on)", "Скачать пропущенный файл несмотря на лимит (дальше он синхронизируется)"))]
    Download {
        path: String,
        #[command(flatten)]
        v: VaultArgs,
    },
    #[command(about = trs!("Resolve a conflict: keep both versions, yours or the server's", "Решить конфликт: оставить обе версии, свою или серверную"))]
    Resolve {
        id: u64,
        #[arg(long, value_enum)]
        keep: Keep,
        #[command(flatten)]
        v: VaultArgs,
    },
}

/// Первая выпущенная версия, которая открывает запись ключа формата 2 (с фразой).
const RECOVERY_MIN: &str = "0.2.1";
/// Первая версия, которая понимает смену ключа (поколения, запись формата 3).
/// Смена ключа с сервером 0.11.0+ включает обязательные подписи записей (запись ключа
/// формата 4): её не откроют устройства старее 0.11.0. Версию сервера до синка CLI
/// не знает — предупреждает по более строгому порогу.
const REKEY_MIN: &str = "0.11.0";

fn main() -> ExitCode {
    // До разбора аргументов: справка тоже на языке процесса.
    selfsync_core::lang::init();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("SELFSYNC_LOG")
                .unwrap_or_else(|_| "info".into()),
        )
        .with_target(false)
        .init();
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(real_main(cli)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{}", tr!("error: {e:#}", "ошибка: {e:#}"));
            ExitCode::FAILURE
        }
    }
}

async fn real_main(cli: Cli) -> anyhow::Result<ExitCode> {
    let dir = cli.dir;
    match cli.cmd {
        Cmd::History { path, v } => {
            let path = vault_path(&dir, &path);
            let cmd = VaultCommand::Ui(UiCommand::History { path: path.clone() });
            return vault_command(&dir, v, cmd, |r, json| {
                let UiResult::History { revisions } = r else {
                    anyhow::bail!(
                        "{}",
                        tr!("unexpected response: {r:?}", "неожиданный ответ: {r:?}")
                    );
                };
                if json {
                    return print_json(&revisions);
                }
                if revisions.is_empty() {
                    println!(
                        "{}",
                        tr!(
                            "{path} has no history on the server",
                            "у {path} нет истории на сервере"
                        )
                    );
                }
                for x in revisions {
                    let what = if x.deleted {
                        trs!("deleted", "удалён").to_owned()
                    } else {
                        tr!("{} bytes", "{} байт", x.size)
                    };
                    let from = x
                        .renamed_from
                        .map(|f| tr!(" (from {f})", " (из {f})"))
                        .unwrap_or_default();
                    println!(
                        "{}\t{}\t{what}\t#{}{from}",
                        x.rev,
                        fmt_time(x.mtime),
                        x.device
                    );
                }
                Ok(())
            })
            .await;
        }
        Cmd::Trash { all, v } => {
            let cmd = VaultCommand::Ui(UiCommand::ListDeleted);
            let now = i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis()),
            )
            .unwrap_or(i64::MAX);
            return vault_command(&dir, v, cmd, |r, json| {
                let UiResult::Deleted { items } = r else {
                    anyhow::bail!(
                        "{}",
                        tr!("unexpected response: {r:?}", "неожиданный ответ: {r:?}")
                    );
                };
                let items: Vec<_> = items
                    .into_iter()
                    .filter(|x| all || x.expires_at > now)
                    .collect();
                if json {
                    return print_json(&items);
                }
                if items.is_empty() {
                    println!("{}", tr!("the trash is empty", "корзина пуста"));
                }
                for x in items {
                    println!(
                        "{}",
                        tr!(
                            "{}\tdeleted {}\terased on {}\t{} bytes",
                            "{}\tудалён {}\tсотрётся {}\t{} байт",
                            x.path,
                            fmt_time(x.deleted_at),
                            fmt_time(x.expires_at),
                            x.size
                        )
                    );
                }
                Ok(())
            })
            .await;
        }
        Cmd::Restore { paths, v } => {
            let paths = paths.iter().map(|p| vault_path(&dir, p)).collect();
            let cmd = VaultCommand::Ui(UiCommand::RestoreDeleted { paths });
            return vault_command(&dir, v, cmd, |r, json| {
                let UiResult::Restored { count } = r else {
                    anyhow::bail!(
                        "{}",
                        tr!("unexpected response: {r:?}", "неожиданный ответ: {r:?}")
                    );
                };
                if json {
                    return print_json(&serde_json::json!({ "count": count }));
                }
                println!("{}", tr!("restored: {count}", "восстановлено: {count}"));
                Ok(())
            })
            .await;
        }
        Cmd::Purge { paths, yes, v } => {
            if !yes {
                anyhow::bail!(
                    "{}",
                    tr!(
                        "erasing from the trash cannot be undone: add --yes",
                        "стирание из корзины необратимо: добавьте --yes"
                    )
                );
            }
            let paths = paths.iter().map(|p| vault_path(&dir, p)).collect();
            let cmd = VaultCommand::Ui(UiCommand::PurgeDeleted {
                paths,
                seqs: Vec::new(),
            });
            return vault_command(&dir, v, cmd, |r, json| {
                let UiResult::Restored { count } = r else {
                    anyhow::bail!(
                        "{}",
                        tr!("unexpected response: {r:?}", "неожиданный ответ: {r:?}")
                    );
                };
                if json {
                    return print_json(&serde_json::json!({ "count": count }));
                }
                println!(
                    "{}",
                    tr!("erased for good: {count}", "стёрто окончательно: {count}")
                );
                Ok(())
            })
            .await;
        }
        Cmd::PurgeHistory {
            path,
            before,
            yes,
            v,
        } => {
            if !yes {
                anyhow::bail!(
                    "{}",
                    tr!(
                        "erasing old versions cannot be undone: add --yes",
                        "стирание старых версий необратимо: добавьте --yes"
                    )
                );
            }
            let path = vault_path(&dir, &path);
            let cmd = VaultCommand::Ui(UiCommand::PurgeHistory {
                path: path.clone(),
                before_rev: before.unwrap_or(u64::MAX),
            });
            return vault_command(&dir, v, cmd, |r, json| {
                let UiResult::Restored { count } = r else {
                    anyhow::bail!(
                        "{}",
                        tr!("unexpected response: {r:?}", "неожиданный ответ: {r:?}")
                    );
                };
                if json {
                    return print_json(&serde_json::json!({ "count": count }));
                }
                println!(
                    "{}",
                    tr!(
                        "{path}: old versions erased: {count}",
                        "{path}: стёрто старых версий — {count}"
                    )
                );
                Ok(())
            })
            .await;
        }
        Cmd::Revert { path, rev, v } => {
            let path = vault_path(&dir, &path);
            let cmd = VaultCommand::Ui(UiCommand::RestoreRevision {
                path: path.clone(),
                rev,
            });
            return vault_command(&dir, v, cmd, |_, json| {
                if json {
                    return print_json(&serde_json::json!({ "ok": true }));
                }
                println!(
                    "{}",
                    tr!(
                        "{path}: revision {rev} restored",
                        "{path}: ревизия {rev} восстановлена"
                    )
                );
                Ok(())
            })
            .await;
        }
        Cmd::Conflicts { v } => {
            let cmd = VaultCommand::Ui(UiCommand::Conflicts);
            return vault_command(&dir, v, cmd, |r, json| {
                let UiResult::Conflicts { items } = r else {
                    anyhow::bail!(
                        "{}",
                        tr!("unexpected response: {r:?}", "неожиданный ответ: {r:?}")
                    );
                };
                if json {
                    return print_json(&items);
                }
                if items.is_empty() {
                    println!("{}", tr!("no conflicts", "конфликтов нет"));
                }
                for c in items {
                    println!(
                        "{}",
                        tr!(
                            "{}\t{}\tcopy {}\t{}",
                            "{}\t{}\tкопия {}\t{}",
                            c.id,
                            c.path,
                            c.copy,
                            fmt_time(c.at)
                        )
                    );
                }
                Ok(())
            })
            .await;
        }
        Cmd::Skipped { v } => {
            let cmd = VaultCommand::Ui(UiCommand::Skipped);
            return vault_command(&dir, v, cmd, |r, json| {
                let UiResult::Skipped { files } = r else {
                    anyhow::bail!(
                        "{}",
                        tr!("unexpected response: {r:?}", "неожиданный ответ: {r:?}")
                    );
                };
                if json {
                    return print_json(&files);
                }
                if files.is_empty() {
                    println!("{}", tr!("no skipped files", "пропущенных нет"));
                }
                for f in files {
                    println!("{}\t{}", f.path, f.size);
                }
                Ok(())
            })
            .await;
        }
        Cmd::Download { path, v } => {
            let path = vault_path(&dir, &path);
            let cmd = VaultCommand::Ui(UiCommand::Download { path: path.clone() });
            // Команда ставит файл в очередь; скачивает его следующий цикл синка.
            let json = v.json;
            let code = vault_command(&dir, v, cmd, |_, _| Ok(())).await?;
            if code != ExitCode::SUCCESS {
                return Ok(code);
            }
            let ok = dir.join(&path).is_file();
            if json {
                print_json(&serde_json::json!({ "path": path, "downloaded": ok }))?;
            } else if ok {
                println!("{}", tr!("downloaded: {path}", "скачан: {path}"));
            } else {
                eprintln!(
                    "{}",
                    tr!(
                        "{path}: not downloaded; see the log for details and try again later",
                        "{path}: не скачался — подробности в журнале, повторите позже"
                    )
                );
            }
            return Ok(if ok { code } else { ExitCode::from(1) });
        }
        Cmd::Resolve { id, keep, v } => {
            let choice = match keep {
                Keep::Both => ConflictChoice::KeepBoth,
                Keep::Mine => ConflictChoice::KeepMine,
                Keep::Server => ConflictChoice::KeepServer,
            };
            // Неизвестный id ядро молча пропускает — проверить заранее по индексу.
            let known = std::fs::read(dir.join(STATE_DIR).join("index.bin"))
                .ok()
                .and_then(|b| Index::decode(&b).ok())
                .is_some_and(|idx| idx.conflicts.iter().any(|c| c.id == id));
            if !known {
                anyhow::bail!(
                    "{}",
                    tr!(
                        "no conflict {id}: list them with selfsync-cli conflicts",
                        "конфликта {id} нет: список — selfsync-cli conflicts"
                    )
                );
            }
            let cmd = VaultCommand::Resolve { id, choice };
            return vault_command(&dir, v, cmd, |_, json| {
                if json {
                    return print_json(&serde_json::json!({ "ok": true }));
                }
                println!("{}", tr!("conflict {id} resolved", "конфликт {id} решён"));
                Ok(())
            })
            .await;
        }
        Cmd::Init {
            server,
            token,
            name,
            use_wait,
        } => {
            std::fs::create_dir_all(&dir)
                .with_context(|| tr!("folder {}", "папка {}", dir.display()))?;
            let mut cfg = Config::load(&dir).unwrap_or_default();
            cfg.server = server.trim_end_matches('/').to_owned();
            cfg.token = token;
            cfg.use_wait = use_wait;
            if let Some(n) = name {
                cfg.device_name = n;
            }
            cfg.save(&dir)?;
            println!(
                "{}",
                tr!(
                    "folder {} is connected to {}; to sync: selfsync-cli run --dir {}",
                    "папка {} подключена к {}; синк: selfsync-cli run --dir {}",
                    dir.display(),
                    cfg.server,
                    dir.display()
                )
            );
        }
        Cmd::Connect {
            server,
            code,
            link,
            name,
            use_wait,
            no_handoff,
        } => {
            let (server, code, secret, check) = match link {
                Some(l) => {
                    let l = handoff::parse_link(&l).context(
                        trs!("cannot parse the link: expected https://…/join/<code> or \
                         obsidian://selfsync-connect?…", "ссылка не разобрана: нужна https://…/join/<код> или obsidian://selfsync-connect?…"),
                    )?;
                    (l.server, l.code, l.secret, l.check)
                }
                None => (
                    server.context(trs!("--server is required", "нужен --server"))?,
                    code.context(trs!("--code is required", "нужен --code"))?,
                    None,
                    None,
                ),
            };
            std::fs::create_dir_all(dir.join(STATE_DIR))?;
            let mut cfg = Config::load(&dir).unwrap_or_default();
            if let Some(n) = name {
                cfg.device_name = n;
            }
            let server = server.trim_end_matches('/').to_owned();
            let r = runner::command(
                &dir,
                &server,
                None,
                &cfg.device_name,
                UiCommand::Redeem {
                    code,
                    name: cfg.device_name.clone(),
                },
            )
            .await?;
            match r {
                UiResult::Token {
                    token,
                    vault,
                    device_name,
                    handoff: commit,
                    ..
                } => {
                    cfg.server = server;
                    cfg.token = token;
                    cfg.vault = vault.clone();
                    cfg.device_name = device_name;
                    cfg.use_wait = use_wait;
                    cfg.save(&dir)?;
                    println!(
                        "{}",
                        tr!(
                            "connected to vault “{vault}” as “{}”",
                            "подключено к vault «{vault}» как «{}»",
                            cfg.device_name
                        )
                    );
                    if commit.is_none() && check.is_some() {
                        // QR обещал обмен, а сервер обязательства не прислал: ключ так
                        // или иначе не примется — нейтрально, без догадок.
                        eprintln!(
                            "{}",
                            tr!(
                                "key exchange is not available: enter the password at run. If the exchange was not \
                             cancelled on the device showing the code, this may be tampering",
                                "обмен ключом недоступен: введите пароль при run. Если на \
                             устройстве с кодом обмен не отменяли — возможна подмена"
                            )
                        );
                    }
                    if let Some(commit) = commit {
                        if no_handoff || !handoff::interactive() {
                            eprintln!(
                                "{}",
                                tr!(
                                    "the device showing the code is ready to send the encryption key, but the exchange is \
                                 turned off or there is no terminal: run will need the password",
                                    "устройство с кодом готово передать ключ шифрования, но обмен \
                                 выключен или нет терминала: пароль понадобится при run"
                                )
                            );
                        } else {
                            let mut sess = Session::new(
                                &dir,
                                &cfg.server,
                                Some(cfg.token.clone()),
                                &cfg.device_name,
                            )?;
                            let deadline = now_ms() + handoff::WAIT_MS;
                            let got = handoff::receive_key(
                                &mut sess,
                                commit,
                                secret,
                                check,
                                deadline,
                                handoff::POLL,
                                &mut handoff::Terminal,
                            )
                            .await?;
                            match got {
                                handoff::Exchange::Done => {
                                    println!(
                                        "{}",
                                        tr!(
                                            "encryption key saved to {STATE_DIR}/key",
                                            "ключ шифрования сохранён в {STATE_DIR}/key"
                                        )
                                    );
                                }
                                handoff::Exchange::Refused => {
                                    eprintln!(
                                        "{}",
                                        tr!(
                                            "key not received: run will need the password",
                                            "ключ не получен: пароль понадобится при run"
                                        )
                                    );
                                }
                                handoff::Exchange::Interrupted => {
                                    eprintln!(
                                        "{}",
                                        tr!(
                                            "interrupted: run will need the password",
                                            "прервано: пароль понадобится при run"
                                        )
                                    );
                                    // Чтение ответа в отдельном потоке не прервать —
                                    // выйти, не дожидаясь его.
                                    std::process::exit(130);
                                }
                            }
                        }
                    }
                }
                UiResult::Error {
                    code, retry_after, ..
                } if code == "rate_limited" => anyhow::bail!(
                    "{}",
                    tr!(
                        "too many wrong codes from this address, wait {retry_after} s",
                        "слишком много неверных кодов с этого адреса, подождите {retry_after} с"
                    )
                ),
                UiResult::Error { message, .. } => anyhow::bail!(
                    "{}",
                    tr!("the server refused: {message}", "сервер отказал: {message}")
                ),
                other => anyhow::bail!(
                    "{}",
                    tr!(
                        "unexpected response: {other:?}",
                        "неожиданный ответ: {other:?}"
                    )
                ),
            }
        }
        Cmd::Join {
            name,
            read_only,
            password_file,
            no_handoff,
        } => {
            let cfg = Config::load(&dir)?;
            let want = !no_handoff && handoff::interactive();
            let mut sess = Session::for_folder(&dir, &cfg)?;
            let key_saved = dir.join(STATE_DIR).join("key").is_file();
            if want
                && !key_saved
                && let Some(password) = read_password(password_file)?
            {
                sess.feed(Event::Password {
                    password,
                    remember: false,
                });
                sess.settle().await?;
            }
            let r = sess
                .command(UiCommand::CreateJoin {
                    name: name.clone(),
                    read_only,
                    handoff: want,
                })
                .await?;
            let (code, url, expires_at, secret, check) = match r {
                UiResult::Join {
                    code,
                    url,
                    expires_at,
                    secret,
                    check,
                } => (code, url, expires_at, secret, check),
                UiResult::Error { message, .. } => anyhow::bail!(
                    "{}",
                    tr!("the server refused: {message}", "сервер отказал: {message}")
                ),
                other => anyhow::bail!(
                    "{}",
                    tr!(
                        "unexpected response: {other:?}",
                        "неожиданный ответ: {other:?}"
                    )
                ),
            };
            println!(
                "{}",
                tr!(
                    "Connect link for “{name}”{} (one-time, valid until {}):",
                    "Ссылка подключения «{name}»{} (одноразовая, до {}):",
                    if read_only {
                        trs!(" (read-only)", " только для чтения")
                    } else {
                        ""
                    },
                    fmt_time(expires_at)
                )
            );
            println!("{url}\n");
            // С обменом QR ведёт сразу в Obsidian и несёт секрет: сервер его не видит.
            let qr = match (&secret, &check) {
                (Some(m), Some(h)) => handoff::connect_link(&cfg.server, &code, m, h),
                _ => url.clone(),
            };
            print!("{}", handoff::render_qr(&qr)?);
            println!(
                "{}",
                tr!(
                    "\nCode for manual entry: {code}",
                    "\nКод для ручного ввода: {code}"
                )
            );
            println!(
                "{}",
                tr!(
                    "Another folder: selfsync-cli connect --server {} --code {code}",
                    "Другая папка: selfsync-cli connect --server {} --code {code}",
                    cfg.server
                )
            );
            if secret.is_some() {
                let deadline = expires_at + handoff::WAIT_MS;
                let given = handoff::give_key(
                    &mut sess,
                    &code,
                    deadline,
                    handoff::POLL,
                    &mut handoff::Terminal,
                )
                .await?;
                match given {
                    handoff::Exchange::Done => {}
                    handoff::Exchange::Refused => return Ok(ExitCode::from(1)),
                    // Чтение ответа в отдельном потоке не прервать — выйти сразу.
                    handoff::Exchange::Interrupted => std::process::exit(130),
                }
            } else if want {
                eprintln!(
                    "{}",
                    tr!(
                        "the encryption key is not sent with this code (the vault is not encrypted, the key \
                     is not on this device (use --password-file), or the server is older than 0.5.0)",
                        "ключ шифрования по коду не передаётся (vault не зашифрован, ключа здесь \
                     нет — --password-file — или сервер старее 0.5.0)"
                    )
                );
            }
        }
        Cmd::Run {
            once,
            password_file,
            no_remember,
            exec,
            exec_timeout,
            allow_deletes,
            verify_content,
        } => {
            let cfg = Config::load(&dir)?;
            let hook = match exec.or_else(|| cfg.exec.clone()) {
                Some(command) if !command.trim().is_empty() => {
                    let timeout = match exec_timeout.or_else(|| cfg.exec_timeout.clone()) {
                        Some(t) => humantime::parse_duration(t.trim()).with_context(|| {
                            tr!("invalid hook timeout: {t}", "неверный таймаут хука: {t}")
                        })?,
                        None => selfsync_cli::hook::DEFAULT_TIMEOUT,
                    };
                    Some(selfsync_cli::hook::HookConfig { command, timeout })
                }
                _ => None,
            };
            let opts = Options {
                once,
                watch: true,
                password: read_password(password_file)?,
                remember_key: !no_remember,
                enable_encryption: false,
                hook,
                recovery: false,
                allow_deletes,
                verify_content,
            };
            return Ok(outcome(runner::run(&dir, &cfg, opts).await?));
        }
        Cmd::Recovery(rc) => {
            let (password_file, create) = match rc {
                RecoveryCmd::Create { password_file } => (password_file, true),
                RecoveryCmd::Remove { password_file } => (password_file, false),
            };
            let password = read_password(password_file)?.context(trs!(
                "a password is required: --password-file or SELFSYNC_PASSWORD",
                "нужен пароль: --password-file или SELFSYNC_PASSWORD"
            ))?;
            let cmd = if create {
                UiCommand::CreateRecovery {
                    password: password.clone(),
                }
            } else {
                UiCommand::RemoveRecovery {
                    password: password.clone(),
                }
            };
            // Пароль нужен и синку перед командой, если ключ ещё не запомнен.
            let cfg = Config::load(&dir)?;
            if create {
                warn_old_devices(
                    &dir,
                    &cfg,
                    RECOVERY_MIN,
                    trs!(
                        "a key record with a recovery phrase",
                        "запись ключа с фразой"
                    ),
                )
                .await;
            }
            let (o, r) =
                runner::with_vault(&dir, &cfg, Some(password), true, VaultCommand::Ui(cmd)).await?;
            return match r {
                Some(UiResult::RecoveryPhrase { words }) => {
                    runner::print_phrase(&words);
                    eprintln!(
                        "{}",
                        tr!(
                            "The key record now has format 2: devices need a plugin or CLI that supports recovery \
                         phrases.",
                            "Запись ключа теперь формата 2: устройствам нужен плагин или CLI с \
                         поддержкой фразы восстановления."
                        )
                    );
                    Ok(outcome(o))
                }
                Some(UiResult::Ok) => {
                    println!(
                        "{}",
                        tr!("recovery phrase removed", "фраза восстановления удалена")
                    );
                    Ok(outcome(o))
                }
                Some(UiResult::Error { message, .. }) => {
                    eprintln!("{}", tr!("error: {message}", "ошибка: {message}"));
                    Ok(ExitCode::from(1))
                }
                Some(other) => anyhow::bail!(
                    "{}",
                    tr!(
                        "unexpected response: {other:?}",
                        "неожиданный ответ: {other:?}"
                    )
                ),
                None => Ok(outcome(o)),
            };
        }
        Cmd::Recover {
            phrase_file,
            new_password_file,
            no_remember,
        } => {
            let cfg = Config::load(&dir)?;
            let phrase = read_secret(
                phrase_file,
                trs!(
                    "recovery phrase (24 words)",
                    "фраза восстановления (24 слова)"
                ),
            )?;
            // Проверка до сети: номер неверного слова сразу.
            if let Err(e) = selfsync_core::crypto::RecoveryEntropy::from_phrase(&phrase) {
                anyhow::bail!("{}", tr!("phrase: {e}", "фраза: {e}"));
            }
            let new_password =
                read_secret(new_password_file, trs!("new password", "новый пароль"))?;
            anyhow::ensure!(
                !new_password.is_empty(),
                "{}",
                tr!("empty password", "пустой пароль")
            );
            let r = runner::folder_command(
                &dir,
                &cfg,
                UiCommand::Recover {
                    phrase,
                    new_password: new_password.clone(),
                    remember: !no_remember,
                },
            )
            .await?;
            if let UiResult::Error { message, .. } = r {
                eprintln!("{}", tr!("error: {message}", "ошибка: {message}"));
                return Ok(ExitCode::from(1));
            }
            eprintln!(
                "{}",
                tr!(
                    "access restored, password replaced; syncing…",
                    "доступ восстановлен, пароль заменён; синхронизация…"
                )
            );
            let opts = Options {
                once: true,
                watch: false,
                password: Some(new_password),
                remember_key: !no_remember,
                enable_encryption: false,
                hook: None,
                recovery: false,
                allow_deletes: false,
                verify_content: false,
            };
            return Ok(outcome(runner::run(&dir, &cfg, opts).await?));
        }
        Cmd::Encrypt {
            password_file,
            recovery,
        } => {
            let cfg = Config::load(&dir)?;
            let password = read_password(password_file)?.context(trs!(
                "a password is required: --password-file or SELFSYNC_PASSWORD",
                "нужен пароль: --password-file или SELFSYNC_PASSWORD"
            ))?;
            if recovery {
                warn_old_devices(
                    &dir,
                    &cfg,
                    RECOVERY_MIN,
                    trs!(
                        "a key record with a recovery phrase",
                        "запись ключа с фразой"
                    ),
                )
                .await;
            }
            let opts = Options {
                once: true,
                watch: false,
                password: Some(password),
                remember_key: true,
                enable_encryption: true,
                hook: None,
                recovery,
                allow_deletes: false,
                verify_content: false,
            };
            let code = outcome(runner::run(&dir, &cfg, opts).await?);
            if code == ExitCode::SUCCESS {
                println!(
                    "{}",
                    tr!(
                        "encryption is on; other devices will need this password",
                        "шифрование включено; на других устройствах понадобится этот пароль"
                    )
                );
            }
            return Ok(code);
        }
        Cmd::Rekey { password_file } => {
            let password = read_password(password_file)?.context(trs!(
                "a password is required: --password-file or SELFSYNC_PASSWORD",
                "нужен пароль: --password-file или SELFSYNC_PASSWORD"
            ))?;
            let cfg = Config::load(&dir)?;
            warn_old_devices(&dir, &cfg, REKEY_MIN, trs!("the key change", "смену ключа")).await;
            let cmd = UiCommand::Rekey {
                password: password.clone(),
                remember: true,
            };
            let (o, r) =
                runner::with_vault(&dir, &cfg, Some(password), true, VaultCommand::Ui(cmd)).await?;
            return match r {
                Some(UiResult::Ok) if o == Outcome::Synced => {
                    println!(
                        "{}",
                        tr!(
                            "encryption key changed; other devices will need the password",
                            "ключ шифрования сменён; на других устройствах понадобится пароль"
                        )
                    );
                    Ok(outcome(o))
                }
                Some(UiResult::Ok) => {
                    eprintln!(
                        "{}",
                        tr!(
                            "re-encryption is not finished; it will continue at the next `run`",
                            "перешифровка не закончена — она продолжится при следующем `run`"
                        )
                    );
                    Ok(outcome(o))
                }
                Some(UiResult::Error { message, .. }) => {
                    eprintln!("{}", tr!("error: {message}", "ошибка: {message}"));
                    Ok(ExitCode::from(1))
                }
                _ => Ok(outcome(o)),
            };
        }
        Cmd::Check => {
            let cfg = Config::load(&dir)?;
            let r = runner::folder_command(&dir, &cfg, UiCommand::Diagnose).await?;
            let UiResult::Diagnosis { checks } = r else {
                anyhow::bail!(
                    "{}",
                    tr!("unexpected response: {r:?}", "неожиданный ответ: {r:?}")
                );
            };
            let mut failed = false;
            for c in &checks {
                failed |= c.level == DiagLevel::Fail;
                let mark = match c.level {
                    DiagLevel::Ok => "✓",
                    DiagLevel::Warn => "⚠",
                    DiagLevel::Fail => "✗",
                    DiagLevel::Skip => "–",
                };
                println!("{mark} {}: {}", diag_step(&c.step), diag_text(c));
            }
            return Ok(if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            });
        }
        Cmd::Status => {
            let cfg = Config::load(&dir)?;
            println!("{}", tr!("server:     {}", "сервер:     {}", cfg.server));
            println!(
                "vault:      {}",
                if cfg.vault.is_empty() {
                    "?"
                } else {
                    &cfg.vault
                }
            );
            println!(
                "{}",
                tr!("device:     {}", "устройство: {}", cfg.device_name)
            );
            if dir.join(".git").exists()
                && !selfsync_core::exclude::Excludes::new(&cfg.excludes).is_excluded(".git/HEAD")
            {
                println!(
                    "{}",
                    tr!(
                        "warning:    .git is not excluded, so the repository will go to every device; add \
                     \".git/\" to excludes in {}",
                        "внимание:   .git не исключён — репозиторий уйдёт на все устройства; \
                     добавьте \".git/\" в excludes в {}",
                        Config::path(&dir).display()
                    )
                );
            }
            match std::fs::read(dir.join(STATE_DIR).join("index.bin"))
                .ok()
                .map(|b| Index::decode(&b))
            {
                Some(Ok(idx)) => {
                    let files = idx
                        .files
                        .values()
                        .filter(|f| !f.folder && f.local.is_some())
                        .count();
                    println!("{}", tr!("files:      {files}", "файлов:     {files}"));
                    println!(
                        "{}",
                        tr!("to send:    {}", "к отправке: {}", idx.pending_count())
                    );
                    println!(
                        "{}",
                        tr!(
                            "encryption: {}",
                            "шифрование: {}",
                            if matches!(idx.mode, selfsync_core::index::VaultMode::Plain) {
                                trs!("no", "нет")
                            } else {
                                trs!("yes", "да")
                            }
                        )
                    );
                    println!("{}", tr!("cursor:     {}", "курсор:     {}", idx.last_seq));
                    if dir.join(STATE_DIR).join(runner::READ_ONLY_MARKER).exists() {
                        println!(
                            "{}",
                            tr!(
                                "mode:       read-only (local edits are not sent)",
                                "режим:      только чтение (локальные правки не отправляются)"
                            )
                        );
                    }
                    if let Some(s) = std::fs::read(dir.join(STATE_DIR).join(runner::SERVER_MARKER))
                        .ok()
                        .and_then(|b| serde_json::from_slice::<runner::ServerState>(&b).ok())
                    {
                        if s.storage != StorageHealth::default() {
                            println!(
                                "{}",
                                tr!("storage:    {}", "хранилище:  {}", storage_line(&s.storage))
                            );
                        }
                        if let Some(q) = quota_line(&s.quota) {
                            println!("{}", tr!("space:      {q}", "место:      {q}"));
                        }
                    }
                    for c in &idx.conflicts {
                        println!(
                            "{}",
                            tr!(
                                "conflict:   {} → copy {}",
                                "конфликт:   {} → копия {}",
                                c.path,
                                c.copy
                            )
                        );
                    }
                }
                Some(Err(e)) => println!(
                    "{}",
                    tr!("index:      damaged ({e})", "индекс:     повреждён ({e})")
                ),
                None => println!(
                    "{}",
                    tr!(
                        "index:      not synced yet",
                        "индекс:     ещё не синхронизировалось"
                    )
                ),
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Subcommand)]
enum RecoveryCmd {
    #[command(about = trs!("Create a phrase (or a new one that replaces the old: the old one stops working)", "Создать фразу (или новую вместо прежней: та перестанет работать)"))]
    Create {
        #[arg(help = trs!("File with the password (or the SELFSYNC_PASSWORD variable)", "Файл с паролем (или переменная SELFSYNC_PASSWORD)"))]
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    #[command(about = trs!("Remove the recovery phrase", "Удалить фразу восстановления"))]
    Remove {
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
}

/// Секрет из файла или с терминала (без эха).
fn read_secret(file: Option<PathBuf>, prompt: &str) -> anyhow::Result<String> {
    if let Some(p) = file {
        return Ok(std::fs::read_to_string(&p)
            .with_context(|| format!("{}", p.display()))?
            .trim()
            .to_owned());
    }
    use std::io::{BufRead, IsTerminal, Write};
    let stdin = std::io::stdin();
    anyhow::ensure!(
        stdin.is_terminal(),
        "{}",
        tr!(
            "no terminal: pass a file ({prompt})",
            "нет терминала: передайте файл ({prompt})"
        )
    );
    eprint!("{prompt}: ");
    std::io::stderr().flush()?;
    let _echo = EchoOff::new();
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    eprintln!();
    Ok(line.trim().to_owned())
}

/// Выключенное эхо терминала на время ввода секрета.
struct EchoOff(#[cfg(unix)] Option<libc::termios>);

impl EchoOff {
    fn new() -> EchoOff {
        #[cfg(unix)]
        {
            // SAFETY: tcgetattr/tcsetattr над stdin; структура заполняется ОС.
            unsafe {
                let mut t: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(0, &mut t) == 0 {
                    let old = t;
                    t.c_lflag &= !libc::ECHO;
                    libc::tcsetattr(0, libc::TCSANOW, &t);
                    return EchoOff(Some(old));
                }
            }
            EchoOff(None)
        }
        #[cfg(not(unix))]
        EchoOff()
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(t) = self.0 {
            // SAFETY: восстановление сохранённых атрибутов терминала.
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, &t);
            }
        }
    }
}

/// Общее у команд корзины и истории.
#[derive(Args)]
struct VaultArgs {
    #[arg(help = trs!("Answer in JSON (for scripts)", "Ответ в JSON (для скриптов)"))]
    #[arg(long)]
    json: bool,
    #[arg(help = trs!("File with the encryption password (or the SELFSYNC_PASSWORD variable)", "Файл с паролем шифрования (или переменная SELFSYNC_PASSWORD)"))]
    #[arg(long)]
    password_file: Option<PathBuf>,
    #[arg(help = trs!("Do not remember the key in .selfsync/key", "Не запоминать ключ в .selfsync/key"))]
    #[arg(long)]
    no_remember: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Keep {
    Both,
    Mine,
    Server,
}

/// Путь внутри папки: относительный как есть, `./` и абсолютный внутри папки —
/// приводятся к пути vault'а.
fn vault_path(dir: &std::path::Path, p: &str) -> String {
    let path = std::path::Path::new(p);
    let rel = if path.is_absolute() {
        let base = dir.canonicalize().unwrap_or_else(|_| dir.to_owned());
        let full = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        full.strip_prefix(&base)
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_else(|_| p.to_owned())
    } else {
        p.to_owned()
    };
    let rel = rel.replace('\\', "/");
    rel.trim_start_matches("./").trim_matches('/').to_owned()
}

fn diag_step(step: &str) -> &str {
    match step {
        "server" => trs!("server", "сервер"),
        "proxy" => trs!("proxy", "прокси"),
        "version" => trs!("version", "версия"),
        "clock" => trs!("clock", "часы"),
        "token" => trs!("token", "токен"),
        "body" => trs!("large requests", "большие запросы"),
        "longpoll" => "long-poll",
        other => other,
    }
}

/// Итог шага проверки соединения: что не так и что сделать.
fn diag_text(c: &DiagCheck) -> String {
    let d = &c.detail;
    match (c.step.as_str(), c.code.as_str()) {
        ("server", "ok") => tr!("responds, selfsync {d}", "отвечает, selfsync {d}"),
        (_, "tls") => trs!(
            "certificate not accepted: self-signed, expired or issued for another name. This \
         address needs a certificate from a trusted authority (Let's Encrypt)",
            "сертификат не принят: самоподписанный, истёк или выписан на другое \
                       имя. Нужен сертификат доверенного центра (Let's Encrypt) на этот адрес"
        )
        .into(),
        (_, "dns") => trs!(
            "server name not found: check the address",
            "имя сервера не найдено — проверьте адрес"
        )
        .into(),
        (_, "refused") => trs!(
            "connection refused: the server is not running or the port is closed",
            "соединение отклонено — сервер не запущен или порт закрыт"
        )
        .into(),
        (_, "closed") => trs!(
            "the server closed the connection without answering: it is temporarily unavailable, \
         or something in this network drops the connection; try again later",
            "сервер закрыл соединение, не ответив — он временно недоступен \
                          или соединение обрывает что-то в этой сети; повторите позже"
        )
        .into(),
        (_, "timeout") => trs!(
            "the server did not answer: the address is unreachable from this network or blocked",
            "сервер не ответил — адрес недоступен из этой сети или блокируется"
        )
        .into(),
        (_, "network") => tr!("network: {d}", "сеть: {d}"),
        (_, "not_selfsync") => {
            tr!(
                "there is no selfsync at this address ({d}): check the address and the path in the \
             proxy",
                "по адресу не selfsync ({d}) — проверьте адрес и путь в прокси"
            )
        }
        (_, "headers_stripped") => trs!(
            "a proxy or CDN strips the x-selfsync-proto header from responses; without it the \
         client cannot tell the server version",
            "прокси или CDN убирает заголовок x-selfsync-proto из \
                                    ответов — без него клиент не узнает версию сервера"
        )
        .into(),
        (_, "proto_major") => {
            tr!(
                "the server speaks another protocol version ({d}): update the client or the server",
                "сервер другой версии протокола ({d}) — обновите клиент или сервер"
            )
        }
        (_, "server_old") => {
            tr!(
                "server {d} is older than the client: some features are unavailable, update it",
                "сервер {d} старее клиента — часть возможностей недоступна, обновите его"
            )
        }
        ("version", "ok") => tr!("matches ({d})", "совпадает ({d})"),
        (_, "skew") => tr!(
            "the clock differs from the server's by {d} s: check the time",
            "часы расходятся с сервером на {d} с — проверьте время"
        ),
        (_, "no_date") => trs!(
            "the server did not report the time",
            "сервер не сообщил время"
        )
        .into(),
        ("token", "ok") => trs!("accepted", "принят").into(),
        ("token", "read_only") => trs!(
            "accepted, read-only device",
            "принят, устройство только для чтения"
        )
        .into(),
        (_, "unauthorized") => trs!(
            "not accepted: the device was revoked or the token is wrong, connect again",
            "не принят — устройство отозвано или токен неверный, подключитесь заново"
        )
        .into(),
        (_, "client_old") => trs!(
            "the server requires a newer client: update selfsync-cli",
            "сервер требует более новый клиент — обновите selfsync-cli"
        )
        .into(),
        (_, "rate_limited") => trs!(
            "the server has temporarily limited attempts: try again later",
            "сервер временно ограничил попытки — повторите позже"
        )
        .into(),
        ("body", "ok") => trs!("pass", "проходят").into(),
        (_, "server_limit") => trs!(
            "pass up to the server's file size limit",
            "проходят до лимита файла сервера"
        )
        .into(),
        (_, "body_limit") => tr!(
            "the proxy blocks requests larger than ~1.5 MB ({d}): raise the limit (nginx: \
             client_max_body_size 32m)",
            "прокси не пропускает запросы больше ~1,5 МБ ({d}) — поднимите лимит \
             (nginx: client_max_body_size 32m)"
        ),
        (_, "quota") => trs!(
            "not checked: the vault is out of space",
            "не проверено — место vault'а закончилось"
        )
        .into(),
        ("body", "read_only") => trs!(
            "not checked on a read-only device",
            "не проверяется на устройстве только для чтения"
        )
        .into(),
        (_, "unexpected") => tr!("unexpected response ({d})", "неожиданный ответ ({d})"),
        ("longpoll", "ok") => trs!("works", "работает").into(),
        (_, "off") => trs!(
            "off (use_wait = false): changes arrive by polling",
            "выключен (use_wait = false): изменения приходят по опросу"
        )
        .into(),
        (_, "changed") => trs!(
            "not checked: the vault changed during the check",
            "не проверено — vault изменился во время проверки"
        )
        .into(),
        (_, "no_longpoll") => trs!(
            "the server answers at once (CGI or a proxy): turn off use_wait in \
         .selfsync/config.toml",
            "сервер отвечает сразу (CGI или прокси) — выключите use_wait \
                               в .selfsync/config.toml"
        )
        .into(),
        (_, "failed") => tr!(
            "the request was cut off ({d}): the proxy drops long requests; raise the timeout \
             (nginx: proxy_read_timeout 60s) or turn off use_wait",
            "запрос оборвался ({d}) — прокси рвёт долгие запросы: поднимите таймаут \
             (nginx: proxy_read_timeout 60s) или выключите use_wait"
        ),
        ("clock", "ok") | ("proxy", "ok") => trs!("ok", "в порядке").into(),
        (_, code) => format!("{code} {d}"),
    }
}

/// Строка `status` о квоте vault'а (по последнему синку); `None` — сервер старше 0.4.0.
fn quota_line(q: &QuotaStatus) -> Option<String> {
    if *q == QuotaStatus::default() {
        return None;
    }
    let mut s = tr!("used {}", "занято {}", fmt_bytes(q.used));
    if q.hard > 0 {
        s.push_str(&tr!(" of {}", " из {}", fmt_bytes(q.hard)));
    }
    if q.soft > 0 {
        s.push_str(&tr!(
            ", warning from {}",
            ", предупреждение с {}",
            fmt_bytes(q.soft)
        ));
    }
    if q.held > 0 {
        s.push_str(&tr!(
            "; out of space, waiting to be sent: {} (purge, purge-history)",
            "; места нет — ждут отправки: {} (purge, purge-history)",
            q.held
        ));
    }
    Some(s)
}

fn fmt_bytes(n: u64) -> String {
    let units = [
        trs!("B", "Б"),
        trs!("KiB", "КиБ"),
        trs!("MiB", "МиБ"),
        trs!("GiB", "ГиБ"),
        trs!("TiB", "ТиБ"),
    ];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} {}", units[0])
    } else {
        format!("{v:.1} {}", units[i])
    }
}

/// Строка `status` о хранилище на сервере (по последнему синку).
fn storage_line(s: &StorageHealth) -> String {
    let mut parts = Vec::new();
    if s.damaged > 0 {
        parts.push(tr!(
            "damaged files: {}, waiting for them from devices",
            "повреждено файлов: {}, ждём их с устройств",
            s.damaged
        ));
    }
    if s.server_problem {
        parts.push(
            trs!(
                "damage that only the admin can repair (selfsync verify)",
                "повреждение, которое исправит только админ (selfsync verify)"
            )
            .to_owned(),
        );
    }
    if parts.is_empty() {
        parts.push(trs!("no problems", "проблем нет").to_owned());
    }
    if s.verified_at > 0 {
        parts.push(tr!("checked {}", "проверено {}", fmt_time(s.verified_at)));
    }
    parts.join("; ")
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn fmt_time(ms: i64) -> String {
    if ms <= 0 {
        return "—".to_owned();
    }
    let t =
        std::time::UNIX_EPOCH + std::time::Duration::from_millis(u64::try_from(ms).unwrap_or(0));
    humantime::format_rfc3339_seconds(t).to_string()
}

fn print_json<T: serde::Serialize>(v: &T) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

/// Команда на движке папки: печать ответа и код выхода как у `run --once`.
async fn vault_command(
    dir: &std::path::Path,
    v: VaultArgs,
    cmd: VaultCommand,
    print: impl FnOnce(UiResult, bool) -> anyhow::Result<()>,
) -> anyhow::Result<ExitCode> {
    let cfg = Config::load(dir)?;
    let (o, r) = runner::with_vault(
        dir,
        &cfg,
        read_password(v.password_file)?,
        !v.no_remember,
        cmd,
    )
    .await?;
    match r {
        Some(UiResult::Error { code, message, .. }) => {
            if v.json {
                print_json(&serde_json::json!({ "error": code, "message": message }))?;
            }
            eprintln!("{}", tr!("error: {message}", "ошибка: {message}"));
            Ok(ExitCode::from(1))
        }
        Some(r) => {
            print(r, v.json)?;
            Ok(outcome(o))
        }
        None => Ok(outcome(o)),
    }
}

/// Предупредить об устройствах, которые старее `min` (или версия которых
/// неизвестна): они не поймут то, что сейчас будет сделано. Без сети — молча.
async fn warn_old_devices(dir: &std::path::Path, cfg: &Config, min: &str, what: &str) {
    let Ok(UiResult::Devices { devices, .. }) =
        runner::folder_command(dir, cfg, UiCommand::Devices).await
    else {
        return;
    };
    let old: Vec<String> = devices
        .iter()
        .filter(|d| !d.revoked && !d.current)
        .filter(|d| selfsync_core::version::older_than(&d.client, min))
        .map(|d| {
            if d.client.is_empty() {
                tr!("“{}” (unknown version)", "«{}» (версия неизвестна)", d.name)
            } else {
                tr!("“{}” ({})", "«{}» ({})", d.name, d.client)
            }
        })
        .collect();
    if !old.is_empty() {
        eprintln!(
            "{}",
            tr!(
                "warning: devices older than {min} will not understand {what}: {}. Update the plugin \
             or selfsync-cli on them.",
                "внимание: {what} не поймут устройства старее {min}: {}. Обновите на них \
             плагин или selfsync-cli.",
                old.join(", ")
            )
        );
    }
}

fn read_password(file: Option<PathBuf>) -> anyhow::Result<Option<String>> {
    Ok(match file {
        Some(p) => Some(
            std::fs::read_to_string(&p)
                .with_context(|| tr!("password from {}", "пароль из {}", p.display()))?
                .trim_end_matches(['\n', '\r'])
                .to_owned(),
        ),
        None => std::env::var("SELFSYNC_PASSWORD").ok(),
    })
}

fn outcome(o: Outcome) -> ExitCode {
    match o {
        Outcome::Synced | Outcome::Interrupted => ExitCode::SUCCESS,
        Outcome::Failed(r) => {
            eprintln!("{}", tr!("sync failed: {r}", "синк не удался: {r}"));
            ExitCode::from(1)
        }
        Outcome::NeedPassword => {
            eprintln!(
                "{}",
                tr!(
                    "the vault is encrypted: a password is required (--password-file or \
             SELFSYNC_PASSWORD)",
                    "vault зашифрован: нужен пароль (--password-file или SELFSYNC_PASSWORD)"
                )
            );
            ExitCode::from(2)
        }
        Outcome::Blocked(r) if r == "mass_delete" => {
            eprintln!(
                "{}",
                tr!(
                    "sync stopped: many files that used to be in this folder are missing; the deletions \
                 were not sent. Bring the files back or confirm: run --allow-deletes",
                    "синк остановлен: в папке не найдено много файлов, которые здесь были; \
                 удаления не отправлены. Верните файлы или подтвердите: run --allow-deletes"
                )
            );
            ExitCode::from(3)
        }
        Outcome::Blocked(r) => {
            eprintln!("{}", tr!("sync stopped: {r}", "синк остановлен: {r}"));
            ExitCode::from(3)
        }
    }
}
