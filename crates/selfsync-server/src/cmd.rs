//! Служебные подкоманды. Работают напрямую с БД и файлами (без HTTP), безопасно
//! параллельно с работающим сервером: те же транзакции и блокировки.

use selfsync_core::{tr, trs};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use selfsync_core::blob::{BlobHeader, DEFAULT_CHUNK_SIZE};
use selfsync_core::hash::{Hash, Hasher};
use selfsync_core::path::VaultPath;
use selfsync_proto::v1 as pb;

use crate::blobs::BlobStore;
use crate::config::Config;
use crate::db::{self, now_ms, server, vault};
use crate::gc::{self, GcOptions, remove_unreferenced};
use crate::state::{list_vault_dirs, open_vault, vault_dir};

pub(crate) fn server_conn(config: &Config) -> anyhow::Result<rusqlite::Connection> {
    std::fs::create_dir_all(&config.data_dir).with_context(|| {
        tr!(
            "cannot create the data directory {}",
            "не создаётся каталог данных {}",
            config.data_dir.display()
        )
    })?;
    let mut c = db::open(
        &config.data_dir.join("server.db"),
        config.sqlite_synchronous,
    )?;
    server::migrate_server(&mut c)?;
    Ok(c)
}

fn fmt_time(ms: i64) -> String {
    if ms <= 0 {
        return "—".to_owned();
    }
    let t = std::time::UNIX_EPOCH + Duration::from_millis(u64::try_from(ms).unwrap_or(0));
    humantime::format_rfc3339_seconds(t).to_string()
}

pub(crate) fn fmt_bytes(n: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

pub fn migrate(config: &Config, only: Option<&str>) -> anyhow::Result<()> {
    server_conn(config)?;
    println!(
        "{}",
        tr!(
            "server.db: schema is up to date",
            "server.db: схема актуальна"
        )
    );
    let names = match only {
        Some(v) => vec![v.to_owned()],
        None => list_vault_dirs(config),
    };
    for name in names {
        open_vault(config, &name, 1)?;
        println!(
            "{}",
            tr!(
                "vault {name}: schema is up to date",
                "vault {name}: схема актуальна"
            )
        );
    }
    Ok(())
}

pub fn vault_list(config: &Config) -> anyhow::Result<()> {
    let c = server_conn(config)?;
    let mut names = list_vault_dirs(config);
    for n in server::vault_names(&c)? {
        if !names.contains(&n) {
            names.push(n);
        }
    }
    names.sort();
    if names.is_empty() {
        println!(
            "{}",
            tr!(
                "no vaults. Create the first one: selfsync token add --vault notes --name laptop",
                "vault'ов нет. Создайте первый: selfsync token add --vault notes --name laptop"
            )
        );
    }
    for name in names {
        let v = open_vault(config, &name, 1)?;
        let vc = v.pool.get()?;
        let s = vault::stats(&vc)?;
        let used = crate::quota::usage(&vc)?;
        let l = crate::quota::limits(&vc, &config.quota.defaults)?;
        let devices = server::count_devices(&c, &name)?;
        println!(
            "{}",
            tr!(
                "{name}\tseq={}\tfiles={}\tdevices={devices}{}\tused={}{}",
                "{name}\tseq={}\tфайлов={}\tустройств={devices}{}\tзанято={}{}",
                s.seq,
                s.files,
                if l.devices > 0 {
                    format!("/{}", l.devices)
                } else {
                    String::new()
                },
                fmt_bytes(used),
                if l.hard > 0 {
                    format!("/{}", fmt_bytes(l.hard))
                } else {
                    String::new()
                }
            )
        );
    }
    Ok(())
}

/// Новые значения квоты из командной строки: `None` — не менять, `"default"` — как в
/// конфигурации, `"0"` — без ограничения.
#[derive(Debug, Default)]
pub struct QuotaPatch {
    pub soft: Option<String>,
    pub hard: Option<String>,
    pub devices: Option<String>,
    pub max_file: Option<String>,
}

fn patch_size(cur: Option<u64>, v: Option<&str>) -> anyhow::Result<Option<u64>> {
    Ok(match v.map(str::trim) {
        None => cur,
        Some("default") => None,
        Some(s) => Some(crate::config::parse_size(s)?),
    })
}

/// Новое поколение базы vault'а (или всех): после отката снимка ФС или другой
/// копии, сделанной не `selfsync backup`, устройства сделают полную сверку и не
/// пропустят изменения, номера которых сервер выдаст заново.
pub fn vault_regenerate(config: &Config, vault_name: Option<&str>) -> anyhow::Result<()> {
    let names = match vault_name {
        Some(n) => {
            anyhow::ensure!(
                vault_dir(config, n).join("meta.db").is_file(),
                "{}",
                tr!("vault {n} not found", "vault {n} не найден")
            );
            vec![n.to_owned()]
        }
        None => list_vault_dirs(config),
    };
    for name in names {
        let v = open_vault(config, &name, 1)?;
        let c = v.pool.get()?;
        let g = vault::new_generation(&c)?;
        println!(
            "{}",
            tr!(
                "vault {name}: new generation {g:016x}",
                "vault {name}: новое поколение {g:016x}"
            )
        );
    }
    Ok(())
}

fn existing_vault(config: &Config, name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        server::valid_vault_name(name) && vault_dir(config, name).join("meta.db").is_file(),
        "{}",
        tr!("vault {name} not found", "vault {name} не найден")
    );
    Ok(())
}

/// Имена устройств vault'а по id (для списка карантина).
fn device_names(config: &Config, vault_name: &str) -> std::collections::HashMap<u32, String> {
    let mut out = std::collections::HashMap::new();
    if let Ok(c) = server_conn(config)
        && let Ok(mut st) = c.prepare("SELECT id, name FROM devices WHERE vault = ?1")
        && let Ok(rows) = st.query_map([vault_name], |r| {
            Ok((r.get::<_, u32>(0)?, r.get::<_, String>(1)?))
        })
    {
        out.extend(rows.flatten());
    }
    out
}

/// Карантин окончательно удалённого.
pub fn vault_purges(config: &Config, vault_name: Option<&str>) -> anyhow::Result<()> {
    let names = match vault_name {
        Some(n) => {
            existing_vault(config, n)?;
            vec![n.to_owned()]
        }
        None => list_vault_dirs(config),
    };
    let grace = config.purge_grace_ms();
    if grace == 0 {
        println!(
            "{}",
            tr!(
                "the quarantine is off (SELFSYNC_PURGE_GRACE_DAYS=0): deleted data is erased at once",
                "карантин выключен (SELFSYNC_PURGE_GRACE_DAYS=0): удалённое стирается сразу"
            )
        );
    }
    for name in names {
        let v = open_vault(config, &name, 1)?;
        let c = v.pool.get()?;
        let list = vault::purges(&c)?;
        if list.is_empty() {
            continue;
        }
        let devices = device_names(config, &name);
        println!("vault {name}:");
        for p in list {
            let who = match p.device {
                0 => trs!("server (sweep)", "сервер (sweep)").to_owned(),
                d => devices.get(&d).map_or_else(
                    || tr!("device {d}", "устройство {d}"),
                    |n| format!("{n} (id {d})"),
                ),
            };
            println!(
                "{}",
                tr!(
                    "  #{} {} {:<8} files {}, revisions {}, {}, by {who}; erased on {}",
                    "  #{} {} {:<8} файлов {}, ревизий {}, {} — {who}; стирается {}",
                    p.id,
                    fmt_time(p.at),
                    p.kind,
                    p.files,
                    p.revisions,
                    fmt_bytes(p.bytes),
                    fmt_time(p.at + grace),
                )
            );
        }
    }
    Ok(())
}

/// Вернуть стирание из карантина.
pub fn vault_restore_purge(config: &Config, vault_name: &str, id: i64) -> anyhow::Result<()> {
    existing_vault(config, vault_name)?;
    let v = open_vault(config, vault_name, 1)?;
    let mut c = v.pool.get()?;
    let Some(r) = vault::restore_purge(&mut c, id, now_ms())? else {
        anyhow::bail!(
            "{}",
            tr!(
                "the quarantine of vault {vault_name} has no #{id} (selfsync vault purges)",
                "в карантине vault'а {vault_name} нет #{id} (selfsync vault purges)"
            )
        );
    };
    remove_unreferenced(&mut c, &v.blobs, &r.hashes, None)?;
    crate::quota::recount_quarantine(&c, &v.blobs)?;
    println!(
        "{}",
        tr!(
            "vault {vault_name}: files restored: {}, revisions: {}; devices will run a full \
         reconciliation",
            "vault {vault_name}: возвращено файлов {}, ревизий {}; устройства сделают полную сверку",
            r.files,
            r.revisions
        )
    );
    if r.skipped_files > 0 || r.skipped_revisions > 0 {
        println!(
            "{}",
            tr!(
                "  not restored (the path is taken by a new file): files {}, revisions {}",
                "  не возвращено (путь занят новым файлом): файлов {}, ревизий {}",
                r.skipped_files,
                r.skipped_revisions
            )
        );
    }
    let days = vault::retention_days(&c)?;
    if days < vault::DEFAULT_RETENTION_DAYS {
        println!(
            "{}",
            tr!(
                "  the trash retention window is {days} days (default {}): if someone other than the \
             owner shortened it, set it back in the plugin settings or `selfsync-cli`",
                "  окно хранения корзины — {days} дн. (по умолчанию {}): если его сократил не \
             владелец, верните его в настройках плагина или `selfsync-cli`",
                vault::DEFAULT_RETENTION_DAYS
            )
        );
    }
    Ok(())
}

/// Стереть карантин сразу.
pub fn vault_drop_purges(config: &Config, vault_name: &str, id: Option<i64>) -> anyhow::Result<()> {
    existing_vault(config, vault_name)?;
    let v = open_vault(config, vault_name, 1)?;
    let mut c = v.pool.get()?;
    let sel = id.map_or(vault::PurgeSel::All, vault::PurgeSel::One);
    let (n, hashes) = vault::drop_purges(&mut c, sel)?;
    let blobs = remove_unreferenced(&mut c, &v.blobs, &hashes, None)?;
    crate::quota::recount_quarantine(&c, &v.blobs)?;
    println!(
        "{}",
        tr!(
            "vault {vault_name}: erased from the quarantine: {n}, blobs deleted: {blobs}",
            "vault {vault_name}: стёрто из карантина {n}, блобов удалено {blobs}"
        )
    );
    Ok(())
}

pub fn vault_quota(config: &Config, vault_name: &str, p: &QuotaPatch) -> anyhow::Result<()> {
    anyhow::ensure!(
        server::valid_vault_name(vault_name),
        "{}",
        tr!(
            "the vault name must match [a-z0-9-]{{1,64}}",
            "имя vault'а должно быть [a-z0-9-]{{1,64}}"
        )
    );
    let v = open_vault(config, vault_name, 1)?;
    let c = v.pool.get()?;
    let mut own = crate::quota::own(&c)?;
    own.soft = patch_size(own.soft, p.soft.as_deref())?;
    own.hard = patch_size(own.hard, p.hard.as_deref())?;
    own.max_file = patch_size(own.max_file, p.max_file.as_deref())?;
    own.devices = match p.devices.as_deref().map(str::trim) {
        None => own.devices,
        Some("default") => None,
        Some(s) => Some(s.parse().with_context(|| {
            tr!(
                "--devices: expected an integer ≥ 0, got “{s}”",
                "--devices: нужно целое число ≥ 0, получено «{s}»"
            )
        })?),
    };
    let d = config.quota.defaults;
    let (soft, hard) = (own.soft.unwrap_or(d.soft), own.hard.unwrap_or(d.hard));
    if soft > 0 && hard > 0 && soft > hard {
        bail!(
            "{}",
            tr!(
                "the soft limit ({}) is above the hard limit ({})",
                "мягкий порог ({}) больше жёсткого ({})",
                fmt_bytes(soft),
                fmt_bytes(hard)
            )
        );
    }
    crate::quota::set_own(&c, &own)?;
    let l = crate::quota::limits(&c, &d)?;
    let used = crate::quota::usage(&c)?;
    let sc = server_conn(config)?;
    let devices = server::count_devices(&sc, vault_name)?;
    let show = |n: u64, own: Option<u64>, f: &dyn Fn(u64) -> String| {
        let v = if n == 0 {
            trs!("none", "нет").to_owned()
        } else {
            f(n)
        };
        if own.is_some() {
            v
        } else {
            tr!("{v} (default)", "{v} (по умолчанию)")
        }
    };
    println!("{}", tr!("vault “{vault_name}”", "vault «{vault_name}»"));
    println!(
        "{}",
        tr!("used:         {}", "занято:         {}", fmt_bytes(used))
    );
    println!(
        "{}",
        tr!(
            "soft limit:   {}",
            "мягкий порог:   {}",
            show(l.soft, own.soft, &fmt_bytes)
        )
    );
    println!(
        "{}",
        tr!(
            "hard limit:   {}",
            "жёсткий порог:  {}",
            show(l.hard, own.hard, &fmt_bytes)
        )
    );
    println!(
        "{}",
        tr!(
            "devices:      {devices} (limit: {})",
            "устройств:      {devices} из {}",
            show(u64::from(l.devices), own.devices.map(u64::from), &|n| n
                .to_string())
        )
    );
    println!(
        "{}",
        tr!(
            "largest file: {}",
            "наибольший файл: {}",
            fmt_bytes(crate::quota::max_file(&l, config))
        )
    );
    Ok(())
}

/// Лимит устройств vault'а (открывает и при надобности создаёт vault).
fn vault_device_limit(config: &Config, vault_name: &str) -> anyhow::Result<u32> {
    anyhow::ensure!(
        server::valid_vault_name(vault_name),
        "{}",
        tr!(
            "the vault name must match [a-z0-9-]{{1,64}}",
            "имя vault'а должно быть [a-z0-9-]{{1,64}}"
        )
    );
    let v = open_vault(config, vault_name, 1)?;
    let c = v.pool.get()?;
    Ok(crate::quota::limits(&c, &config.quota.defaults)?.devices)
}

pub fn token_add(
    config: &Config,
    vault_name: &str,
    name: &str,
    read_only: bool,
) -> anyhow::Result<()> {
    let c = server_conn(config)?;
    let limit = vault_device_limit(config, vault_name)?;
    let (id, token) = server::add_device(&c, vault_name, name, read_only, limit)?;
    println!(
        "{}",
        tr!(
            "Device #{id} “{name}” added to vault “{vault_name}”.",
            "Устройство #{id} «{name}» добавлено в vault «{vault_name}»."
        )
    );
    if read_only {
        println!(
            "{}",
            tr!(
                "Read-only: needs the plugin or selfsync-cli 0.2.1+ (the server refuses older \
             versions, and they ask to be updated).",
                "Только для чтения: нужен плагин или selfsync-cli 0.2.1+ (со старыми версиями \
             сервер не работает, и они просят обновиться)."
            )
        );
    }
    println!(
        "{}",
        tr!("Token (shown once):", "Токен (показывается один раз):")
    );
    println!("{token}");
    Ok(())
}

pub fn token_list(config: &Config, vault_name: Option<&str>) -> anyhow::Result<()> {
    let c = server_conn(config)?;
    let rows = server::list_devices(&c, vault_name)?;
    if rows.is_empty() {
        println!("{}", tr!("no devices", "устройств нет"));
    }
    for d in rows {
        println!(
            "{}",
            tr!(
                "#{}\t{}\t{}\tcreated {}\tseen {}\t{}\t{}\t{}",
                "#{}\t{}\t{}\tсоздано {}\tбыл {}\t{}\t{}\t{}",
                d.id,
                d.vault,
                d.name,
                fmt_time(d.created_at),
                fmt_time(d.last_seen),
                if d.client.is_empty() {
                    trs!("unknown client", "клиент неизвестен")
                } else {
                    &d.client
                },
                if d.read_only {
                    trs!("read-only", "чтение")
                } else {
                    trs!("read-write", "запись")
                },
                if d.revoked {
                    trs!("REVOKED", "ОТОЗВАН")
                } else {
                    trs!("active", "активен")
                }
            )
        );
    }
    Ok(())
}

pub fn token_revoke(config: &Config, vault_name: Option<&str>, name: &str) -> anyhow::Result<()> {
    let c = server_conn(config)?;
    let n = server::revoke_by_name(&c, vault_name, name)?;
    if n == 0 {
        bail!(
            "{}",
            tr!(
                "no active devices named “{name}”",
                "активных устройств с именем «{name}» не найдено"
            )
        );
    }
    println!("{}", tr!("devices revoked: {n}", "отозвано устройств: {n}"));
    Ok(())
}

/// QR-код в терминал (полублоки Unicode, по две строки модулей на строку текста).
pub fn render_qr(data: &str) -> anyhow::Result<String> {
    let code = qrcode::QrCode::new(data.as_bytes())?;
    let w = code.width();
    let colors = code.to_colors();
    let dark = |x: isize, y: isize| -> bool {
        if x < 0 || y < 0 || x >= w as isize || y >= w as isize {
            return false;
        }
        colors[(y as usize) * w + x as usize] == qrcode::Color::Dark
    };
    let quiet = 2isize;
    let mut out = String::new();
    let mut y = -quiet;
    while y < w as isize + quiet {
        for x in -quiet..w as isize + quiet {
            let top = dark(x, y);
            let bottom = dark(x, y + 1);
            // Инверсия: светлые модули рисуются, тёмные — пробел (тёмный фон терминала).
            out.push(match (top, bottom) {
                (true, true) => ' ',
                (true, false) => '▄',
                (false, true) => '▀',
                (false, false) => '█',
            });
        }
        out.push('\n');
        y += 2;
    }
    Ok(out)
}

pub fn link(
    config: &Config,
    vault_name: &str,
    url: Option<&str>,
    name: &str,
    read_only: bool,
) -> anyhow::Result<()> {
    let base = url
        .map(str::to_owned)
        .or_else(|| config.public_url.clone())
        .context(trs!(
            "a public address is required: --url https://notes.example.com or SELFSYNC_PUBLIC_URL",
            "нужен внешний адрес: --url https://notes.example.com или SELFSYNC_PUBLIC_URL"
        ))?;
    let base = base.trim_end_matches('/');
    let c = server_conn(config)?;
    server::check_device_limit(&c, vault_name, vault_device_limit(config, vault_name)?)?;
    let (code, expires) = server::create_join_code(&c, vault_name, name, None, read_only)?;
    let link = format!("{base}/join/{code}");
    println!(
        "{}",
        tr!(
            "Connect link for “{name}”, vault “{vault_name}”{} (one-time, valid until {}):",
            "Ссылка подключения «{name}» к vault'у «{vault_name}»{} (одноразовая, до {}):",
            if read_only {
                trs!(", read-only", " только для чтения")
            } else {
                ""
            },
            fmt_time(expires)
        )
    );
    println!("{link}\n");
    print!("{}", render_qr(&link)?);
    println!(
        "{}",
        tr!(
            "\nCode for manual entry: {code}",
            "\nКод для ручного ввода: {code}"
        )
    );
    Ok(())
}

/// Пишет файл как открытый блоб NSB потоком: заголовок + содержимое.
fn put_plain_file(store: &BlobStore, path: &Path) -> anyhow::Result<(Hash, u64)> {
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let header = BlobHeader {
        flags: 0,
        chunk_size: DEFAULT_CHUNK_SIZE,
        plaintext_len: len,
    }
    .to_bytes();
    let mut tmp_name = [0u8; 12];
    getrandom::fill(&mut tmp_name).map_err(|e| anyhow::anyhow!("getrandom: {e}"))?;
    let tmp = store.uploads_dir().join(format!(
        "tmp-import-{}",
        tmp_name
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));
    let mut out = std::fs::File::create(&tmp)?;
    let mut h = Hasher::new();
    h.update(&header);
    out.write_all(&header)?;
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        total += n as u64;
    }
    drop(out);
    if total != len {
        let _ = std::fs::remove_file(&tmp);
        bail!(
            "{}",
            tr!(
                "the file changed during the import: {}",
                "файл изменился во время импорта: {}",
                path.display()
            )
        );
    }
    let hash = h.finish();
    store.finalize(&tmp, &hash)?;
    Ok((hash, header.len() as u64 + len))
}

#[derive(Debug, Default)]
pub struct ImportReport {
    pub files: u64,
    pub unchanged: u64,
    pub folders: u64,
    pub skipped: Vec<(String, String)>,
}

/// Загрузка существующей папки открытым текстом.
pub fn import(
    config: &Config,
    vault_name: &str,
    from: &Path,
    max_blob: u64,
) -> anyhow::Result<ImportReport> {
    anyhow::ensure!(
        from.is_dir(),
        "{}",
        tr!("{} is not a directory", "{} — не каталог", from.display())
    );
    let v = open_vault(config, vault_name, 1)?;
    let mut c = v.pool.get()?;
    if vault::meta_blob(&c, "vault_key")?.is_some() {
        bail!(
            "{}",
            tr!(
                "the vault is encrypted: importing plaintext is not allowed. Import before turning \
             encryption on.",
                "vault зашифрован: импорт открытым текстом запрещён. Импортируйте до включения шифрования."
            )
        );
    }
    let mut report = ImportReport::default();
    let mut ops: Vec<pb::Op> = Vec::new();
    let mut stack: Vec<PathBuf> = vec![from.to_path_buf()];
    let flush = |c: &mut rusqlite::Connection,
                 ops: &mut Vec<pb::Op>,
                 report: &mut ImportReport|
     -> anyhow::Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let store = v.blobs.clone();
        let exists = move |h: &Hash| store.exists(h);
        let ctx = vault::OpsCtx {
            device: 0,
            now: now_ms(),
            max_blob_size: max_blob,
            blob_exists: &exists,
        };
        let out = vault::apply_ops(c, &ctx, ops)?;
        for (op, r) in ops.iter().zip(out.results) {
            let is_dir = matches!(op.kind, Some(pb::op::Kind::Mkdir(_)));
            match r.result {
                Some(pb::op_result::Result::Applied(a)) if a.noop => {
                    if !is_dir {
                        report.unchanged += 1;
                    }
                }
                Some(pb::op_result::Result::Applied(_)) => {
                    if is_dir {
                        report.folders += 1;
                    } else {
                        report.files += 1;
                    }
                }
                other => report.skipped.push(("?".into(), format!("{other:?}"))),
            }
        }
        ops.clear();
        Ok(())
    };
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for e in entries {
            let p = e.path();
            let rel = p.strip_prefix(from)?.to_string_lossy().replace('\\', "/");
            let ft = e.file_type()?;
            if ft.is_symlink() {
                report
                    .skipped
                    .push((rel, trs!("symbolic link", "символическая ссылка").into()));
                continue;
            }
            let vp = match VaultPath::normalize(&rel) {
                Ok(vp) => vp,
                Err(err) => {
                    report.skipped.push((rel, err.to_string()));
                    continue;
                }
            };
            if ft.is_dir() {
                ops.push(pb::Op {
                    kind: Some(pb::op::Kind::Mkdir(pb::Mkdir {
                        path: Some(vp.to_proto()),
                        tag: Vec::new(),
                    })),
                });
                stack.push(p);
            } else if ft.is_file() {
                let md = e.metadata()?;
                if md.len() > max_blob {
                    report.skipped.push((
                        rel,
                        trs!("over the size limit", "больше лимита размера").into(),
                    ));
                    continue;
                }
                let (hash, size) = put_plain_file(&v.blobs, &p)?;
                let key = selfsync_core::path::canonical_encode(&vp.to_proto());
                let base_rev = vault::get_file(&c, &key)?.map_or(0, |r| r.rev);
                ops.push(pb::Op {
                    kind: Some(pb::op::Kind::Put(pb::Put {
                        path: Some(vp.to_proto()),
                        base_rev,
                        hash: hash.to_vec(),
                        size,
                        mtime: crate::blobs::mtime_ms(&md),
                        // Открытый vault: подписывать нечем.
                        tag: Vec::new(),
                    })),
                });
            }
            if ops.len() >= 500 {
                flush(&mut c, &mut ops, &mut report)?;
            }
        }
    }
    flush(&mut c, &mut ops, &mut report)?;
    crate::quota::set_usage(&c, v.blobs.total_size()?.0)?;
    Ok(report)
}

pub fn gc(
    config: &Config,
    only: Option<&str>,
    opts: GcOptions,
    execute: bool,
) -> anyhow::Result<()> {
    let names = match only {
        Some(v) => vec![v.to_owned()],
        None => list_vault_dirs(config),
    };
    let now = now_ms();
    for name in names {
        let v = open_vault(config, &name, 1)?;
        let mut c = v.pool.get()?;
        let plan = gc::plan(&c, &v.blobs, opts, now)?;
        println!("vault {name}:");
        println!(
            "{}",
            tr!(
                "  history revisions to delete:   {}",
                "  ревизий истории к удалению:   {}",
                plan.revisions.len()
            )
        );
        println!(
            "{}",
            tr!(
                "  tombstones (with history):     {}",
                "  tombstone'ов (с историей):    {}",
                plan.tombstones.len()
            )
        );
        println!(
            "{}",
            tr!(
                "  unreferenced blobs:            {}",
                "  блобов без ссылок:            {}",
                plan.blobs.len()
            )
        );
        println!(
            "{}",
            tr!(
                "  abandoned uploads:             {}",
                "  брошенных загрузок:           {}",
                plan.uploads.len() + plan.stray_files.len()
            )
        );
        println!(
            "{}",
            tr!(
                "  space to be freed:             {}",
                "  освободится:                  {}",
                fmt_bytes(plan.bytes())
            )
        );
        if plan.is_empty() {
            continue;
        }
        if execute {
            let r = gc::execute(&mut c, &v.blobs, &plan)?;
            println!(
                "{}",
                tr!(
                    "  done: revisions {}, tombstones {}, blobs {}, uploads {}",
                    "  выполнено: ревизий {}, tombstone'ов {}, блобов {}, загрузок {}",
                    r.revisions,
                    r.tombstones,
                    r.blobs,
                    r.uploads
                )
            );
        }
    }
    if !execute {
        println!(
            "{}",
            tr!(
                "\nThis is only a plan. Run with --yes to delete.",
                "\nЭто только план. Чтобы удалить, запустите с --yes."
            )
        );
    }
    Ok(())
}

pub fn sweep(config: &Config) -> anyhow::Result<()> {
    for (name, r) in crate::sweep::sweep_all(config)? {
        println!(
            "{}",
            tr!(
                "vault {name}: paths erased: {}, blobs: {}",
                "vault {name}: стёрто путей {}, блобов {}",
                r.paths,
                r.blobs
            )
        );
    }
    Ok(())
}

/// Проверка целостности. `Ok(true)` — проблем нет (после лечения — не осталось).
/// `quiet` — печатать только проблемы.
pub fn verify(
    config: &Config,
    only: Option<&str>,
    repair_from: Option<&Path>,
    quiet: bool,
) -> anyhow::Result<bool> {
    use std::io::IsTerminal;
    let names = list_vault_dirs(config);
    let names = match only {
        Some(v) if names.iter().any(|n| n == v) => vec![v.to_owned()],
        Some(v) => bail!(
            "{}",
            tr!(
                "vault “{v}” not found in {}",
                "vault «{v}» не найден в {}",
                config.data_dir.display()
            )
        ),
        None => names,
    };
    if let Some(dir) = repair_from
        && !dir.is_dir()
    {
        bail!(
            "{}",
            tr!(
                "backup directory {} not found",
                "каталог бэкапа {} не найден",
                dir.display()
            )
        );
    }
    let mut clean = true;
    let server_db = config.data_dir.join("server.db");
    if server_db.is_file() {
        let errors = crate::verify::integrity(&db::open(&server_db, config.sqlite_synchronous)?)?;
        for e in &errors {
            println!("server.db: {e}");
        }
        if errors.is_empty() && !quiet {
            println!("{}", tr!("server.db: ok", "server.db: в порядке"));
        }
        clean &= errors.is_empty();
    }
    let opts = crate::verify::VerifyOptions {
        repair_from,
        progress: !quiet && std::io::stderr().is_terminal(),
    };
    for name in names {
        let r = crate::verify::verify_vault(config, &name, opts)?;
        if !quiet {
            println!(
                "{}",
                tr!(
                    "vault {name}: blobs {} ({}), corrupt {}, missing {}, unreferenced {} ({}), abandoned \
                 uploads {}, {:.1} s",
                    "vault {name}: блобов {} ({}), битых {}, отсутствующих {}, без ссылок {} ({}), \
                 брошенных загрузок {}, {:.1} с",
                    r.blobs,
                    fmt_bytes(r.bytes),
                    r.corrupt.len(),
                    r.missing.len(),
                    r.orphans,
                    fmt_bytes(r.orphan_bytes),
                    r.uploads,
                    r.elapsed.as_secs_f64()
                )
            );
        }
        for e in &r.db_errors {
            println!(
                "{}",
                tr!("vault {name}: database: {e}", "vault {name}: база: {e}")
            );
        }
        if let Some(k) = &r.key_problem {
            println!("vault {name}: {k}");
        }
        for h in &r.corrupt {
            println!(
                "{}",
                tr!(
                    "vault {name}: corrupt blob {}",
                    "vault {name}: битый блоб {}",
                    h.to_hex()
                )
            );
        }
        for m in &r.missing {
            println!(
                "{}",
                tr!(
                    "vault {name}: missing blob {} ({})",
                    "vault {name}: нет блоба {} ({})",
                    m.hash.to_hex(),
                    m.paths.join(", ")
                )
            );
        }
        for (h, why) in &r.unrepaired {
            println!(
                "{}",
                tr!(
                    "vault {name}: {} not restored: {why}",
                    "vault {name}: не восстановлен {}: {why}",
                    h.to_hex()
                )
            );
        }
        if !r.wanted.is_empty() {
            let now = db::now_ms();
            println!(
                "{}",
                tr!(
                    "vault {name}: requested from devices: {} (corrupt ones moved to quarantine/): a \
                 device with an intact file will upload it at the next sync",
                    "vault {name}: запрошено у устройств {} (битые убраны в quarantine/): \
                 устройство с целым файлом зальёт его при следующем синке",
                    r.wanted.len()
                )
            );
            for (h, since) in &r.wanted {
                if now - since > crate::db::vault::DAY_MS {
                    println!(
                        "{}",
                        tr!(
                            "vault {name}: waiting for devices for more than a day: {} (since {})",
                            "vault {name}: ждёт устройств дольше суток {} (с {})",
                            h.to_hex(),
                            fmt_time(*since)
                        )
                    );
                }
            }
        }
        if !quiet {
            for h in &r.repaired {
                println!(
                    "{}",
                    tr!(
                        "vault {name}: {} restored from the backup",
                        "vault {name}: восстановлен из бэкапа {}",
                        h.to_hex()
                    )
                );
            }
            if r.orphans > 0 || r.uploads > 0 {
                println!(
                    "{}",
                    tr!(
                        "  `selfsync gc --yes` removes unreferenced blobs and abandoned uploads",
                        "  блобы без ссылок и брошенные загрузки убирает `selfsync gc --yes`"
                    )
                );
            }
            if repair_from.is_none() && !(r.corrupt.is_empty() && r.missing.is_empty()) {
                println!(
                    "{}",
                    tr!(
                        "  to restore from a backup: `selfsync verify --repair-from <backup directory>`",
                        "  восстановить из бэкапа: `selfsync verify --repair-from <каталог бэкапа>`"
                    )
                );
            }
        }
        clean &= r.clean();
    }
    Ok(clean)
}

fn link_or_copy(src: &Path, dst: &Path) -> std::io::Result<()> {
    if dst.exists() {
        return Ok(());
    }
    match std::fs::hard_link(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => std::fs::copy(src, dst).map(|_| ()),
    }
}

/// Откуда брать блобы в копию.
#[derive(Debug, Clone, Copy, Default)]
pub struct BlobSource<'a> {
    /// Копировать, а не делать жёсткие ссылки на хранилище: копия не делит с ним
    /// inode, и порча байта в хранилище её не затрагивает.
    pub copy: bool,
    /// Предыдущая копия: блоб, который в ней есть, берётся оттуда жёсткой ссылкой
    /// (общий inode только между копиями, не с хранилищем).
    pub previous: Option<&'a Path>,
}

impl BlobSource<'_> {
    fn place(&self, src: &Path, rel: &Path, dst: &Path) -> io::Result<()> {
        if !self.copy {
            return link_or_copy(src, dst);
        }
        if let Some(prev) = self.previous
            && std::fs::hard_link(prev.join(rel), dst).is_ok()
        {
            return Ok(());
        }
        std::fs::copy(src, dst).map(|_| ())
    }
}

/// Консистентная копия: `VACUUM INTO` для каждой БД, блобы — жёсткими ссылками
/// (или копией на другой ФС; с `copy` — всегда копией). Блобы неизменяемы, так
/// что снимок БД, сделанный раньше копирования блобов, ссылается только на
/// существующие блобы (не запускайте `gc --yes` одновременно с бэкапом).
pub fn backup(config: &Config, dest: &Path, blobs: BlobSource<'_>) -> anyhow::Result<()> {
    if dest.join("server.db").exists() {
        bail!(
            "{}",
            tr!(
                "{} already contains a backup: give an empty directory",
                "{} уже содержит бэкап — укажите пустой каталог",
                dest.display()
            )
        );
    }
    std::fs::create_dir_all(dest)?;
    let c = server_conn(config)?;
    let target = dest.join("server.db");
    c.execute("VACUUM INTO ?1", [target.to_string_lossy().as_ref()])?;
    let mut count = 0u64;
    for name in list_vault_dirs(config) {
        let v = open_vault(config, &name, 1)?;
        let rel_vault = Path::new("vaults").join(&name);
        let vdest = dest.join(&rel_vault);
        std::fs::create_dir_all(vdest.join("blobs"))?;
        std::fs::create_dir_all(vdest.join("uploads"))?;
        {
            let vc = v.pool.get()?;
            let t = vdest.join("meta.db");
            vc.execute("VACUUM INTO ?1", [t.to_string_lossy().as_ref()])?;
            // У копии своё поколение: восстановят её — устройства увидят, что база
            // вернулась в прошлое, даже когда голова лога уже обогнала их курсор.
            let copy = rusqlite::Connection::open(&t)?;
            vault::new_generation(&copy)?;
        }
        for (h, _, _) in v.blobs.list()? {
            let hex = h.to_hex();
            let rel = rel_vault.join("blobs").join(&hex[..2]).join(&hex);
            let d = dest.join(&rel);
            if let Some(parent) = d.parent() {
                std::fs::create_dir_all(parent)?;
            }
            blobs.place(&v.blobs.path_of(&h), &rel, &d)?;
            count += 1;
        }
        // Битые оригиналы из `verify --repair-from` — для разбора, если понадобится.
        if let Ok(rd) = std::fs::read_dir(v.blobs.quarantine_dir()) {
            let q = vdest.join("quarantine");
            std::fs::create_dir_all(&q)?;
            for e in rd.flatten() {
                let rel = rel_vault.join("quarantine").join(e.file_name());
                blobs.place(&e.path(), &rel, &q.join(e.file_name()))?;
            }
        }
        println!(
            "{}",
            tr!(
                "vault {name}: copied ({})",
                "vault {name}: скопирован ({})",
                vault_dir(config, &name).display()
            )
        );
    }
    println!(
        "{}",
        tr!(
            "backup ready: {} (blobs: {count})",
            "бэкап готов: {} (блобов: {count})",
            dest.display()
        )
    );
    Ok(())
}

/// Имя копии в каталоге ротации: время UTC без двоеточий (`2026-10-12T05-16-50Z`) —
/// сортируется по времени как строка и допустимо на любой ФС.
fn rotation_name(now: std::time::SystemTime) -> String {
    humantime::format_rfc3339_seconds(now)
        .to_string()
        .replace(':', "-")
}

/// Имя похоже на [`rotation_name`]: удаляем при ротации только свои каталоги.
fn is_rotation_name(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b[10] == b'T'
        && b[19] == b'Z'
        && s.chars().enumerate().all(|(i, c)| match i {
            4 | 7 | 13 | 16 => c == '-',
            10 => c == 'T',
            19 => c == 'Z',
            _ => c.is_ascii_digit(),
        })
}

/// Целые копии в каталоге ротации (есть `server.db`), от старых к новым.
pub fn rotation_list(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = match std::fs::read_dir(root) {
        Ok(rd) => rd
            .flatten()
            .filter(|e| e.file_name().to_str().is_some_and(is_rotation_name))
            .map(|e| e.path())
            .filter(|p| p.join("server.db").is_file())
            .collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    out.sort();
    Ok(out)
}

/// Копия в `root/<время>` и удаление лишних старых: остаётся `keep` последних.
/// Копия пишется в `root/.<время>.partial` и переименовывается в конце, так что
/// прерванный бэкап не вытесняет целую копию.
pub fn backup_rotate(config: &Config, root: &Path, keep: usize, copy: bool) -> anyhow::Result<()> {
    if keep == 0 {
        bail!(
            "{}",
            tr!(
                "--keep must be at least 1",
                "--keep должен быть не меньше 1"
            )
        );
    }
    std::fs::create_dir_all(root).with_context(|| {
        tr!(
            "cannot create the directory {}",
            "не создаётся каталог {}",
            root.display()
        )
    })?;
    // Недописанные копии прошлых запусков.
    for e in std::fs::read_dir(root)?.flatten() {
        let n = e.file_name();
        let Some(n) = n.to_str() else { continue };
        if let Some(stem) = n.strip_prefix('.').and_then(|s| s.strip_suffix(".partial"))
            && is_rotation_name(stem)
        {
            std::fs::remove_dir_all(e.path())?;
        }
    }
    let existing = rotation_list(root)?;
    let mut name = rotation_name(std::time::SystemTime::now());
    if existing
        .iter()
        .any(|p| p.file_name() == Some(name.as_ref()))
    {
        // Второй запуск в ту же секунду.
        std::thread::sleep(Duration::from_millis(1100));
        name = rotation_name(std::time::SystemTime::now());
    }
    let partial = root.join(format!(".{name}.partial"));
    let source = BlobSource {
        copy,
        previous: existing.last().map(PathBuf::as_path),
    };
    backup(config, &partial, source)?;
    let done = root.join(&name);
    std::fs::rename(&partial, &done)?;
    let all = rotation_list(root)?;
    let extra = all.len().saturating_sub(keep);
    for old in &all[..extra] {
        std::fs::remove_dir_all(old).with_context(|| {
            tr!(
                "cannot delete the old copy {}",
                "не удаляется старая копия {}",
                old.display()
            )
        })?;
        println!(
            "{}",
            tr!(
                "old copy deleted: {}",
                "удалена старая копия {}",
                old.display()
            )
        );
    }
    println!("{}", tr!("copy: {}", "копия: {}", done.display()));
    Ok(())
}

/// Проверка живости для `HEALTHCHECK` в distroless: GET /v1/health, код 0/1.
pub fn healthcheck(url: &str) -> bool {
    healthcheck_inner(url).unwrap_or(false)
}

fn healthcheck_inner(url: &str) -> anyhow::Result<bool> {
    let timeout = Duration::from_secs(3);
    let request = |host: &str, path: &str| {
        format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n")
    };
    let mut resp = Vec::new();
    if let Some(rest) = url.strip_prefix("unix:") {
        #[cfg(unix)]
        {
            let mut s = std::os::unix::net::UnixStream::connect(rest)?;
            s.set_read_timeout(Some(timeout))?;
            s.write_all(request("localhost", "/v1/health").as_bytes())?;
            s.read_to_end(&mut resp)?;
        }
        #[cfg(not(unix))]
        {
            let _ = rest;
            bail!(
                "{}",
                tr!(
                    "unix sockets are not supported",
                    "unix-сокеты не поддерживаются"
                )
            );
        }
    } else {
        let rest = url.strip_prefix("http://").context(trs!(
            "only http:// or unix: is supported",
            "поддерживается только http:// или unix:"
        ))?;
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/v1/health"),
        };
        use std::net::ToSocketAddrs;
        let addr = hostport
            .to_socket_addrs()?
            .next()
            .context(trs!("cannot resolve the address", "адрес не разрешается"))?;
        let mut s = std::net::TcpStream::connect_timeout(&addr, timeout)?;
        s.set_read_timeout(Some(timeout))?;
        s.write_all(request(hostport, path).as_bytes())?;
        s.read_to_end(&mut resp)?;
    }
    let text = String::from_utf8_lossy(&resp);
    let status_ok = text
        .lines()
        .next()
        .is_some_and(|l| l.split_whitespace().nth(1) == Some("200"));
    Ok(status_ok && text.contains("\"ok\""))
}
