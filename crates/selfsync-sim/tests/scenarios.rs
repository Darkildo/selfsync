//! Обязательные сценарии раздела 13.2: каждый — точная последовательность событий
//! без случайных сбоев, затем успокоение и проверка инвариантов (ни одна правка не
//! потеряна, все клиенты совпадают с сервером) и ожидаемого исхода.

use selfsync_core::engine::{Event, Notice, SyncState, UiCommand, UiResult};
use selfsync_core::path::NameRules;
use selfsync_core::tempname::{TEMP_SUFFIX, temp_base};
use selfsync_sim::{PASSWORD, SimConfig, World, tokens_in};

fn quiet(clients: usize) -> SimConfig {
    let mut c = SimConfig::new(1);
    c.clients = clients;
    c.steps = 0;
    c.fault_rate = 0.0;
    c.kill_rate = 0.0;
    c.skip_event_rate = 0.0;
    c.skew_ms = vec![0; clients];
    c.case_insensitive = vec![false; clients];
    c
}

/// Успокоение и оба инварианта.
fn finish(w: &mut World) {
    if let Err(e) = w.settle() {
        panic!("{e}\n{}", w.dump_trace());
    }
    w.check_no_loss().unwrap();
    w.check_converged().unwrap();
    w.check_no_tamper().unwrap();
}

/// Заметка из пяти строк; возвращает токен первой строки.
fn base_note(w: &mut World, c: usize, path: &str) -> String {
    let t = w.ledger.fresh(c);
    let text = format!("one {t}\ntwo\nthree\nfour\nfive\n");
    w.user_write(c, path, text.into_bytes());
    t
}

/// Заменить строку `line` (с нуля) новой строкой с токеном.
fn edit_line(w: &mut World, c: usize, path: &str, line: usize) -> String {
    let old = String::from_utf8(w.clients[c].fs.read_file(path).cloned().unwrap()).unwrap();
    let t = w.ledger.fresh(c);
    let mut lines: Vec<String> = old.lines().map(str::to_owned).collect();
    lines[line] = format!("{} {t}", lines[line].split(' ').next().unwrap_or("x"));
    w.user_write(c, path, format!("{}\n", lines.join("\n")).into_bytes());
    t
}

fn server_text(w: &World, path: &str) -> String {
    String::from_utf8_lossy(&w.server_files()[path]).into_owned()
}

fn server_tokens(w: &World) -> Vec<String> {
    w.server_files()
        .values()
        .flat_map(|d| tokens_in(d))
        .collect()
}

fn conflict_copies(w: &World) -> Vec<String> {
    w.server_files()
        .into_keys()
        .filter(|p| p.contains(" ("))
        .collect()
}

/// Сколько живых открытых записей осталось на сервере.
fn plaintext_live(w: &World) -> i64 {
    let v = w.state.vault("sim").unwrap();
    let c = v.pool.get().unwrap();
    c.query_row(
        "SELECT COUNT(*) FROM files WHERE substr(path, 1, 1) = x'00' AND deleted = 0",
        rusqlite::params![],
        |r| r.get(0),
    )
    .unwrap()
}

/// Оба клиента знают файл: c0 создал, оба синхронизировались.
fn shared_note(w: &mut World, path: &str) -> String {
    let t = base_note(w, 0, path);
    w.sync(0);
    w.sync(1);
    assert!(
        w.clients[1].fs.read_file(path).is_some(),
        "c1 должен получить {path}"
    );
    t
}

// 1. Одновременная правка одного файла с двух сторон.

#[test]
fn s01_concurrent_edits_merge_cleanly() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    let ta = edit_line(&mut w, 0, "a.md", 0);
    let tb = edit_line(&mut w, 1, "a.md", 4);
    w.sync(0);
    w.sync(1);
    finish(&mut w);
    let text = server_text(&w, "a.md");
    assert!(
        text.contains(&ta) && text.contains(&tb),
        "обе правки слиты: {text}"
    );
    assert!(
        conflict_copies(&w).is_empty(),
        "без конфликтной копии: {:?}",
        conflict_copies(&w)
    );
}

#[test]
fn s01_overlapping_edits_keep_both() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    let ta = edit_line(&mut w, 0, "a.md", 2);
    let tb = edit_line(&mut w, 1, "a.md", 2);
    w.sync(0);
    w.sync(1);
    finish(&mut w);
    assert!(
        server_text(&w, "a.md").contains(&ta),
        "серверная версия на месте"
    );
    let copies = conflict_copies(&w);
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert!(copies[0].contains("conflict"), "{copies:?}");
    assert!(
        server_text(&w, &copies[0]).contains(&tb),
        "локальная версия в копии"
    );
}

// 2. Удаление на A против правки на B.

#[test]
fn s02_delete_vs_edit_edit_wins() {
    // Удаление ушло на сервер первым.
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    w.user_delete(0, "a.md");
    w.sync(0);
    let tb = edit_line(&mut w, 1, "a.md", 1);
    w.sync(1);
    finish(&mut w);
    assert!(server_text(&w, "a.md").contains(&tb));
    assert!(
        w.clients[0].fs.read_file("a.md").is_some(),
        "файл вернулся на A"
    );

    // Правка ушла первой, удаление — потом.
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    let tb = edit_line(&mut w, 1, "a.md", 1);
    w.sync(1);
    w.user_delete(0, "a.md");
    w.sync(0);
    finish(&mut w);
    assert!(server_text(&w, "a.md").contains(&tb));
}

// 3. Переименование на A против правки на B.

#[test]
fn s03_rename_vs_edit_edit_follows() {
    for rename_first in [true, false] {
        let mut w = World::new(quiet(2));
        shared_note(&mut w, "a.md");
        let tb;
        if rename_first {
            assert!(w.user_rename(0, "a.md", "b.md"));
            w.sync(0);
            tb = edit_line(&mut w, 1, "a.md", 3);
            w.sync(1);
        } else {
            tb = edit_line(&mut w, 1, "a.md", 3);
            w.sync(1);
            assert!(w.user_rename(0, "a.md", "b.md"));
            w.sync(0);
        }
        finish(&mut w);
        let files = w.server_files();
        assert!(
            !files.contains_key("a.md"),
            "rename_first={rename_first}: {:?}",
            files.keys()
        );
        assert!(
            server_text(&w, "b.md").contains(&tb),
            "rename_first={rename_first}: правка у нового имени"
        );
    }
}

// 4. Обрыв соединения посреди загрузки и повтор.

#[test]
fn s04_dropped_requests_are_retried_without_duplicates() {
    let mut w = World::new(quiet(2));
    for p in ["a.md", "b.md", "img/p.png"] {
        base_note(&mut w, 0, p);
    }
    // Блоб не дошёл; затем ops применились, а ответ потерялся.
    w.planned_faults.push_back(("PUT /v1/blobs/".into(), false));
    w.planned_faults.push_back(("POST /v1/ops".into(), true));
    for _ in 0..4 {
        w.sync(0);
    }
    assert!(w.planned_faults.is_empty(), "оба сбоя сработали");
    finish(&mut w);
    let files = w.server_files();
    assert_eq!(files.len(), 3, "{:?}", files.keys());
    assert!(conflict_copies(&w).is_empty(), "повтор не плодит копий");
}

// 5. Клиент убит между записью файла и обновлением индекса.

#[test]
fn s05_killed_between_write_and_index_checkpoint() {
    // Скачивание нового файла.
    let mut w = World::new(quiet(2));
    base_note(&mut w, 0, "a.md");
    w.sync(0);
    w.deliver(1, Event::SyncNow);
    let mut wrote = false;
    while let Some(l) = w.pump_one(1) {
        if l.starts_with("Write a.md") || l.starts_with("CommitTemp a.md") {
            wrote = true;
            break;
        }
    }
    assert!(wrote, "c1 дошёл до записи файла");
    w.kill(1);
    finish(&mut w);
    assert!(
        conflict_copies(&w).is_empty(),
        "уже записанный файл распознан как свой"
    );

    // Запись результата слияния.
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    let ta = edit_line(&mut w, 0, "a.md", 0);
    w.sync(0);
    let tb = edit_line(&mut w, 1, "a.md", 4);
    w.deliver(1, Event::SyncNow);
    while let Some(l) = w.pump_one(1) {
        if l.starts_with("Write a.md") {
            break;
        }
    }
    w.kill(1);
    finish(&mut w);
    let text = server_text(&w, "a.md");
    assert!(text.contains(&ta) && text.contains(&tb), "{text}");
}

// 6. Переименование только регистра.

#[test]
fn s06_case_only_rename() {
    let mut cfg = quiet(2);
    cfg.case_insensitive = vec![false, true];
    let mut w = World::new(cfg);
    shared_note(&mut w, "note.md");
    // На регистрозависимой ФС — дойти до регистронезависимой.
    assert!(w.user_rename(0, "note.md", "Note.md"));
    w.sync(0);
    w.sync(1);
    finish(&mut w);
    assert_eq!(
        w.server_files().into_keys().collect::<Vec<_>>(),
        vec!["Note.md".to_owned()]
    );
    assert_eq!(w.clients[1].fs.display_name("note.md"), Some("Note.md"));
    // И обратно — с регистронезависимой.
    assert!(w.user_rename(1, "Note.md", "NOTE.md"));
    w.sync(1);
    w.sync(0);
    finish(&mut w);
    assert_eq!(
        w.server_files().into_keys().collect::<Vec<_>>(),
        vec!["NOTE.md".to_owned()]
    );
    assert!(w.clients[0].fs.read_file("NOTE.md").is_some());
}

// 7. Unicode в пути: NFC против NFD.

#[test]
fn s07_nfc_vs_nfd() {
    let mut w = World::new(quiet(2));
    let nfd = "Cafe\u{301}.md";
    let nfc = "Caf\u{e9}.md";
    let t0 = w.ledger.fresh(0);
    w.user_write(0, nfd, format!("nfd {t0}\n").into_bytes());
    let t1 = w.ledger.fresh(1);
    w.user_write(1, nfc, format!("nfc {t1}\n").into_bytes());
    w.sync(0);
    w.sync(1);
    finish(&mut w);
    let files = w.server_files();
    for p in files.keys() {
        assert_eq!(
            selfsync_core::path::VaultPath::normalize(p)
                .unwrap()
                .as_str(),
            p,
            "на сервере только NFC"
        );
    }
    let toks = server_tokens(&w);
    assert!(
        toks.contains(&t0) && toks.contains(&t1),
        "обе версии сохранены: {:?}",
        files.keys()
    );
    assert!(
        w.clients[0]
            .fs
            .snapshot()
            .keys()
            .all(|p| !p.contains('\u{301}')),
        "на диске имя приведено к NFC"
    );
}

// 8. Файл 100 МБ, докачка с середины.

#[test]
fn s08_large_file_resumes_mid_transfer() {
    const SIZE: usize = 100 * 1024 * 1024;
    let mut w = World::new(quiet(2));
    let tok = w.ledger.fresh(0);
    let mut data: Vec<u8> = (0..SIZE)
        .map(|i| ((i as u64).wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    data[0] = 0; // бинарный
    data.push(0); // граница слова перед токеном
    data.extend_from_slice(tok.as_bytes());
    w.user_write(0, "big.bin", data.clone());

    // Загрузка: убить клиент после нескольких частей и продолжить.
    w.deliver(0, Event::SyncNow);
    let mut parts = 0;
    while let Some(l) = w.pump_one(0) {
        if l.starts_with("HTTP PUT /v1/uploads/") {
            parts += 1;
            if parts == 10 {
                break;
            }
        }
    }
    assert_eq!(parts, 10, "загрузка шла частями");
    w.kill(0);
    w.sync(0);
    let sent = w.clients[0].sent_bytes;
    assert!(
        sent < SIZE as u64 * 13 / 10,
        "загрузка продолжена, а не начата заново: отправлено {sent}"
    );

    // Скачивание: то же на другом устройстве.
    w.deliver(1, Event::SyncNow);
    let mut ranges = 0;
    while let Some(l) = w.pump_one(1) {
        if l.starts_with("HTTP GET /v1/blobs/") {
            ranges += 1;
            if ranges == 10 {
                break;
            }
        }
    }
    assert_eq!(ranges, 10, "скачивание шло частями");
    w.kill(1);
    finish(&mut w);
    let recv = w.clients[1].recv_bytes;
    assert!(
        recv < SIZE as u64 * 13 / 10,
        "скачивание продолжено: получено {recv}"
    );
    assert_eq!(w.clients[1].fs.read_file("big.bin"), Some(&data));
}

// 9. Часы клиента спешат на сутки.

#[test]
fn s09_clock_one_day_ahead() {
    let mut cfg = quiet(2);
    cfg.skew_ms = vec![86_400_000, 0];
    let mut w = World::new(cfg);
    shared_note(&mut w, "a.md");
    edit_line(&mut w, 0, "a.md", 2);
    edit_line(&mut w, 1, "a.md", 2);
    w.sync(1);
    w.sync(0);
    let tn = base_note(&mut w, 1, "fresh.md");
    w.sync(1);
    finish(&mut w);
    // Порядок решают ревизии сервера, а не часы: новый файл дошёл, конфликт сохранил
    // обе версии, копия помечена датой спешащего устройства.
    assert!(server_tokens(&w).contains(&tn));
    let copies = conflict_copies(&w);
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert!(
        copies[0].contains("2026-10-10") && copies[0].contains("dev0"),
        "{copies:?}"
    );
}

// 10. Два клиента создают один и тот же путь с нуля.

#[test]
fn s10_same_path_created_twice() {
    let mut w = World::new(quiet(2));
    let t0 = w.ledger.fresh(0);
    w.user_write(0, "x.md", format!("from a {t0}\n").into_bytes());
    let t1 = w.ledger.fresh(1);
    w.user_write(1, "x.md", format!("from b {t1}\n").into_bytes());
    w.sync(0);
    w.sync(1);
    finish(&mut w);
    assert!(server_text(&w, "x.md").contains(&t0));
    let copies = conflict_copies(&w);
    assert_eq!(copies, vec!["x (dev1 2026-10-09).md".to_owned()]);
    assert!(server_text(&w, &copies[0]).contains(&t1));

    // Одинаковое содержимое — без копии.
    let mut w = World::new(quiet(2));
    let t = w.ledger.fresh(0);
    let body = format!("same {t}\n").into_bytes();
    w.user_write(0, "y.md", body.clone());
    w.user_write(1, "y.md", body);
    w.sync(0);
    w.sync(1);
    finish(&mut w);
    assert!(conflict_copies(&w).is_empty());
}

// Плюс: шифрование включают посреди активного синка с другого устройства.

#[test]
fn encryption_enabled_during_active_sync() {
    let mut w = World::new(quiet(2));
    for p in ["a.md", "b.md", "notes/c.md"] {
        base_note(&mut w, 0, p);
    }
    w.sync(0);
    w.sync(1);
    w.encrypted_password = Some(PASSWORD.to_owned());
    w.deliver(
        0,
        Event::EnableEncryption {
            password: PASSWORD.into(),
            remember: true,
            recovery: false,
        },
    );
    // Пока c0 перезаливает vault, c1 продолжает править и синхронизироваться.
    let mut tokens = Vec::new();
    for i in 0..40 {
        w.pump_one(0);
        if i % 8 == 0 {
            tokens.push(edit_line(&mut w, 1, "b.md", (i / 8) % 5));
            let t = w.ledger.fresh(1);
            w.user_write(1, &format!("new{i}.md"), format!("n {t}\n").into_bytes());
            tokens.push(t);
            w.sync(1);
        }
    }
    finish(&mut w);
    assert_eq!(plaintext_live(&w), 0, "открытых записей не осталось");
    assert!(w.vault_keys().is_some());
    let on_server = server_tokens(&w);
    for t in tokens.iter().filter(|t| !w.ledger.removed.contains(*t)) {
        assert!(
            on_server.contains(t),
            "правка {t} на сервере в зашифрованном виде"
        );
    }
}

// Плюс: миграция, прерванная на половине.

#[test]
fn migration_interrupted_halfway() {
    let mut w = World::new(quiet(2));
    for i in 0..120 {
        let t = w.ledger.fresh(0);
        w.user_write(
            0,
            &format!("n/{i}.md"),
            format!("note {i} {t}\n").into_bytes(),
        );
    }
    w.sync(0);
    w.sync(1);
    w.encrypted_password = Some(PASSWORD.to_owned());
    // Ключ не запоминается: после перезапуска понадобится пароль.
    w.deliver(
        0,
        Event::EnableEncryption {
            password: PASSWORD.into(),
            remember: false,
            recovery: false,
        },
    );
    w.deliver(0, Event::SyncNow);
    let mut marker = false;
    let mut batches = 0;
    while let Some(l) = w.pump_one(0) {
        if l == "HTTP PUT /v1/vaultkey/migration" {
            marker = true;
        }
        if marker && l == "HTTP POST /v1/ops" {
            batches += 1;
            if batches == 2 {
                break;
            }
        }
    }
    assert_eq!(batches, 2, "миграция дошла до середины");
    assert!(plaintext_live(&w) > 0);
    w.kill(0);
    finish(&mut w);
    assert_eq!(plaintext_live(&w), 0, "миграция доведена после перезапуска");
    assert_eq!(w.server_files().len(), 120);
}

// Исполнитель без атомарной замены убит между удалением X и переименованием
// `X.commit.selfsync-tmp` в X: запись доводится, лишних копий нет.

#[test]
fn interrupted_commit_phase_is_completed() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    let ta = edit_line(&mut w, 0, "a.md", 0);
    w.sync(0);
    let fresh = w.server_files()["a.md"].clone();
    let now = w.client_now(1);
    w.clients[1]
        .fs
        .user_write("a.md.commit.selfsync-tmp", fresh, now);
    w.clients[1].fs.user_delete("a.md");
    w.kill(1);
    finish(&mut w);
    assert!(String::from_utf8_lossy(w.clients[1].fs.read_file("a.md").unwrap()).contains(&ta));
    assert!(conflict_copies(&w).is_empty(), "{:?}", conflict_copies(&w));
}

// Имена, которые ФС устройства не может хранить (`?` в имени с Linux на Android).

fn name_notices(w: &World, c: usize) -> (Vec<String>, Vec<String>) {
    let mut unsupported = Vec::new();
    let mut errors = Vec::new();
    for n in &w.clients[c].notices {
        match n {
            Notice::UnsupportedName { path } => unsupported.push(path.clone()),
            Notice::Error { message, .. } => errors.push(message.clone()),
            _ => {}
        }
    }
    (unsupported, errors)
}

#[test]
fn unsupported_name_does_not_block_other_files() {
    let mut cfg = quiet(2);
    cfg.name_rules = vec![NameRules::Any, NameRules::Fat];
    let mut w = World::new(cfg);
    // Заметка с `?` меньше и в очереди pull стоит раньше остальных.
    let tq = w.ledger.fresh(0);
    w.user_write(0, "Мы живём ли?.md", format!("q {tq}\n").into_bytes());
    let ta = base_note(&mut w, 0, "Добро пожаловать.md");
    let tb = base_note(&mut w, 0, "Что?/внутри.md");
    w.sync(0);
    w.sync(1);
    w.sync(1);

    let fs1 = &w.clients[1].fs;
    assert!(
        String::from_utf8_lossy(fs1.read_file("Добро пожаловать.md").unwrap()).contains(&ta),
        "остальные файлы дошли"
    );
    assert!(fs1.read_file("Мы живём ли?.md").is_none());
    assert!(fs1.get("Что?").is_none());
    let (unsupported, errors) = name_notices(&w, 1);
    assert_eq!(
        unsupported,
        vec!["Что?".to_owned(), "Мы живём ли?.md".to_owned()],
        "по одному уведомлению на недопустимое имя, даже после повторных циклов"
    );
    assert!(errors.is_empty(), "{errors:?}");

    // Телефон по-прежнему отправляет своё.
    let tc = base_note(&mut w, 1, "с телефона.md");
    w.sync(1);
    w.sync(0);
    assert!(
        String::from_utf8_lossy(w.clients[0].fs.read_file("с телефона.md").unwrap()).contains(&tc)
    );

    // На ПК имя исправили — файл приходит.
    assert!(w.user_rename(0, "Мы живём ли?.md", "Мы живём ли.md"));
    assert!(w.user_rename(0, "Что?", "Что"));
    w.sync(0);
    w.sync(1);
    let fs1 = &w.clients[1].fs;
    assert!(String::from_utf8_lossy(fs1.read_file("Мы живём ли.md").unwrap()).contains(&tq));
    assert!(String::from_utf8_lossy(fs1.read_file("Что/внутри.md").unwrap()).contains(&tb));
    finish(&mut w);
}

#[test]
fn rename_to_unsupported_name_keeps_local_edits() {
    let mut cfg = quiet(2);
    cfg.name_rules = vec![NameRules::Any, NameRules::Fat];
    let mut w = World::new(cfg);
    shared_note(&mut w, "a.md");
    let t1 = edit_line(&mut w, 1, "a.md", 2);
    assert!(w.user_rename(0, "a.md", "a?.md"));
    w.sync(0);
    w.sync(1);
    finish(&mut w);
    // Правка телефона не потеряна (finish проверил), и файл на сервере есть под
    // именем, доступным телефону.
    let server = w.server_files();
    assert!(
        server
            .iter()
            .any(|(p, d)| !p.contains('?') && String::from_utf8_lossy(d).contains(&t1)),
        "{:?}",
        server.keys().collect::<Vec<_>>()
    );
    assert_eq!(name_notices(&w, 1).0, vec!["a?.md".to_owned()]);
}

#[test]
fn local_write_failure_does_not_block_other_files() {
    // Ядро о запрете не знает (правила `Any`), а ФС пишет с ошибкой: файл
    // откладывается, остальные применяются, ошибка показывается один раз.
    let mut w = World::new(quiet(2));
    w.clients[1].fs.name_rules = NameRules::Fat;
    let tq = w.ledger.fresh(0);
    w.user_write(0, "q?.md", format!("q {tq}\n").into_bytes());
    let ta = base_note(&mut w, 0, "after.md");
    w.sync(0);
    w.sync(1);
    w.sync(1);
    w.sync(1);
    assert!(String::from_utf8_lossy(w.clients[1].fs.read_file("after.md").unwrap()).contains(&ta));
    let (unsupported, errors) = name_notices(&w, 1);
    assert!(unsupported.is_empty());
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("q?.md"), "{errors:?}");

    // Запрет сняли (например, исправили ФС) — отложенная запись применяется.
    w.clients[1].fs.name_rules = NameRules::Any;
    w.sync(1);
    assert!(w.clients[1].fs.read_file("q?.md").is_some());
    finish(&mut w);
}

#[test]
fn non_portable_name_warns_once_on_upload() {
    let mut w = World::new(quiet(1));
    w.user_write(0, "why?.md", b"x\n".to_vec());
    w.user_write(0, "CON.md", b"y\n".to_vec());
    w.sync(0);
    w.user_write(0, "why?.md", b"x2\n".to_vec());
    w.sync(0);
    let warned: Vec<String> = w.clients[0]
        .notices
        .iter()
        .filter_map(|n| match n {
            Notice::NonPortableName { path } => Some(path.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(warned, vec!["CON.md".to_owned(), "why?.md".to_owned()]);
    finish(&mut w);
}

// Одно и то же переименование на двух устройствах: ревизии нового пути
// начинаются заново, и rev 1 нового пути — не база того, кто переименовал вторым.

#[test]
fn same_rename_on_both_sides_keeps_both_edits() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    // c1 правит и переименовывает, сервер видит обе операции.
    let t1 = edit_line(&mut w, 1, "a.md", 1);
    w.sync(1);
    assert!(w.user_rename(1, "a.md", "b.md"));
    w.sync(1);
    // c0 ещё не видел правку: то же переименование и своя правка.
    assert!(w.user_rename(0, "a.md", "b.md"));
    let t0 = edit_line(&mut w, 0, "b.md", 3);
    w.sync(0);
    finish(&mut w);
    let all: String = w
        .server_files()
        .values()
        .map(|d| String::from_utf8_lossy(d).into_owned())
        .collect();
    assert!(all.contains(&t0), "правка c0 на месте: {all}");
    assert!(all.contains(&t1), "правка c1 не вытеснена: {all}");
}

// Файл с тем же путём лежал локально (ещё не в индексе) и пропал между stat и
// чтением: запись сервера не должна считаться применённой.

#[test]
fn local_file_vanishing_mid_pull_does_not_drop_server_file() {
    let mut w = World::new(quiet(2));
    w.sync(0);
    let t = base_note(&mut w, 1, "n.md");
    w.sync(1);
    w.deliver(0, Event::SyncNow);
    // Скан уже прошёл: файл, появившийся теперь, в индекс не попал.
    while let Some(label) = w.pump_one(0) {
        if label.starts_with("HTTP GET /v1/changes") && label.ends_with("limit=1000") {
            break;
        }
    }
    let now = w.client_now(0);
    w.clients[0]
        .fs
        .user_write("n.md", b"local draft\n".to_vec(), now);
    while let Some(label) = w.pump_one(0) {
        if label == "Stat" {
            break;
        }
    }
    // Пользователь удалил файл, пока ядро сверяло его с серверным.
    w.clients[0].fs.user_delete("n.md");
    w.drain(0);
    w.sync(0);
    let got = w.clients[0].fs.read_file("n.md").cloned();
    assert!(
        got.is_some_and(|d| String::from_utf8_lossy(&d).contains(&t)),
        "серверный файл пришёл"
    );
    finish(&mut w);
}

#[test]
fn rate_limited_client_waits_retry_after() {
    let mut w = World::new(quiet(2));
    let tok = base_note(&mut w, 0, "a.md");
    // Лимитер сервера заблокировал общий ключ (в симуляции у запросов нет адреса).
    let block = |w: &World, until: i64| {
        let pool = w.state.server_pool().unwrap();
        pool.get()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO throttle (key, window_start, failures, blocked_until)
                 VALUES ('auth:*', 0, 30, ?1)",
                [until],
            )
            .unwrap();
    };
    block(&w, selfsync_server::db::now_ms() + 120_000);
    // Действующий токен блокировка не останавливает (иначе перебор с общего адреса
    // отрезал бы настоящие устройства): 429 получает только неверный.
    let real = std::mem::replace(&mut w.clients[1].token, "ns_wrong".into());
    w.user_edit(1, "a.md");
    w.sync(1);
    let st = w.clients[1].status.clone().unwrap();
    assert_eq!(st.reason.as_deref(), Some("rate_limited"));
    let retry_at = st.retry_at;
    let wait = retry_at - w.client_now(1);
    assert!((119_000..=120_000).contains(&wait), "{wait}");
    // ни «синхронизировать сейчас», ни таймеры не шлют запросов до конца ожидания
    let before = w.clients[1].requests;
    w.sync(1);
    w.now += 60_000;
    w.tick(1);
    w.drain(1);
    w.sync(1);
    assert_eq!(w.clients[1].requests, before, "повтор раньше Retry-After");
    assert!(w.clients[1].wake.is_some_and(|at| at >= retry_at));
    // блокировка снята, время вышло — синк проходит сам
    block(&w, 0);
    w.clients[1].token = real;
    w.now = retry_at;
    w.tick(1);
    w.drain(1);
    let st = w.clients[1].status.clone().unwrap();
    assert_eq!(st.reason, None, "{st:?}");
    assert_eq!(st.retry_at, 0);
    assert!(w.clients[1].requests > before);
    finish(&mut w);
    assert!(server_text(&w, "a.md").contains(&tok));
}

/// Устройство только для чтения: получает чужие правки, свои не отправляет, а правка
/// поверх пришедшей серверной версии сохраняется копией рядом.
fn read_only_scenario(old_server: bool) {
    let mut w = World::new(quiet(2));
    w.hide_read_only = old_server;
    let shared = shared_note(&mut w, "a.md");
    w.set_read_only(1);
    // чужая правка приходит
    let from_c0 = edit_line(&mut w, 0, "a.md", 1);
    w.sync(0);
    // своя новая заметка остаётся только здесь
    let local_new = base_note(&mut w, 1, "mine.md");
    w.sync(1);
    let text = String::from_utf8(w.clients[1].fs.read_file("a.md").cloned().unwrap()).unwrap();
    assert!(text.contains(&from_c0) && text.contains(&shared), "{text}");
    let st = w.clients[1].status.clone().unwrap();
    assert!(st.read_only, "{st:?}");
    assert_eq!(st.pending, 1, "{st:?}");
    assert!(!w.server_files().contains_key("mine.md"));
    let ro_notices = |w: &World| {
        w.clients[1]
            .notices
            .iter()
            .filter(|n| matches!(n, Notice::ReadOnly { .. }))
            .count()
    };
    assert_eq!(ro_notices(&w), 1);
    // правка поверх серверной: серверная на месте, своя — копией рядом
    let mine = edit_line(&mut w, 1, "a.md", 3);
    let theirs = edit_line(&mut w, 0, "a.md", 3);
    w.sync(0);
    for _ in 0..3 {
        w.now += 20_000;
        w.sync(1);
    }
    let local = w.clients[1].fs.snapshot();
    let a = String::from_utf8_lossy(&local["a.md"]).into_owned();
    assert!(a.contains(&theirs) && !a.contains(&mine), "{a}");
    let copies: Vec<&String> = local.keys().filter(|p| p.starts_with("a (")).collect();
    assert_eq!(copies.len(), 1, "{:?}", local.keys());
    assert!(String::from_utf8_lossy(&local[copies[0]]).contains(&mine));
    // на сервер ничего не ушло, уведомление — одно за сессию
    let server = server_tokens(&w);
    assert!(!server.contains(&mine) && !server.contains(&local_new));
    assert_eq!(ro_notices(&w), 1);
    // запросы на запись: ни одного, а со старым сервером — один отказ за сессию
    assert_eq!(w.clients[1].writes, u64::from(old_server));
    w.kill(1);
    w.sync(1);
    w.now += 20_000;
    w.sync(1);
    assert_eq!(w.clients[1].writes, 2 * u64::from(old_server));
    assert!(w.clients[1].status.as_ref().unwrap().read_only);
    // устройство с записью сходится с сервером, ни одна правка не потеряна
    w.check_no_loss().unwrap();
    let server = w.server_files();
    let c0: std::collections::BTreeMap<_, _> = w.clients[0].fs.snapshot().into_iter().collect();
    assert_eq!(c0, server);
}

#[test]
fn read_only_client_receives_but_does_not_send() {
    read_only_scenario(false);
}

#[test]
fn read_only_client_against_old_server_learns_from_403() {
    read_only_scenario(true);
}

/// Последнее `Synced` клиента с начала отсчёта: (pulled, pushed, paths).
fn synced_since(w: &World, c: usize, from: usize) -> Vec<(u32, u32, Vec<String>)> {
    w.clients[c].notices[from..]
        .iter()
        .filter_map(|n| match n {
            Notice::Synced { pulled, pushed } => {
                let n = |v: &Vec<String>| u32::try_from(v.len()).unwrap();
                let mut paths: Vec<String> = pulled.iter().chain(pushed).cloned().collect();
                paths.sort();
                paths.dedup();
                Some((n(pulled), n(pushed), paths))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn synced_notice_lists_cycle_changes() {
    let mut w = World::new(quiet(2));
    w.sync(0);
    w.sync(1);
    // пустой цикл — без уведомления
    let n0 = w.clients[0].notices.len();
    w.sync(0);
    assert!(synced_since(&w, 0, n0).is_empty());
    base_note(&mut w, 0, "a.md");
    base_note(&mut w, 0, "dir/b.md");
    w.sync(0);
    let s = synced_since(&w, 0, n0);
    assert_eq!(s.len(), 1, "{s:?}");
    assert_eq!(s[0].1, 3, "{s:?}"); // папка dir и два файла
    assert_eq!(s[0].0, 0, "{s:?}");
    assert!(s[0].2.contains(&"dir/b.md".to_owned()));
    let n1 = w.clients[1].notices.len();
    w.sync(1);
    let s = synced_since(&w, 1, n1);
    assert_eq!(s.len(), 1, "{s:?}");
    assert_eq!((s[0].1, s[0].2.contains(&"a.md".to_owned())), (0, true));
    // удаление и переименование тоже попадают в список
    w.user_delete(0, "a.md");
    w.user_rename(0, "dir/b.md", "dir/c.md");
    w.sync(0);
    let n1 = w.clients[1].notices.len();
    w.sync(1);
    let s = synced_since(&w, 1, n1);
    let paths: Vec<String> = s.iter().flat_map(|x| x.2.clone()).collect();
    for p in ["a.md", "dir/b.md", "dir/c.md"] {
        assert!(paths.contains(&p.to_owned()), "{p}: {paths:?}");
    }
    // зашифрованный vault: пути открытые
    w.encrypted_password = Some(PASSWORD.to_owned());
    w.deliver(
        0,
        Event::EnableEncryption {
            password: PASSWORD.into(),
            remember: true,
            recovery: false,
        },
    );
    w.drain(0);
    finish(&mut w);
    base_note(&mut w, 0, "secret/d.md");
    w.sync(0);
    let n1 = w.clients[1].notices.len();
    w.sync(1);
    let s = synced_since(&w, 1, n1);
    assert!(
        s.iter().any(|x| x.2.contains(&"secret/d.md".to_owned())),
        "{s:?}"
    );
}

/// Сколько записей в журнале сервера (каждая операция двигает seq).
fn seq(w: &World) -> u64 {
    w.server_seq()
}

#[test]
fn excluding_synced_path_changes_nothing_on_server() {
    let mut w = World::new(quiet(2));
    let a = base_note(&mut w, 0, "notes/a.md");
    let b = base_note(&mut w, 0, "top.md");
    w.sync(0);
    w.sync(1);
    let before = seq(&w);
    // c1 исключает notes/: файлы остаются на месте, на сервер ничего не уходит
    w.set_excludes(1, &["notes/"]);
    for _ in 0..3 {
        w.now += 20_000;
        w.sync(1);
    }
    assert_eq!(seq(&w), before, "исключение не породило операций");
    assert!(server_text(&w, "notes/a.md").contains(&a));
    assert!(
        w.clients[1].fs.read_file("notes/a.md").is_some(),
        "локальный файл цел"
    );
    // пока путь исключён: c0 правит его, c1 удаляет свою копию — сервер не трогается
    let from_c0 = edit_line(&mut w, 0, "notes/a.md", 2);
    w.sync(0);
    w.user_delete(1, "notes/a.md");
    w.sync(1);
    assert!(server_text(&w, "notes/a.md").contains(&from_c0));
    // снова включить: файл приходит с сервера в актуальном виде
    w.set_excludes(1, &[]);
    w.sync(1);
    let text =
        String::from_utf8(w.clients[1].fs.read_file("notes/a.md").cloned().unwrap()).unwrap();
    assert!(text.contains(&from_c0), "{text}");
    assert!(server_text(&w, "top.md").contains(&b));
    finish(&mut w);
    assert!(conflict_copies(&w).is_empty());
}

#[test]
fn including_subdir_pulls_what_arrived_while_excluded() {
    let mut w = World::new(quiet(2));
    base_note(&mut w, 0, "top.md");
    w.sync(0);
    w.sync(1);
    // c1 с самого начала исключает cfg/, кроме cfg/keep.json
    w.set_excludes(1, &["cfg/", "!cfg/keep.json"]);
    w.sync(1);
    let k = w.ledger.fresh(0);
    w.user_write(
        0,
        "cfg/keep.json",
        format!("{{\"k\":\"{k}\"}}\n").into_bytes(),
    );
    let o = w.ledger.fresh(0);
    w.user_write(
        0,
        "cfg/other.json",
        format!("{{\"o\":\"{o}\"}}\n").into_bytes(),
    );
    w.user_write(0, "cfg/sub/deep.json", b"{}\n".to_vec());
    w.sync(0);
    w.sync(1);
    assert!(
        w.clients[1].fs.read_file("cfg/keep.json").is_some(),
        "включённый путь приходит"
    );
    assert!(w.clients[1].fs.read_file("cfg/other.json").is_none());
    // c0 продолжает: новая ревизия other.json, пока у c1 он исключён
    w.user_write(
        0,
        "cfg/other.json",
        format!("{{\"o\":\"{o}\",\"v\":2}}\n").into_bytes(),
    );
    w.sync(0);
    w.sync(1);
    // включить всё: пропущенное подтягивается повтором журнала
    let before = seq(&w);
    w.set_excludes(1, &[]);
    w.sync(1);
    let other = String::from_utf8(
        w.clients[1]
            .fs
            .read_file("cfg/other.json")
            .cloned()
            .unwrap(),
    )
    .unwrap();
    assert!(other.contains("\"v\":2"), "{other}");
    assert!(w.clients[1].fs.read_file("cfg/sub/deep.json").is_some());
    assert_eq!(
        seq(&w),
        before,
        "повтор журнала ничего не записал на сервер"
    );
    finish(&mut w);
    assert!(conflict_copies(&w).is_empty());
}

#[test]
fn replay_over_synced_files_is_a_no_op() {
    let mut w = World::new(quiet(2));
    for p in ["a.md", "dir/b.md", "dir/sub/c.md", "img/p.png"] {
        base_note(&mut w, 0, p);
    }
    w.sync(0);
    w.sync(1);
    edit_line(&mut w, 1, "a.md", 1);
    w.sync(1);
    w.sync(0);
    let before = seq(&w);
    let snap0 = w.clients[0].fs.snapshot();
    // Добавить и убрать исключение — второе сужает правила: повтор с начала журнала.
    w.set_excludes(0, &["zzz/"]);
    w.sync(0);
    w.set_excludes(0, &[]);
    let n0 = w.clients[0].notices.len();
    let trace_from = w.trace.len();
    w.sync(0);
    assert!(
        w.trace
            .iter()
            .skip(trace_from)
            .any(|l| l.contains("changes?since=0&")),
        "повтор журнала с начала"
    );
    assert_eq!(seq(&w), before, "ни одной записи");
    assert_eq!(w.clients[0].fs.snapshot(), snap0, "ни одной копии и правки");
    assert!(w.clients[0].engine.as_ref().unwrap().index().last_seq >= before);
    let notices: Vec<_> = w.clients[0].notices[n0..]
        .iter()
        .filter(|n| !matches!(n, Notice::Synced { .. }))
        .collect();
    assert!(notices.is_empty(), "{notices:?}");
    finish(&mut w);
}

#[test]
fn rules_changed_between_restarts_are_applied() {
    // CLI правит конфиг при остановленной службе: события Configure не будет.
    let mut w = World::new(quiet(2));
    base_note(&mut w, 0, "notes/a.md");
    w.sync(0);
    w.sync(1);
    let before = seq(&w);
    w.clients[1].cfg.excludes = vec![".trash/".into(), "notes/".into()];
    w.kill(1);
    w.sync(1);
    w.user_delete(1, "notes/a.md");
    w.now += 20_000;
    w.sync(1);
    assert_eq!(
        seq(&w),
        before,
        "исключённое после перезапуска не удаляется на сервере"
    );
    edit_line(&mut w, 0, "notes/a.md", 1);
    w.sync(0);
    w.clients[1].cfg.excludes = vec![".trash/".into()];
    w.kill(1);
    w.sync(1);
    assert!(
        w.clients[1].fs.read_file("notes/a.md").is_some(),
        "вернулось после включения"
    );
    finish(&mut w);
}

fn set_no_merge(w: &mut World, c: usize, pats: &[&str]) {
    w.clients[c].cfg.no_merge = pats.iter().map(|s| (*s).to_owned()).collect();
    let config = w.clients[c].cfg.clone();
    w.deliver(c, Event::Configure { config });
}

fn json(w: &World, c: usize, path: &str) -> String {
    String::from_utf8(w.clients[c].fs.read_file(path).cloned().unwrap()).unwrap()
}

/// Все `SettingsOverwritten` клиента: (оставлена своя, оставлена серверная) и
/// сколько было уведомлений.
fn settings_overwritten(w: &World, c: usize) -> (Vec<String>, Vec<String>, usize) {
    let mut out = (Vec::new(), Vec::new(), 0);
    for n in &w.clients[c].notices {
        if let Notice::SettingsOverwritten {
            kept_local,
            kept_remote,
        } = n
        {
            out.0.extend(kept_local.iter().cloned());
            out.1.extend(kept_remote.iter().cloned());
            out.2 += 1;
        }
    }
    out
}

#[test]
fn no_merge_files_take_the_later_version_without_copies() {
    let mut w = World::new(quiet(2));
    for c in 0..2 {
        set_no_merge(&mut w, c, &["cfg/**"]);
    }
    let base = "{\n  \"a\": 1,\n  \"b\": 2\n}\n";
    w.user_write(0, "cfg/hotkeys.json", base.as_bytes().to_vec());
    w.sync(0);
    w.sync(1);
    // обе правки — в соседних строках, diff3 слил бы их в невалидный JSON
    let t0 = w.ledger.fresh(0);
    w.user_write(
        0,
        "cfg/hotkeys.json",
        format!("{{\n  \"a\": \"{t0}\",\n  \"b\": 2\n}}\n").into_bytes(),
    );
    w.now += 5_000;
    let t1 = w.ledger.fresh(1);
    w.user_write(
        1,
        "cfg/hotkeys.json",
        format!("{{\n  \"a\": 1,\n  \"b\": \"{t1}\"\n}}\n").into_bytes(),
    );
    // позже правившее устройство синхронизируется первым — его версия и остаётся
    w.sync(1);
    w.sync(0);
    w.sync(1);
    assert_eq!(
        json(&w, 0, "cfg/hotkeys.json"),
        json(&w, 1, "cfg/hotkeys.json")
    );
    let text = server_text(&w, "cfg/hotkeys.json");
    assert!(text.contains(&t1) && !text.contains(&t0), "{text}");
    assert!(conflict_copies(&w).is_empty(), "без копий рядом");
    assert!(
        w.clients.iter().all(|c| c
            .notices
            .iter()
            .all(|n| !matches!(n, Notice::Conflict { .. }))),
        "без уведомления о конфликте"
    );
    // ...но с уведомлением о перезаписи настроек: у 0 оставлена серверная версия,
    // его собственная — в корзине; у 1 расхождения не было
    assert_eq!(
        settings_overwritten(&w, 0),
        (vec![], vec!["cfg/hotkeys.json".to_owned()], 1)
    );
    assert_eq!(settings_overwritten(&w, 1), (vec![], vec![], 0));
    // проигравшая версия не потеряна: в корзине устройства
    w.check_no_loss().unwrap();
    // своя версия новее серверной — уходит поверх, серверная остаётся в истории
    let t1b = w.ledger.fresh(1);
    w.user_write(
        1,
        "cfg/hotkeys.json",
        format!("{{\"v\":\"{t1b}\"}}\n").into_bytes(),
    );
    w.sync(1);
    let t0b = w.ledger.fresh(0);
    w.now += 5_000;
    w.user_write(
        0,
        "cfg/hotkeys.json",
        format!("{{\"v\":\"{t0b}\"}}\n").into_bytes(),
    );
    w.sync(0);
    assert!(server_text(&w, "cfg/hotkeys.json").contains(&t0b));
    assert_eq!(
        settings_overwritten(&w, 0),
        (
            vec!["cfg/hotkeys.json".to_owned()],
            vec!["cfg/hotkeys.json".to_owned()],
            2
        ),
        "своя версия оставлена — тоже уведомление"
    );
    let history = w.server_history_texts();
    assert!(
        history
            .iter()
            .any(|h| String::from_utf8_lossy(h).contains(&t1b)),
        "проигравшая версия — в истории на сервере"
    );
    finish(&mut w);
    assert!(conflict_copies(&w).is_empty());
}

#[test]
fn regular_files_still_merge_next_to_no_merge_ones() {
    let mut w = World::new(quiet(2));
    for c in 0..2 {
        set_no_merge(&mut w, c, &["cfg/**"]);
    }
    shared_note(&mut w, "n.md");
    let a = edit_line(&mut w, 0, "n.md", 0);
    let b = edit_line(&mut w, 1, "n.md", 4);
    w.sync(0);
    w.sync(1);
    let text = server_text(&w, "n.md");
    assert!(
        text.contains(&a) && text.contains(&b),
        "заметки сливаются как раньше: {text}"
    );
    for c in 0..2 {
        assert_eq!(settings_overwritten(&w, c).2, 0, "слияние — не перезапись");
    }
    finish(&mut w);
}

#[test]
fn several_settings_overwritten_in_one_cycle_give_one_notice() {
    let mut w = World::new(quiet(2));
    for c in 0..2 {
        set_no_merge(&mut w, c, &["cfg/**"]);
    }
    let files = [
        "cfg/app.json",
        "cfg/hotkeys.json",
        "cfg/plugins/x/data.json",
    ];
    for f in files {
        w.user_write(0, f, b"{}\n".to_vec());
    }
    w.sync(0);
    w.sync(1);
    for f in files {
        let t = w.ledger.fresh(0);
        w.user_write(0, f, format!("{{\"v\":\"{t}\"}}\n").into_bytes());
    }
    w.now += 5_000;
    for f in files {
        let t = w.ledger.fresh(1);
        w.user_write(1, f, format!("{{\"v\":\"{t}\"}}\n").into_bytes());
    }
    w.sync(1);
    w.sync(0);
    let all: Vec<String> = files.iter().map(|f| (*f).to_owned()).collect();
    assert_eq!(settings_overwritten(&w, 0), (vec![], all, 1));
    assert!(conflict_copies(&w).is_empty());
    finish(&mut w);
}

fn ui_result(
    w: &mut World,
    c: usize,
    req: u64,
    command: selfsync_core::engine::UiCommand,
) -> selfsync_core::engine::UiResult {
    w.deliver(c, Event::Command { req, command });
    w.drain(c);
    w.clients[c]
        .ui_results
        .iter()
        .rev()
        .find(|(r, _)| *r == req)
        .map(|(_, x)| x.clone())
        .expect("ответ команды")
}

#[test]
fn recovery_phrase_restores_access_with_new_password() {
    use selfsync_core::engine::{SyncState, UiCommand, UiResult};
    const NEW: &str = "new password after recovery";
    let mut w = World::new(quiet(3));
    let t = base_note(&mut w, 0, "a.md");
    for c in 0..3 {
        w.sync(c);
    }
    // A включает шифрование с фразой — фраза приходит один раз
    w.encrypted_password = Some(PASSWORD.to_owned());
    w.deliver(
        0,
        Event::EnableEncryption {
            password: PASSWORD.into(),
            remember: true,
            recovery: true,
        },
    );
    w.drain(0);
    let phrases: Vec<Vec<String>> = w.clients[0]
        .notices
        .iter()
        .filter_map(|n| match n {
            Notice::RecoveryPhrase { words } => Some(words.0.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(phrases.len(), 1);
    let phrase = phrases[0].join(" ");
    assert!(w.clients[0].status.as_ref().unwrap().recovery);
    // B — с запомненным ключом, C — без
    w.sync(1);
    w.deliver(
        2,
        Event::Password {
            password: PASSWORD.into(),
            remember: false,
        },
    );
    w.sync(2);
    assert!(w.clients[1].remembered_key.is_some());
    assert!(w.clients[2].remembered_key.is_none());
    // фраза не попала ни в индекс, ни в журнал
    for c in 0..3 {
        let idx = w.clients[c].saved_index.clone().unwrap_or_default();
        assert!(!String::from_utf8_lossy(&idx).contains(&phrases[0][0..3].join(" ")));
    }
    assert!(
        !w.dump_trace().contains(&phrases[0][0..3].join(" ")),
        "фраза в журнале"
    );
    // A забыл пароль: вход по фразе с новым паролем
    w.kill(0);
    w.clients[0].remembered_key = None;
    w.start_client(0);
    w.drain(0);
    let wrong = phrase.replace(
        &phrases[0][0],
        if phrases[0][0] == "zoo" {
            "abandon"
        } else {
            "zoo"
        },
    );
    let r = ui_result(
        &mut w,
        0,
        1,
        UiCommand::Recover {
            phrase: wrong,
            new_password: NEW.into(),
            remember: true,
        },
    );
    assert!(
        matches!(&r, UiResult::Error { code, .. } if code == "bad_phrase" || code == "wrong_phrase"),
        "{r:?}"
    );
    let r = ui_result(
        &mut w,
        0,
        2,
        UiCommand::Recover {
            phrase: phrase.clone(),
            new_password: NEW.into(),
            remember: true,
        },
    );
    assert_eq!(r, UiResult::Ok);
    w.encrypted_password = Some(NEW.to_owned());
    let t2 = edit_line(&mut w, 0, "a.md", 2);
    w.sync(0);
    // B с запомненным ключом продолжает без пароля
    w.kill(1);
    let n1 = w.clients[1].notices.len();
    w.sync(1);
    assert!(
        !w.clients[1].notices[n1..]
            .iter()
            .any(|n| matches!(n, Notice::NeedPassword)),
        "B не просит пароль"
    );
    let text = String::from_utf8(w.clients[1].fs.read_file("a.md").cloned().unwrap()).unwrap();
    assert!(text.contains(&t2) && text.contains(&t), "{text}");
    // C без запомненного ключа: старый пароль не подходит, новый — да
    w.kill(2);
    w.deliver(2, Event::SyncNow);
    w.drain(2);
    assert_eq!(
        w.clients[2].status.as_ref().unwrap().state,
        SyncState::NeedPassword
    );
    w.deliver(
        2,
        Event::Password {
            password: PASSWORD.into(),
            remember: true,
        },
    );
    w.drain(2);
    assert!(
        w.clients[2]
            .notices
            .iter()
            .any(|n| matches!(n, Notice::WrongPassword))
    );
    w.deliver(
        2,
        Event::Password {
            password: NEW.into(),
            remember: true,
        },
    );
    w.sync(2);
    let text = String::from_utf8(w.clients[2].fs.read_file("a.md").cloned().unwrap()).unwrap();
    assert!(text.contains(&t2), "{text}");
    // фраза по-прежнему действует; «создать новую» её отменяет, «удалить» убирает
    let r = ui_result(
        &mut w,
        0,
        3,
        UiCommand::CreateRecovery {
            password: NEW.into(),
        },
    );
    let UiResult::RecoveryPhrase { words } = r else {
        panic!("{r:?}")
    };
    assert_ne!(words.0.join(" "), phrase);
    let r = ui_result(
        &mut w,
        0,
        4,
        UiCommand::Recover {
            phrase: phrase.clone(),
            new_password: "x".into(),
            remember: true,
        },
    );
    assert!(
        matches!(&r, UiResult::Error { code, .. } if code == "wrong_phrase"),
        "{r:?}"
    );
    let r = ui_result(
        &mut w,
        0,
        5,
        UiCommand::RemoveRecovery {
            password: NEW.into(),
        },
    );
    assert_eq!(r, UiResult::Ok);
    w.sync(0);
    assert!(!w.clients[0].status.as_ref().unwrap().recovery);
    finish(&mut w);
}

/// Сервер 0.1.x не знает устройств только для чтения: ссылку «только чтение» на
/// нём клиент не создаёт (сервер молча выдал бы полный доступ), обычную — создаёт.
#[test]
fn read_only_join_needs_new_server() {
    use selfsync_core::engine::{UiCommand, UiResult};
    use selfsync_proto::{MINOR_READ_ONLY, PROTO_MINOR};
    let join = |w: &mut World, req: u64, read_only: bool| {
        ui_result(
            w,
            0,
            req,
            UiCommand::CreateJoin {
                name: "tablet".into(),
                read_only,
                handoff: false,
            },
        )
    };
    let mut w = World::new(quiet(1));
    w.hide_proto_header = true;
    // версия ещё не известна (ни одного ответа) — клиент спросит health
    let r = join(&mut w, 1, true);
    assert!(
        matches!(&r, UiResult::Error { code, .. } if code == "server_outdated"),
        "{r:?}"
    );
    w.sync(0);
    assert_eq!(w.clients[0].status.as_ref().unwrap().server_minor, Some(0));
    let r = join(&mut w, 2, true);
    assert!(
        matches!(&r, UiResult::Error { code, .. } if code == "server_outdated"),
        "{r:?}"
    );
    assert!(matches!(join(&mut w, 3, false), UiResult::Join { .. }));
    // сервер обновили: версия приходит в первом же ответе
    w.hide_proto_header = false;
    w.now += 20_000;
    w.sync(0);
    let minor = w.clients[0].status.as_ref().unwrap().server_minor;
    assert_eq!(minor, Some(PROTO_MINOR));
    assert!(minor.unwrap() >= MINOR_READ_ONLY);
    assert!(matches!(join(&mut w, 4, true), UiResult::Join { .. }));
}

/// Файл примерно `size` байт с токеном (для лимита скачивания).
fn sized_file(w: &mut World, c: usize, path: &str, size: usize) -> String {
    let t = w.ledger.fresh(c);
    let mut text = format!("big {t}\n");
    text.push_str(&"x".repeat(size));
    text.push('\n');
    w.user_write(c, path, text.into_bytes());
    t
}

/// Лимит скачивания: большое не скачивается и не считается удалённым, обновления
/// и удаление на сервере отражаются в списке пропущенных, «Скачать» и снятие
/// лимита докачивают.
#[test]
fn download_limit_skips_large_files() {
    use selfsync_core::engine::{SkippedView, UiCommand, UiResult};
    let mut w = World::new(quiet(2));
    w.sync(0);
    w.sync(1);
    w.set_download_limit(1, 200);
    let note = base_note(&mut w, 0, "note.md");
    let big = sized_file(&mut w, 0, "img/big.png", 500);
    sized_file(&mut w, 0, "img/other.png", 600);
    w.sync(0);
    w.sync(1);
    let local = w.clients[1].fs.snapshot();
    assert!(local.contains_key("note.md") && !local.contains_key("img/big.png"));
    let skipped = |w: &mut World, req| match ui_result(w, 1, req, UiCommand::Skipped) {
        UiResult::Skipped { files } => files
            .into_iter()
            .map(|SkippedView { path, .. }| path)
            .collect::<Vec<_>>(),
        r => panic!("{r:?}"),
    };
    assert_eq!(skipped(&mut w, 1), ["img/big.png", "img/other.png"]);
    let notices = |w: &World| {
        w.clients[1]
            .notices
            .iter()
            .filter(|n| matches!(n, Notice::Skipped { .. }))
            .count()
    };
    assert_eq!(notices(&w), 1);
    // своё по-прежнему уходит; пропущенное на сервере цело
    let mine = sized_file(&mut w, 1, "img/mine.png", 900);
    w.sync(1);
    let server = server_tokens(&w);
    assert!(server.contains(&mine) && server.contains(&big) && server.contains(&note));
    // удаление на сервере убирает из списка
    w.user_delete(0, "img/other.png");
    w.sync(0);
    w.now += 20_000;
    w.sync(1);
    assert_eq!(skipped(&mut w, 2), ["img/big.png"]);
    assert_eq!(notices(&w), 1, "уведомление — раз за сессию");
    // скачать один файл несмотря на лимит; дальше он обычный
    assert_eq!(
        ui_result(
            &mut w,
            1,
            3,
            UiCommand::Download {
                path: "img/big.png".into()
            }
        ),
        UiResult::Ok
    );
    w.sync(1);
    assert!(w.clients[1].fs.read_file("img/big.png").is_some());
    assert!(skipped(&mut w, 4).is_empty());
    sized_file(&mut w, 0, "img/big.png", 700);
    w.sync(0);
    w.now += 20_000;
    w.sync(1);
    assert_eq!(
        w.clients[1].fs.read_file("img/big.png"),
        w.clients[0].fs.read_file("img/big.png"),
        "уже скачанный файл обновляется и сверх лимита"
    );
    // новый большой — пропущен; лимит сняли — докачан повтором журнала
    sized_file(&mut w, 0, "img/late.png", 800);
    w.sync(0);
    w.now += 20_000;
    w.sync(1);
    assert!(w.clients[1].fs.read_file("img/late.png").is_none());
    w.set_download_limit(1, 0);
    w.now += 20_000;
    w.sync(1);
    w.sync(1);
    assert!(w.clients[1].fs.read_file("img/late.png").is_some());
    assert!(skipped(&mut w, 5).is_empty());
    finish(&mut w);
    w.check_no_loss().unwrap();
}

/// «Освободить место»: удаляются только исключённые файлы, совпадавшие с сервером;
/// новый, не отправленный файл остаётся. На сервере и других устройствах всё цело.
#[test]
fn remove_local_frees_only_synced_copies() {
    use selfsync_core::engine::{UiCommand, UiResult};
    let mut w = World::new(quiet(2));
    let synced = shared_note(&mut w, "att/a.md");
    shared_note(&mut w, "att/sub/b.md");
    // не исключено — отказ
    let r = ui_result(&mut w, 1, 1, UiCommand::RemoveLocal { path: "att".into() });
    assert!(
        matches!(&r, UiResult::Error { code, .. } if code == "not_excluded"),
        "{r:?}"
    );
    shared_note(&mut w, "att/c.md");
    // правка, которая не дошла до сервера до исключения (отправка сорвалась)
    let unsent = edit_line(&mut w, 1, "att/sub/b.md", 1);
    w.planned_faults.push_back(("POST /v1/ops".into(), false));
    w.sync(1);
    assert!(!server_tokens(&w).contains(&unsent));
    w.set_excludes(1, &["att/"]);
    w.sync(1);
    // правка и новый файл уже после исключения: на сервер они не уйдут
    let edited = edit_line(&mut w, 1, "att/c.md", 2);
    let fresh = base_note(&mut w, 1, "att/new.md");
    w.sync(1);
    let r = ui_result(&mut w, 1, 2, UiCommand::RemoveLocal { path: "att".into() });
    assert_eq!(
        r,
        UiResult::Removed {
            removed: 1,
            kept: 3
        }
    );
    let local = w.clients[1].fs.snapshot();
    assert!(!local.contains_key("att/a.md"));
    let kept: String = ["att/sub/b.md", "att/c.md", "att/new.md"]
        .iter()
        .map(|p| String::from_utf8_lossy(&local[*p]).into_owned())
        .collect();
    assert!(kept.contains(&unsent) && kept.contains(&edited) && kept.contains(&fresh));
    // на сервере и у другого устройства удаления нет
    w.sync(1);
    w.now += 20_000;
    w.sync(0);
    assert!(server_tokens(&w).contains(&synced));
    assert!(w.clients[0].fs.read_file("att/a.md").is_some());
    // вернули папку — снова скачана
    w.set_excludes(1, &[]);
    w.now += 20_000;
    w.sync(1);
    w.sync(1);
    assert!(w.clients[1].fs.read_file("att/a.md").is_some());
    finish(&mut w);
    w.check_no_loss().unwrap();
}

/// Сколько живых записей на сервере не в этом поколении ключа.
fn stale_epoch_live(w: &World, epoch: u32) -> i64 {
    let v = w.state.vault("sim").unwrap();
    let c = v.pool.get().unwrap();
    let prefix = selfsync_core::path::mode_prefix(true, epoch);
    c.query_row(
        "SELECT COUNT(*) FROM files WHERE substr(path, 1, length(?1)) != ?1 AND deleted = 0",
        rusqlite::params![prefix],
        |r| r.get(0),
    )
    .unwrap()
}

fn record_of(w: &World) -> Vec<u8> {
    let v = w.state.vault("sim").unwrap();
    let c = v.pool.get().unwrap();
    selfsync_server::db::vault::meta_blob(&c, "vault_key")
        .unwrap()
        .unwrap()
}

fn encrypt_all(w: &mut World) {
    w.encrypted_password = Some(PASSWORD.to_owned());
    w.deliver(
        0,
        Event::EnableEncryption {
            password: PASSWORD.into(),
            remember: true,
            recovery: false,
        },
    );
    finish(w);
}

fn rekey(w: &mut World, c: usize, req: u64) {
    use selfsync_core::engine::{UiCommand, UiResult};
    let r = ui_result(
        w,
        c,
        req,
        UiCommand::Rekey {
            password: PASSWORD.into(),
            remember: true,
        },
    );
    assert_eq!(r, UiResult::Ok);
}

/// Смена ключа посреди правок на другом устройстве: после неё на сервере только
/// новое поколение, прежнего ключа в записи нет, ничего не потеряно; вторая смена —
/// поколение 3.
#[test]
fn rekey_during_active_sync() {
    use selfsync_core::crypto;
    let mut w = World::new(quiet(3));
    for p in ["a.md", "b.md", "notes/c.md"] {
        base_note(&mut w, 0, p);
    }
    sized_file(&mut w, 0, "img/big.png", 9 * 1024 * 1024);
    w.sync(0);
    encrypt_all(&mut w);
    let old_record = record_of(&w);
    let old_master = crypto::open_master_key(&old_record, PASSWORD).unwrap();
    rekey(&mut w, 0, 1);
    let mut tokens = Vec::new();
    for i in 0..60 {
        w.pump_one(0);
        if i % 10 == 0 {
            tokens.push(edit_line(&mut w, 1, "b.md", (i / 10) % 5));
            let t = w.ledger.fresh(1);
            w.user_write(1, &format!("new{i}.md"), format!("n {t}\n").into_bytes());
            tokens.push(t);
            w.sync(1);
        }
    }
    finish(&mut w);
    let rec = record_of(&w);
    assert_eq!(crypto::record_epoch(&rec).unwrap(), 2);
    assert!(!crypto::has_prev(&rec), "прежний ключ убран из записи");
    assert!(!crypto::verify_master(&rec, &old_master).unwrap());
    assert_eq!(
        stale_epoch_live(&w, 2),
        0,
        "на сервере только новое поколение"
    );
    let on_server = server_tokens(&w);
    for t in tokens.iter().filter(|t| !w.ledger.removed.contains(*t)) {
        assert!(
            on_server.contains(t),
            "правка {t} на сервере после смены ключа"
        );
    }
    // ни одного блоба, который открывает прежний ключ
    let old_keys = old_master.derive();
    let v = w.state.vault("sim").unwrap();
    for (h, _, _) in v.blobs.list().unwrap() {
        let data = std::fs::read(v.blobs.path_of(&h)).unwrap();
        assert!(
            selfsync_core::blob::decode(&data, Some(&old_keys)).is_err(),
            "блоб {} открывается прежним ключом",
            h.to_hex()
        );
    }
    let done = w.clients[0]
        .notices
        .iter()
        .filter(|n| matches!(n, Notice::RekeyDone))
        .count();
    assert_eq!(done, 1);
    w.check_no_loss().unwrap();
    // ещё раз — поколение 3
    rekey(&mut w, 1, 2);
    finish(&mut w);
    assert_eq!(crypto::record_epoch(&record_of(&w)).unwrap(), 3);
    assert_eq!(stale_epoch_live(&w, 3), 0);
    w.check_no_loss().unwrap();
}

/// Устройство, начавшее смену ключа, убито в любой момент перешифровки — после
/// перезапуска оно её доводит.
#[test]
fn rekey_survives_kills() {
    for kill_at in [1usize, 3, 7, 15, 30] {
        let mut w = World::new(quiet(2));
        for p in ["a.md", "b.md", "c.md", "d.md"] {
            base_note(&mut w, 0, p);
        }
        w.sync(0);
        encrypt_all(&mut w);
        rekey(&mut w, 0, 1);
        for _ in 0..kill_at {
            w.pump_one(0);
        }
        w.kill(0);
        finish(&mut w);
        assert_eq!(
            selfsync_core::crypto::record_epoch(&record_of(&w)).unwrap(),
            2,
            "kill_at {kill_at}"
        );
        assert!(!selfsync_core::crypto::has_prev(&record_of(&w)));
        assert_eq!(stale_epoch_live(&w, 2), 0, "kill_at {kill_at}");
        w.check_no_loss().unwrap();
    }
}

/// Смену ключа бросили сразу после записи ключа (маркер не дошёл), а устройство
/// пропало: другое устройство с паролем подхватывает и доводит её. Вернувшееся —
/// просто переходит на новое поколение.
#[test]
fn abandoned_rekey_is_taken_over() {
    let mut w = World::new(quiet(2));
    for p in ["a.md", "notes/b.md"] {
        base_note(&mut w, 0, p);
    }
    w.sync(0);
    encrypt_all(&mut w);
    let mine = edit_line(&mut w, 1, "a.md", 2);
    w.planned_faults
        .push_back(("PUT /v1/vaultkey/migration".into(), false));
    rekey(&mut w, 0, 1);
    assert!(w.planned_faults.is_empty(), "сбой сработал");
    assert!(selfsync_core::crypto::has_prev(&record_of(&w)));
    // c0 «пропал»; c1 спрашивает пароль, подхватывает, доводит
    for _ in 0..4 {
        w.now += 20_000;
        w.sync(1);
    }
    assert!(!selfsync_core::crypto::has_prev(&record_of(&w)));
    assert_eq!(stale_epoch_live(&w, 2), 0);
    assert!(server_tokens(&w).contains(&mine));
    assert!(
        w.clients[1]
            .notices
            .iter()
            .any(|n| matches!(n, Notice::RekeyDone)),
        "довело второе устройство"
    );
    finish(&mut w);
    assert!(
        !w.clients[0]
            .notices
            .iter()
            .any(|n| matches!(n, Notice::RekeyDone)),
        "вернувшееся не перешифровывает заново"
    );
    w.check_no_loss().unwrap();
}

/// Случайные прогоны действительно меняют ключ (а не только отправляют команду).
#[test]
fn random_runs_exercise_rekey() {
    let mut rekeyed = 0;
    for seed in 0..100 {
        let cfg = SimConfig::random(seed);
        if cfg.rekey_at.is_none() {
            continue;
        }
        let mut w = World::new(cfg);
        w.run();
        w.settle().unwrap();
        w.check_no_loss().unwrap();
        w.check_converged().unwrap();
        if w.server_key_epoch() >= 2 {
            rekeyed += 1;
        }
    }
    assert!(rekeyed >= 3, "смен ключа в прогонах: {rekeyed}");
}

/// Прогоны, на которых ломалась смена ключа: устройство с новым ключом посреди
/// брошенной смены (19748) и устройство с проверенным когда-то ключом, пока ключ
/// дважды сменили (453).
#[test]
fn rekey_regression_seeds() {
    for seed in [453, 19748] {
        selfsync_sim::run_seed(SimConfig::random(seed)).unwrap();
    }
}

// Временное имя двухшагового переименования занято файлом, отличающимся только
// регистром: нормализация и смена регистра берут свободное.

#[test]
fn temp_name_taken_by_user_file() {
    let mut cfg = quiet(2);
    cfg.case_insensitive = vec![true, true];
    let mut w = World::new(cfg);
    let nfc = "Caf\u{e9}.md";
    let t0 = w.ledger.fresh(0);
    w.user_write(
        0,
        &format!("{nfc}.nfc.selfsync-tmP"),
        format!("x {t0}\n").into_bytes(),
    );
    let t1 = w.ledger.fresh(0);
    w.user_write(0, "Cafe\u{301}.md", format!("nfd {t1}\n").into_bytes());
    w.sync(0);
    shared_note(&mut w, "note.md");
    let t2 = w.ledger.fresh(1);
    w.user_write(
        1,
        "Note.md.case.selfsync-tmP",
        format!("y {t2}\n").into_bytes(),
    );
    w.sync(1);
    assert!(w.user_rename(0, "note.md", "Note.md"));
    w.sync(0);
    w.sync(1);
    finish(&mut w);
    let files = w.server_files();
    assert!(
        String::from_utf8_lossy(&files[nfc]).contains(&t1),
        "NFD-файл дошёл под NFC-именем: {:?}",
        files.keys()
    );
    assert_eq!(w.clients[1].fs.display_name("note.md"), Some("Note.md"));
}

// Имя на пределе 255 байт (issue #11): временному имени с суффиксом места не
// остаётся, база укорачивается — и брошенный временный файл всё равно доводится.

/// 252 байта имени + `.md`.
fn long_name(stem: &str) -> String {
    format!("{}.md", stem.repeat(252 / stem.len()))
}

#[test]
fn long_nfd_name_does_not_block_other_files() {
    let mut w = World::new(quiet(2));
    // 247 байт в NFD, 245 в NFC: `{nfc}.nfc.selfsync-tmp` длиннее 255 байт.
    let nfd = format!("{}\u{438}\u{306}.md", "f".repeat(240));
    let nfc = format!("{}\u{439}.md", "f".repeat(240));
    let t0 = w.ledger.fresh(0);
    w.user_write(0, &nfd, format!("nfd {t0}\n").into_bytes());
    let t1 = w.ledger.fresh(0);
    w.user_write(0, "normal.md", format!("normal {t1}\n").into_bytes());
    w.sync(0);
    w.sync(1);
    finish(&mut w);
    let files = w.server_files();
    assert!(
        String::from_utf8_lossy(&files[&nfc]).contains(&t0),
        "{:?}",
        files.keys()
    );
    assert!(String::from_utf8_lossy(&files["normal.md"]).contains(&t1));
    assert_eq!(w.clients[1].fs.display_name(&nfc), Some(nfc.as_str()));
}

#[test]
fn interrupted_commit_of_long_name_is_completed() {
    let mut w = World::new(quiet(2));
    let name = long_name("я");
    shared_note(&mut w, &name);
    let ta = edit_line(&mut w, 0, &name, 0);
    w.sync(0);
    let fresh = w.server_files()[&name].clone();
    let now = w.client_now(1);
    let commit = format!("{}.commit{TEMP_SUFFIX}", temp_base(&name));
    assert!(commit.len() <= 255, "{}", commit.len());
    w.clients[1].fs.user_write(&commit, fresh, now);
    w.clients[1].fs.user_delete(&name);
    w.kill(1);
    finish(&mut w);
    assert!(String::from_utf8_lossy(w.clients[1].fs.read_file(&name).unwrap()).contains(&ta));
    assert!(conflict_copies(&w).is_empty(), "{:?}", conflict_copies(&w));
    assert!(w.clients[1].fs.get(&commit).is_none());
}

#[test]
fn interrupted_rename_of_long_name_is_completed() {
    let mut w = World::new(quiet(2));
    let name = format!("dir/{}", long_name("a"));
    let t = shared_note(&mut w, &name);
    // Убит посреди двухшагового переименования (смена регистра): файл лежит под
    // укороченным временным именем.
    let data = w.clients[1].fs.read_file(&name).unwrap().clone();
    let now = w.client_now(1);
    let temp = format!("{}.case{TEMP_SUFFIX}", temp_base(&name));
    w.clients[1].fs.user_write(&temp, data, now);
    w.clients[1].fs.user_delete(&name);
    w.kill(1);
    finish(&mut w);
    assert!(String::from_utf8_lossy(w.clients[1].fs.read_file(&name).unwrap()).contains(&t));
    assert!(w.clients[1].fs.get(&temp).is_none());
    assert_eq!(w.server_files().len(), 1, "{:?}", w.server_files().keys());
}

#[test]
fn abandoned_long_temp_of_unknown_file_keeps_its_content() {
    let mut w = World::new(quiet(2));
    w.sync(0);
    // Хэш пути, которого индекс не знает: файл остаётся под укороченным именем.
    let base = temp_base(&long_name("q"));
    let t = w.ledger.fresh(0);
    let now = w.client_now(0);
    w.clients[0].fs.user_write(
        &format!("{base}.nfc{TEMP_SUFFIX}"),
        format!("x {t}\n").into_bytes(),
        now,
    );
    w.kill(0);
    finish(&mut w);
    assert!(String::from_utf8_lossy(&w.server_files()[&base]).contains(&t));
}

// Пока push читал файл, его переименовали и на старом месте создали новый того же
// размера: stat и содержимое — от разных файлов. Наблюдение не должно перейти к
// переименованному файлу и выдать его за неизменённый.

#[test]
fn file_replaced_between_stat_and_read() {
    let mut w = World::new(quiet(2));
    w.sync(0);
    let (ta, tb) = (w.ledger.fresh(0), w.ledger.fresh(0));
    assert_eq!(ta.len(), tb.len());
    w.user_write(0, "x.md", format!("one {ta}\n").into_bytes());
    w.deliver(0, Event::SyncNow);
    while let Some(label) = w.pump_one(0) {
        if label.starts_with("HTTP GET /v1/changes") {
            break;
        }
    }
    assert_eq!(
        w.pump_one(0).as_deref(),
        Some("Stat"),
        "stat перед чтением в push"
    );
    assert!(w.user_rename(0, "x.md", "y.md"));
    w.user_write(0, "x.md", format!("one {tb}\n").into_bytes());
    w.drain(0);
    w.sync(1);
    finish(&mut w);
    let files = w.server_files();
    assert!(String::from_utf8_lossy(&files["y.md"]).contains(&ta));
    assert!(String::from_utf8_lossy(&files["x.md"]).contains(&tb));
}

// Наше переименование отклонено (источник правили), а файл тем временем удалён, и
// событие удаления потерялось. Удаление по старому пути не должно стереть правку,
// которую здесь не видели, а чужой файл на месте назначения — потеряться (номера
// ревизий обоих путей совпадают).

#[test]
fn rejected_rename_then_delete_keeps_unseen_edit() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    assert!(w.user_rename(1, "a.md", "b.md"));
    w.planned_faults.push_back(("POST /v1/ops".into(), false));
    w.sync(1);
    assert!(w.planned_faults.is_empty());
    w.clients[1].fs.user_delete("b.md");
    let te = edit_line(&mut w, 0, "a.md", 2);
    let tb = base_note(&mut w, 0, "b.md");
    w.sync(0);
    let tb2 = edit_line(&mut w, 0, "b.md", 3);
    w.sync(0);
    // Повтор по таймеру — без полного сканирования, удаление не замечено.
    for _ in 0..6 {
        w.now += 10_000;
        w.tick(1);
        w.drain(1);
    }
    finish(&mut w);
    let files = w.server_files();
    assert!(
        files
            .get("a.md")
            .is_some_and(|d| String::from_utf8_lossy(d).contains(&te)),
        "правка c0 не удалена: {:?}",
        files.keys()
    );
    let b = String::from_utf8_lossy(&files["b.md"]).into_owned();
    assert!(b.contains(&tb) && b.contains(&tb2), "{b}");
}

// То же, но источник правят между каждой попыткой переименования: push исчерпывает
// раунды, и pull встречает чужой файл на месте назначения раньше, чем ушло наше
// удаление. Запись нужно перечитать: после удаления по старому пути её здесь не
// останется, а курсор уже ушёл бы дальше.

#[test]
fn rename_rejected_every_round_keeps_destination_file() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    assert!(w.user_rename(1, "a.md", "b.md"));
    w.planned_faults.push_back(("POST /v1/ops".into(), false));
    w.sync(1);
    w.clients[1].fs.user_delete("b.md");
    edit_line(&mut w, 0, "a.md", 1);
    // Шесть раундов push: ревизия a.md дойдёт до 7, у b.md — столько же.
    let tb = base_note(&mut w, 0, "b.md");
    w.sync(0);
    for i in 0..6 {
        edit_line(&mut w, 0, "b.md", 1 + i % 4);
        w.sync(0);
    }
    let mut rounds = 0;
    for _ in 0..6 {
        w.now += 10_000;
        w.tick(1);
        while let Some(label) = w.pump_one(1) {
            if label == "HTTP POST /v1/ops" && rounds < 5 {
                rounds += 1;
                edit_line(&mut w, 0, "a.md", 1 + rounds % 4);
                w.sync(0);
            }
        }
    }
    assert_eq!(rounds, 5, "все раунды push отклонены");
    finish(&mut w);
    let b = w.clients[1]
        .fs
        .read_file("b.md")
        .cloned()
        .unwrap_or_default();
    assert!(
        String::from_utf8_lossy(&b).contains(&tb),
        "b.md c0 пришёл на c1"
    );
}

// Правка победила удаление, но вернуть файл не успели, а пользователь откатил его
// к удалённой версии: файл всё равно возвращается на сервер, а не застревает
// только здесь.

#[test]
fn restored_file_reverted_to_deleted_version_is_pushed() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    let before = w.clients[1].fs.read_file("a.md").cloned().unwrap();
    edit_line(&mut w, 1, "a.md", 2);
    assert!(w.clients[0].fs.user_delete("a.md").len() == 1);
    w.deliver(
        0,
        Event::Deleted {
            path: "a.md".into(),
        },
    );
    w.sync(0);
    w.deliver(1, Event::SyncNow);
    while let Some(label) = w.pump_one(1) {
        if label == "HTTP POST /v1/ops" {
            break;
        }
    }
    // Put отклонён (файл удалён), повторный срывается.
    w.planned_faults
        .push_back(("POST /v1/blobs/missing".into(), false));
    w.drain(1);
    assert!(w.planned_faults.is_empty());
    w.user_write(1, "a.md", before.clone());
    w.sync(1);
    w.sync(0);
    finish(&mut w);
    assert_eq!(w.server_files().get("a.md"), Some(&before));
}

#[test]
fn sync_regression_seeds() {
    // Потерянная правка при шифровании (stat/read), не-NFC имя при занятом
    // временном, удаление по чужой ревизии после отклонённого переименования,
    // возвращённый файл, совпавший с базой, открытая запись посреди смены ключа,
    // файл, навсегда ждущий места после снятия квоты, позднее событие переименования
    // после возврата файла, Put по несверенной ревизии после отменённого переименования.
    for seed in [
        25590, 26866, 50362, 57632, 70682, 77055, 81938, 51, 368, 63845, 11870,
    ] {
        selfsync_sim::run_seed(SimConfig::random(seed)).unwrap();
    }
}

// F12. Восстановление блобов с устройств.

/// Блоб, под которым сервер хранит это содержимое (открытый или любым ключом vault'а).
fn blob_of(w: &World, plain: &[u8]) -> selfsync_core::hash::Hash {
    use selfsync_core::{blob, hash::Hash};
    let v = w.state.vault("sim").unwrap();
    let ph = Hash::of(plain);
    let mut cands = vec![Hash::of(&blob::encode(plain, None))];
    for k in w.vault_key_sets() {
        cands.push(Hash::of(&blob::encode_with_hash(plain, ph, Some(&k))));
    }
    cands
        .into_iter()
        .find(|h| v.blobs.exists(h))
        .expect("блоб содержимого на сервере")
}

fn verify(w: &World) -> selfsync_server::verify::VerifyReport {
    selfsync_server::verify::verify_vault(&w.state.config, "sim", Default::default()).unwrap()
}

fn read(w: &World, c: usize, path: &str) -> Vec<u8> {
    w.clients[c].fs.read_file(path).cloned().unwrap()
}

fn blobs_restored_from_devices(encrypted: bool) {
    let mut w = World::new(quiet(2));
    if encrypted {
        encrypt_all(&mut w);
    }
    shared_note(&mut w, "a.md");
    sized_file(&mut w, 0, "big.bin", 9 * 1024 * 1024);
    let old = base_note(&mut w, 0, "h.md");
    w.sync(0);
    let h_old = blob_of(&w, &read(&w, 0, "h.md"));
    edit_line(&mut w, 0, "h.md", 0);
    w.sync(0);
    w.sync(1);
    // Порча на сервере: битый, удалённый большой, удалённый из истории.
    let v = w.state.vault("sim").unwrap();
    let a = blob_of(&w, &read(&w, 1, "a.md"));
    let big = blob_of(&w, &read(&w, 1, "big.bin"));
    std::fs::write(v.blobs.path_of(&a), b"rot").unwrap();
    std::fs::remove_file(v.blobs.path_of(&big)).unwrap();
    std::fs::remove_file(v.blobs.path_of(&h_old)).unwrap();
    let r = verify(&w);
    assert_eq!(r.corrupt, vec![a]);
    assert_eq!(r.missing.len(), 2);
    assert_eq!(r.wanted.len(), 3);
    // Любое устройство с целым файлом заливает его заново.
    w.sync(1);
    let r = verify(&w);
    assert!(r.corrupt.is_empty());
    let left: Vec<_> = r.missing.iter().map(|m| m.hash).collect();
    assert_eq!(left, vec![h_old], "из истории взять неоткуда: {r:?}");
    assert_eq!(
        r.wanted.iter().map(|x| x.0).collect::<Vec<_>>(),
        vec![h_old]
    );
    assert!(v.blobs.exists(&a) && v.blobs.exists(&big));
    // Запрос, на который ответить нечем, не разбирается каждый цикл.
    w.sync(0);
    w.trace.clear();
    w.sync(0);
    assert!(
        !w.trace.iter().any(|l| l.contains("/v1/blobs/wanted")),
        "повторный разбор того же запроса"
    );
    finish(&mut w);
    let _ = old;
}

#[test]
fn blobs_restored_from_devices_plain() {
    blobs_restored_from_devices(false);
}

#[test]
fn blobs_restored_from_devices_encrypted() {
    blobs_restored_from_devices(true);
}

fn storage_notices(w: &World, c: usize) -> Vec<(u32, bool)> {
    w.clients[c]
        .notices
        .iter()
        .filter_map(|n| match n {
            Notice::StorageDamaged {
                damaged,
                server_problem,
            } => Some((*damaged, *server_problem)),
            _ => None,
        })
        .collect()
}

fn storage(w: &World, c: usize) -> selfsync_core::engine::StorageHealth {
    w.clients[c].status.as_ref().unwrap().storage
}

/// Итог `verify` доходит до устройств: статус и одно уведомление, пока повреждение
/// не исчезнет; новое повреждение — новое уведомление.
#[test]
fn storage_state_reaches_devices() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    assert_eq!(storage(&w, 0).verified_at, 0, "verify ещё не запускался");
    assert!(verify(&w).clean());
    w.sync(0);
    let s = storage(&w, 0);
    assert!(s.verified_at > 0 && !s.damaged(), "{s:?}");
    assert!(storage_notices(&w, 0).is_empty());

    // Блоб потерян: read-only устройство видит повреждение, но не чинит.
    w.set_read_only(1);
    let v = w.state.vault("sim").unwrap();
    let a = blob_of(&w, &read(&w, 1, "a.md"));
    std::fs::remove_file(v.blobs.path_of(&a)).unwrap();
    verify(&w);
    w.sync(1);
    w.sync(1);
    assert_eq!(storage(&w, 1).damaged, 1);
    assert_eq!(storage_notices(&w, 1), vec![(1, false)], "одно уведомление");

    // Устройство с целой копией чинит; следующий ответ сервера — без повреждений.
    w.sync(0);
    w.sync(0);
    w.sync(1);
    assert!(!storage(&w, 0).damaged() && !storage(&w, 1).damaged());
    assert_eq!(storage_notices(&w, 1).len(), 1);

    // Новое повреждение — снова уведомление; ошибка, которую чинит только админ.
    std::fs::write(v.blobs.path_of(&a), b"rot").unwrap();
    verify(&w);
    {
        let c = v.pool.get().unwrap();
        selfsync_server::db::vault::set_meta_int(&c, "verify_key_problem", 1).unwrap();
    }
    w.sync(1);
    assert_eq!(storage_notices(&w, 1), vec![(1, false), (1, true)]);
    w.sync(0);
    finish(&mut w);
}

#[test]
fn read_only_device_does_not_upload_wanted_blobs() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    w.set_read_only(1);
    let v = w.state.vault("sim").unwrap();
    let a = blob_of(&w, &read(&w, 1, "a.md"));
    std::fs::remove_file(v.blobs.path_of(&a)).unwrap();
    assert_eq!(verify(&w).wanted.len(), 1);
    w.trace.clear();
    w.sync(1);
    assert!(
        !w.trace.iter().any(|l| l.contains("/v1/blobs")),
        "read-only устройство в запросе не участвует: {:?}",
        w.trace
    );
    assert!(!v.blobs.exists(&a));
    assert_eq!(verify(&w).wanted.len(), 1);
    w.sync(0);
    assert!(v.blobs.exists(&a));
    assert!(verify(&w).clean());
}

fn set_hard(w: &World, hard: Option<u64>) {
    use selfsync_server::quota;
    let v = w.state.vault("sim").unwrap();
    let c = v.pool.get().unwrap();
    let mut own = quota::own(&c).unwrap();
    own.hard = hard;
    quota::set_own(&c, &own).unwrap();
}

fn server_used(w: &World) -> u64 {
    let v = w.state.vault("sim").unwrap();
    selfsync_server::quota::usage(&v.pool.get().unwrap()).unwrap()
}

fn quota_of(w: &World, c: usize) -> selfsync_core::engine::QuotaStatus {
    w.clients[c].status.as_ref().unwrap().quota
}

fn quota_full_notices(w: &World, c: usize) -> usize {
    w.clients[c]
        .notices
        .iter()
        .filter(|n| matches!(n, Notice::QuotaFull { .. }))
        .count()
}

fn uploads_in_trace(w: &World) -> bool {
    w.trace
        .iter()
        .any(|l| l.contains("HTTP PUT /v1/blobs") || l.contains("HTTP POST /v1/uploads"))
}

/// Место закончилось: новый файл ждёт, остальное идёт — удаление, переименование,
/// новый маленький файл, правки с другого устройства. Место дали — файл уходит сам.
#[test]
fn quota_full_holds_new_files_until_room() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "keep.md");
    shared_note(&mut w, "gone.md");
    shared_note(&mut w, "old.md");
    set_hard(&w, Some(server_used(&w) + 200));
    sized_file(&mut w, 0, "big.bin", 2000);
    base_note(&mut w, 0, "small.md");
    w.user_delete(0, "gone.md");
    assert!(w.user_rename(0, "old.md", "new.md"));
    w.sync(0);
    let q = quota_of(&w, 0);
    assert_eq!(q.held, 1, "{q:?}");
    assert!(q.hard > 0 && q.used > 0);
    assert_eq!(quota_full_notices(&w, 0), 1);
    w.sync(1);
    let fs1 = &w.clients[1].fs;
    assert!(fs1.read_file("gone.md").is_none());
    assert!(fs1.read_file("new.md").is_some() && fs1.read_file("old.md").is_none());
    assert!(fs1.read_file("small.md").is_some());
    assert!(fs1.read_file("big.bin").is_none());
    // Правка с другого устройства доходит до устройства с ждущим файлом.
    let t = edit_line(&mut w, 1, "keep.md", 1);
    w.sync(1);
    w.sync(0);
    assert!(
        String::from_utf8(read(&w, 0, "keep.md"))
            .unwrap()
            .contains(&t)
    );
    // Пока места нет, ждущий файл не отправляется каждый цикл.
    w.trace.clear();
    w.sync(0);
    assert!(!uploads_in_trace(&w), "повторная отправка без места");
    assert_eq!(quota_full_notices(&w, 0), 1, "одно уведомление");
    // Порог сняли — файл уходит в следующем цикле.
    set_hard(&w, None);
    w.sync(0);
    assert_eq!(quota_of(&w, 0).held, 0);
    w.sync(1);
    assert!(w.clients[1].fs.read_file("big.bin").is_some());
    finish(&mut w);
}

/// Освободить место из устройства: очистка корзины и стирание старых версий снимают
/// ожидание без админа.
#[test]
fn purging_trash_and_history_frees_room() {
    use selfsync_core::engine::{UiCommand, UiResult};
    let mut w = World::new(quiet(2));
    sized_file(&mut w, 0, "old.bin", 3000);
    w.sync(0);
    sized_file(&mut w, 0, "old.bin", 3000);
    w.sync(0);
    sized_file(&mut w, 0, "gone.bin", 3000);
    w.sync(0);
    w.user_delete(0, "gone.bin");
    w.sync(0);
    set_hard(&w, Some(server_used(&w) + 100));
    sized_file(&mut w, 0, "new.bin", 2500);
    w.sync(0);
    assert_eq!(quota_of(&w, 0).held, 1);
    let r = ui_result(
        &mut w,
        0,
        1,
        UiCommand::PurgeDeleted {
            paths: vec!["gone.bin".into()],
            seqs: Vec::new(),
        },
    );
    assert_eq!(r, UiResult::Restored { count: 1 });
    let r = ui_result(
        &mut w,
        0,
        2,
        UiCommand::PurgeHistory {
            path: "old.bin".into(),
            before_rev: 2,
        },
    );
    assert_eq!(r, UiResult::Restored { count: 1 });
    w.sync(0);
    assert_eq!(quota_of(&w, 0).held, 0, "место освободилось — файл ушёл");
    w.sync(1);
    assert!(w.clients[1].fs.read_file("new.bin").is_some());
    // Устройство только для чтения не стирает.
    w.set_read_only(1);
    w.sync(1);
    let r = ui_result(
        &mut w,
        1,
        3,
        UiCommand::PurgeHistory {
            path: "new.bin".into(),
            before_rev: 9,
        },
    );
    assert!(
        matches!(&r, UiResult::Error { code, .. } if code == "read_only"),
        "{r:?}"
    );
    finish(&mut w);
}

/// Лимит размера файла vault'а меньше лимита устройства: файл не отправляется, одно
/// уведомление; правка файла в пределах лимита — снова отправляется.
#[test]
fn vault_max_file_is_respected() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    {
        use selfsync_server::quota;
        let v = w.state.vault("sim").unwrap();
        let c = v.pool.get().unwrap();
        quota::set_own(
            &c,
            &quota::Own {
                max_file: Some(1500),
                ..quota::Own::default()
            },
        )
        .unwrap();
    }
    // Устройство ещё не знает лимита: отказ приходит на загрузку.
    sized_file(&mut w, 0, "big.bin", 2000);
    w.sync(0);
    // Теперь знает: такой файл и не читается для отправки.
    sized_file(&mut w, 0, "big2.bin", 2000);
    w.sync(0);
    w.sync(0);
    let n = w.clients[0]
        .notices
        .iter()
        .filter(|n| matches!(n, Notice::TooLarge { path, .. } if path == "big2.bin"))
        .count();
    assert_eq!(n, 1);
    w.user_delete(0, "big2.bin");
    w.sync(0);
    let too_large = w.clients[0]
        .notices
        .iter()
        .filter(|n| matches!(n, Notice::TooLarge { path, .. } if path == "big.bin"))
        .count();
    assert_eq!(too_large, 1);
    sized_file(&mut w, 0, "big.bin", 100);
    w.sync(0);
    w.sync(1);
    assert!(w.clients[1].fs.read_file("big.bin").is_some());
    finish(&mut w);
}

/// Событие переименования пришло поздно: синк уже вернул файл по старому пути (с
/// чужой правкой). Переехавший файл — новый, а не продолжение вернувшегося: иначе
/// переименование на сервере увело бы чужую правку, и её затёрли бы старым текстом.
#[test]
fn late_rename_event_after_restore_keeps_remote_edit() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "c.md");
    let t1 = edit_line(&mut w, 1, "c.md", 1);
    w.sync(1);
    let now = w.now;
    assert!(w.clients[0].fs.user_rename("c.md", "r.md", now));
    // Циклы по таймеру, без полного скана: синк узнаёт о пропаже c.md от сервера.
    for _ in 0..6 {
        w.now += 30_000;
        w.tick(0);
        w.drain(0);
    }
    let back = String::from_utf8(read(&w, 0, "c.md")).unwrap();
    assert!(back.contains(&t1), "c.md возвращён с правкой: {back}");
    w.deliver(
        0,
        Event::Renamed {
            from: "c.md".into(),
            to: "r.md".into(),
        },
    );
    w.sync(0);
    // Вернувшийся c.md на сервере не трогали: он не переименован и не создан заново.
    let rev: i64 = {
        use selfsync_core::path::{VaultPath, canonical_encode};
        let key = canonical_encode(&VaultPath::parse("c.md").unwrap().to_proto());
        let v = w.state.vault("sim").unwrap();
        let c = v.pool.get().unwrap();
        c.query_row("SELECT rev FROM files WHERE path = ?1", [key], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(rev, 2);
    w.sync(1);
    let c1 = String::from_utf8(read(&w, 1, "c.md")).unwrap();
    assert!(c1.contains(&t1), "{c1}");
    assert!(w.clients[1].fs.read_file("r.md").is_some());
    finish(&mut w);
}

/// Переименование упёрлось в чужую правку источника (ревизия запомнена для повтора,
/// содержимое ещё не сверено), потом имя вернули и файл поправили: Put по этой
/// ревизии затёр бы чужую правку — он идёт как по неизвестной базе, со слиянием.
#[test]
fn undone_rename_after_conflict_keeps_remote_edit() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    let t1 = edit_line(&mut w, 1, "a.md", 1);
    w.sync(1);
    assert!(w.user_rename(0, "a.md", "b.md"));
    // Конфликт переименования записан, а дальше связь пропала: ни повтора
    // переименования, ни получения изменений — серверную правку устройство не видело.
    w.deliver(0, Event::SyncNow);
    while let Some(label) = w.pump_one(0) {
        if label == "HTTP POST /v1/ops" {
            break;
        }
    }
    w.planned_faults.push_back(("POST /v1/ops".into(), false));
    w.drain(0);
    assert!(w.planned_faults.is_empty(), "повтор переименования оборван");
    assert!(w.user_rename(0, "b.md", "a.md"));
    let t0 = edit_line(&mut w, 0, "a.md", 3);
    w.sync(0);
    w.sync(1);
    finish(&mut w);
    for c in 0..2 {
        let text = String::from_utf8(read(&w, c, "a.md")).unwrap_or_default();
        let copies: String = w.clients[c]
            .fs
            .snapshot()
            .into_iter()
            .filter(|(p, _)| p.starts_with("a ("))
            .map(|(_, b)| String::from_utf8(b).unwrap())
            .collect();
        assert!(text.contains(&t1) || copies.contains(&t1), "c{c}: {text}");
        assert!(text.contains(&t0) || copies.contains(&t0), "c{c}: {text}");
    }
}

/// Все файлы под каталогом (рекурсивно).
fn files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files_under(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// Строгий режим (`require_encryption`): пока у vault'а нет ключа, на
/// сервер не уходит ничего; включение шифрования идёт до первой отправки, и
/// открытый текст не попадает на сервер ни на миг (ни в блобы, ни в историю).
#[test]
fn required_encryption_sends_no_plaintext() {
    let mut w = World::new(quiet(2));
    for c in 0..2 {
        w.clients[c].cfg.require_encryption = true;
        w.kill(c);
    }
    let mut tokens = vec![
        base_note(&mut w, 0, "a.md"),
        base_note(&mut w, 0, "dir/b.md"),
    ];
    w.sync(0);
    let reason = w.clients[0].status.as_ref().and_then(|s| s.reason.clone());
    assert_eq!(reason.as_deref(), Some("encryption_required"));
    assert_eq!(w.server_seq(), 0, "без ключа на сервер ничего не ушло");
    assert_eq!(w.clients[0].writes, 0, "ни одного запроса на запись");

    w.encrypted_password = Some(PASSWORD.to_owned());
    w.deliver(
        0,
        Event::EnableEncryption {
            password: PASSWORD.into(),
            remember: true,
            recovery: false,
        },
    );
    w.deliver(0, Event::SyncNow);
    let mut order = Vec::new();
    while let Some(l) = w.pump_one(0) {
        order.push(l);
    }
    let first = |p: &str| order.iter().position(|l| l.starts_with(p));
    let key = first("HTTP PUT /v1/vaultkey").expect("ключ записан");
    for p in [
        "HTTP PUT /v1/blobs",
        "HTTP POST /v1/ops",
        "HTTP POST /v1/uploads",
    ] {
        if let Some(i) = first(p) {
            assert!(i > key, "{p} раньше записи ключа: {order:?}");
        }
    }
    // Второе устройство (тоже строгое) входит паролем и отправляет своё.
    w.sync(1);
    tokens.push(base_note(&mut w, 1, "from-c1.md"));
    finish(&mut w);
    assert_eq!(plaintext_live(&w), 0);
    let on_server = server_tokens(&w);
    for t in &tokens {
        assert!(on_server.contains(t), "правка {t} на сервере");
    }
    let vault = w.dir.path().join("vaults").join("sim");
    for f in files_under(&vault) {
        let data = std::fs::read(&f).unwrap();
        for t in &tokens {
            assert!(
                !data.windows(t.len()).any(|x| x == t.as_bytes()),
                "открытый текст {t} в {}",
                f.display()
            );
        }
    }
}

/// Передача ключа по коду (1.4): A показывает код, B подключается и получает ключ
/// без пароля.
mod handoff {
    use super::*;
    use selfsync_core::engine::{HandoffStep, SyncState, UiCommand, UiResult};
    use selfsync_core::handoff::{self as hf, Ephemeral, Labels};

    /// Как B вошёл: по QR (`m=` и `h=`) или кодом руками.
    #[derive(Clone, Copy, PartialEq)]
    pub enum By {
        Qr,
        Typed,
    }

    pub struct Pair {
        pub w: World,
        pub code: String,
        pub note: String,
        pub secret: String,
        pub check: String,
        pub commit: Vec<u8>,
    }

    /// A: зашифрованный vault и код с обменом; B: код погашен, токен B — новый.
    pub fn pair() -> Pair {
        let mut w = World::new(quiet(2));
        let note = base_note(&mut w, 0, "a.md");
        w.sync(0);
        w.encrypted_password = Some(PASSWORD.to_owned());
        w.deliver(
            0,
            Event::EnableEncryption {
                password: PASSWORD.into(),
                remember: true,
                recovery: false,
            },
        );
        w.drain(0);
        w.sync(0);
        let UiResult::Join {
            code,
            secret,
            check,
            ..
        } = ui_result(
            &mut w,
            0,
            1,
            UiCommand::CreateJoin {
                name: "phone".into(),
                read_only: false,
                handoff: true,
            },
        )
        else {
            panic!("нет кода");
        };
        // До входа нового устройства источник ждёт.
        let r = source(&mut w, &code, None, 2);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Waiting,
                    ..
                }
            ),
            "{r:?}"
        );
        Pair {
            w,
            code,
            note,
            secret: secret.expect("ключ раскрыт, сервер 1.4 — обмен предложен"),
            check: check.expect("h для QR"),
            commit: Vec::new(),
        }
    }

    pub fn redeem(p: &mut Pair) {
        let UiResult::Token { token, handoff, .. } = ui_result(
            &mut p.w,
            1,
            3,
            UiCommand::Redeem {
                code: p.code.clone(),
                name: "my phone".into(),
            },
        ) else {
            panic!("код не погашен");
        };
        p.w.clients[1].token = token;
        p.commit = handoff.expect("обязательство источника");
    }

    pub fn start(p: &mut Pair, by: By) -> UiResult {
        let qr = by == By::Qr;
        ui_result(
            &mut p.w,
            1,
            4,
            UiCommand::ReceiveKey {
                commit: p.commit.clone(),
                link_secret: qr.then(|| p.secret.clone()),
                check: qr.then(|| p.check.clone()),
            },
        )
    }

    pub fn source(w: &mut World, code: &str, confirm: Option<String>, req: u64) -> UiResult {
        ui_result(
            w,
            0,
            req,
            UiCommand::JoinHandoff {
                code: code.to_owned(),
                confirm,
            },
        )
    }

    pub fn poll(w: &mut World, confirm: Option<String>, req: u64) -> UiResult {
        ui_result(w, 1, req, UiCommand::ReceivePoll { confirm })
    }

    pub fn sas_of(r: &UiResult) -> String {
        match r {
            UiResult::Handoff {
                step: HandoffStep::Confirm,
                sas: Some(s),
                ..
            } => s.clone(),
            other => panic!("ждали цифры: {other:?}"),
        }
    }

    pub fn finish(w: &mut World, note: &str) {
        assert!(w.clients[1].remembered_key.is_some(), "ключ запомнен");
        assert_eq!(w.clients[1].remembered_key, w.clients[0].remembered_key);
        // Обмен закрыт: обёртки на сервере не осталось.
        let left: i64 = {
            let pool = w.state.server_pool().unwrap();
            let c = pool.get().unwrap();
            c.query_row(
                "SELECT COUNT(*) FROM join_codes WHERE wrapped IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(left, 0);
        w.sync(1);
        let st = w.clients[1].status.clone().unwrap();
        assert_ne!(st.state, SyncState::Blocked, "{st:?}");
        assert!(st.encrypted);
        let text = String::from_utf8(w.clients[1].fs.read_file("a.md").cloned().unwrap()).unwrap();
        assert!(text.contains(note));
    }

    pub fn sql(w: &World, q: &str, p: impl rusqlite::Params) {
        let pool = w.state.server_pool().unwrap();
        let c = pool.get().unwrap();
        c.execute(q, p).unwrap();
    }

    pub fn joiner_pk(w: &World) -> Vec<u8> {
        let pool = w.state.server_pool().unwrap();
        let c = pool.get().unwrap();
        c.query_row(
            "SELECT joiner_pk FROM join_codes WHERE joiner_pk IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap()
    }

    #[test]
    fn by_qr_needs_no_password() {
        let mut p = pair();
        redeem(&mut p);
        start(&mut p, By::Qr);
        // MAC из QR сошёлся: цифры сверять не нужно, но согласие — нужно.
        let UiResult::Handoff {
            step: HandoffStep::Confirm,
            name,
            sas: Some(sas),
            qr: true,
            ..
        } = source(&mut p.w, &p.code, None, 10)
        else {
            panic!("источник должен спросить согласие");
        };
        assert_eq!(name, "my phone");
        // Новое устройство цифры показывает всегда (сверить, если их показал и источник).
        assert_eq!(sas_of(&poll(&mut p.w, None, 11)), sas);
        let r = source(&mut p.w, &p.code, Some(sas), 12);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Done,
                    ..
                }
            ),
            "{r:?}"
        );
        // По h ключ источника подлинный: сверка на новом устройстве не нужна.
        let r = poll(&mut p.w, None, 13);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Done,
                    qr: true,
                    ..
                }
            ),
            "{r:?}"
        );
        let note = p.note.clone();
        finish(&mut p.w, &note);
        let r = source(&mut p.w, &p.code, None, 14);
        assert!(
            matches!(&r, UiResult::Error { code, .. } if code == "no_handoff"),
            "{r:?}"
        );
        let r = poll(&mut p.w, None, 15);
        assert!(
            matches!(&r, UiResult::Error { code, .. } if code == "no_handoff"),
            "{r:?}"
        );
    }

    #[test]
    fn typed_code_needs_digits_on_both_devices() {
        let mut p = pair();
        redeem(&mut p);
        start(&mut p, By::Typed);
        let r = source(&mut p.w, &p.code, None, 10);
        assert!(matches!(r, UiResult::Handoff { qr: false, .. }), "{r:?}");
        let sas = sas_of(&r);
        let r = poll(&mut p.w, None, 11);
        assert_eq!(sas_of(&r), sas, "те же цифры на новом устройстве");
        assert!(matches!(r, UiResult::Handoff { qr: false, .. }));
        // Не те цифры — ключ не уходит.
        let r = source(&mut p.w, &p.code, Some("000000".into()), 12);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Confirm,
                    ..
                }
            ),
            "{r:?}"
        );
        let r = source(&mut p.w, &p.code, Some(sas.clone()), 13);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Done,
                    ..
                }
            ),
            "{r:?}"
        );
        // Обёртка пришла, но без сверки здесь ключ не принимается.
        assert_eq!(sas_of(&poll(&mut p.w, None, 14)), sas);
        assert_eq!(sas_of(&poll(&mut p.w, Some("000000".into()), 15)), sas);
        assert!(p.w.clients[1].remembered_key.is_none());
        let r = poll(&mut p.w, Some(sas), 16);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Done,
                    ..
                }
            ),
            "{r:?}"
        );
        let note = p.note.clone();
        finish(&mut p.w, &note);
    }

    /// Сервер выдаёт новому устройству своё обязательство (commit' = sha256(A')):
    /// по QR его ловит h, а без QR ключ сервера не примется без сверки цифр.
    #[test]
    fn forged_source_key_is_refused() {
        let mallory = Ephemeral::generate().unwrap();
        let forged = hf::commit(mallory.public());
        // По QR: обязательство не сходится с h — отказ сразу, ключ B на сервер не ушёл.
        let mut p = pair();
        sql(
            &p.w,
            "UPDATE join_codes SET offer_commit = ?1",
            [forged.to_vec()],
        );
        redeem(&mut p);
        assert_eq!(p.commit, forged);
        let r = start(&mut p, By::Qr);
        assert!(
            matches!(&r, UiResult::Error { code, .. } if code == "handoff_commit_mismatch"),
            "{r:?}"
        );
        let n: i64 = {
            let pool = p.w.state.server_pool().unwrap();
            let c = pool.get().unwrap();
            c.query_row(
                "SELECT COUNT(*) FROM join_codes WHERE joiner_pk IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(n, 0);

        // Кодом руками: сервер отдаёт A' и обёртку своего ключа под B.
        let mut p = pair();
        sql(
            &p.w,
            "UPDATE join_codes SET offer_commit = ?1",
            [forged.to_vec()],
        );
        redeem(&mut p);
        start(&mut p, By::Typed);
        let b = joiner_pk(&p.w);
        let fake = hf::wrap(&Labels::selfsync(), &mallory, &b, &[0x42; 32]).unwrap();
        sql(
            &p.w,
            "UPDATE join_codes SET owner_pk = ?1, wrapped = ?2",
            (mallory.public().to_vec(), fake),
        );
        let r = poll(&mut p.w, None, 10);
        // Цифры — от ключа сервера: на источнике их нет (или другие); без «совпадают»
        // ключ не открывается и не запоминается.
        let _ = sas_of(&r);
        assert_eq!(sas_of(&poll(&mut p.w, None, 11)), sas_of(&r));
        assert!(p.w.clients[1].remembered_key.is_none());
    }

    /// Сервер убирает MAC: источник уходит в сверку цифр, новое устройство их тоже
    /// показывает — подмену видно.
    #[test]
    fn stripped_mac_shows_digits_on_both() {
        let mut p = pair();
        redeem(&mut p);
        start(&mut p, By::Qr);
        sql(&p.w, "UPDATE join_codes SET joiner_mac = NULL", ());
        let r = source(&mut p.w, &p.code, None, 10);
        assert!(matches!(r, UiResult::Handoff { qr: false, .. }), "{r:?}");
        let src = sas_of(&r);
        let r = poll(&mut p.w, None, 11);
        assert!(matches!(r, UiResult::Handoff { qr: true, .. }), "{r:?}");
        assert_eq!(sas_of(&r), src);
    }

    #[test]
    fn aborts_on_wrong_qr_secret() {
        let mut p = pair();
        redeem(&mut p);
        // Чужой секрет: MAC не сходится — как если бы сервер подменил ключ B.
        p.secret = "AAAAAAAAAAAAAAAAAAAAAA".into();
        start(&mut p, By::Qr);
        let r = source(&mut p.w, &p.code, None, 10);
        // Ключ не передан, источник знает, какое устройство отозвать.
        let UiResult::Handoff {
            step: HandoffStep::Rejected,
            device,
            ..
        } = r
        else {
            panic!("ждали отказ: {r:?}");
        };
        let joiner = {
            let pool = p.w.state.server_pool().unwrap();
            let c = pool.get().unwrap();
            selfsync_server::db::server::authenticate(&c, &p.w.clients[1].token)
                .unwrap()
                .unwrap()
                .id
        };
        assert_eq!(device, joiner);
        let r = source(&mut p.w, &p.code, None, 11);
        assert_eq!(err_code(&r), "no_handoff");
        // Обмен закрыт и на сервере: новое устройство не ждёт до срока.
        assert_eq!(err_code(&poll(&mut p.w, None, 12)), "handoff_gone");
        assert!(p.w.clients[1].remembered_key.is_none());
        let r = ui_result(&mut p.w, 0, 13, UiCommand::RevokeDevice { id: device });
        assert!(matches!(r, UiResult::Ok), "{r:?}");
    }

    /// Источник закрыл окно после попытки отправить обёртку (подтверждение
    /// потерялось): отмена — только у него, обёртка на сервере остаётся.
    #[test]
    fn cancel_after_wrap_keeps_key() {
        let mut p = pair();
        redeem(&mut p);
        start(&mut p, By::Qr);
        let sas = sas_of(&source(&mut p.w, &p.code, None, 10));
        p.w.planned_faults
            .push_back(("POST /v1/join/handoff".into(), true));
        assert!(is_offline(&source(&mut p.w, &p.code, Some(sas), 11)));
        let r = ui_result(
            &mut p.w,
            0,
            12,
            UiCommand::CancelHandoff {
                code: p.code.clone(),
            },
        );
        assert!(matches!(r, UiResult::Ok), "{r:?}");
        let r = poll(&mut p.w, None, 13);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Done,
                    ..
                }
            ),
            "{r:?}"
        );
        let note = p.note.clone();
        finish(&mut p.w, &note);
    }

    /// Ответ на PUT ключа нового устройства потерялся: повтор того же — не отмена.
    #[test]
    fn lost_put_response_is_retried() {
        let mut p = pair();
        redeem(&mut p);
        p.w.planned_faults
            .push_back(("PUT /v1/join/handoff".into(), true));
        let r = start(&mut p, By::Qr);
        assert!(is_offline(&r), "{r:?}");
        let r = poll(&mut p.w, None, 10);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Waiting,
                    offline: false,
                    ..
                }
            ),
            "{r:?}"
        );
        let sas = sas_of(&source(&mut p.w, &p.code, None, 11));
        let r = source(&mut p.w, &p.code, Some(sas), 12);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Done,
                    ..
                }
            ),
            "{r:?}"
        );
        let r = poll(&mut p.w, None, 13);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Done,
                    ..
                }
            ),
            "{r:?}"
        );
        let note = p.note.clone();
        finish(&mut p.w, &note);
    }

    fn err_code(r: &UiResult) -> &str {
        match r {
            UiResult::Error { code, .. } => code,
            other => panic!("ждали ошибку: {other:?}"),
        }
    }

    fn is_offline(r: &UiResult) -> bool {
        matches!(r, UiResult::Handoff { offline: true, .. })
    }

    /// Ответ GET с обёрткой потерялся: обмен не брошен, повтор отдаёт ту же
    /// обёртку, ключ принят.
    #[test]
    fn lost_wrapped_response_is_retried() {
        let mut p = pair();
        redeem(&mut p);
        start(&mut p, By::Qr);
        let sas = sas_of(&source(&mut p.w, &p.code, None, 10));
        let r = source(&mut p.w, &p.code, Some(sas), 11);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Done,
                    ..
                }
            ),
            "{r:?}"
        );
        p.w.planned_faults
            .push_back(("GET /v1/join/handoff".into(), true));
        let r = poll(&mut p.w, None, 12);
        assert!(is_offline(&r), "{r:?}");
        assert!(p.w.clients[1].remembered_key.is_none());
        let r = poll(&mut p.w, None, 13);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Done,
                    ..
                }
            ),
            "{r:?}"
        );
        let note = p.note.clone();
        finish(&mut p.w, &note);
    }

    /// Сеть пропала у источника и у нового устройства до ключа: шаг прежний с
    /// `offline`, обмен продолжается.
    #[test]
    fn network_errors_keep_exchange() {
        let mut p = pair();
        redeem(&mut p);
        // Ключ нового устройства не дошёл до сервера — уйдёт при следующем опросе.
        p.w.planned_faults
            .push_back(("PUT /v1/join/handoff".into(), false));
        let r = start(&mut p, By::Typed);
        assert!(is_offline(&r), "{r:?}");
        p.w.planned_faults
            .push_back(("POST /v1/join/handoff".into(), false));
        let r = source(&mut p.w, &p.code, None, 10);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Waiting,
                    offline: true,
                    ..
                }
            ),
            "{r:?}"
        );
        let r = poll(&mut p.w, None, 11);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Waiting,
                    offline: false,
                    ..
                }
            ),
            "{r:?}"
        );
        let sas = sas_of(&source(&mut p.w, &p.code, None, 12));
        assert_eq!(sas_of(&poll(&mut p.w, Some(sas.clone()), 13)), sas);
        let r = source(&mut p.w, &p.code, Some(sas.clone()), 14);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Done,
                    ..
                }
            ),
            "{r:?}"
        );
        let r = poll(&mut p.w, Some(sas), 15);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Done,
                    ..
                }
            ),
            "{r:?}"
        );
    }

    /// Подтверждение отправки обёртки потерялось, а новое устройство её уже забрало
    /// и закрыло обмен: источник говорит «отправлен», а не «истёк».
    #[test]
    fn lost_delivery_ack_means_sent() {
        let mut p = pair();
        redeem(&mut p);
        start(&mut p, By::Qr);
        let sas = sas_of(&source(&mut p.w, &p.code, None, 10));
        p.w.planned_faults
            .push_back(("POST /v1/join/handoff".into(), true));
        let r = source(&mut p.w, &p.code, Some(sas.clone()), 11);
        assert!(is_offline(&r), "{r:?}");
        let r = poll(&mut p.w, None, 12);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Done,
                    ..
                }
            ),
            "{r:?}"
        );
        let r = source(&mut p.w, &p.code, Some(sas), 13);
        assert!(
            matches!(
                r,
                UiResult::Handoff {
                    step: HandoffStep::Sent,
                    ..
                }
            ),
            "{r:?}"
        );
    }

    /// «Не передавать» на источнике доходит до нового устройства, «цифры другие»
    /// на новом — до источника.
    #[test]
    fn refusal_reaches_other_side() {
        let mut p = pair();
        redeem(&mut p);
        start(&mut p, By::Typed);
        sas_of(&source(&mut p.w, &p.code, None, 10));
        let r = ui_result(
            &mut p.w,
            0,
            11,
            UiCommand::CancelHandoff {
                code: p.code.clone(),
            },
        );
        assert!(matches!(r, UiResult::Ok), "{r:?}");
        assert_eq!(err_code(&poll(&mut p.w, None, 12)), "handoff_gone");

        let mut p = pair();
        redeem(&mut p);
        start(&mut p, By::Typed);
        sas_of(&source(&mut p.w, &p.code, None, 10));
        sas_of(&poll(&mut p.w, None, 11));
        let r = ui_result(&mut p.w, 1, 12, UiCommand::CancelReceive);
        assert!(matches!(r, UiResult::Ok), "{r:?}");
        assert_eq!(
            err_code(&source(&mut p.w, &p.code, None, 13)),
            "handoff_gone"
        );

        // Источник отменил до входа: код работает, но без передачи ключа.
        let mut p = pair();
        ui_result(
            &mut p.w,
            0,
            11,
            UiCommand::CancelHandoff {
                code: p.code.clone(),
            },
        );
        let UiResult::Token { handoff, .. } = ui_result(
            &mut p.w,
            1,
            12,
            UiCommand::Redeem {
                code: p.code.clone(),
                name: String::new(),
            },
        ) else {
            panic!("код должен остаться рабочим");
        };
        assert_eq!(handoff, None);
    }

    #[test]
    fn not_offered_without_key() {
        let mut w = World::new(quiet(2));
        base_note(&mut w, 0, "a.md");
        w.sync(0);
        let UiResult::Join {
            code,
            secret,
            check,
            ..
        } = ui_result(
            &mut w,
            0,
            1,
            UiCommand::CreateJoin {
                name: "x".into(),
                read_only: false,
                handoff: true,
            },
        )
        else {
            panic!();
        };
        assert_eq!(
            (secret, check),
            (None, None),
            "vault не зашифрован — передавать нечего"
        );
        let UiResult::Token { handoff, .. } = ui_result(
            &mut w,
            1,
            2,
            UiCommand::Redeem {
                code,
                name: String::new(),
            },
        ) else {
            panic!();
        };
        assert_eq!(handoff, None);
    }
}

fn mismatch_notices(w: &World, c: usize, path: &str) -> usize {
    w.clients[c]
        .notices
        .iter()
        .filter(|n| matches!(n, Notice::Rejected { path: p, code } if p == path && code == "hash_mismatch"))
        .count()
}

/// Сервер не сходится с хэшем маленького блоба (тело подменяют по дороге): файл
/// не стопорит отправку остальных; после нескольких попыток версия отклоняется до
/// правки, пользователю — уведомление с путём; правка файла снимает отказ.
#[test]
fn hash_mismatch_skips_file_and_rejects_after_retries() {
    let mut w = World::new(quiet(2));
    let mut big = b"big\n".to_vec();
    big.extend(w.rng.bytes(6000));
    w.user_write(0, "big.bin", big);
    base_note(&mut w, 0, "small.md");
    w.corrupt_blob_puts = Some(4000);
    for _ in 0..5 {
        w.sync(0);
    }
    w.sync(1);
    assert!(
        w.clients[1].fs.read_file("small.md").is_some(),
        "остальное ушло"
    );
    assert!(w.clients[1].fs.read_file("big.bin").is_none());
    assert_eq!(
        mismatch_notices(&w, 0, "big.bin"),
        1,
        "{:?}",
        w.clients[0].notices
    );
    assert_ne!(
        w.clients[0].status.as_ref().unwrap().state,
        selfsync_core::engine::SyncState::Error,
        "синк не в ошибке"
    );
    // Отклонённая версия больше не отправляется.
    w.trace.clear();
    w.sync(0);
    assert!(
        !w.trace.iter().any(|l| l.contains("HTTP PUT /v1/blobs")),
        "{:?}",
        w.trace
    );
    // Правка файла снимает отказ.
    w.corrupt_blob_puts = None;
    let mut fixed = b"fixed\n".to_vec();
    fixed.extend(w.rng.bytes(6000));
    w.user_write(0, "big.bin", fixed.clone());
    w.sync(0);
    w.sync(1);
    assert_eq!(read(&w, 1, "big.bin"), fixed);
    finish(&mut w);
}

// Аудит 0.6.2: запись индекса и long-poll.

#[test]
fn idle_cycles_do_not_rewrite_index() {
    let mut w = World::new(quiet(1));
    base_note(&mut w, 0, "a.md");
    w.sync(0);
    w.sync(0);
    let before = w.clients[0].index_saves;
    for _ in 0..5 {
        w.now += 20_000;
        w.sync(0);
    }
    assert_eq!(
        w.clients[0].index_saves, before,
        "цикл без изменений не пишет индекс"
    );
    // Правка — снова пишет.
    edit_line(&mut w, 0, "a.md", 1);
    w.sync(0);
    assert!(w.clients[0].index_saves > before);
    finish(&mut w);
}

/// Скачать `n` новых файлов вторым клиентом; вернуть число записей индекса.
fn pull_many(n: usize) -> (World, u64) {
    let mut w = World::new(quiet(2));
    for i in 0..n {
        base_note(&mut w, 0, &format!("n{i:03}.md"));
    }
    w.sync(0);
    w.sync(1);
    let before = w.clients[1].index_saves;
    for i in 0..n {
        base_note(&mut w, 0, &format!("m{i:03}.md"));
    }
    w.sync(0);
    w.sync(1);
    let saves = w.clients[1].index_saves - before;
    (w, saves)
}

#[test]
fn pull_saves_index_in_batches() {
    let (mut w, saves) = pull_many(120);
    // 120 файлов: пачки по 50 плюс конец, а не по записи на файл.
    assert!(saves <= 6, "записей индекса: {saves}");
    finish(&mut w);
}

#[test]
fn killed_mid_pull_between_index_saves() {
    let mut w = World::new(quiet(2));
    for i in 0..80 {
        base_note(&mut w, 0, &format!("n{i:03}.md"));
    }
    w.sync(0);
    w.deliver(1, Event::SyncNow);
    // Убить после 70-й записи: последние ~20 файлов записаны, но не в индексе.
    let mut writes = 0;
    while let Some(l) = w.pump_one(1) {
        if l.starts_with("Write n") || l.starts_with("CommitTemp n") {
            writes += 1;
            if writes == 70 {
                break;
            }
        }
    }
    assert_eq!(writes, 70);
    w.kill(1);
    finish(&mut w);
    assert!(
        conflict_copies(&w).is_empty(),
        "записанные файлы распознаны как свои: {:?}",
        conflict_copies(&w)
    );
}

#[test]
fn long_poll_survives_network_error() {
    let mut w = World::new(quiet(1));
    base_note(&mut w, 0, "a.md");
    w.sync(0);
    let mut cfg = w.clients[0].cfg.clone();
    cfg.use_wait = true;
    w.clients[0].cfg = cfg.clone();
    w.planned_faults.push_back(("GET /v1/wait".into(), false));
    w.deliver(0, Event::Configure { config: cfg });
    w.drain(0);
    assert_eq!(w.clients[0].wait_requests, 1, "первый long-poll оборван");
    // Через бэкофф — новая попытка, а не отключение до перезапуска.
    for _ in 0..10 {
        w.now += 1_000;
        w.tick(0);
        w.drain(0);
    }
    assert!(
        w.clients[0].wait_requests >= 2,
        "long-poll повторён: {}",
        w.clients[0].wait_requests
    );
}

/// Возврат на экран: на мобильном (по умолчанию) — полный обход всегда, на десктопе
/// (`visible_scan_min_ms`) — не чаще заданного.
#[test]
fn visible_full_scan_respects_min_interval() {
    let mut w = World::new(quiet(1));
    base_note(&mut w, 0, "a.md");
    w.sync(0);
    // По умолчанию каждый Visible — полный обход.
    let before = w.clients[0].full_scans;
    w.now += 1_000;
    w.deliver(0, Event::Visible);
    w.drain(0);
    assert_eq!(
        w.clients[0].full_scans,
        before + 1,
        "мобильный: обход при каждом возврате"
    );

    w.set_visible_scan_min(0, 600_000);
    w.sync(0);
    let before = w.clients[0].full_scans;
    w.now += 60_000;
    w.deliver(0, Event::Visible);
    w.drain(0);
    assert_eq!(
        w.clients[0].full_scans, before,
        "десктоп: недавний обход не повторяется"
    );
    // Правки по событиям при этом доходят.
    edit_line(&mut w, 0, "a.md", 1);
    w.sync(0);
    w.now += 700_000;
    w.deliver(0, Event::Visible);
    w.drain(0);
    assert!(
        w.clients[0].full_scans > before,
        "давний обход — снова полный"
    );
    finish(&mut w);
}

/// Порог «сервер старее плагина» задаёт клиент: надстройка со своим сервером может
/// предупреждение отключить (`None`).
#[test]
fn diagnose_server_minor_warn_policy() {
    use selfsync_core::engine::{DiagLevel, UiCommand, UiResult};
    let mut w = World::new(quiet(1));
    base_note(&mut w, 0, "a.md");
    w.sync(0);
    let version = |w: &mut World, req: u64| match ui_result(w, 0, req, UiCommand::Diagnose) {
        UiResult::Diagnosis { checks } => checks
            .into_iter()
            .find(|c| c.step == "version")
            .map(|c| (c.level, c.code))
            .expect("шаг version"),
        r => panic!("{r:?}"),
    };
    // По умолчанию порог — своя минорная версия: сервер той же версии в порядке.
    assert_eq!(version(&mut w, 1), (DiagLevel::Ok, "ok".to_owned()));
    let minor = selfsync_proto::PROTO_MINOR;
    w.clients[0].cfg.server_minor_warn = Some(minor + 1);
    let config = w.clients[0].cfg.clone();
    w.deliver(0, Event::Configure { config });
    assert_eq!(
        version(&mut w, 2),
        (DiagLevel::Warn, "server_old".to_owned())
    );
    w.clients[0].cfg.server_minor_warn = None;
    let config = w.clients[0].cfg.clone();
    w.deliver(0, Event::Configure { config });
    assert_eq!(version(&mut w, 3), (DiagLevel::Ok, "ok".to_owned()));
    finish(&mut w);
}

// Страховка от массового удаления: файлы, пропавшие без событий (пустая точка
// монтирования, нет прав на папку), видит только полный обход.

fn notes(w: &mut World, c: usize, n: usize) {
    for i in 0..n {
        base_note(w, c, &format!("n/{i}.md"));
    }
}

/// Файлы пропали, пока клиент не работал, — потом перезапуск (полный обход).
fn vanish_offline(w: &mut World, c: usize, paths: &[String]) {
    for p in paths {
        w.clients[c].fs.user_delete(p);
    }
    w.kill(c);
    w.drain(c);
}

fn names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("n/{i}.md")).collect()
}

fn remote_mass_delete_notice(w: &World, c: usize) -> Option<(u32, u32)> {
    w.clients[c].notices.iter().find_map(|n| match n {
        Notice::RemoteMassDelete { count, total } => Some((*count, *total)),
        _ => None,
    })
}

fn mass_delete_notice(w: &World, c: usize) -> Option<(u32, u32)> {
    w.clients[c].notices.iter().find_map(|n| match n {
        Notice::MassDelete { count, total } => Some((*count, *total)),
        _ => None,
    })
}

fn blocked_reason(w: &World, c: usize) -> Option<String> {
    let st = w.clients[c].status.as_ref()?;
    (st.state == SyncState::Blocked)
        .then(|| st.reason.clone())
        .flatten()
}

#[test]
fn mass_delete_waits_for_confirmation() {
    let mut w = World::new(quiet(2));
    notes(&mut w, 0, 60);
    w.sync(0);
    w.sync(1);
    vanish_offline(&mut w, 1, &names(60));
    assert_eq!(blocked_reason(&w, 1).as_deref(), Some("mass_delete"));
    assert_eq!(mass_delete_notice(&w, 1), Some((60, 60)));
    w.sync(0);
    assert_eq!(w.server_files().len(), 60, "удаления не ушли на сервер");
    // «Синхронизировать» без возврата файлов — снова остановка.
    w.sync(1);
    assert_eq!(blocked_reason(&w, 1).as_deref(), Some("mass_delete"));
    assert_eq!(w.server_files().len(), 60);

    w.deliver(
        1,
        Event::Command {
            req: 7,
            command: UiCommand::AllowDeletes,
        },
    );
    w.drain(1);
    assert!(
        w.clients[1]
            .ui_results
            .iter()
            .any(|(r, res)| *r == 7 && matches!(res, UiResult::Ok))
    );
    assert!(w.server_files().is_empty(), "после подтверждения — удалены");

    // Другое устройство: 60 удалений с сервера разом — тоже только с подтверждения.
    w.sync(0);
    assert_eq!(blocked_reason(&w, 0).as_deref(), Some("mass_delete"));
    assert_eq!(remote_mass_delete_notice(&w, 0), Some((60, 60)));
    assert_eq!(w.clients[0].fs.snapshot().len(), 60, "ничего не удалено");
    w.deliver(
        0,
        Event::Command {
            req: 8,
            command: UiCommand::AllowDeletes,
        },
    );
    w.drain(0);
    finish(&mut w);
    assert!(w.clients[0].fs.snapshot().is_empty());
}

#[test]
fn mass_delete_resumes_when_files_return() {
    let mut w = World::new(quiet(2));
    notes(&mut w, 0, 60);
    w.sync(0);
    w.sync(1);
    let saved: Vec<(String, Vec<u8>)> = names(60)
        .into_iter()
        .map(|p| {
            let d = w.clients[1].fs.read_file(&p).cloned().unwrap();
            (p, d)
        })
        .collect();
    vanish_offline(&mut w, 1, &names(60));
    assert_eq!(blocked_reason(&w, 1).as_deref(), Some("mass_delete"));
    // Диск снова подключён: файлы на месте, синк идёт как обычно.
    let now = w.client_now(1);
    for (p, d) in saved {
        w.clients[1].fs.user_write(&p, d, now);
    }
    w.sync(1);
    assert_eq!(blocked_reason(&w, 1), None);
    finish(&mut w);
    assert_eq!(w.server_files().len(), 60);
}

#[test]
fn ordinary_deletions_are_not_held() {
    // Меньше порога: 10 из 60 — обычное удаление.
    let mut w = World::new(quiet(2));
    notes(&mut w, 0, 60);
    w.sync(0);
    w.sync(1);
    vanish_offline(&mut w, 1, &names(10));
    assert_eq!(blocked_reason(&w, 1), None);
    assert_eq!(mass_delete_notice(&w, 1), None);
    finish(&mut w);
    assert_eq!(w.server_files().len(), 50);

    // Пусто, но файлов было меньше 10 — тоже обычное удаление.
    let mut w = World::new(quiet(2));
    notes(&mut w, 0, 9);
    w.sync(0);
    w.sync(1);
    vanish_offline(&mut w, 1, &names(9));
    assert_eq!(blocked_reason(&w, 1), None);
    finish(&mut w);
    assert!(w.server_files().is_empty());
}

#[test]
fn empty_listing_is_held() {
    let mut w = World::new(quiet(2));
    notes(&mut w, 0, 12);
    w.sync(0);
    w.sync(1);
    vanish_offline(&mut w, 1, &names(12));
    assert_eq!(blocked_reason(&w, 1).as_deref(), Some("mass_delete"));
    assert_eq!(mass_delete_notice(&w, 1), Some((12, 12)));
    w.sync(0);
    assert_eq!(w.server_files().len(), 12);
}

fn write_failed(w: &World, c: usize, path: &str) -> bool {
    w.clients[c].notices.iter().any(|n| {
        matches!(n, Notice::Error { code, message } if code == "write_failed" && message.starts_with(path))
    })
}

// Короткая запись: бэкенд сообщил об успехе, а на месте половина файла. Ядро не
// принимает обрезанный файл за содержимое и не отправляет его как правку.

#[test]
fn short_write_is_not_synced_back() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    let t = edit_line(&mut w, 0, "a.md", 3);
    w.sync(0);
    let full = server_text(&w, "a.md");
    w.short_writes.insert((1, "a.md".into()));
    w.sync(1);
    assert!(write_failed(&w, 1, "a.md"), "{:?}", w.clients[1].notices);
    // Полный обход не принимает обрезанное за правку.
    w.sync(1);
    assert_eq!(server_text(&w, "a.md"), full);
    finish(&mut w);
    assert_eq!(server_text(&w, "a.md"), full);
    assert!(full.contains(&t));
    assert_eq!(
        w.clients[1].fs.read_file("a.md").cloned().unwrap(),
        full.as_bytes()
    );

    // Нового файла здесь не было: обрезанный убирается, скачивается заново.
    let mut w = World::new(quiet(2));
    base_note(&mut w, 0, "b.md");
    w.sync(0);
    w.short_writes.insert((1, "b.md".into()));
    w.sync(1);
    assert!(write_failed(&w, 1, "b.md"), "{:?}", w.clients[1].notices);
    finish(&mut w);
    assert_eq!(
        w.clients[1].fs.read_file("b.md"),
        w.clients[0].fs.read_file("b.md")
    );
}

fn links_notices(w: &World, c: usize) -> Vec<Vec<String>> {
    w.clients[c]
        .notices
        .iter()
        .filter_map(|n| match n {
            Notice::LinksSkipped { paths } => Some(paths.clone()),
            _ => None,
        })
        .collect()
}

/// Синхронизированная папка и заметка в корне на обоих клиентах.
fn linked_folder(w: &mut World) {
    for i in 0..3 {
        base_note(w, 0, &format!("linked/{i}.md"));
    }
    base_note(w, 0, "top.md");
    w.sync(0);
    w.sync(1);
}

#[test]
fn folder_replaced_by_link_is_left_alone() {
    // #10: папку перенесли за пределы vault'а и оставили на её месте символическую
    // ссылку. Её содержимое не удаляется ни здесь, ни на других устройствах, под
    // ссылку ничего не скачивается; ссылку убрали — пропущенное скачивается.
    let mut w = World::new(quiet(2));
    linked_folder(&mut w);
    w.clients[1].fs.user_link("linked");
    w.kill(1);
    w.drain(1);
    assert_eq!(links_notices(&w, 1), vec![vec!["linked".to_owned()]]);
    assert_eq!(blocked_reason(&w, 1), None);
    w.sync(0);
    assert_eq!(w.server_files().len(), 4, "удаления не ушли на сервер");
    assert_eq!(w.clients[0].fs.snapshot().len(), 4);

    // Новый файл и правка под этим именем с другого устройства — не скачиваются.
    base_note(&mut w, 0, "linked/new.md");
    edit_line(&mut w, 0, "linked/0.md", 1);
    w.sync(0);
    w.sync(1);
    assert_eq!(
        w.clients[1].fs.link_writes, 0,
        "через ссылку ничего не меняли"
    );
    assert!(w.clients[1].fs.read_file("linked/new.md").is_none());

    // Перезапуск со ссылкой на месте: она известна, уведомление не повторяется.
    w.kill(1);
    w.drain(1);
    assert_eq!(links_notices(&w, 1).len(), 1);

    // Ссылку убрали: всё, что под ней на сервере, скачивается.
    w.clients[1].fs.user_unlink("linked");
    w.kill(1);
    w.drain(1);
    finish(&mut w);
    assert_eq!(w.clients[1].fs.snapshot().len(), 5);
    assert_eq!(w.clients[1].fs.link_writes, 0);
}

#[test]
fn folder_replaced_by_link_while_running() {
    // То же, но без перезапуска: Obsidian сообщает, что папка исчезла, а на её
    // месте уже ссылка. Удаление не уходит, полный обход находит ссылку.
    let mut w = World::new(quiet(2));
    linked_folder(&mut w);
    w.clients[1].fs.user_link("linked");
    w.deliver(
        1,
        Event::Deleted {
            path: "linked".into(),
        },
    );
    w.deliver(
        1,
        Event::Changed {
            path: "linked/1.md".into(),
        },
    );
    w.sync(1);
    w.sync(0);
    assert_eq!(w.server_files().len(), 4, "удаления не ушли на сервер");
    assert_eq!(w.clients[0].fs.snapshot().len(), 4);
    assert_eq!(links_notices(&w, 1), vec![vec!["linked".to_owned()]]);
    assert_eq!(w.clients[1].fs.link_writes, 0);
}

#[test]
fn link_before_first_download_gets_nothing() {
    // Ссылка с тем же именем, что папка на сервере, была ещё до подключения: под
    // неё ничего не пишется (иначе файлы с сервера легли бы за пределы vault'а).
    let mut w = World::new(quiet(2));
    for i in 0..3 {
        base_note(&mut w, 0, &format!("linked/{i}.md"));
    }
    w.sync(0);
    w.clients[1].fs.user_link("linked");
    w.kill(1);
    w.drain(1);
    w.sync(1);
    assert_eq!(w.clients[1].fs.link_writes, 0);
    assert!(w.clients[1].fs.snapshot().is_empty());
    assert_eq!(links_notices(&w, 1), vec![vec!["linked".to_owned()]]);
    assert_eq!(w.server_files().len(), 3);
}

// Гонка записи: пользователь сохраняет файл между проверкой условия и заменой его
// серверной версией. Его правка не теряется — она становится копией конфликта.

fn conflicts_of(w: &World, c: usize) -> Vec<(String, String)> {
    w.clients[c]
        .notices
        .iter()
        .filter_map(|n| match n {
            Notice::Conflict { path, copy, .. } => Some((path.clone(), copy.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn edit_during_download_becomes_conflict_copy() {
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    let remote = edit_line(&mut w, 0, "a.md", 1);
    w.sync(0);
    let mine = w.ledger.fresh(1);
    w.race_edits.insert(
        (1, "a.md".into()),
        format!("only mine {mine}\n").into_bytes(),
    );
    w.sync(1);
    let conflicts = conflicts_of(&w, 1);
    assert_eq!(conflicts.len(), 1, "{:?}", w.clients[1].notices);
    let (path, copy) = &conflicts[0];
    assert_eq!(path, "a.md");
    let copy_text = String::from_utf8(w.clients[1].fs.read_file(copy).cloned().unwrap()).unwrap();
    assert!(copy_text.contains(&mine), "{copy_text}");
    // Временного имени не осталось, на месте — серверная версия.
    assert!(
        w.clients[1]
            .fs
            .snapshot()
            .keys()
            .all(|p| !p.ends_with(TEMP_SUFFIX))
    );
    assert!(String::from_utf8_lossy(w.clients[1].fs.read_file("a.md").unwrap()).contains(&remote));
    finish(&mut w);
    assert!(server_tokens(&w).contains(&mine));
    assert!(server_tokens(&w).contains(&remote));
}

#[test]
fn edit_during_big_download_becomes_conflict_copy() {
    let mut w = World::new(quiet(2));
    let t = w.ledger.fresh(0);
    let mut big = format!("big {t}\n").into_bytes();
    big.resize(9 * 1024 * 1024, b'.');
    w.user_write(0, "big.bin", big.clone());
    w.sync(0);
    w.sync(1);
    big[0] = b'B';
    w.user_write(0, "big.bin", big);
    w.sync(0);
    let mine = w.ledger.fresh(1);
    w.race_edits
        .insert((1, "big.bin".into()), format!("mine {mine}\n").into_bytes());
    w.sync(1);
    assert_eq!(conflicts_of(&w, 1).len(), 1, "{:?}", w.clients[1].notices);
    finish(&mut w);
    assert!(server_tokens(&w).contains(&mine));
}

#[test]
fn abandoned_aside_becomes_conflict_copy_or_goes_away() {
    // Процесс убит после вытеснения, но до того, как версия стала копией: её
    // подбирает полный обход. Такая же, как сейчас в файле, — лишняя и удаляется.
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    shared_note(&mut w, "b.md");
    let mine = w.ledger.fresh(1);
    let aside = |p: &str| format!("{}.aside{TEMP_SUFFIX}", temp_base(p));
    let now = 0;
    w.clients[1]
        .fs
        .user_write(&aside("a.md"), format!("lost? {mine}\n").into_bytes(), now);
    let same = w.clients[1].fs.read_file("b.md").cloned().unwrap();
    w.clients[1].fs.user_write(&aside("b.md"), same, now);
    w.kill(1);
    w.drain(1);
    w.sync(1);
    let conflicts = conflicts_of(&w, 1);
    assert_eq!(conflicts.len(), 1, "{:?}", w.clients[1].notices);
    assert_eq!(conflicts[0].0, "a.md");
    assert!(
        w.clients[1]
            .fs
            .snapshot()
            .keys()
            .all(|p| !p.ends_with(TEMP_SUFFIX)),
        "{:?}",
        w.clients[1].fs.snapshot().keys().collect::<Vec<_>>()
    );
    finish(&mut w);
    assert!(server_tokens(&w).contains(&mine));
}

// Правка того же размера с восстановленным mtime (`cp -p`, `rsync -t`).

/// Тот же текст с другим токеном той же длины.
fn same_size_edit(w: &mut World, c: usize, path: &str, old: &str) -> (String, Vec<u8>) {
    let text = String::from_utf8(w.clients[c].fs.read_file(path).cloned().unwrap()).unwrap();
    let new = w.ledger.fresh(c);
    assert_eq!(new.len(), old.len(), "токены разной длины");
    let edited = text.replace(old, &new).into_bytes();
    assert_eq!(edited.len(), text.len());
    (new, edited)
}

#[test]
fn edit_keeping_size_and_mtime_is_seen_by_ctime() {
    let mut w = World::new(quiet(2));
    let old = shared_note(&mut w, "a.md");
    let (new, edited) = same_size_edit(&mut w, 1, "a.md", &old);
    w.user_write_keep_mtime(1, "a.md", edited.clone());
    w.sync(1);
    assert!(server_text(&w, "a.md").contains(&new), "правка по событию");

    // Без события — её находит полный обход.
    let (newer, edited) = same_size_edit(&mut w, 1, "a.md", &new);
    let now = 0;
    w.clients[1].fs.user_write_keep_mtime("a.md", edited, now);
    w.kill(1);
    w.drain(1);
    w.sync(1);
    assert!(
        server_text(&w, "a.md").contains(&newer),
        "правка полным обходом"
    );
    finish(&mut w);
}

#[test]
fn unnoticed_edit_is_not_overwritten_by_remote() {
    // ФС без ctime (мобильные): правку того же размера с тем же mtime скан не видит,
    // но серверная версия не затирает её молча — содержимое сверяется перед записью.
    let mut w = World::new(quiet(2));
    let old = shared_note(&mut w, "a.md");
    w.clients[1].fs.no_ctime = true;
    let (mine, edited) = same_size_edit(&mut w, 1, "a.md", &old);
    let now = 0;
    w.clients[1].fs.user_write_keep_mtime("a.md", edited, now);
    let remote = edit_line(&mut w, 0, "a.md", 3);
    w.sync(0);
    w.sync(1);
    finish(&mut w);
    let text = server_text(&w, "a.md");
    assert!(text.contains(&remote), "{text}");
    assert!(
        server_tokens(&w).contains(&mine),
        "правка c1 потеряна: {:?}",
        w.server_files().keys().collect::<Vec<_>>()
    );
}

// «Racily clean»: ФС с грубым mtime (FAT — 2 с) и без ctime.

#[test]
fn edit_in_same_mtime_unit_after_download_is_seen() {
    // c1 получил файл и тут же, в ту же единицу времени ФС, сохранил правку той же
    // длины: размер и mtime те же, ctime нет. Наблюдению при скачивании нельзя было
    // доверять (mtime слишком свежий) — файл хэшируется заново, правка уходит.
    let mut w = World::new(quiet(2));
    // Начало единицы времени ФС: скачивание и правка попадают в одну.
    w.now = (w.now / 2000 + 1) * 2000;
    w.clients[1].fs.no_ctime = true;
    w.clients[1].fs.mtime_granularity = 2000;
    let old = shared_note(&mut w, "a.md");
    let (new, edited) = same_size_edit(&mut w, 1, "a.md", &old);
    let before = w.clients[1].fs.get("a.md").cloned();
    w.user_write(1, "a.md", edited);
    let after = w.clients[1].fs.get("a.md").cloned();
    let mtime = |n: &Option<selfsync_sim::fs::Node>| match n {
        Some(selfsync_sim::fs::Node::File { mtime, .. }) => *mtime,
        _ => panic!("нет файла"),
    };
    assert_eq!(
        mtime(&before),
        mtime(&after),
        "mtime тот же — в этом и сложность"
    );
    w.sync(1);
    assert!(server_text(&w, "a.md").contains(&new), "правка не ушла");
    finish(&mut w);
}

#[test]
fn verify_content_finds_edit_hidden_by_size_and_mtime() {
    // Правка того же размера с восстановленным mtime на ФС без ctime: обычный обход
    // её не видит (размер и mtime те же), «Проверить содержимое» — видит.
    let mut w = World::new(quiet(2));
    w.clients[1].fs.no_ctime = true;
    let old = shared_note(&mut w, "a.md");
    let (new, edited) = same_size_edit(&mut w, 1, "a.md", &old);
    let now = w.client_now(1);
    w.clients[1].fs.user_write_keep_mtime("a.md", edited, now);
    w.kill(1);
    w.drain(1);
    w.sync(1);
    assert!(
        !server_text(&w, "a.md").contains(&new),
        "обычный обход такую правку не видит"
    );
    w.deliver(
        1,
        Event::Command {
            req: 9,
            command: UiCommand::VerifyContent,
        },
    );
    w.drain(1);
    assert!(
        w.clients[1]
            .ui_results
            .iter()
            .any(|(r, res)| *r == 9 && matches!(res, UiResult::Ok))
    );
    w.sync(1);
    assert!(
        server_text(&w, "a.md").contains(&new),
        "проверка не нашла правку"
    );
    finish(&mut w);
}

#[test]
fn unreadable_file_in_listing_is_not_deleted() {
    // Мобильный адаптер не смог прочитать метаданные файла, который есть в листинге:
    // файл не наблюдается до следующего обхода, но и удалённым не считается.
    let mut w = World::new(quiet(2));
    shared_note(&mut w, "a.md");
    base_note(&mut w, 1, "b.md");
    w.sync(1);
    w.clients[1].fs.unreadable.insert("a.md".to_owned());
    w.kill(1);
    w.drain(1);
    w.sync(1);
    w.sync(0);
    assert!(
        w.server_files().contains_key("a.md"),
        "удаление ушло на сервер"
    );
    assert!(w.clients[0].fs.read_file("a.md").is_some());
    w.clients[1].fs.unreadable.clear();
    finish(&mut w);
    assert!(w.server_files().contains_key("a.md"));
}

/// Базу vault'а `sim` вернуть к копии `snap` (как будто восстановили бэкап): все
/// таблицы — содержимым копии, в одной транзакции.
fn restore_server_db(w: &World, snap: &std::path::Path) {
    let v = w.state.vault("sim").expect("vault");
    let mut c = v.pool.get().expect("conn");
    c.execute("ATTACH ?1 AS s", [snap.to_string_lossy().as_ref()])
        .unwrap();
    let tx = c.transaction().unwrap();
    for t in ["files", "revisions", "meta", "uploads", "wanted_blobs"] {
        tx.execute_batch(&format!(
            "DELETE FROM main.{t}; INSERT INTO main.{t} SELECT * FROM s.{t};"
        ))
        .unwrap();
    }
    tx.commit().unwrap();
    c.execute("DETACH s", []).unwrap();
}

/// Снимок базы vault'а `sim`; `regenerate` — с новым поколением, как в копии
/// из `selfsync backup`.
fn snapshot_server_db(w: &World, regenerate: bool) -> std::path::PathBuf {
    let path = w.dir.path().join(format!("snap-{}.db", w.server_seq()));
    let v = w.state.vault("sim").expect("vault");
    let c = v.pool.get().expect("conn");
    c.execute("VACUUM INTO ?1", [path.to_string_lossy().as_ref()])
        .unwrap();
    if regenerate {
        let copy = rusqlite::Connection::open(&path).unwrap();
        selfsync_server::db::vault::new_generation(&copy).unwrap();
    }
    path
}

/// Сервер вернули к копии из `selfsync backup`, а другое устройство успело
/// записать столько, что голова лога обогнала курсор A. По одному `seq` A отката
/// не заметил бы и пропустил бы чужие записи с выданными заново номерами, а свои
/// подтверждённые правки счёл бы отправленными. Поколение базы (1.5) сменилось —
/// A делает полную сверку: свои правки отправляет заново, чужие скачивает.
#[test]
fn server_restored_from_backup_with_reused_seqs_is_detected() {
    let mut w = World::new(quiet(2));
    let a_note = base_note(&mut w, 0, "a.md");
    w.sync(0);
    w.sync(1);
    let snap = snapshot_server_db(&w, true);
    // A правит и создаёт файл; сервер подтверждает.
    let a_edit = edit_line(&mut w, 0, "a.md", 1);
    let n_note = base_note(&mut w, 0, "n.md");
    w.sync(0);
    let a_cursor = w.server_seq();
    assert!(server_text(&w, "a.md").contains(&a_edit));
    // Сервер восстановлен из копии: правок A на нём больше нет.
    restore_server_db(&w, &snap);
    assert!(w.server_seq() < a_cursor);
    // B пишет, пока голова лога не обгонит курсор A.
    let mut b_notes = Vec::new();
    let mut i = 0;
    while w.server_seq() <= a_cursor + 1 {
        b_notes.push(base_note(&mut w, 1, &format!("b{i}.md")));
        w.sync(1);
        i += 1;
    }
    w.clients[0].notices.clear();
    w.sync(0);
    assert!(
        w.clients[0]
            .notices
            .iter()
            .any(|n| matches!(n, Notice::ServerRewound)),
        "A заметил откат по поколению: {:?}",
        w.clients[0].notices
    );
    finish(&mut w);
    let _ = a_note;
    // Правка A цела: сервер вернул старую версию, и без базы не понять, какая из двух
    // новее (B мог править файл уже после восстановления) — обе на месте.
    let server = w.server_files();
    assert!(
        server
            .values()
            .any(|d| String::from_utf8_lossy(d).contains(&a_edit)),
        "правка A на сервере: {:?}",
        server.keys()
    );
    assert!(!conflict_copies(&w).is_empty(), "версия A — копией рядом");
    assert!(
        server_text(&w, "n.md").contains(&n_note),
        "новый файл A вернулся"
    );
    for (i, t) in b_notes.iter().enumerate() {
        assert!(server_text(&w, &format!("b{i}.md")).contains(t));
        let local = w.clients[0].fs.read_file(&format!("b{i}.md")).cloned();
        assert!(local.is_some(), "A скачал b{i}.md");
    }
}

/// Сервер старее 1.5 (поколения нет) обновили: для клиентов, которые поколения
/// ещё не видели, это первое знакомство, а не откат, — лишней полной сверки нет.
#[test]
fn first_seen_generation_does_not_rebaseline() {
    let mut w = World::new(quiet(2));
    let drop_generation = |w: &World| {
        let v = w.state.vault("sim").expect("vault");
        let c = v.pool.get().expect("conn");
        c.execute("DELETE FROM meta WHERE key = 'generation'", [])
            .unwrap();
    };
    drop_generation(&w);
    base_note(&mut w, 0, "a.md");
    w.sync(0);
    w.sync(1);
    base_note(&mut w, 1, "b.md");
    w.sync(1);
    w.sync(0);
    // Сервер обновили: поколение появилось.
    {
        let v = w.state.vault("sim").expect("vault");
        let c = v.pool.get().expect("conn");
        selfsync_server::db::vault::ensure_generation(&c).unwrap();
    }
    w.clients[0].notices.clear();
    base_note(&mut w, 1, "c.md");
    w.sync(1);
    w.sync(0);
    assert!(
        !w.clients[0]
            .notices
            .iter()
            .any(|n| matches!(n, Notice::ServerRewound)),
        "{:?}",
        w.clients[0].notices
    );
    finish(&mut w);
}

/// Сервер восстановили из бэкапа, сделанного до подтверждённой правки A (откат
/// виден и по `seq`). Раньше A считал файл синхронизированным и молча брал старую
/// серверную версию — правка, которой больше нигде нет, пропадала. Теперь база
/// после отката неизвестна: обе версии остаются.
#[test]
fn server_rewind_keeps_acknowledged_edit() {
    let mut w = World::new(quiet(2));
    base_note(&mut w, 0, "a.md");
    w.sync(0);
    w.sync(1);
    let snap = snapshot_server_db(&w, false);
    let edit = edit_line(&mut w, 0, "a.md", 1);
    w.sync(0);
    restore_server_db(&w, &snap);
    w.clients[0].notices.clear();
    w.sync(0);
    assert!(
        w.clients[0]
            .notices
            .iter()
            .any(|n| matches!(n, Notice::ServerRewound))
    );
    finish(&mut w);
    assert!(
        w.server_files()
            .values()
            .any(|d| String::from_utf8_lossy(d).contains(&edit))
    );
}

// ---------------------------------------------------------------------------
// F19: подписи записей — злонамеренный сервер
// ---------------------------------------------------------------------------

/// Ключ строки пути `path` на сервере (текущее поколение ключа).
fn server_key(w: &World, path: &str) -> Vec<u8> {
    use selfsync_core::crypto;
    let rec = record_of(w);
    let k = crypto::open_master_key(&rec, PASSWORD)
        .unwrap()
        .derive()
        .with_epoch(crypto::record_epoch(&rec).unwrap());
    selfsync_core::path::canonical_encode(
        &k.encrypt_path(&selfsync_core::path::VaultPath::parse(path).unwrap()),
    )
}

/// Сервер переписывает строку пути: `set` — SQL-присваивания (`?1` — путь), строка
/// получает новый seq и ревизию выше (устройства примут её за новую).
fn tamper(w: &World, path: &str, set: &str) {
    use selfsync_server::db::vault::{current_seq, set_meta_int};
    let key = server_key(w, path);
    let v = w.state.vault("sim").unwrap();
    let c = v.pool.get().unwrap();
    let seq = current_seq(&c).unwrap() + 1;
    let n = c
        .execute(
            &format!("UPDATE files SET {set}, rev = rev + 1, seq = ?2 WHERE path = ?1"),
            rusqlite::params![key, seq as i64],
        )
        .unwrap();
    assert_eq!(n, 1, "строка {path}");
    set_meta_int(&c, "seq", seq as i64).unwrap();
}

/// Vault с обязательными подписями: заметки, шифрование, смена ключа (запись
/// формата 4). Возвращает содержимое файлов у всех устройств.
fn tagged_vault(w: &mut World) -> std::collections::BTreeMap<String, Vec<u8>> {
    for p in ["a.md", "b.md", "notes/c.md"] {
        base_note(w, 0, p);
    }
    w.sync(0);
    encrypt_all(w);
    rekey(w, 0, 1);
    finish(w);
    assert!(selfsync_core::crypto::record_tags(&record_of(w)));
    let snap = w.clients[0].fs.snapshot();
    for c in 1..w.clients.len() {
        assert_eq!(w.clients[c].fs.snapshot(), snap);
    }
    snap
}

fn tampered_paths(w: &World, c: usize) -> std::collections::BTreeSet<String> {
    w.clients[c]
        .notices
        .iter()
        .filter_map(|n| match n {
            Notice::Tampered { paths } => Some(paths.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn sync_all(w: &mut World) {
    for c in 0..w.clients.len() {
        w.sync(c);
    }
}

/// Сервер меняет содержимое двух файлов местами (каждый блоб сам по себе подлинный):
/// ни одно устройство не принимает подмену и сообщает о ней.
#[test]
fn tag_server_swaps_content() {
    let mut w = World::new(quiet(2));
    let before = tagged_vault(&mut w);
    let (ka, kb) = (server_key(&w, "a.md"), server_key(&w, "b.md"));
    let v = w.state.vault("sim").unwrap();
    let hash_of = |k: &[u8]| -> Vec<u8> {
        v.pool
            .get()
            .unwrap()
            .query_row("SELECT hash FROM files WHERE path = ?1", [k], |r| r.get(0))
            .unwrap()
    };
    let (ha, hb) = (hash_of(&ka), hash_of(&kb));
    tamper(&w, "a.md", &format!("hash = x'{}'", hex(&hb)));
    tamper(&w, "b.md", &format!("hash = x'{}'", hex(&ha)));
    sync_all(&mut w);
    for c in 0..2 {
        assert_eq!(w.clients[c].fs.snapshot(), before, "клиент {c}");
        assert_eq!(
            tampered_paths(&w, c),
            ["a.md", "b.md"].map(String::from).into()
        );
    }
    w.check_no_loss().unwrap();
}

/// Сервер выдаёт старую версию файла (подлинную, с её подписью) за новую.
#[test]
fn tag_server_rolls_back_file() {
    let mut w = World::new(quiet(2));
    tagged_vault(&mut w);
    edit_line(&mut w, 0, "a.md", 1);
    finish(&mut w);
    let t = edit_line(&mut w, 0, "a.md", 2);
    finish(&mut w);
    let latest = w.clients[0].fs.snapshot()["a.md"].clone();
    // Ревизия, предшествующая текущей, — подлинная запись со своей подписью.
    let key = server_key(&w, "a.md");
    let v = w.state.vault("sim").unwrap();
    let (hash, tag, base): (Vec<u8>, Vec<u8>, i64) = v
        .pool
        .get()
        .unwrap()
        .query_row(
            "SELECT hash, tag, base_rev FROM revisions WHERE path = ?1
             ORDER BY rev DESC LIMIT 1 OFFSET 1",
            [&key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    tamper(
        &w,
        "a.md",
        &format!(
            "hash = x'{}', tag = x'{}', base_rev = {base}",
            hex(&hash),
            hex(&tag)
        ),
    );
    sync_all(&mut w);
    for c in 0..2 {
        assert_eq!(w.clients[c].fs.snapshot()["a.md"], latest, "клиент {c}");
        assert!(tampered_paths(&w, c).contains("a.md"));
    }
    assert!(tokens_in(&latest).contains(&t));
}

/// Поддельное удаление и снятая подпись не применяются.
#[test]
fn tag_server_forges_delete_and_strips_tag() {
    let mut w = World::new(quiet(2));
    let before = tagged_vault(&mut w);
    tamper(&w, "a.md", "deleted = 1, hash = NULL, deleted_at = 1");
    tamper(&w, "b.md", "tag = NULL");
    sync_all(&mut w);
    for c in 0..2 {
        assert_eq!(w.clients[c].fs.snapshot(), before, "клиент {c}");
        assert_eq!(
            tampered_paths(&w, c),
            ["a.md", "b.md"].map(String::from).into()
        );
    }
}

/// Запись ключа без требования подписей после того, как оно было: сервер снимает
/// проверку — синк останавливается.
#[test]
fn tag_server_downgrades_key_record() {
    use prost::Message;
    let mut w = World::new(quiet(2));
    tagged_vault(&mut w);
    let v = w.state.vault("sim").unwrap();
    let c = v.pool.get().unwrap();
    let mut rec = selfsync_core::pb::VaultKeyRecord::decode(&record_of(&w)[..]).unwrap();
    rec.format = selfsync_core::crypto::KEY_RECORD_FORMAT_EPOCH;
    selfsync_server::db::vault::set_meta_blob(&c, "vault_key", &rec.encode_to_vec()).unwrap();
    let ver = selfsync_server::db::vault::meta_int(&c, "vault_key_version")
        .unwrap()
        .unwrap();
    selfsync_server::db::vault::set_meta_int(&c, "vault_key_version", ver + 1).unwrap();
    drop(c);
    w.sync(1);
    assert_eq!(
        blocked_reason(&w, 1).as_deref(),
        Some("tampered_key_record")
    );
}

/// Подменённая ревизия в истории не восстанавливается.
#[test]
fn tag_server_tampers_history() {
    use selfsync_core::engine::{UiCommand, UiResult};
    let mut w = World::new(quiet(1));
    tagged_vault(&mut w);
    edit_line(&mut w, 0, "a.md", 1);
    finish(&mut w);
    let (ka, kb) = (server_key(&w, "a.md"), server_key(&w, "b.md"));
    let v = w.state.vault("sim").unwrap();
    let c = v.pool.get().unwrap();
    let other: Vec<u8> = c
        .query_row("SELECT hash FROM files WHERE path = ?1", [&kb], |r| {
            r.get(0)
        })
        .unwrap();
    let rev: i64 = c
        .query_row(
            "SELECT MIN(rev) FROM revisions WHERE path = ?1 AND hash IS NOT NULL",
            [&ka],
            |r| r.get(0),
        )
        .unwrap();
    c.execute(
        "UPDATE revisions SET hash = ?3 WHERE path = ?1 AND rev = ?2",
        rusqlite::params![ka, rev, other],
    )
    .unwrap();
    drop(c);
    let before = w.clients[0].fs.snapshot();
    let r = ui_result(
        &mut w,
        0,
        7,
        UiCommand::RestoreRevision {
            path: "a.md".into(),
            rev: rev as u64,
        },
    );
    assert!(
        matches!(&r, UiResult::Error { code, .. } if code == "tampered"),
        "{r:?}"
    );
    assert_eq!(w.clients[0].fs.snapshot(), before);
    let h = ui_result(
        &mut w,
        0,
        8,
        UiCommand::History {
            path: "a.md".into(),
        },
    );
    match h {
        UiResult::History { revisions } => {
            assert!(
                revisions.iter().all(|r| r.rev != rev as u64),
                "подменённая скрыта"
            )
        }
        o => panic!("{o:?}"),
    }
    assert!(tampered_paths(&w, 0).contains("a.md"));
}

/// Vault без смены ключа (запись формата 1): подписи пишутся, но запись без подписи
/// (старый клиент, старый сервер) принимается; подпись, если есть, проверяется.
#[test]
fn tag_optional_in_old_vault() {
    let mut w = World::new(quiet(2));
    for p in ["a.md", "b.md"] {
        base_note(&mut w, 0, p);
    }
    w.sync(0);
    encrypt_all(&mut w);
    assert!(!selfsync_core::crypto::record_tags(&record_of(&w)));
    let v = w.state.vault("sim").unwrap();
    let tagged: i64 = v
        .pool
        .get()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM files WHERE tag IS NOT NULL AND deleted = 0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(tagged >= 2, "новый клиент подписывает и без требования");
    let t = edit_line(&mut w, 0, "a.md", 1);
    finish(&mut w);
    // Как от старого клиента: та же запись без подписи — принимается.
    tamper(&w, "a.md", "tag = NULL");
    sync_all(&mut w);
    assert!(tampered_paths(&w, 1).is_empty());
    // Подпись есть, но не сходится — нет.
    tamper(&w, "b.md", "base_rev = base_rev + 7");
    sync_all(&mut w);
    assert!(tampered_paths(&w, 1).contains("b.md"));
    assert!(tokens_in(&w.clients[1].fs.snapshot()["a.md"]).contains(&t));
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
