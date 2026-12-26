//! Клиент против настоящего сервера (в том же процессе): две папки
//! синхронизируются циклами `run --once`.

use std::path::Path;
use std::time::Duration;

use selfsync_cli::config::Config;
use selfsync_cli::runner::{self, Options, Outcome, VaultCommand};
use selfsync_core::engine::{UiCommand, UiResult};
use selfsync_server::{AppState, Mode};

struct Server {
    url: String,
    state: AppState,
    _dir: tempfile::TempDir,
}

async fn server() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let config = selfsync_server::Config::for_tests(dir.path().to_path_buf());
    serve(config, dir).await
}

async fn serve(config: selfsync_server::Config, dir: tempfile::TempDir) -> Server {
    let state = AppState::new(config, Mode::Serve);
    let listener = selfsync_server::modes::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.describe());
    let st = state.clone();
    tokio::spawn(async move { selfsync_server::modes::run(st, listener, Duration::ZERO).await });
    Server {
        url,
        state,
        _dir: dir,
    }
}

/// Сервер за «прокси» с типичными огрехами настройки: тело больше 1 МиБ — 413 со
/// страницей прокси, заголовок версии протокола из ответов срезается.
async fn proxy() -> Server {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::middleware::Next;
    use axum::response::{IntoResponse, Response};
    async fn layer(req: Request<Body>, next: Next) -> Response {
        let big = req
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
            .is_some_and(|n| n > 1 << 20);
        if big {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "<html>413 Request Entity Too Large</html>",
            )
                .into_response();
        }
        let mut resp = next.run(req).await;
        resp.headers_mut()
            .remove(selfsync_core::proto::HEADER_PROTO);
        resp
    }
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new(
        selfsync_server::Config::for_tests(dir.path().to_path_buf()),
        Mode::Serve,
    );
    let app = selfsync_server::router(state.clone()).layer(axum::middleware::from_fn(layer));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    Server {
        url,
        state,
        _dir: dir,
    }
}

impl Server {
    fn token(&self, vault: &str, name: &str) -> String {
        let c = self.state.server_pool().unwrap().get().unwrap();
        selfsync_server::db::server::add_device(&c, vault, name, false, 0)
            .unwrap()
            .1
    }

    fn join_code(&self, vault: &str, name: &str) -> String {
        let c = self.state.server_pool().unwrap().get().unwrap();
        selfsync_server::db::server::create_join_code(&c, vault, name, None, false)
            .unwrap()
            .0
    }
}

fn folder(srv: &Server, vault: &str, name: &str) -> (tempfile::TempDir, Config) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        server: srv.url.clone(),
        token: srv.token(vault, name),
        device_name: name.into(),
        ..Config::default()
    };
    cfg.save(dir.path()).unwrap();
    (dir, cfg)
}

fn once(password: Option<&str>) -> Options {
    Options {
        once: true,
        watch: false,
        password: password.map(str::to_owned),
        remember_key: true,
        enable_encryption: false,
        hook: None,
        recovery: false,
        allow_deletes: false,
        verify_content: false,
    }
}

async fn sync(dir: &Path, cfg: &Config) -> Outcome {
    runner::run(dir, cfg, once(None)).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn two_folders_sync_edit_delete() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "cli", "a");
    let (b, cb) = folder(&srv, "cli", "b");
    std::fs::create_dir_all(a.path().join("notes")).unwrap();
    std::fs::write(a.path().join("notes/one.md"), "one\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    assert_eq!(
        std::fs::read_to_string(b.path().join("notes/one.md")).unwrap(),
        "one\n"
    );

    std::fs::write(b.path().join("notes/one.md"), "one\ntwo\n").unwrap();
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(
        std::fs::read_to_string(a.path().join("notes/one.md")).unwrap(),
        "one\ntwo\n"
    );

    std::fs::remove_file(a.path().join("notes/one.md")).unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    assert!(!b.path().join("notes/one.md").exists());
    let trash: Vec<_> = std::fs::read_dir(b.path().join(".trash"))
        .unwrap()
        .collect();
    assert_eq!(trash.len(), 1, "удалённое — в корзину, а не стёрто");
    // Служебный каталог не синхронизируется: у b осталась своя конфигурация.
    assert_eq!(Config::load(b.path()).unwrap().token, cb.token);
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_content_reads_every_file_and_syncs() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "verify", "a");
    let (b, cb) = folder(&srv, "verify", "b");
    std::fs::write(a.path().join("n.md"), "AAAA\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    std::fs::write(b.path().join("n.md"), "BBBB\n").unwrap();
    let verify = Options {
        verify_content: true,
        ..once(None)
    };
    assert_eq!(
        runner::run(b.path(), &cb, verify).await.unwrap(),
        Outcome::Synced
    );
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(
        std::fs::read_to_string(a.path().join("n.md")).unwrap(),
        "BBBB\n"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn mass_delete_needs_allow_deletes() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "massdel", "a");
    let (b, cb) = folder(&srv, "massdel", "b");
    std::fs::create_dir_all(a.path().join("n")).unwrap();
    for i in 0..12 {
        std::fs::write(a.path().join(format!("n/{i}.md")), format!("note {i}\n")).unwrap();
    }
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);

    // Папка пропала целиком (не подключён диск): синк стоит, на сервер ничего не ушло.
    std::fs::remove_dir_all(b.path().join("n")).unwrap();
    assert_eq!(
        sync(b.path(), &cb).await,
        Outcome::Blocked("mass_delete".into())
    );
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert!(a.path().join("n/3.md").exists());

    let allow = Options {
        allow_deletes: true,
        ..once(None)
    };
    assert_eq!(
        runner::run(b.path(), &cb, allow).await.unwrap(),
        Outcome::Synced
    );
    // На другом устройстве все файлы удаляются по команде сервера — тоже только
    // с подтверждения.
    assert_eq!(
        sync(a.path(), &ca).await,
        Outcome::Blocked("mass_delete".into())
    );
    assert!(a.path().join("n/3.md").exists());
    assert_eq!(
        runner::run(
            a.path(),
            &ca,
            Options {
                allow_deletes: true,
                ..once(None)
            }
        )
        .await
        .unwrap(),
        Outcome::Synced
    );
    assert!(!a.path().join("n/3.md").exists());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn symlinked_folder_is_not_synced() {
    // #10: ссылка на папку за пределами папки синка.
    let srv = server().await;
    let (a, ca) = folder(&srv, "links", "a");
    let (b, cb) = folder(&srv, "links", "b");
    let ext = tempfile::tempdir().unwrap();
    std::fs::write(ext.path().join("pre.md"), "external original\n").unwrap();
    std::os::unix::fs::symlink(ext.path(), b.path().join("linked")).unwrap();
    std::fs::create_dir_all(a.path().join("linked")).unwrap();
    std::fs::write(a.path().join("linked/new.md"), "from a\n").unwrap();
    std::fs::write(a.path().join("linked/pre.md"), "remote version\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    // Повторный запуск — полный обход: файлы под ссылкой не считаются удалёнными.
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);

    let mut outside: Vec<String> = std::fs::read_dir(ext.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    outside.sort();
    assert_eq!(outside, ["pre.md"], "за пределы папки ничего не записано");
    assert_eq!(
        std::fs::read_to_string(ext.path().join("pre.md")).unwrap(),
        "external original\n"
    );
    assert_eq!(
        std::fs::read_to_string(a.path().join("linked/new.md")).unwrap(),
        "from a\n"
    );
    assert_eq!(
        std::fs::read_to_string(a.path().join("linked/pre.md")).unwrap(),
        "remote version\n"
    );
    let copies = std::fs::read_dir(a.path().join("linked")).unwrap().count();
    assert_eq!(copies, 2, "внешний файл не ушёл на сервер копией");
}

// Имена на пределе 255 байт (#11): временное имя записи и имя в `.trash` (весь путь
// в одном имени) укладываются в предел ФС.
#[tokio::test(flavor = "multi_thread")]
async fn names_at_255_bytes_download_and_go_to_trash() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "longnames", "a");
    let (b, cb) = folder(&srv, "longnames", "b");
    let names = [
        format!("{}.md", "a".repeat(252)),
        format!("dir/{}.md", "я".repeat(126)),
    ];
    std::fs::create_dir_all(a.path().join("dir")).unwrap();
    for n in &names {
        std::fs::write(a.path().join(n), format!("{}\n", n.len())).unwrap();
    }
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    for n in &names {
        assert_eq!(
            std::fs::read_to_string(b.path().join(n)).unwrap(),
            format!("{}\n", n.len())
        );
    }

    for n in &names {
        std::fs::remove_file(a.path().join(n)).unwrap();
    }
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    for n in &names {
        assert!(!b.path().join(n).exists(), "{n}");
    }
    let trashed = std::fs::read_dir(b.path().join(".trash")).unwrap().count();
    assert_eq!(trashed, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_by_code() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "join", "a");
    std::fs::write(a.path().join("s.md"), "hello\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);

    let fresh = tempfile::tempdir().unwrap();
    let code = srv.join_code("join", "laptop");
    let r = runner::command(
        fresh.path(),
        &srv.url,
        None,
        "laptop",
        UiCommand::Redeem {
            code,
            name: "laptop".into(),
        },
    )
    .await
    .unwrap();
    let UiResult::Token { token, vault, .. } = r else {
        panic!("{r:?}")
    };
    assert_eq!(vault, "join");
    let cfg = Config {
        server: srv.url.clone(),
        token,
        vault,
        device_name: "laptop".into(),
        ..Config::default()
    };
    cfg.save(fresh.path()).unwrap();
    assert_eq!(sync(fresh.path(), &cfg).await, Outcome::Synced);
    assert_eq!(
        std::fs::read_to_string(fresh.path().join("s.md")).unwrap(),
        "hello\n"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypt_then_password_on_other_device() {
    const PW: &str = "correct horse battery staple";
    let srv = server().await;
    let (a, ca) = folder(&srv, "enc", "a");
    let (b, cb) = folder(&srv, "enc", "b");
    std::fs::write(a.path().join("s.md"), "secret\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);

    let enable = Options {
        enable_encryption: true,
        hook: None,
        recovery: false,
        ..once(Some(PW))
    };
    assert_eq!(
        runner::run(a.path(), &ca, enable).await.unwrap(),
        Outcome::Synced
    );
    assert!(
        a.path().join(".selfsync/key").exists(),
        "ключ запомнен для перезапусков"
    );

    std::fs::write(b.path().join("b.md"), "from b\n").unwrap();
    assert_eq!(sync(b.path(), &cb).await, Outcome::NeedPassword);
    assert_eq!(
        runner::run(b.path(), &cb, once(Some(PW))).await.unwrap(),
        Outcome::Synced
    );
    // Перезапуск без пароля: ключ уже на устройстве.
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(
        std::fs::read_to_string(a.path().join("b.md")).unwrap(),
        "from b\n"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_token_blocks() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "rv", "gone");
    {
        let c = srv.state.server_pool().unwrap().get().unwrap();
        selfsync_server::db::server::revoke_by_name(&c, Some("rv"), "gone").unwrap();
    }
    std::fs::write(a.path().join("x.md"), "x\n").unwrap();
    assert_eq!(
        sync(a.path(), &ca).await,
        Outcome::Blocked("unauthorized".into())
    );
}

/// Демон следит за папкой: новый файл уходит на сервер без ручного запуска.
#[tokio::test(flavor = "multi_thread")]
async fn daemon_picks_up_changes() {
    let srv = server().await;
    let (a, mut ca) = folder(&srv, "watch", "a");
    let (b, cb) = folder(&srv, "watch", "b");
    ca.debounce_ms = 200;
    let root = a.path().to_path_buf();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let cfg = ca.clone();
            let daemon = tokio::task::spawn_local(async move {
                let opts = Options {
                    once: false,
                    watch: true,
                    ..once(None)
                };
                runner::run(&root, &cfg, opts).await
            });
            tokio::time::sleep(Duration::from_millis(500)).await;
            std::fs::write(a.path().join("watched.md"), "seen\n").unwrap();
            let mut got = None;
            for _ in 0..50 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
                got = std::fs::read_to_string(b.path().join("watched.md")).ok();
                if got.is_some() {
                    break;
                }
            }
            daemon.abort();
            assert_eq!(got.as_deref(), Some("seen\n"));
        })
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn read_only_folder_receives_and_keeps_local_edits() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "ro", "a");
    let b = tempfile::tempdir().unwrap();
    let cb = Config {
        server: srv.url.clone(),
        token: {
            let c = srv.state.server_pool().unwrap().get().unwrap();
            selfsync_server::db::server::add_device(&c, "ro", "mirror", true, 0)
                .unwrap()
                .1
        },
        device_name: "mirror".into(),
        ..Config::default()
    };
    cb.save(b.path()).unwrap();
    std::fs::write(a.path().join("note.md"), "from a\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    // свои правки зеркала не уходят, но синк считается удавшимся (код 0)
    std::fs::write(b.path().join("local.md"), "only here\n").unwrap();
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    assert_eq!(
        std::fs::read_to_string(b.path().join("note.md")).unwrap(),
        "from a\n"
    );
    assert!(b.path().join(".selfsync/read-only").exists());
    assert!(!a.path().join(".selfsync/read-only").exists());
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert!(!a.path().join("local.md").exists());
    // повторный запуск — тот же исход, файл на месте
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    assert!(b.path().join("local.md").exists());
    // создать ссылку подключения с зеркала нельзя
    let r = runner::command(
        b.path(),
        &srv.url,
        Some(cb.token.clone()),
        "mirror",
        UiCommand::CreateJoin {
            name: "x".into(),
            read_only: false,
            handoff: false,
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(&r, UiResult::Error { code, .. } if code == "read_only"),
        "{r:?}"
    );
}

fn with_hook(command: String, timeout: Duration) -> Options {
    Options {
        hook: Some(selfsync_cli::hook::HookConfig { command, timeout }),
        ..once(None)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_runs_after_changes_with_env() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "hook", "a");
    let (b, cb) = folder(&srv, "hook", "b");
    let out = tempfile::tempdir().unwrap();
    let marker = out.path().join("marker");
    let cmd = format!(
        "printf '%s %s %s\\n' \"$SELFSYNC_PULLED\" \"$SELFSYNC_PUSHED\" \"$(pwd)\" > '{m}'; \
         cat \"$SELFSYNC_CHANGES_FILE\" >> '{m}'; test \"$SELFSYNC_DIR\" = \"$(pwd)\"",
        m = marker.display()
    );
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    std::fs::create_dir_all(a.path().join("dir")).unwrap();
    std::fs::write(a.path().join("dir/n.md"), "x\n").unwrap();
    std::fs::write(a.path().join("top.md"), "y\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    let r = runner::run(
        b.path(),
        &cb,
        with_hook(cmd.clone(), Duration::from_secs(30)),
    )
    .await
    .unwrap();
    assert_eq!(r, Outcome::Synced);
    let text = std::fs::read_to_string(&marker).unwrap();
    let mut lines = text.lines();
    let head = lines.next().unwrap();
    let canon = b.path().canonicalize().unwrap();
    assert_eq!(head, format!("3 0 {}", canon.display()), "{text}");
    let paths: Vec<&str> = lines.collect();
    assert_eq!(paths, ["dir", "dir/n.md", "top.md"]);
    // пустой цикл — хук не запускается
    std::fs::remove_file(&marker).unwrap();
    let r = runner::run(
        b.path(),
        &cb,
        with_hook(cmd.clone(), Duration::from_secs(30)),
    )
    .await
    .unwrap();
    assert_eq!(r, Outcome::Synced);
    assert!(!marker.exists());
    // своя отправка — тоже повод
    std::fs::write(b.path().join("from-b.md"), "z\n").unwrap();
    runner::run(b.path(), &cb, with_hook(cmd, Duration::from_secs(30)))
        .await
        .unwrap();
    let text = std::fs::read_to_string(&marker).unwrap();
    assert!(text.starts_with("0 1 "), "{text}");
    assert!(text.lines().any(|l| l == "from-b.md"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_failure_and_timeout_do_not_stop_sync() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "hookfail", "a");
    let out = tempfile::tempdir().unwrap();
    let marker = out.path().join("late");
    std::fs::write(a.path().join("one.md"), "1\n").unwrap();
    let r = runner::run(
        a.path(),
        &ca,
        with_hook("exit 3".into(), Duration::from_secs(30)),
    )
    .await
    .unwrap();
    assert_eq!(r, Outcome::Synced, "код хука на исход не влияет");
    // таймаут: хук и его дочерние процессы убиты, синк завершён
    std::fs::write(a.path().join("two.md"), "2\n").unwrap();
    let cmd = format!("(sleep 3; touch '{}') & wait", marker.display());
    let t = std::time::Instant::now();
    let r = runner::run(a.path(), &ca, with_hook(cmd, Duration::from_millis(300)))
        .await
        .unwrap();
    assert_eq!(r, Outcome::Synced);
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(!marker.exists(), "дочерний процесс хука тоже остановлен");
}

#[tokio::test]
async fn exec_runs_coalesce_while_hook_is_busy() {
    use selfsync_cli::hook::{Batch, Hook, HookConfig};
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".selfsync")).unwrap();
    let log = dir.path().join("runs.log");
    let cmd = format!(
        "sleep 0.5; echo \"$SELFSYNC_PULLED $(tr '\\n' ' ' < \"$SELFSYNC_CHANGES_FILE\")\" >> '{}'",
        log.display()
    );
    let hook = Hook::start(
        dir.path(),
        HookConfig {
            command: cmd,
            timeout: Duration::from_secs(10),
        },
    );
    let batch = |n: u64, p: &str| Batch {
        pulled: n,
        pushed: 0,
        paths: [p.to_owned()].into(),
    };
    hook.send(batch(1, "a.md"));
    tokio::time::sleep(Duration::from_millis(150)).await;
    // два цикла, пока первый хук работает, — один повторный запуск
    hook.send(batch(2, "b.md"));
    hook.send(batch(3, "c.md"));
    hook.finish().await;
    let runs = std::fs::read_to_string(&log).unwrap();
    assert_eq!(runs, "1 a.md \n5 b.md c.md \n", "{runs}");
}

#[test]
fn git_excluded_by_default_for_new_configs() {
    let cfg = Config::default();
    let ex = selfsync_core::exclude::Excludes::new(&cfg.excludes);
    assert!(ex.is_excluded(".git/HEAD"));
    // старый конфиг с явным списком остаётся как был
    let old: Config = toml::from_str("excludes = [\".obsidian/workspace*.json\"]").unwrap();
    assert!(!selfsync_core::exclude::Excludes::new(&old.excludes).is_excluded(".git/HEAD"));
}

async fn vault_cmd(
    dir: &Path,
    cfg: &Config,
    pw: Option<&str>,
    cmd: VaultCommand,
) -> (Outcome, Option<UiResult>) {
    runner::with_vault(dir, cfg, pw.map(str::to_owned), true, cmd)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn history_and_revert() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "hist", "a");
    let (b, cb) = folder(&srv, "hist", "b");
    std::fs::write(a.path().join("x.md"), "v1\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    std::fs::write(a.path().join("x.md"), "v2\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    let (o, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::History {
            path: "x.md".into(),
        }),
    )
    .await;
    assert_eq!(o, Outcome::Synced);
    let Some(UiResult::History { revisions }) = r else {
        panic!("{r:?}")
    };
    let revs: Vec<u64> = revisions.iter().map(|x| x.rev).collect();
    assert_eq!(revs, [2, 1]);
    // размер файла, а не блоба (у блоба ещё заголовок)
    assert!(revisions.iter().all(|x| x.size == 3), "{revisions:?}");
    // откат дожидается цикла синка: второе устройство сразу видит v1
    let (o, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::RestoreRevision {
            path: "x.md".into(),
            rev: 1,
        }),
    )
    .await;
    assert_eq!((o, r), (Outcome::Synced, Some(UiResult::Ok)));
    assert_eq!(
        std::fs::read_to_string(a.path().join("x.md")).unwrap(),
        "v1\n"
    );
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    assert_eq!(
        std::fs::read_to_string(b.path().join("x.md")).unwrap(),
        "v1\n"
    );
    // несуществующая ревизия — ошибка с кодом
    let (_, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::RestoreRevision {
            path: "x.md".into(),
            rev: 99,
        }),
    )
    .await;
    assert!(
        matches!(&r, Some(UiResult::Error { code, .. }) if code == "revision_not_found"),
        "{r:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn once_exits_with_use_wait() {
    let srv = server().await;
    let (a, mut ca) = folder(&srv, "wait", "a");
    ca.use_wait = true;
    ca.save(a.path()).unwrap();
    std::fs::write(a.path().join("w.md"), "w\n").unwrap();
    let limit = Duration::from_secs(30);
    let o = tokio::time::timeout(limit, sync(a.path(), &ca))
        .await
        .expect("run --once с use_wait не завершился");
    assert_eq!(o, Outcome::Synced);
    // Команды на движке папки тоже идут циклом `once`.
    let cmd = VaultCommand::Ui(UiCommand::History {
        path: "w.md".into(),
    });
    let (o, r) = tokio::time::timeout(limit, vault_cmd(a.path(), &ca, None, cmd))
        .await
        .expect("команда с use_wait не завершилась");
    assert_eq!(o, Outcome::Synced);
    assert!(matches!(r, Some(UiResult::History { .. })), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn trash_restore_and_purge() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "trash", "a");
    std::fs::write(a.path().join("y.md"), "keep me\n").unwrap();
    std::fs::write(a.path().join("z.md"), "drop me\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    std::fs::remove_file(a.path().join("y.md")).unwrap();
    std::fs::remove_file(a.path().join("z.md")).unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    let (_, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::ListDeleted),
    )
    .await;
    let Some(UiResult::Deleted { items }) = r else {
        panic!("{r:?}")
    };
    let mut paths: Vec<&str> = items.iter().map(|x| x.path.as_str()).collect();
    paths.sort_unstable();
    assert_eq!(paths, ["y.md", "z.md"]);
    assert!(items.iter().all(|x| x.size == 8), "{items:?}");
    let (o, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::RestoreDeleted {
            paths: vec!["y.md".into()],
        }),
    )
    .await;
    assert_eq!(
        (o, r),
        (Outcome::Synced, Some(UiResult::Restored { count: 1 }))
    );
    assert_eq!(
        std::fs::read_to_string(a.path().join("y.md")).unwrap(),
        "keep me\n",
        "восстановленный файл пришёл в том же запуске"
    );
    let (_, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::PurgeDeleted {
            paths: vec!["z.md".into()],
            seqs: Vec::new(),
        }),
    )
    .await;
    assert_eq!(r, Some(UiResult::Restored { count: 1 }));
    let (_, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::ListDeleted),
    )
    .await;
    assert_eq!(r, Some(UiResult::Deleted { items: vec![] }));
}

#[tokio::test(flavor = "multi_thread")]
async fn conflicts_resolve_mine() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "conf", "a");
    let (b, cb) = folder(&srv, "conf", "b");
    std::fs::write(a.path().join("c.md"), "line\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    std::fs::write(a.path().join("c.md"), "from a\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    std::fs::write(b.path().join("c.md"), "from b\n").unwrap();
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    let (_, r) = vault_cmd(b.path(), &cb, None, VaultCommand::Ui(UiCommand::Conflicts)).await;
    let Some(UiResult::Conflicts { items }) = r else {
        panic!("{r:?}")
    };
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0].path, "c.md");
    let copy = items[0].copy.clone();
    let (o, r) = vault_cmd(
        b.path(),
        &cb,
        None,
        VaultCommand::Resolve {
            id: items[0].id,
            choice: selfsync_core::engine::ConflictChoice::KeepMine,
        },
    )
    .await;
    assert_eq!((o, r), (Outcome::Synced, Some(UiResult::Ok)));
    assert_eq!(
        std::fs::read_to_string(b.path().join("c.md")).unwrap(),
        "from b\n"
    );
    assert!(!b.path().join(&copy).exists(), "копия убрана в корзину");
    // своя версия уже на сервере
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(
        std::fs::read_to_string(a.path().join("c.md")).unwrap(),
        "from b\n"
    );
    let (_, r) = vault_cmd(b.path(), &cb, None, VaultCommand::Ui(UiCommand::Conflicts)).await;
    assert_eq!(r, Some(UiResult::Conflicts { items: vec![] }));
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_vault_commands_need_key() {
    const PW: &str = "correct horse battery staple";
    let srv = server().await;
    let (a, ca) = folder(&srv, "encc", "a");
    std::fs::create_dir_all(a.path().join("dir")).unwrap();
    std::fs::write(a.path().join("dir/s.md"), "secret v1\n").unwrap();
    let enable = Options {
        enable_encryption: true,
        ..once(Some(PW))
    };
    assert_eq!(
        runner::run(a.path(), &ca, enable).await.unwrap(),
        Outcome::Synced
    );
    std::fs::write(a.path().join("dir/s.md"), "secret v2\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    // новое устройство без ключа: до команды не доходит, код «нужен пароль»
    let (c, cc) = folder(&srv, "encc", "c");
    let hist = || {
        VaultCommand::Ui(UiCommand::History {
            path: "dir/s.md".into(),
        })
    };
    let (o, r) = vault_cmd(c.path(), &cc, None, hist()).await;
    assert_eq!((o, r), (Outcome::NeedPassword, None));
    // с паролем — история по открытому имени
    let (o, r) = vault_cmd(c.path(), &cc, Some(PW), hist()).await;
    assert_eq!(o, Outcome::Synced);
    let Some(UiResult::History { revisions }) = r else {
        panic!("{r:?}")
    };
    assert!(revisions.len() >= 2, "{revisions:?}");
    // зашифрованный блоб больше файла на заголовок, content_id, nonce и тег
    let sizes: Vec<u64> = revisions
        .iter()
        .filter(|x| !x.deleted)
        .map(|x| x.size)
        .collect();
    assert!(sizes.iter().all(|&n| n == 10), "{revisions:?}");
    // ключ запомнен: дальше без пароля
    let (o, _) = vault_cmd(c.path(), &cc, None, hist()).await;
    assert_eq!(o, Outcome::Synced);
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_prevents_parallel_run() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "lock", "a");
    let held = selfsync_cli::exec::Exec::new(a.path(), &srv.url, None).unwrap();
    let err = runner::with_vault(
        a.path(),
        &ca,
        None,
        true,
        VaultCommand::Ui(UiCommand::Conflicts),
    )
    .await
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("another process") && msg.contains("systemctl --user stop"),
        "{msg}"
    );
    assert!(runner::run(a.path(), &ca, once(None)).await.is_err());
    drop(held);
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
}

#[tokio::test(flavor = "multi_thread")]
async fn excludes_with_reinclude_from_config() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "reinc", "a");
    let (b, mut cb) = folder(&srv, "reinc", "b");
    cb.excludes = vec![".obsidian/".into(), "!.obsidian/hotkeys.json".into()];
    cb.save(b.path()).unwrap();
    let cb = Config::load(b.path()).unwrap();
    std::fs::create_dir_all(a.path().join(".obsidian")).unwrap();
    std::fs::write(a.path().join(".obsidian/hotkeys.json"), "{}\n").unwrap();
    std::fs::write(a.path().join(".obsidian/app.json"), "{}\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    assert!(b.path().join(".obsidian/hotkeys.json").exists());
    assert!(!b.path().join(".obsidian/app.json").exists());
    // правило убрали из конфига при остановленном клиенте — app.json приходит
    let mut cb = cb;
    cb.excludes = vec![];
    cb.save(b.path()).unwrap();
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    assert!(b.path().join(".obsidian/app.json").exists());
}

fn server_has_recovery(srv: &Server, vault: &str) -> bool {
    let v = srv.state.vault(vault).unwrap();
    let c = v.pool.get().unwrap();
    let rec = selfsync_server::db::vault::meta_blob(&c, "vault_key")
        .unwrap()
        .unwrap_or_default();
    selfsync_core::crypto::has_recovery(&rec)
}

#[tokio::test(flavor = "multi_thread")]
async fn recover_with_phrase_sets_new_password() {
    const PW: &str = "correct horse battery staple";
    const NEW: &str = "a brand new password";
    let srv = server().await;
    let (a, ca) = folder(&srv, "recov", "a");
    std::fs::write(a.path().join("s.md"), "secret\n").unwrap();
    // encrypt --recovery: запись сразу формата 2
    let enable = Options {
        enable_encryption: true,
        recovery: true,
        ..once(Some(PW))
    };
    assert_eq!(
        runner::run(a.path(), &ca, enable).await.unwrap(),
        Outcome::Synced
    );
    assert!(server_has_recovery(&srv, "recov"));
    // recovery create: новая фраза вместо прежней
    let (o, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::CreateRecovery {
            password: PW.into(),
        }),
    )
    .await;
    assert_eq!(o, Outcome::Synced);
    let Some(UiResult::RecoveryPhrase { words }) = r else {
        panic!("{r:?}")
    };
    assert_eq!(words.0.len(), 24);
    // новое устройство без ключа и пароля: вход по фразе
    let (b, cb) = folder(&srv, "recov", "b");
    assert_eq!(sync(b.path(), &cb).await, Outcome::NeedPassword);
    let r = runner::folder_command(
        b.path(),
        &cb,
        UiCommand::Recover {
            phrase: words.0.join(" "),
            new_password: NEW.into(),
            remember: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(r, UiResult::Ok);
    assert!(b.path().join(".selfsync/key").exists(), "ключ запомнен");
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    assert_eq!(
        std::fs::read_to_string(b.path().join("s.md")).unwrap(),
        "secret\n"
    );
    // старый пароль больше не открывает, новый — открывает
    let (c, cc) = folder(&srv, "recov", "c");
    assert_eq!(
        runner::run(c.path(), &cc, once(Some(PW))).await.unwrap(),
        Outcome::Blocked("wrong_password".into())
    );
    let (d, cd) = folder(&srv, "recov", "d");
    assert_eq!(
        runner::run(d.path(), &cd, once(Some(NEW))).await.unwrap(),
        Outcome::Synced
    );
    // a с запомненным ключом продолжает без пароля; фраза жива
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert!(server_has_recovery(&srv, "recov"));
    // recovery remove
    let (_, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::RemoveRecovery {
            password: NEW.into(),
        }),
    )
    .await;
    assert_eq!(r, Some(UiResult::Ok));
    assert!(!server_has_recovery(&srv, "recov"));
}

#[tokio::test(flavor = "multi_thread")]
async fn download_limit_skipped_and_download() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "light", "a");
    let (b, mut cb) = folder(&srv, "light", "b");
    cb.max_download_size = 1000;
    std::fs::write(a.path().join("small.md"), "note\n").unwrap();
    std::fs::write(a.path().join("big.bin"), vec![7u8; 5000]).unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(sync(b.path(), &cb).await, Outcome::Synced);
    assert!(b.path().join("small.md").is_file());
    assert!(!b.path().join("big.bin").exists());
    let (_, r) = vault_cmd(b.path(), &cb, None, VaultCommand::Ui(UiCommand::Skipped)).await;
    let Some(UiResult::Skipped { files }) = r else {
        panic!("{r:?}")
    };
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "big.bin");
    let (o, r) = vault_cmd(
        b.path(),
        &cb,
        None,
        VaultCommand::Ui(UiCommand::Download {
            path: "big.bin".into(),
        }),
    )
    .await;
    assert_eq!((o, r), (Outcome::Synced, Some(UiResult::Ok)));
    assert_eq!(
        std::fs::read(b.path().join("big.bin")).unwrap(),
        vec![7u8; 5000]
    );
    // лимит в конфиге переживает сохранение и не пишется, когда не задан
    cb.save(b.path()).unwrap();
    let text = std::fs::read_to_string(selfsync_cli::config::Config::path(b.path())).unwrap();
    assert!(text.contains("max_download_size = 1000"), "{text}");
    ca.save(a.path()).unwrap();
    let text = std::fs::read_to_string(selfsync_cli::config::Config::path(a.path())).unwrap();
    assert!(!text.contains("max_download_size"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rekey_then_other_folder_needs_password() {
    const PW: &str = "correct horse battery staple";
    let srv = server().await;
    let (a, ca) = folder(&srv, "rekey", "a");
    let (b, cb) = folder(&srv, "rekey", "b");
    std::fs::write(a.path().join("s.md"), "secret\n").unwrap();
    let enable = Options {
        enable_encryption: true,
        ..once(Some(PW))
    };
    assert_eq!(
        runner::run(a.path(), &ca, enable).await.unwrap(),
        Outcome::Synced
    );
    assert_eq!(
        runner::run(b.path(), &cb, once(Some(PW))).await.unwrap(),
        Outcome::Synced
    );
    // неверный пароль — отказ сразу
    let (_, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::Rekey {
            password: "wrong".into(),
            remember: true,
        }),
    )
    .await;
    assert!(
        matches!(&r, Some(UiResult::Error { code, .. }) if code == "wrong_password"),
        "{r:?}"
    );
    let (o, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::Rekey {
            password: PW.into(),
            remember: true,
        }),
    )
    .await;
    assert_eq!((o, r), (Outcome::Synced, Some(UiResult::Ok)));
    // запомненный на b ключ больше не подходит; с паролем — дальше как обычно
    assert_eq!(sync(b.path(), &cb).await, Outcome::NeedPassword);
    std::fs::write(b.path().join("s.md"), "secret from b\n").unwrap();
    assert_eq!(
        runner::run(b.path(), &cb, once(Some(PW))).await.unwrap(),
        Outcome::Synced
    );
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    assert_eq!(
        std::fs::read_to_string(a.path().join("s.md")).unwrap(),
        "secret from b\n"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn server_state_is_kept_for_status() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "stor", "a");
    std::fs::write(a.path().join("x.md"), "x\n").unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    let marker = a.path().join(".selfsync/server.json");
    let read = || -> runner::ServerState {
        serde_json::from_slice(&std::fs::read(&marker).unwrap()).unwrap()
    };
    // Занятое место сервер сообщает и без квоты.
    assert!(read().quota.used > 0);
    assert_eq!(read().storage.verified_at, 0, "verify ещё не запускался");
    selfsync_server::verify::verify_vault(&srv.state.config, "stor", Default::default()).unwrap();
    {
        let v = srv.state.vault("stor").unwrap();
        let c = v.pool.get().unwrap();
        selfsync_server::quota::set_own(
            &c,
            &selfsync_server::quota::Own {
                soft: Some(1),
                hard: Some(selfsync_server::quota::usage(&c).unwrap() + 10),
                ..Default::default()
            },
        )
        .unwrap();
    }
    std::fs::write(a.path().join("big.md"), "y".repeat(100)).unwrap();
    assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    let s = read();
    assert!(s.storage.verified_at > 0 && !s.storage.damaged(), "{s:?}");
    assert_eq!((s.quota.soft, s.quota.held), (1, 1), "{s:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn purge_history_frees_space() {
    let srv = server().await;
    let (a, ca) = folder(&srv, "ph", "a");
    for v in ["v1\n", "v2\n", "v3\n"] {
        std::fs::write(a.path().join("x.md"), v).unwrap();
        assert_eq!(sync(a.path(), &ca).await, Outcome::Synced);
    }
    let (o, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::PurgeHistory {
            path: "x.md".into(),
            before_rev: u64::MAX,
        }),
    )
    .await;
    assert_eq!(
        (o, r),
        (Outcome::Synced, Some(UiResult::Restored { count: 2 }))
    );
    let (_, r) = vault_cmd(
        a.path(),
        &ca,
        None,
        VaultCommand::Ui(UiCommand::History {
            path: "x.md".into(),
        }),
    )
    .await;
    let Some(UiResult::History { revisions }) = r else {
        panic!("{r:?}")
    };
    assert_eq!(revisions.iter().map(|x| x.rev).collect::<Vec<_>>(), [3]);
}

async fn diagnose(dir: &Path, cfg: &Config) -> Vec<(String, String)> {
    let r = runner::folder_command(dir, cfg, UiCommand::Diagnose)
        .await
        .unwrap();
    let UiResult::Diagnosis { checks } = r else {
        panic!("{r:?}")
    };
    checks.into_iter().map(|c| (c.step, c.code)).collect()
}

fn pairs(x: &[(&str, &str)]) -> Vec<(String, String)> {
    x.iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn diagnose_healthy_server() {
    let srv = server().await;
    let (a, mut ca) = folder(&srv, "diag", "a");
    assert_eq!(
        diagnose(a.path(), &ca).await,
        pairs(&[
            ("server", "ok"),
            ("proxy", "ok"),
            ("version", "ok"),
            ("clock", "ok"),
            ("token", "ok"),
            ("body", "ok"),
            ("longpoll", "off"),
        ])
    );
    ca.use_wait = true;
    let d = diagnose(a.path(), &ca).await;
    assert_eq!(
        d.last().unwrap(),
        &("longpoll".into(), "ok".into()),
        "{d:?}"
    );
    // Проверка ничего не синхронизирует.
    assert!(!a.path().join(".selfsync/index.bin").exists());
}

/// Обрыв на большом теле вместо ответа 413: сервер закрывает соединение, не дочитав
/// тело, и ответ до клиента доходит не всегда.
#[tokio::test(flavor = "multi_thread")]
async fn diagnose_connection_cut_on_large_body() {
    use axum::{body::Body, http::Request, middleware::Next};
    for (max_blob_size, want) in [(1 << 20, "server_limit"), (8 << 20, "body_limit")] {
        let dir = tempfile::tempdir().unwrap();
        let mut config = selfsync_server::Config::for_tests(dir.path().to_path_buf());
        config.max_blob_size = max_blob_size;
        let state = AppState::new(config, Mode::Serve);
        let cut = |req: Request<Body>, next: Next| async move {
            // Паника в обработчике рвёт соединение без ответа.
            assert!(req.method() != "PUT", "обрыв соединения для теста");
            next.run(req).await
        };
        let app = selfsync_server::router(state.clone()).layer(axum::middleware::from_fn(cut));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let srv = Server {
            url,
            state,
            _dir: dir,
        };
        let (a, ca) = folder(&srv, "diag", "a");
        let d = diagnose(a.path(), &ca).await;
        assert!(d.contains(&("body".into(), want.into())), "{want}: {d:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn diagnose_finds_typical_problems() {
    // Прокси перед сервером: client_max_body_size 1m и срезанный заголовок версии.
    let proxied = proxy().await;
    let (a, ca) = folder(&proxied, "diag", "a");
    let d = diagnose(a.path(), &ca).await;
    assert!(
        d.contains(&("proxy".into(), "headers_stripped".into())),
        "{d:?}"
    );
    assert!(d.contains(&("body".into(), "body_limit".into())), "{d:?}");
    // Свой лимит файла сервера — не беда прокси.
    let dir = tempfile::tempdir().unwrap();
    let mut config = selfsync_server::Config::for_tests(dir.path().to_path_buf());
    config.max_blob_size = 1 << 20;
    let tiny = serve(config, dir).await;
    let (t, ct) = folder(&tiny, "diag", "t");
    let d = diagnose(t.path(), &ct).await;
    assert!(d.contains(&("body".into(), "server_limit".into())), "{d:?}");

    // Отозванный токен.
    let srv = server().await;
    let (b, cb) = folder(&srv, "diag", "b");
    {
        let c = srv.state.server_pool().unwrap().get().unwrap();
        selfsync_server::db::server::revoke_by_name(&c, Some("diag"), "b").unwrap();
    }
    let d = diagnose(b.path(), &cb).await;
    assert_eq!(
        d.last().unwrap(),
        &("token".into(), "unauthorized".into()),
        "{d:?}"
    );

    // Никто не слушает.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let cc = Config {
        server: format!("http://{closed}"),
        ..cb.clone()
    };
    let d = diagnose(b.path(), &cc).await;
    assert_eq!(d, pairs(&[("server", "refused")]), "{d:?}");
}

/// Сценарий вместо терминала: ответы на вопросы по очереди, всё сказанное — в
/// журнал. `wait` — перед ответом дождаться сигнала (цифры показаны на другой
/// стороне), `signal` — послать его, когда показаны цифры.
struct Script {
    answers: Vec<bool>,
    said: Vec<String>,
    wait: Option<std::sync::mpsc::Receiver<()>>,
    signal: Option<std::sync::mpsc::Sender<()>>,
}

impl Script {
    fn new(answers: Vec<bool>) -> Script {
        Script {
            answers,
            said: vec![],
            wait: None,
            signal: None,
        }
    }

    fn note(&mut self, text: &str) {
        if text.contains("digits")
            && let Some(s) = &self.signal
        {
            let _ = s.send(());
        }
        self.said.push(text.to_owned());
    }
}

impl selfsync_cli::handoff::Prompt for Script {
    fn say(&mut self, text: &str) {
        self.note(text);
    }

    async fn ask(&mut self, question: &str) -> selfsync_cli::handoff::Answer {
        use selfsync_cli::handoff::Answer;
        self.note(question);
        // Сигнала ждёт только первый вопрос («передать?»).
        if let Some(w) = self.wait.take() {
            w.recv_timeout(Duration::from_secs(5))
                .expect("цифры на новом устройстве");
        }
        if !self.answers.is_empty() && self.answers.remove(0) {
            Answer::Yes
        } else {
            Answer::No
        }
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

struct Handoff {
    fresh: tempfile::TempDir,
    cfg: Config,
    given: selfsync_cli::handoff::Exchange,
    got: selfsync_cli::handoff::Exchange,
    src: Script,
    dst: Script,
}

/// Зашифрованный vault на папке A (ключ запомнен) и новое устройство по коду A
/// с передачей ключа. Источник — в своём потоке (ядро не `Send`, а вопрос
/// «передать?» ждёт, пока новое устройство покажет цифры). `qr` — у нового
/// устройства ссылка из QR (`m=`, `h=`), `give` и `agree` — ответы источника и
/// нового устройства.
async fn handoff_pair(srv: &Server, vault: &str, qr: bool, give: &[bool], agree: bool) -> Handoff {
    use selfsync_cli::handoff::{give_key, receive_key};
    use selfsync_cli::runner::Session;
    const PW: &str = "correct horse battery staple";
    let (a, ca) = folder(srv, vault, "a");
    std::fs::write(a.path().join("s.md"), "secret\n").unwrap();
    let enable = Options {
        enable_encryption: true,
        ..once(Some(PW))
    };
    assert_eq!(
        runner::run(a.path(), &ca, enable).await.unwrap(),
        Outcome::Synced
    );
    let tick = Duration::from_millis(30);
    let give = give.to_vec();
    let (code_tx, code_rx) = std::sync::mpsc::channel();
    let (sig_tx, sig_rx) = std::sync::mpsc::channel();
    let source = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            // Ключ — из .selfsync/key, без запуска синка.
            let mut src = Session::for_folder(a.path(), &ca).unwrap();
            let r = src
                .command(UiCommand::CreateJoin {
                    name: "laptop".into(),
                    read_only: false,
                    handoff: true,
                })
                .await
                .unwrap();
            let UiResult::Join {
                code,
                expires_at,
                secret,
                check,
                ..
            } = r
            else {
                panic!("нет кода: {r:?}");
            };
            code_tx
                .send((
                    code.clone(),
                    secret.expect("ключ запомнен — обмен предложен"),
                    check.expect("h"),
                ))
                .unwrap();
            let mut ui = Script::new(give);
            ui.wait = Some(sig_rx);
            let given = give_key(&mut src, &code, expires_at, tick, &mut ui)
                .await
                .unwrap();
            (given, ui)
        })
    });
    let (code, secret, check) = code_rx.recv().unwrap();
    let fresh = tempfile::tempdir().unwrap();
    let UiResult::Token { token, handoff, .. } = runner::command(
        fresh.path(),
        &srv.url,
        None,
        "laptop",
        UiCommand::Redeem {
            code,
            name: "laptop".into(),
        },
    )
    .await
    .unwrap() else {
        panic!("код не погашен");
    };
    let cfg = Config {
        server: srv.url.clone(),
        token: token.clone(),
        vault: vault.into(),
        device_name: "laptop".into(),
        ..Config::default()
    };
    cfg.save(fresh.path()).unwrap();
    let mut dst = Session::new(fresh.path(), &srv.url, Some(token), "laptop").unwrap();
    let mut ui_dst = Script::new(vec![agree]);
    ui_dst.signal = Some(sig_tx);
    let got = receive_key(
        &mut dst,
        handoff.expect("обязательство источника"),
        qr.then_some(secret),
        qr.then_some(check),
        now_ms() + 3_000,
        tick,
        &mut ui_dst,
    )
    .await
    .unwrap();
    let (given, ui_src) = source.join().unwrap();
    Handoff {
        fresh,
        cfg,
        given,
        got,
        src: ui_src,
        dst: ui_dst,
    }
}

/// Шесть цифр из последней строки с цифрами.
fn digits(said: &[String]) -> String {
    let s = said
        .iter()
        .rev()
        .find(|s| s.chars().filter(char::is_ascii_digit).count() >= 6)
        .expect("цифры");
    let d: String = s.chars().filter(char::is_ascii_digit).collect();
    d[d.len() - 6..].to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn join_hands_key_by_qr() {
    use selfsync_cli::handoff::Exchange;
    let srv = server().await;
    let h = handoff_pair(&srv, "hq", true, &[true], true).await;
    assert_eq!(
        (h.given, h.got),
        (Exchange::Done, Exchange::Done),
        "{:?} {:?}",
        h.src.said,
        h.dst.said
    );
    assert!(
        h.src
            .said
            .iter()
            .any(|s| s.contains("connected with the QR code"))
    );
    // Цифры новое устройство показывает и при QR.
    assert!(h.dst.said.iter().any(|s| s.contains("exchange digits")));
    assert!(h.fresh.path().join(".selfsync/key").exists());
    // Пароль не нужен: ключ уже на устройстве.
    assert_eq!(sync(h.fresh.path(), &h.cfg).await, Outcome::Synced);
    assert_eq!(
        std::fs::read_to_string(h.fresh.path().join("s.md")).unwrap(),
        "secret\n"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn join_hands_key_by_typed_code_after_digits() {
    use selfsync_cli::handoff::Exchange;
    let srv = server().await;
    let h = handoff_pair(&srv, "hc", false, &[true], true).await;
    assert_eq!(
        (h.given, h.got),
        (Exchange::Done, Exchange::Done),
        "{:?} {:?}",
        h.src.said,
        h.dst.said
    );
    // Обе стороны показали одни и те же цифры.
    assert_eq!(digits(&h.src.said), digits(&h.dst.said));
    assert_eq!(sync(h.fresh.path(), &h.cfg).await, Outcome::Synced);
}

/// Кодом руками: новое устройство не подтвердило цифры — ключ не принят, даже
/// если источник его отдал.
#[tokio::test(flavor = "multi_thread")]
async fn join_typed_code_needs_confirm_on_new_device() {
    use selfsync_cli::handoff::Exchange;
    let srv = server().await;
    let h = handoff_pair(&srv, "hd", false, &[true], false).await;
    assert_eq!(h.got, Exchange::Refused, "{:?}", h.dst.said);
    assert!(!h.fresh.path().join(".selfsync/key").exists());
    assert_eq!(sync(h.fresh.path(), &h.cfg).await, Outcome::NeedPassword);
}

#[tokio::test(flavor = "multi_thread")]
async fn join_declined_leaves_password() {
    use selfsync_cli::handoff::Exchange;
    let srv = server().await;
    let h = handoff_pair(&srv, "hn", true, &[false], true).await;
    assert_eq!((h.given, h.got), (Exchange::Refused, Exchange::Refused));
    assert!(!h.fresh.path().join(".selfsync/key").exists());
    assert_eq!(sync(h.fresh.path(), &h.cfg).await, Outcome::NeedPassword);
}

/// «Не передавать» и «отозвать»: подключившееся устройство теряет доступ.
#[tokio::test(flavor = "multi_thread")]
async fn join_declined_then_revoked() {
    use selfsync_cli::handoff::Exchange;
    let srv = server().await;
    let h = handoff_pair(&srv, "hr", true, &[false, true], true).await;
    assert_eq!((h.given, h.got), (Exchange::Refused, Exchange::Refused));
    assert!(
        h.src.said.iter().any(|s| s.contains("revoked")),
        "{:?}",
        h.src.said
    );
    assert!(
        // Обмен отменён (404) или устройство уже отозвано (401) — смотря что раньше.
        h.dst
            .said
            .iter()
            .any(|s| s.starts_with("the key did not arrive")),
        "отказ дошёл до нового устройства: {:?}",
        h.dst.said
    );
    assert!(matches!(
        sync(h.fresh.path(), &h.cfg).await,
        Outcome::Blocked(_)
    ));
}
