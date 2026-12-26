//! Sans-IO движок синка: `engine.handle(now, event) -> Vec<Action>`.
//!
//! Движок не делает ввода-вывода и не читает часы: время приходит с каждым событием,
//! а файлы, сеть и таймеры — через действия, которые выполняет исполнитель (TS в
//! плагине, tokio в CLI, фейковое окружение в симуляции). Поэтому одна логика
//! работает везде и детерминированно тестируется.

mod api;
mod commands;
mod crypto_flow;
mod ctx;
mod diagnose;
mod handoff;
mod pull;
mod push;
mod repair;
mod resolve;
mod runtime;
mod scan;
mod sync;
mod tags;
mod transfer;
pub mod types;

use crate::tr;
use std::cell::RefCell;
use std::rc::Rc;

pub use api::{base64url, base64url_decode};
use ctx::{Ctx, State, build_excludes};
pub use ctx::{SyncError, TEMP_SUFFIX};
use runtime::{Hub, Task, poll_task};
pub use types::*;

use crate::hash::Hash;
use crate::index::Index;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Sync,
    Wait,
    Unlock,
    Password,
    Resolve,
    Command,
}

pub struct Engine {
    hub: Rc<Hub>,
    st: Rc<RefCell<State>>,
    tasks: Vec<(Kind, Task)>,
    index_reset: bool,
}

impl Engine {
    /// Движок из сохранённого снимка индекса. Повреждённый снимок — безопасная
    /// первичная сверка (ничего локального не удаляется).
    pub fn new(config: EngineConfig, index: Option<&[u8]>) -> Engine {
        let (idx, reset) = match index {
            None => (Index::new(), false),
            Some(b) => match Index::decode(b) {
                Ok(i) => (i, false),
                Err(_) => (Index::new(), true),
            },
        };
        let mut st = State::new(config, idx);
        // Снимок с диска уже записан: тот же снимок не писать заново. Старый формат
        // кодируется иначе — его перепишет первое же сохранение.
        if let Some(b) = index.filter(|_| !reset) {
            st.saved_index = Some(Hash::of(b));
        }
        Engine {
            hub: Hub::new(),
            st: Rc::new(RefCell::new(st)),
            tasks: Vec::new(),
            index_reset: reset,
        }
    }

    fn ctx(&self) -> Ctx {
        Ctx {
            hub: Rc::clone(&self.hub),
            st: Rc::clone(&self.st),
        }
    }

    /// Обрабатывает событие и возвращает действия для исполнителя.
    pub fn handle(&mut self, now: i64, event: Event) -> Vec<Action> {
        {
            let mut s = self.st.borrow_mut();
            // Часы клиента могут прыгать — внутреннее время только растёт.
            if now > s.now {
                s.now = now;
            }
        }
        self.on_event(event);
        self.run();
        self.hub.take_outbox()
    }

    fn spawn(&mut self, kind: Kind, f: impl std::future::Future<Output = ()> + 'static) {
        self.tasks.push((kind, Box::pin(f)));
    }

    fn running(&self, kind: Kind) -> bool {
        self.tasks.iter().any(|(k, _)| *k == kind)
    }

    fn on_event(&mut self, event: Event) {
        let cx = self.ctx();
        let now = cx.now();
        let debounce = cx.with(|s| i64::try_from(s.cfg.debounce_ms).unwrap_or(2500));
        let touch = |s: &mut State| {
            s.last_activity = now;
            s.poll_interval = s.cfg.poll_active_ms;
            s.sync_due = Some(now + debounce);
        };
        match event {
            Event::Start { key } => {
                cx.with_mut(|s| {
                    s.started = true;
                    s.need_full_scan = true;
                    s.sync_due = Some(now);
                    s.last_activity = now;
                });
                if let Some(k) = key {
                    crypto_flow::set_remembered(&cx, &k);
                }
                if self.index_reset {
                    self.index_reset = false;
                    cx.notify(Notice::IndexReset);
                }
                cx.set_status(|st| st.state = SyncState::Idle);
            }
            Event::UseKey { key } => crypto_flow::set_remembered(&cx, &key),
            Event::Tick => {}
            Event::SyncNow => cx.with_mut(|s| {
                s.need_full_scan = true;
                s.sync_due = Some(now);
                s.backoff_ms = 0;
                s.reset_wait();
                if s.blocked
                    .as_deref()
                    .is_some_and(|b| b != "wrong_password" && b != "encryption_mismatch")
                {
                    s.blocked = None;
                }
                if s.paused.as_deref() == Some("encryption_started") {
                    s.paused = None;
                }
            }),
            Event::Changed { path } | Event::Deleted { path } => cx.with_mut(|s| {
                s.dirty.insert(path);
                touch(s);
            }),
            Event::Renamed { from, to } => cx.with_mut(|s| {
                s.renames.push((from, to));
                touch(s);
            }),
            Event::Visible => cx.with_mut(|s| {
                s.visible = true;
                let since = now - s.last_full_scan;
                if s.last_full_scan == 0
                    || since >= i64::try_from(s.cfg.visible_scan_min_ms).unwrap_or(i64::MAX)
                {
                    s.need_full_scan = true;
                }
                // После сна сеть могла вернуться: long-poll пробуем сразу.
                s.reset_wait();
                s.sync_due = Some(now);
                s.poll_interval = s.cfg.poll_active_ms;
            }),
            Event::Hidden => cx.with_mut(|s| {
                s.visible = false;
                s.next_poll = None;
                // На мобильных приложение вот-вот усыпят: сбросить очередь сейчас.
                if !s.dirty.is_empty() || !s.renames.is_empty() || s.index.pending_count() > 0 {
                    s.sync_due = Some(now);
                }
            }),
            Event::Done { id, result } => {
                self.hub.deliver(id, result);
            }
            Event::Password { password, remember } => {
                if !self.running(Kind::Unlock) {
                    let c = cx.clone();
                    self.spawn(Kind::Unlock, async move {
                        if let Err(e) = crypto_flow::unlock(&c, password, remember).await {
                            c.log(LogLevel::Warn, tr!("password: {e}", "пароль: {e}"));
                            c.notify(Notice::Error {
                                code: "unlock_failed".into(),
                                message: e.to_string(),
                            });
                        }
                    });
                }
            }
            Event::EnableEncryption {
                password,
                remember,
                recovery,
            } => cx.with_mut(|s| {
                s.enable = Some((password, remember, recovery));
                s.sync_due = Some(now);
            }),
            Event::ChangePassword { .. } if cx.with(|s| s.read_only) => {
                cx.notify(sync::read_only_error());
            }
            Event::ChangePassword { old, new } => {
                let c = cx.clone();
                self.spawn(Kind::Password, async move {
                    if let Err(e) = crypto_flow::change_password(&c, old, new).await {
                        c.notify(Notice::Error {
                            code: "change_password_failed".into(),
                            message: e.to_string(),
                        });
                    }
                });
            }
            Event::Resolve { id, choice } => {
                let c = cx.clone();
                self.spawn(Kind::Resolve, async move {
                    if let Err(e) = commands::resolve_choice(&c, id, choice).await {
                        c.log(
                            LogLevel::Warn,
                            tr!("conflict resolution: {e}", "решение конфликта: {e}"),
                        );
                    }
                });
            }
            Event::Command { req, command } => {
                let c = cx.clone();
                self.spawn(Kind::Command, async move {
                    commands::run(&c, req, command).await
                });
            }
            Event::Configure { config } => cx.with_mut(|s| {
                // Новые исключения вступают в силу в начале следующего цикла (см.
                // `rules_changed`): идущий цикл доработает по старым.
                s.rules_changed |= build_excludes(&config) != s.excludes
                    || config.max_download_size != s.index.max_download;
                s.no_merge = crate::exclude::Excludes::new(&config.no_merge);
                s.cfg = config;
                s.need_full_scan = true;
                s.sync_due = Some(now);
                s.reset_wait();
            }),
        }
    }

    /// Крутит задачи, пока они продвигаются; планирует новые циклы.
    fn run(&mut self) {
        for _ in 0..64 {
            let mut progressed = false;
            let mut i = 0;
            while i < self.tasks.len() {
                if poll_task(&mut self.tasks[i].1) {
                    drop(self.tasks.swap_remove(i));
                    progressed = true;
                } else {
                    i += 1;
                }
            }
            if self.schedule() {
                progressed = true;
            }
            if !progressed {
                break;
            }
        }
        self.emit_wake();
    }

    /// Запускает цикл синка или long-poll, если пора. Возвращает, запущено ли что-то.
    fn schedule(&mut self) -> bool {
        let cx = self.ctx();
        let (started, blocked, paused_pw, now, due, next_poll) = cx.with(|s| {
            (
                s.started,
                s.blocked.is_some(),
                s.paused.as_deref() == Some("need_password") && s.keys.is_none(),
                s.now,
                s.sync_due,
                s.next_poll,
            )
        });
        if !started || blocked {
            return false;
        }
        let limited = cx.with_mut(|s| match s.rate_limited_until {
            Some(u) if u > now => true,
            Some(_) => {
                s.rate_limited_until = None;
                false
            }
            None => false,
        });
        if limited {
            return false;
        }
        let mut spawned = false;
        let due_now = due.is_some_and(|d| d <= now) || next_poll.is_some_and(|p| p <= now);
        if due_now && !self.running(Kind::Sync) && !paused_pw {
            let c = cx.clone();
            cx.with_mut(|s| {
                s.sync_due = None;
                s.next_poll = None;
                s.sync_running = true;
            });
            self.spawn(Kind::Sync, async move { sync_task(c).await });
            spawned = true;
        }
        let want_wait = cx.with(|s| {
            s.cfg.use_wait
                && !s.wait_disabled
                && s.wait_retry_at.is_none_or(|t| t <= now)
                && s.visible
                && s.index.initial_done
                && s.paused.is_none()
                && !s.sync_running
        });
        if want_wait && !self.running(Kind::Wait) && !self.running(Kind::Sync) {
            cx.with_mut(|s| s.wait_retry_at = None);
            let c = cx.clone();
            self.spawn(Kind::Wait, async move { wait_task(c).await });
            spawned = true;
        }
        spawned
    }

    fn emit_wake(&mut self) {
        let wake = {
            let s = self.st.borrow();
            let w = s
                .sync_due
                .into_iter()
                .chain(s.next_poll)
                .chain(
                    s.wait_retry_at
                        .filter(|&t| t > s.now && s.cfg.use_wait && s.visible),
                )
                .min();
            // Под ограничением 429 будить не раньше его конца.
            match (w, s.rate_limited_until) {
                (Some(w), Some(u)) => Some(w.max(u)),
                (w, _) => w,
            }
        };
        let changed = {
            let mut s = self.st.borrow_mut();
            if s.wake_at != wake {
                s.wake_at = wake;
                true
            } else {
                false
            }
        };
        if changed && let Some(at) = wake {
            self.hub.emit(Action::Wake { at });
        }
    }

    /// Текущий статус.
    pub fn status(&self) -> SyncStatus {
        self.st.borrow().status.clone()
    }

    /// Снимок индекса (для тестов и диагностики).
    pub fn index(&self) -> Index {
        self.st.borrow().index.clone()
    }

    /// Ничего не выполняется и не ожидает ответа (кроме long-poll).
    pub fn is_idle(&self) -> bool {
        self.tasks.iter().all(|(k, _)| *k == Kind::Wait)
    }

    /// Когда движок хочет следующий `Tick`.
    pub fn next_wake(&self) -> Option<i64> {
        self.st.borrow().wake_at
    }

    /// Есть ли локальные изменения, ещё не отправленные на сервер.
    pub fn has_pending(&self) -> bool {
        let s = self.st.borrow();
        !s.dirty.is_empty() || !s.renames.is_empty() || s.index.pending_count() > 0
    }
}

async fn sync_task(cx: Ctx) {
    let res = sync::run_cycle(&cx).await;
    let now = cx.now();
    let mut notice = None;
    cx.with_mut(|s| {
        s.sync_running = false;
        let more_local = !s.dirty.is_empty() || !s.renames.is_empty();
        match &res {
            Ok(changed) => {
                s.backoff_ms = 0;
                s.paused = None;
                s.status.state = SyncState::Idle;
                s.status.reason = None;
                s.status.retry_at = 0;
                s.status.last_sync = now;
                let recent = now - s.last_activity < 120_000;
                if *changed || recent {
                    s.poll_interval = s.cfg.poll_active_ms;
                } else {
                    s.poll_interval = (s.poll_interval.saturating_mul(2))
                        .min(s.cfg.poll_idle_max_ms)
                        .max(s.cfg.poll_active_ms);
                }
            }
            Err(e) => {
                let (state, reason, retry) = match e {
                    SyncError::Network(_) => (SyncState::Offline, "offline".to_owned(), true),
                    SyncError::RateLimited { retry_after_s } => {
                        s.rate_limit(now, *retry_after_s);
                        s.sync_due = s.rate_limited_until;
                        (SyncState::Error, "rate_limited".to_owned(), false)
                    }
                    SyncError::Server { .. } => (SyncState::Error, "server_error".to_owned(), true),
                    SyncError::Unauthorized => {
                        s.blocked = Some("unauthorized".into());
                        notice = Some(Notice::Unauthorized);
                        (SyncState::Blocked, "unauthorized".to_owned(), false)
                    }
                    SyncError::ProtoUnsupported(v) => {
                        s.blocked = Some("proto_unsupported".into());
                        notice = Some(Notice::ProtocolUnsupported { supported: *v });
                        (SyncState::Blocked, "proto_unsupported".to_owned(), false)
                    }
                    SyncError::Paused(r) => {
                        s.paused = Some(r.clone());
                        let st = if r == "need_password" {
                            SyncState::NeedPassword
                        } else {
                            SyncState::Idle
                        };
                        (st, r.clone(), false)
                    }
                    SyncError::Blocked(r) => {
                        s.blocked = Some(r.clone());
                        (SyncState::Blocked, r.clone(), false)
                    }
                    other => (SyncState::Error, format!("{other}"), true),
                };
                s.status.state = state;
                s.status.reason = Some(reason);
                if retry {
                    s.backoff_ms = (s.backoff_ms.saturating_mul(2)).clamp(5_000, 300_000);
                    s.sync_due = Some(now + i64::try_from(s.backoff_ms).unwrap_or(300_000));
                }
            }
        }
        if s.blocked.is_none() {
            if more_local && s.sync_due.is_none() {
                s.sync_due = Some(now + i64::try_from(s.cfg.debounce_ms).unwrap_or(2500));
            }
            // Опрос — только пока приложение на переднем плане.
            if s.visible {
                let interval = if s.cfg.use_wait && !s.wait_disabled {
                    s.cfg.poll_idle_max_ms
                } else {
                    s.poll_interval
                };
                s.next_poll = Some(now + i64::try_from(interval).unwrap_or(i64::MAX / 2));
            }
        }
    });
    if let Err(e) = &res
        && !matches!(e, SyncError::Network(_) | SyncError::Paused(_))
    {
        cx.log(LogLevel::Warn, tr!("sync: {e}", "синк: {e}"));
    }
    if let Some(n) = notice {
        cx.notify(n);
    }
    // Что сделал цикл (и при ошибке: тронутое уже тронуто).
    let (pulled, pushed) =
        cx.with_mut(|s| (std::mem::take(&mut s.pulled), std::mem::take(&mut s.pushed)));
    if !pulled.is_empty() || !pushed.is_empty() {
        cx.notify(Notice::Synced {
            pulled: pulled.into_iter().collect(),
            pushed: pushed.into_iter().collect(),
        });
    }
    let (kept_local, kept_remote) = cx.with_mut(|s| {
        (
            std::mem::take(&mut s.kept_local),
            std::mem::take(&mut s.kept_remote),
        )
    });
    if !kept_local.is_empty() || !kept_remote.is_empty() {
        cx.notify(Notice::SettingsOverwritten {
            kept_local: kept_local.into_iter().collect(),
            kept_remote: kept_remote.into_iter().collect(),
        });
    }
    cx.set_status(|_| {});
}

/// Long-poll `/v1/wait`: будит синк, как только на сервере что-то изменилось. Если
/// сервер отвечает мгновенно (CGI), переключается на обычный опрос.
async fn wait_task(cx: Ctx) {
    loop {
        let (go, since, t0) = cx.with(|s| {
            (
                s.visible && s.cfg.use_wait && !s.wait_disabled && s.blocked.is_none(),
                s.index.last_seq,
                s.now,
            )
        });
        if !go {
            return;
        }
        match api::wait(&cx, since, 25).await {
            Ok(vs) => {
                let now = cx.now();
                cx.with_mut(|s| {
                    s.wait_retry_at = None;
                    s.wait_backoff_ms = 0;
                });
                if vs.seq > since {
                    cx.with_mut(|s| s.sync_due = Some(now));
                    return;
                }
                if now - t0 < 1000 {
                    cx.with_mut(|s| s.wait_disabled = true);
                    return;
                }
            }
            Err(SyncError::RateLimited { retry_after_s }) => {
                let now = cx.now();
                cx.with_mut(|s| s.rate_limit(now, retry_after_s));
                cx.set_status(|_| {});
                return;
            }
            // Обрыв (сон ноутбука, смена сети): повторить позже с бэкоффом, а не
            // отключать long-poll до перезапуска.
            Err(SyncError::Network(_)) => {
                let now = cx.now();
                cx.with_mut(|s| {
                    s.wait_backoff_ms = s.wait_backoff_ms.saturating_mul(2).clamp(5_000, 300_000);
                    s.wait_retry_at =
                        Some(now + i64::try_from(s.wait_backoff_ms).unwrap_or(300_000));
                });
                return;
            }
            Err(_) => {
                cx.with_mut(|s| s.wait_disabled = true);
                return;
            }
        }
    }
}
