//! Один цикл синка: скан → (проверка режима) → push → pull → push.

use super::api;
use super::crypto_flow::{self, check_state, verify_keys};
use super::ctx::{Ctx, SyncError, SyncResult};
use super::pull::pull;
use super::push::push;
use super::scan::scan;
use super::types::{LogLevel, Notice, SyncState};
use crate::{tr, trs};

/// `require_encryption`: до скана и отправки узнать, есть ли у vault'а ключ. Нет —
/// включить шифрование, если его ждут (тогда проход начнётся заново уже с ключом),
/// иначе пауза `encryption_required`: открытый текст не уходит на сервер.
async fn require_key(cx: &Ctx) -> SyncResult<()> {
    let peek = api::changes(cx, cx.with(|s| s.index.last_seq), 1).await?;
    let keyed = peek.vault.as_ref().is_some_and(|vs| vs.key_version != 0);
    if let Some(vs) = &peek.vault {
        check_state(cx, vs).await?;
    }
    if keyed || cx.with(|s| s.encrypted() || s.index.migration.is_some()) {
        return Ok(());
    }
    let pending = cx.with_mut(|s| if s.read_only { None } else { s.enable.take() });
    let Some((password, remember, recovery)) = pending else {
        return Err(SyncError::Paused("encryption_required".into()));
    };
    crypto_flow::enable(cx, password, remember, recovery).await?;
    Err(SyncError::Restart)
}

/// Возвращает, изменилось ли что-нибудь (для адаптивного опроса).
pub(crate) async fn run_cycle(cx: &Ctx) -> SyncResult<bool> {
    cx.set_status(|st| {
        st.state = SyncState::Syncing;
        st.reason = None;
        st.done = 0;
        st.total = 0;
    });
    let mut changed = false;
    for _attempt in 0..4 {
        match one_pass(cx).await {
            Ok(c) => {
                changed |= c;
                return Ok(changed);
            }
            Err(SyncError::Restart) => {
                changed = true;
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(changed)
}

async fn one_pass(cx: &Ctx) -> SyncResult<bool> {
    if cx.with(|s| s.encrypted() && s.keys.is_none()) {
        return Err(SyncError::Paused("need_password".into()));
    }
    if cx.with(|s| s.keys.is_some()) {
        verify_keys(cx).await?;
    }
    // Прерванная миграция на шифрование продолжается первой.
    if cx.with(|s| s.index.migration.is_some()) {
        crypto_flow::migrate(cx).await?;
    }
    if cx.with(|s| s.cfg.require_encryption && !s.encrypted()) {
        require_key(cx).await?;
    }
    if cx.with_mut(|s| std::mem::take(&mut s.rules_changed)) {
        let (forgot, replay) = cx.with_mut(|s| {
            s.excludes = super::ctx::build_excludes(&s.cfg);
            let forgot = s.index.files.keys().filter(|k| s.is_excluded(k)).count();
            (forgot, s.apply_rules())
        });
        if forgot > 0 {
            cx.log(
                LogLevel::Info,
                tr!(
                    "exclusions: paths forgotten: {forgot} (nothing changes on the server)",
                    "исключения: забыто путей {forgot} (на сервере ничего не меняется)"
                ),
            );
        }
        if replay {
            cx.log(
                LogLevel::Info,
                trs!(
                    "exclusions became narrower: reading the server's change log from the start",
                    "исключения сузились: журнал сервера перечитывается с начала"
                ),
            );
        }
        cx.save().await?;
    }
    let mut changed = false;
    if cx.with(|s| !s.download_queue.is_empty()) {
        changed |= super::pull::download_requested(cx).await?;
    }
    for temp in cx.with_mut(|s| std::mem::take(&mut s.stale_temps)) {
        cx.delete_temp(&temp).await?;
    }
    scan(cx).await?;
    for _round in 0..3 {
        let mut pushed = false;
        if cx.with(|s| s.index.pending_count() > 0 && !s.read_only) {
            // Перед отправкой — режим vault'а (не слать открытый текст в зашифрованный).
            let peek = api::changes(cx, cx.with(|s| s.index.last_seq), 1).await?;
            if let Some(vs) = &peek.vault {
                check_state(cx, vs).await?;
            }
            if !cx.with(|s| s.read_only) {
                match push(cx).await {
                    Ok(c) => {
                        changed |= c;
                        pushed = c;
                    }
                    // Старый сервер не сообщает режим в VaultState: узнали по отказу.
                    Err(SyncError::ReadOnly) => {
                        cx.log(
                            LogLevel::Info,
                            trs!(
                                "read-only device: sending is off",
                                "устройство только для чтения: отправка отключена"
                            ),
                        );
                        cx.with_mut(|s| s.set_read_only(None));
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        changed |= pull(cx).await?;
        // Подтверждение удалений с сервера действует на один pull.
        cx.with_mut(|s| s.allow_remote_deletes = false);
        // Ждут только файлы без места на сервере — до следующего цикла.
        let only_held = !pushed && cx.with(|s| s.quota_hold.is_some());
        if only_held || cx.with(|s| s.index.pending_count() == 0 || s.read_only) {
            break;
        }
    }
    let (read_only, pending) = cx.with(|s| (s.read_only, s.index.pending_count()));
    // Включение шифрования — на актуальном vault'е.
    if let Some((password, remember, recovery)) = cx.with_mut(|s| s.enable.take()) {
        if read_only {
            cx.notify(read_only_error());
        } else {
            crypto_flow::enable(cx, password, remember, recovery).await?;
        }
    }
    if let Some((password, remember)) = cx.with_mut(|s| s.rekey.take()) {
        if read_only {
            cx.notify(read_only_error());
        } else {
            crypto_flow::rekey(cx, password, remember).await?;
        }
    }
    if !read_only {
        super::repair::offer_wanted(cx).await?;
    }
    let storage = cx.with(|s| s.status.storage);
    let first = cx.with_mut(|s| {
        let first = storage.damaged() && !s.storage_notified;
        s.storage_notified = storage.damaged();
        first
    });
    if first {
        cx.notify(Notice::StorageDamaged {
            damaged: storage.damaged,
            server_problem: storage.server_problem,
        });
    }
    let q = cx.with(|s| s.status.quota);
    let first = cx.with_mut(|s| {
        let over = q.soft > 0 && q.used >= q.soft;
        let first = over && !s.quota_soft_notified;
        s.quota_soft_notified = over;
        first
    });
    if first {
        cx.notify(Notice::QuotaSoft {
            used: q.used,
            soft: q.soft,
        });
    }
    if read_only && pending > 0 && !cx.with(|s| s.read_only_notified) {
        cx.with_mut(|s| s.read_only_notified = true);
        cx.notify(Notice::ReadOnly {
            pending: u32::try_from(pending).unwrap_or(u32::MAX),
        });
    }
    cx.save().await?;
    Ok(changed)
}

/// Отказ в действии, которое меняет vault, на устройстве только для чтения.
pub(crate) fn read_only_error() -> Notice {
    Notice::Error {
        code: "read_only".into(),
        message: SyncError::ReadOnly.to_string(),
    }
}
