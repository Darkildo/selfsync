//! Подписи записей зашифрованного vault'а (протокол 1.6, F19).
//!
//! Каждая операция несёт подпись записи, которую она создаст на сервере
//! ([`VaultKeys::entry_tag`]); сервер хранит её непрозрачно и отдаёт обратно в
//! `Entry`/`Revision`. Клиент проверяет подпись и не применяет запись, которую
//! сервер подменил: чужое содержимое под путём, поддельное удаление или
//! переименование, старая версия под видом новой.
//!
//! Подпись обязательна для записей поколения ключа не ниже `Index::tags_from`
//! (запись ключа формата 4); в остальных vault'ах проверяется, если она есть.

use crate::{tr, trs};
use selfsync_proto::v1 as pb;

use super::ctx::State;
use crate::crypto::{EntryKind, TagFields, VaultKeys};
use crate::hash::Hash;
use crate::path::path_epoch;

/// Источник переименования: папка ли он и хэш его блоба на сервере.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RenameSrc {
    pub folder: bool,
    pub hash: Option<Hash>,
}

/// Подписать операцию ключами `keys` (открытый путь или нет ключей — без подписи).
pub(crate) fn sign(keys: Option<&VaultKeys>, kind: &mut pb::op::Kind, src: Option<RenameSrc>) {
    let Some(k) = keys else { return };
    let tag = |f: TagFields<'_>| -> Vec<u8> {
        if f.path.encrypted {
            k.entry_tag(&f).to_vec()
        } else {
            Vec::new()
        }
    };
    match kind {
        pb::op::Kind::Put(p) => {
            let Some(path) = p.path.as_ref() else { return };
            p.tag = tag(TagFields {
                path,
                kind: EntryKind::File,
                hash: &p.hash,
                base_rev: p.base_rev,
                renamed_from: None,
                renamed_to: None,
            });
        }
        pb::op::Kind::Delete(d) => {
            let Some(path) = d.path.as_ref() else { return };
            d.tag = tag(TagFields {
                path,
                kind: EntryKind::Deleted,
                hash: &[],
                base_rev: d.base_rev,
                renamed_from: None,
                renamed_to: None,
            });
        }
        pb::op::Kind::Mkdir(m) => {
            let Some(path) = m.path.as_ref() else { return };
            m.tag = tag(TagFields {
                path,
                kind: EntryKind::Folder,
                hash: &[],
                base_rev: 0,
                renamed_from: None,
                renamed_to: None,
            });
        }
        pb::op::Kind::Rename(r) => {
            let (Some(from), Some(to)) = (r.from.as_ref(), r.to.as_ref()) else {
                return;
            };
            let src = src.unwrap_or(RenameSrc {
                folder: false,
                hash: None,
            });
            let hash = src.hash.map(|h| h.to_vec()).unwrap_or_default();
            let new_tag = tag(TagFields {
                path: to,
                kind: if src.folder {
                    EntryKind::Folder
                } else {
                    EntryKind::File
                },
                hash: &hash,
                base_rev: r.base_rev,
                renamed_from: Some(from),
                renamed_to: None,
            });
            let from_tag = tag(TagFields {
                path: from,
                kind: EntryKind::Deleted,
                hash: &[],
                base_rev: r.base_rev,
                renamed_from: None,
                renamed_to: Some(to),
            });
            r.tag = new_tag;
            r.from_tag = from_tag;
        }
    }
}

/// Почему запись не принята.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bad {
    /// Подпись не сходится или её нет там, где она обязательна.
    Tag,
    /// Подпись верна, но запись сделана от ревизии старше нашей: сервер выдаёт
    /// старую версию за новую.
    Rollback,
}

/// Обязательна ли подпись у пути этого поколения.
fn required(s: &State, p: &pb::Path) -> bool {
    let from = s.index.tags_from;
    from != 0 && p.encrypted && path_epoch(p).max(1) >= from
}

/// Ключи, которыми подписан путь: текущие, если поколение совпадает.
fn keys_for<'a>(s: &'a State, p: &pb::Path) -> Option<&'a VaultKeys> {
    s.keys
        .as_ref()
        .filter(|k| p.encrypted && path_epoch(p) == k.epoch())
}

/// Проверка подписи полей `f` ключами `k` (`None` — проверить нечем).
fn tag_verdict(
    k: Option<&VaultKeys>,
    required: bool,
    f: &TagFields<'_>,
    tag: &[u8],
) -> Result<bool, Bad> {
    if tag.is_empty() {
        return if required { Err(Bad::Tag) } else { Ok(false) };
    }
    match k {
        Some(k) if k.tag_ok(f, tag) => Ok(true),
        Some(_) => Err(Bad::Tag),
        // Ключей нет (ждём пароль): запись и не расшифруется.
        None => Ok(false),
    }
}

/// Проверка записи сервера для локального пути `key`.
pub(crate) fn check_entry(s: &State, key: &str, e: &pb::Entry) -> Result<(), Bad> {
    let Some(f) = TagFields::of_entry(e) else {
        return Ok(());
    };
    if !f.path.encrypted {
        return Ok(());
    }
    // «Пути нет» в ответе Conflict (`FileRow::absent`): сервер составляет её сам,
    // подписать её некому. Поверить ей безопасно — клиент тогда отправит свой файл
    // как новый (в худшем случае лишняя копия, ничего не теряется).
    if e.seq == 0 && e.rev == 0 && e.deleted {
        return Ok(());
    }
    let signed = tag_verdict(keys_for(s, f.path), required(s, f.path), &f, &e.tag)?;
    // Откат: запись новее нашей базы, но сделана от ревизии старше неё. У
    // переименования `base_rev` — ревизия источника, у созданного заново файла — 0:
    // их с базой пути не сравнить. После отката сервера (сверка) ревизии и так
    // старше — там версии сохраняет копия конфликта.
    if signed
        && !s.index.rewound
        && !s.index.rebaselined
        && e.renamed_from.is_none()
        && e.base_rev > 0
        && let Some(base) = s.index.files.get(key)
        && base.server_path.is_none()
        && e.rev > base.base_rev
        && e.base_rev < base.base_rev
    {
        return Err(Bad::Rollback);
    }
    Ok(())
}

/// Проверка ревизии из истории или корзины пути `path` (серверного).
pub(crate) fn check_revision(s: &State, path: &pb::Path, r: &pb::Revision) -> Result<(), Bad> {
    if !path.encrypted {
        return Ok(());
    }
    let f = TagFields::of_revision(path, r);
    tag_verdict(keys_for(s, path), required(s, path), &f, &r.tag).map(|_| ())
}

/// Проверка записи прежнего поколения ключами `k` (источник перешифровки).
pub(crate) fn check_with(k: &VaultKeys, required: bool, e: &pb::Entry) -> Result<(), Bad> {
    let Some(f) = TagFields::of_entry(e) else {
        return Ok(());
    };
    if !f.path.encrypted {
        return Ok(());
    }
    tag_verdict(Some(k), required, &f, &e.tag).map(|_| ())
}

/// Причина для журнала.
pub(crate) fn why(b: Bad) -> &'static str {
    match b {
        Bad::Tag => trs!("the signature does not match", "подпись не сходится"),
        Bad::Rollback => trs!(
            "an old version passed off as a new one",
            "старая версия под видом новой"
        ),
    }
}

/// Сообщить о подменённых записях: журнал и уведомление (одно на вызов).
pub(crate) fn report(cx: &super::ctx::Ctx, mut paths: Vec<String>, why: &str) {
    if paths.is_empty() {
        return;
    }
    paths.sort();
    paths.dedup();
    cx.log(
        super::types::LogLevel::Error,
        tr!(
            "the server returned forged entries ({why}), they were not applied: {}",
            "сервер подменил записи ({why}), они не применены: {}",
            paths.join(", ")
        ),
    );
    cx.notify(super::types::Notice::Tampered { paths });
}

/// Обязательна ли подпись у записей поколения `epoch` (для источника перешифровки).
pub(crate) fn required_for_epoch(s: &State, epoch: u32) -> bool {
    let from = s.index.tags_from;
    from != 0 && epoch.max(1) >= from
}
