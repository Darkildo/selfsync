//! История, корзина, окно хранения, запись ключа и миграция на шифрование.

use axum::Extension;
use axum::extract::Query;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use prost::Message;
use selfsync_core::hash::Hash;
use selfsync_core::path::{canonical_encode, validate_proto_path};
use selfsync_core::{tr, trs};
use selfsync_proto::v1 as pb;
use serde::Deserialize;

use super::{AuthCtx, Proto};
use crate::blobs::BlobStore;
use crate::db::now_ms;
use crate::db::vault::{self, PurgeOutcome};
use crate::error::{ApiError, ApiResult};
use crate::gc::remove_unreferenced;
use crate::state::AppState;

/// Карантин для окончательного удаления с устройства: стёртое можно вернуть
/// `selfsync vault restore-purge` ещё `SELFSYNC_PURGE_GRACE_DAYS` дней.
fn quarantine(st: &AppState, a: &AuthCtx) -> Option<vault::Quarantine> {
    (st.config.purge_grace_days > 0).then(|| vault::Quarantine {
        now: now_ms(),
        device: a.device_id,
    })
}

/// Строка журнала о стирании: по ней администратор заметит чужое стирание и
/// успеет вернуть его из карантина.
fn log_purge(a: &AuthCtx, kind: &str, n: u64, q: Option<&vault::Quarantine>) {
    if n > 0 {
        tracing::info!(
            vault = %a.vault.name,
            device = a.device_id,
            kind,
            n,
            quarantine = q.is_some(),
            "{}", tr!("erased for good", "окончательное удаление"
        ));
    }
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    /// base64url от protobuf `Path`.
    path: String,
}

fn decode_path_param(s: &str) -> ApiResult<pb::Path> {
    let bytes = URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| {
            ApiError::bad_request(
                "bad_path",
                trs!(
                    "path must be base64url of a protobuf Path",
                    "path — base64url от protobuf Path"
                ),
            )
        })?;
    let p = pb::Path::decode(&bytes[..]).map_err(|_| {
        ApiError::bad_request("bad_path", trs!("cannot parse path", "path не разбирается"))
    })?;
    validate_proto_path(&p).map_err(|e| ApiError::bad_request("bad_path", e.to_string()))?;
    Ok(p)
}

pub async fn history(
    Extension(a): Extension<AuthCtx>,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Proto<pb::HistoryResponse>> {
    let p = decode_path_param(&q.path)?;
    let key = canonical_encode(&p);
    let revisions = a
        .vault
        .db(move |c, v| {
            let mut revs = vault::history(c, &key)?;
            for r in &mut revs {
                set_plain_size(&v.blobs, r);
            }
            Ok(revs)
        })
        .await?;
    Ok(Proto(pb::HistoryResponse {
        path: Some(p),
        revisions,
    }))
}

pub async fn deleted(Extension(a): Extension<AuthCtx>) -> ApiResult<Proto<pb::DeletedResponse>> {
    let items = a
        .vault
        .db(|c, v| {
            let mut items = vault::deleted(c, now_ms())?;
            for r in items.iter_mut().filter_map(|it| it.last_live.as_mut()) {
                set_plain_size(&v.blobs, r);
            }
            Ok(items)
        })
        .await?;
    Ok(Proto(pb::DeletedResponse { items }))
}

/// Размер файла для интерфейса: `size` ревизии — размер блоба, который больше файла
/// на заголовок (и на nonce с тегом каждого чанка, если vault зашифрован).
fn set_plain_size(blobs: &BlobStore, r: &mut pb::Revision) {
    if let Some(h) = Hash::from_slice(&r.hash) {
        r.plain_size = blobs.plain_len(&h);
    }
}

/// Окончательно стереть выбранные удалённые файлы (вместе с историей и блобами).
pub async fn purge_deleted(
    State(st): State<AppState>,
    Extension(a): Extension<AuthCtx>,
    Proto(req): Proto<pb::PathList>,
) -> ApiResult<Proto<pb::PurgeResult>> {
    let mut keys = Vec::with_capacity(req.paths.len());
    for p in &req.paths {
        validate_proto_path(p).map_err(|e| ApiError::bad_request("bad_path", e.to_string()))?;
        keys.push(canonical_encode(p));
    }
    // seq показанных tombstone'ов (1.5): по одному на путь или ни одного.
    if !req.seqs.is_empty() && req.seqs.len() != req.paths.len() {
        return Err(ApiError::bad_request(
            "bad_field",
            trs!(
                "seqs: one per path, or empty",
                "seqs: по одному на путь или пусто"
            ),
        ));
    }
    let seqs = req.seqs;
    let q = quarantine(&st, &a);
    let purged = a
        .vault
        .db(move |c, v| {
            let (n, hashes) = vault::purge_deleted(c, &keys, &seqs, q.as_ref())?;
            remove_unreferenced(c, &v.blobs, &hashes, None)?;
            crate::quota::recount_quarantine(c, &v.blobs)?;
            crate::db::truncate_wal(c)?;
            Ok(n)
        })
        .await?;
    log_purge(&a, vault::purge_kind::DELETED, purged, q.as_ref());
    Ok(Proto(pb::PurgeResult { purged }))
}

/// Окончательно стереть старые версии файла (освободить место).
pub async fn purge_history(
    State(st): State<AppState>,
    Extension(a): Extension<AuthCtx>,
    Proto(req): Proto<pb::HistoryPurge>,
) -> ApiResult<Proto<pb::PurgeResult>> {
    let p = req.path.ok_or_else(|| {
        ApiError::bad_request("bad_path", trs!("a path is required", "нужен путь"))
    })?;
    validate_proto_path(&p).map_err(|e| ApiError::bad_request("bad_path", e.to_string()))?;
    let key = canonical_encode(&p);
    let before = req.before_rev;
    let q = quarantine(&st, &a);
    let purged = a
        .vault
        .db(move |c, v| {
            let (n, hashes) = vault::purge_history(c, &key, before, q.as_ref())?;
            remove_unreferenced(c, &v.blobs, &hashes, None)?;
            crate::quota::recount_quarantine(c, &v.blobs)?;
            Ok(n)
        })
        .await?;
    log_purge(&a, vault::purge_kind::HISTORY, purged, q.as_ref());
    Ok(Proto(pb::PurgeResult { purged }))
}

pub async fn get_retention(Extension(a): Extension<AuthCtx>) -> ApiResult<Proto<pb::Retention>> {
    let days = a.vault.db(|c, _| Ok(vault::retention_days(c)?)).await?;
    Ok(Proto(pb::Retention { days }))
}

pub async fn put_retention(
    Extension(a): Extension<AuthCtx>,
    Proto(req): Proto<pb::Retention>,
) -> ApiResult<Proto<pb::Retention>> {
    if !(1..=3650).contains(&req.days) {
        return Err(ApiError::bad_request(
            "bad_retention",
            trs!(
                "the retention window must be 1 to 3650 days",
                "окно хранения: 1–3650 дней"
            ),
        ));
    }
    let days = req.days;
    a.vault
        .db(move |c, _| {
            vault::set_meta_int(c, "retention_days", i64::from(days))?;
            Ok(())
        })
        .await?;
    Ok(Proto(pb::Retention { days }))
}

fn etag(version: u64) -> HeaderValue {
    HeaderValue::from_str(&format!("\"{version}\""))
        .unwrap_or_else(|_| HeaderValue::from_static("\"0\""))
}

fn key_response(r: pb::VaultKeyResponse) -> Response {
    let tag = etag(r.version);
    let mut resp = Proto(r).into_response();
    resp.headers_mut().insert(header::ETAG, tag);
    resp
}

pub async fn get_vault_key(Extension(a): Extension<AuthCtx>) -> ApiResult<Response> {
    let r = a.vault.db(|c, _| Ok(vault::get_vault_key(c)?)).await?;
    Ok(key_response(r))
}

/// `If-Match: "N"` — ожидаемая версия; без заголовка записи быть не должно.
fn if_match(h: &HeaderMap) -> ApiResult<u64> {
    let Some(v) = h.get(header::IF_MATCH) else {
        return Ok(0);
    };
    let s = v.to_str().map_err(|_| {
        ApiError::bad_request(
            "bad_if_match",
            trs!("invalid If-Match", "неверный If-Match"),
        )
    })?;
    s.trim()
        .trim_start_matches("W/")
        .trim_matches('"')
        .parse()
        .map_err(|_| {
            ApiError::bad_request(
                "bad_if_match",
                trs!("invalid If-Match", "неверный If-Match"),
            )
        })
}

pub async fn put_vault_key(
    Extension(a): Extension<AuthCtx>,
    headers: HeaderMap,
    Proto(req): Proto<pb::VaultKeyPut>,
) -> ApiResult<Response> {
    if req.record.is_empty() || req.record.len() > 4096 {
        return Err(ApiError::bad_request(
            "bad_record",
            trs!(
                "the key record must be 1 to 4096 bytes",
                "запись ключа: 1–4096 байт"
            ),
        ));
    }
    let expected = if_match(&headers)?;
    let r = a
        .vault
        .db(
            move |c, _| match vault::put_vault_key(c, &req.record, expected)? {
                Some(_) => Ok(Some(vault::get_vault_key(c)?)),
                None => Ok(None),
            },
        )
        .await?;
    match r {
        Some(r) => Ok(key_response(r)),
        None => Err(ApiError::new(
            StatusCode::PRECONDITION_FAILED,
            "version_mismatch",
            trs!(
                "the key record has changed: read it again",
                "запись ключа изменилась: перечитайте её"
            ),
        )),
    }
}

pub async fn put_migration(
    Extension(a): Extension<AuthCtx>,
    Proto(req): Proto<pb::MigrationMarker>,
) -> ApiResult<Proto<pb::MigrationMarker>> {
    let marker = pb::MigrationMarker {
        device: a.device_id,
        started_at: now_ms(),
        key_version: req.key_version,
        to_epoch: req.to_epoch,
    };
    let m = marker;
    a.vault
        .db(move |c, _| {
            if vault::meta_blob(c, "vault_key")?.is_none() {
                return Err(ApiError::conflict(
                    "no_vault_key",
                    trs!("a key record is needed first", "сначала нужна запись ключа"),
                ));
            }
            // Смена ключа — только на следующее поколение, и только после записи
            // ключа этого поколения: устройство, сменившее ключ, пишет её первой.
            // Без неё маркер ставил бы любой токен — а purge по нему стирает всё
            // прежнее поколение.
            if m.to_epoch != 0 {
                let record_epoch = vault::meta_blob(c, "vault_key")?
                    .and_then(|r| pb::VaultKeyRecord::decode(&r[..]).ok())
                    .map_or(0, |r| r.key_epoch);
                if m.to_epoch != vault::key_epoch(c)? + 1 || record_epoch != m.to_epoch {
                    return Err(ApiError::conflict(
                        "bad_epoch",
                        trs!("the key can only move to the next generation, after its key record is written", "смена ключа — только на следующее поколение, после записи его ключа"),
                    ));
                }
            }
            // Повтор от того же устройства — no-op: маркер не перезаписывается чужим.
            if let Some(existing) = vault::meta_blob(c, "migration")? {
                let old = pb::MigrationMarker::decode(&existing[..]).unwrap_or_default();
                if old.device != m.device {
                    return Err(ApiError::conflict(
                        "migration_in_progress",
                        trs!("another device is already running the migration", "миграцию уже ведёт другое устройство"),
                    ));
                }
                return Ok(());
            }
            vault::set_migration(c, &m)?;
            Ok(())
        })
        .await?;
    Ok(Proto(marker))
}

pub async fn delete_migration(Extension(a): Extension<AuthCtx>) -> ApiResult<StatusCode> {
    a.vault
        .db(|c, _| {
            vault::clear_migration(c)?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn purge_migration(
    Extension(a): Extension<AuthCtx>,
    Proto(req): Proto<pb::MigrationPurge>,
) -> ApiResult<Proto<pb::PurgeResult>> {
    let out = a
        .vault
        .db(move |c, v| {
            let out = vault::purge_plaintext(c, req.max_seq)?;
            if let PurgeOutcome::Done { hashes, .. } = &out {
                // Открытые блобы стираются сразу: ждать gc незачем.
                remove_unreferenced(c, &v.blobs, hashes, None)?;
                crate::quota::recount_quarantine(c, &v.blobs)?;
                crate::db::truncate_wal(c)?;
            }
            Ok(out)
        })
        .await?;
    match out {
        PurgeOutcome::Done { purged, .. } => {
            log_purge(&a, "migration", purged, None);
            Ok(Proto(pb::PurgeResult { purged }))
        }
        PurgeOutcome::BadSeq => Err(ApiError::bad_request(
            "bad_seq",
            trs!(
                "max_seq is ahead of the change log",
                "max_seq впереди головы лога"
            ),
        )),
        PurgeOutcome::Incomplete { source, target } => Err(ApiError::conflict(
            "migration_incomplete",
            tr!(
                "{target} of {source} entries re-uploaded: too early to erase the old ones, upload \
                 the rest",
                "перезалито {target} записей из {source}: стирать прежние рано, перезалейте их"
            ),
        )),
        PurgeOutcome::NoMigration => Err(ApiError::conflict(
            "no_migration",
            trs!("the migration has not started", "миграция не начата"),
        )),
        PurgeOutcome::PlaintextChanged => Err(ApiError::conflict(
            "plaintext_changed",
            trs!(
                "plaintext files changed after the snapshot: upload them too",
                "открытые файлы изменились после снимка: доперезалейте их"
            ),
        )),
    }
}
