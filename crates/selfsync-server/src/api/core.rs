//! health, stats, changes, wait, ops.

use selfsync_core::tr;
use std::time::Duration;

use axum::Extension;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use selfsync_core::hash::Hash;
use selfsync_proto::v1 as pb;
use selfsync_proto::{PROTO_MINOR, PROTO_VERSION};
use serde::Deserialize;

use super::{AuthCtx, Proto};
use crate::db::now_ms;
use crate::db::vault::{self, MAX_OPS, OpsCtx};
use crate::error::{ApiError, ApiResult};
use crate::quota;
use crate::state::{AppState, Mode};

/// Единственный JSON-ответ: для людей и мониторинга. БД не трогает.
pub async fn health() -> Response {
    axum::Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "proto": PROTO_VERSION,
        "proto_minor": PROTO_MINOR,
    }))
    .into_response()
}

pub async fn stats(
    State(st): State<AppState>,
    Extension(a): Extension<AuthCtx>,
) -> ApiResult<Proto<pb::Stats>> {
    let mut s = a
        .vault
        .db(|c, v| {
            let mut s = vault::stats(c)?;
            let (bytes, n) = v.blobs.total_size()?;
            s.stored_bytes = bytes;
            s.blobs = n;
            Ok(s)
        })
        .await?;
    let name = a.vault.name.clone();
    s.devices = st
        .server_db(move |c| Ok(crate::db::server::count_devices(c, &name)?))
        .await?;
    Ok(Proto(s))
}

#[derive(Deserialize)]
pub struct ChangesQuery {
    since: Option<u64>,
    limit: Option<usize>,
}

pub const DEFAULT_LIMIT: usize = 500;
pub const MAX_LIMIT: usize = 5000;

pub async fn changes(
    State(st): State<AppState>,
    Extension(a): Extension<AuthCtx>,
    Query(q): Query<ChangesQuery>,
) -> ApiResult<Proto<pb::ChangesResponse>> {
    let since = q.since.unwrap_or(0);
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let read_only = a.read_only;
    let resp = a
        .vault
        .db(move |c, _| {
            // Дельта и состояние — из одного снимка.
            let tx = c.transaction()?;
            let (entries, has_more) = vault::changes(&tx, since, limit)?;
            let mut state = vault::vault_state(&tx)?;
            state.read_only = read_only;
            quota::fill_state(&tx, &st.config, &mut state)?;
            tx.commit()?;
            let next_seq = entries.last().map_or(since, |e| e.seq);
            Ok(pb::ChangesResponse {
                entries,
                next_seq,
                has_more,
                vault: Some(state),
            })
        })
        .await?;
    Ok(Proto(resp))
}

#[derive(Deserialize)]
pub struct WaitQuery {
    since: Option<u64>,
    timeout: Option<u64>,
}

/// Верхняя граница long-poll.
pub const MAX_WAIT: Duration = Duration::from_secs(25);
/// Как часто перечитывать `seq` из БД: писать может и другой процесс (CLI, CGI).
const WAIT_POLL: Duration = Duration::from_secs(2);

pub async fn wait(
    State(st): State<AppState>,
    Extension(a): Extension<AuthCtx>,
    Query(q): Query<WaitQuery>,
) -> ApiResult<Proto<pb::VaultState>> {
    let since = q.since.unwrap_or(0);
    let timeout = Duration::from_secs(q.timeout.unwrap_or(25)).min(MAX_WAIT);
    let read_only = a.read_only;
    let read = || {
        let st = st.clone();
        a.vault.db(move |c, _| {
            let mut s = vault::vault_state(c)?;
            s.read_only = read_only;
            quota::fill_state(c, &st.config, &mut s)?;
            Ok(s)
        })
    };
    let state = read().await?;
    // В CGI держать процесс открытым бессмысленно: отвечаем сразу.
    if st.mode == Mode::Cgi || state.seq > since || timeout.is_zero() {
        return Ok(Proto(state));
    }
    let mut rx = a.vault.notify.subscribe();
    let mut down = st.shutdown.subscribe();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::select! {
            _ = rx.changed() => {}
            () = tokio::time::sleep(WAIT_POLL) => {}
            () = tokio::time::sleep_until(deadline) => break,
            _ = down.changed() => break,
        }
        let s = read().await?;
        if s.seq > since {
            return Ok(Proto(s));
        }
    }
    Ok(Proto(read().await?))
}

pub async fn ops(
    State(st): State<AppState>,
    Extension(a): Extension<AuthCtx>,
    Proto(req): Proto<pb::OpsRequest>,
) -> ApiResult<Proto<pb::OpsResponse>> {
    if req.ops.len() > MAX_OPS {
        return Err(ApiError::too_large(tr!(
            "at most {MAX_OPS} operations per request",
            "не больше {MAX_OPS} операций за запрос"
        )));
    }
    let device = a.device_id;
    let st2 = st.clone();
    let out = a
        .vault
        .db(move |c, v| {
            let blobs = v.blobs.clone();
            let exists = move |h: &Hash| blobs.exists(h);
            let l = quota::limits(c, &st2.config.quota.defaults)?;
            let ctx = OpsCtx {
                device,
                now: now_ms(),
                max_blob_size: quota::max_file(&l, &st2.config),
                blob_exists: &exists,
            };
            let mut out = vault::apply_ops(c, &ctx, &req.ops)?;
            quota::fill_state(c, &st2.config, &mut out.state)?;
            Ok(out)
        })
        .await?;
    if out.changed {
        a.vault.notify.send_replace(out.state.seq);
    }
    Ok(Proto(pb::OpsResponse {
        results: out.results,
        vault: Some(out.state),
    }))
}
