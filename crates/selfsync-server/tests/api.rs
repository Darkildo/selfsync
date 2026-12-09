//! Интеграционные тесты HTTP API (раздел 13.3): общий Router через `oneshot`.

mod common;

use std::time::Duration;

use base64::Engine as _;
use common::*;
use http::{Method, StatusCode};
use prost::Message;
use selfsync_core::hash::Hash;
use selfsync_proto::v1 as pb;
use selfsync_server::Mode;

#[tokio::test]
async fn health_is_json_without_auth() {
    let s = TestServer::new();
    let r = s
        .send(
            http::Request::get("/v1/health")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["proto"], 1);
}

#[tokio::test]
async fn auth_and_proto_header() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    // без токена
    let r = s.call(Method::GET, "/v1/changes", None, vec![], &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // неизвестный токен
    let r = s.get("/v1/changes", "ns_nope").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // нет заголовка версии
    let r = s
        .send(
            http::Request::get("/v1/changes")
                .header("authorization", format!("Bearer {t}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.error().code, "proto_header_missing");
    // несовместимая версия
    let r = s
        .send(
            http::Request::get("/v1/changes")
                .header("authorization", format!("Bearer {t}"))
                .header("x-selfsync-proto", "2")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(r.error().supported_proto, 1);
    // всё в порядке
    assert_eq!(s.get("/v1/changes", &t).await.status, StatusCode::OK);
}

#[tokio::test]
async fn revoked_token_gets_401() {
    let s = TestServer::new();
    let t = s.token("notes", "phone");
    let other = s.token("notes", "laptop");
    let devs: pb::DevicesResponse = s.get("/v1/devices", &other).await.proto();
    let phone = devs.devices.iter().find(|d| d.name == "phone").unwrap().id;
    let r = s
        .call(
            Method::DELETE,
            &format!("/v1/devices/{phone}"),
            Some(&other),
            vec![],
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        s.get("/v1/changes", &t).await.status,
        StatusCode::UNAUTHORIZED
    );
    let devs: pb::DevicesResponse = s.get("/v1/devices", &other).await.proto();
    assert!(devs.devices.iter().find(|d| d.id == phone).unwrap().revoked);
}

#[tokio::test]
async fn ops_check_order_and_noop_seq() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    let r = s.write_file(&t, "a.md", 0, b"one").await;
    assert_eq!(
        applied(&r),
        pb::Applied {
            rev: 1,
            seq: 1,
            noop: false
        }
    );
    // повтор после «обрыва»: старый base_rev, тот же хэш — no-op, seq не двигается
    let r = s.write_file(&t, "a.md", 0, b"one").await;
    assert_eq!(
        applied(&r),
        pb::Applied {
            rev: 1,
            seq: 1,
            noop: true
        }
    );
    assert_eq!(s.changes(&t, 0).await.vault.unwrap().seq, 1);
    // другой хэш со старым base_rev — конфликт с текущей записью
    let r = s.write_file(&t, "a.md", 0, b"two").await;
    match r.result {
        Some(pb::op_result::Result::Conflict(c)) => assert_eq!(c.server.unwrap().rev, 1),
        o => panic!("{o:?}"),
    }
    // блоба нет — MissingBlob раньше проверки base_rev
    let resp = s
        .ops(&t, vec![put_op("a.md", 99, Hash::of(b"never uploaded"), 5)])
        .await;
    assert!(matches!(
        resp.results[0].result,
        Some(pb::op_result::Result::MissingBlob(_))
    ));
}

#[tokio::test]
async fn blob_upload_missing_and_hash_mismatch() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    let (h, r) = s.put_blob(&t, b"content").await;
    assert_eq!(r.status, StatusCode::CREATED);
    let (_, r) = s.put_blob(&t, b"content").await;
    assert_eq!(r.status, StatusCode::OK);
    let missing: pb::HashList = s
        .post(
            "/v1/blobs/missing",
            &t,
            &pb::HashList {
                hashes: vec![h.to_vec(), vec![7; 32]],
            },
        )
        .await
        .proto();
    assert_eq!(missing.hashes, vec![vec![7u8; 32]]);
    let wrong = Hash::of(b"other");
    let r = s
        .call(
            Method::PUT,
            &format!("/v1/blobs/{}", wrong.to_hex()),
            Some(&t),
            b"content".to_vec(),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.error().code, "hash_mismatch");
}

#[tokio::test]
async fn blob_range_etag_head() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    let (h, _) = s.put_blob(&t, &data).await;
    let uri = format!("/v1/blobs/{}", h.to_hex());
    let r = s.get(&uri, &t).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(&r.body[..], &data[..]);
    let etag = r.headers["etag"].to_str().unwrap().to_owned();
    let r = s
        .call(
            Method::GET,
            &uri,
            Some(&t),
            vec![],
            &[("range", "bytes=100-199")],
        )
        .await;
    assert_eq!(r.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(&r.body[..], &data[100..200]);
    assert_eq!(r.headers["content-range"], "bytes 100-199/1000");
    let r = s
        .call(
            Method::GET,
            &uri,
            Some(&t),
            vec![],
            &[("range", "bytes=-10")],
        )
        .await;
    assert_eq!(&r.body[..], &data[990..]);
    let r = s
        .call(
            Method::GET,
            &uri,
            Some(&t),
            vec![],
            &[("range", "bytes=5000-")],
        )
        .await;
    assert_eq!(r.status, StatusCode::RANGE_NOT_SATISFIABLE);
    let r = s
        .call(
            Method::GET,
            &uri,
            Some(&t),
            vec![],
            &[("if-none-match", &etag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    let r = s.call(Method::HEAD, &uri, Some(&t), vec![], &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["content-length"], "1000");
    assert!(r.body.is_empty());
    let r = s
        .get(&format!("/v1/blobs/{}", Hash::of(b"x").to_hex()), &t)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn resumable_upload_with_interruptions() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    let data: Vec<u8> = (0..100_000u32).map(|i| (i * 7 % 256) as u8).collect();
    let h = Hash::of(&data);
    let st: pb::UploadState = s
        .post(
            "/v1/uploads",
            &t,
            &pb::UploadStart {
                hash: h.to_vec(),
                size: data.len() as u64,
            },
        )
        .await
        .proto();
    assert!(!st.complete);
    assert_eq!(st.offset, 0);
    let id = st.upload_id.clone();
    let part = |from: usize, to: usize| {
        let range = format!("bytes {}-{}/{}", from, to - 1, data.len());
        (data[from..to].to_vec(), range)
    };
    let (b, range) = part(0, 30_000);
    let r = s
        .call(
            Method::PUT,
            &format!("/v1/uploads/{id}"),
            Some(&t),
            b,
            &[("content-range", &range)],
        )
        .await;
    assert_eq!(r.proto::<pb::UploadState>().offset, 30_000);
    // повтор той же части (клиент не получил ответ) — отказ со смещением
    let (b, range) = part(0, 30_000);
    let r = s
        .call(
            Method::PUT,
            &format!("/v1/uploads/{id}"),
            Some(&t),
            b,
            &[("content-range", &range)],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.error().code, "offset_mismatch");
    // «телефон заснул»: клиент потерял id и начинает заново — сервер продолжает ту же загрузку
    let st: pb::UploadState = s
        .post(
            "/v1/uploads",
            &t,
            &pb::UploadStart {
                hash: h.to_vec(),
                size: data.len() as u64,
            },
        )
        .await
        .proto();
    assert_eq!(st.upload_id, id);
    assert_eq!(st.offset, 30_000);
    let cur: pb::UploadState = s.get(&format!("/v1/uploads/{id}"), &t).await.proto();
    assert_eq!(cur.offset, 30_000);
    // commit до конца — отказ
    let r = s
        .call(
            Method::POST,
            &format!("/v1/uploads/{id}/commit"),
            Some(&t),
            vec![],
            &[],
        )
        .await;
    assert_eq!(r.error().code, "upload_incomplete");
    let (b, range) = part(30_000, 100_000);
    s.call(
        Method::PUT,
        &format!("/v1/uploads/{id}"),
        Some(&t),
        b,
        &[("content-range", &range)],
    )
    .await;
    let r = s
        .call(
            Method::POST,
            &format!("/v1/uploads/{id}/commit"),
            Some(&t),
            vec![],
            &[],
        )
        .await;
    assert!(r.proto::<pb::UploadState>().complete);
    let got = s.get(&format!("/v1/blobs/{}", h.to_hex()), &t).await;
    assert_eq!(&got.body[..], &data[..]);
    // повторный старт для готового блоба — сразу complete
    let st: pb::UploadState = s
        .post(
            "/v1/uploads",
            &t,
            &pb::UploadStart {
                hash: h.to_vec(),
                size: data.len() as u64,
            },
        )
        .await
        .proto();
    assert!(st.complete);
}

#[tokio::test]
async fn upload_commit_detects_hash_mismatch() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    let h = Hash::of(b"expected");
    let st: pb::UploadState = s
        .post(
            "/v1/uploads",
            &t,
            &pb::UploadStart {
                hash: h.to_vec(),
                size: 8,
            },
        )
        .await
        .proto();
    let id = st.upload_id;
    s.call(
        Method::PUT,
        &format!("/v1/uploads/{id}"),
        Some(&t),
        b"tampered".to_vec(),
        &[("content-range", "bytes 0-7/8")],
    )
    .await;
    let r = s
        .call(
            Method::POST,
            &format!("/v1/uploads/{id}/commit"),
            Some(&t),
            vec![],
            &[],
        )
        .await;
    assert_eq!(r.error().code, "hash_mismatch");
    assert_eq!(
        s.get(&format!("/v1/uploads/{id}"), &t).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn changes_pagination_and_limits() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    for i in 0..12 {
        s.write_file(&t, &format!("f{i}.md"), 0, format!("{i}").as_bytes())
            .await;
    }
    let c: pb::ChangesResponse = s.get("/v1/changes?since=0&limit=5", &t).await.proto();
    assert_eq!(c.entries.len(), 5);
    assert!(c.has_more);
    assert_eq!(c.next_seq, 5);
    let c2: pb::ChangesResponse = s
        .get(
            &format!("/v1/changes?since={}&limit=5000000", c.next_seq),
            &t,
        )
        .await
        .proto();
    assert_eq!(c2.entries.len(), 7);
    assert!(!c2.has_more);
    let empty = s.changes(&t, 100).await;
    assert!(empty.entries.is_empty());
    assert_eq!(empty.next_seq, 100);
    assert_eq!(
        empty.vault.unwrap().seq,
        12,
        "клиент видит, что его курсор впереди сервера"
    );
    // лимит батча
    let ops: Vec<_> = (0..1001).map(|i| del_op(&format!("x{i}"), 0)).collect();
    let r = s.post("/v1/ops", &t, &pb::OpsRequest { ops }).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn body_limit_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = selfsync_server::Config::for_tests(dir.path().to_path_buf());
    config.max_body_size = 1024;
    let s = TestServer::with_config(dir, config, Mode::Serve);
    let t = s.token("notes", "a");
    let big = pb::HashList {
        hashes: vec![vec![1; 32]; 100],
    };
    let r = s.post("/v1/blobs/missing", &t, &big).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn rename_and_occupied_destination() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    s.write_file(&t, "a.md", 0, b"A").await;
    s.write_file(&t, "b.md", 0, b"B").await;
    let r = s.ops(&t, vec![ren_op("a.md", "b.md", 1)]).await;
    match &r.results[0].result {
        Some(pb::op_result::Result::Conflict(c)) => {
            assert!(c.at_destination);
            assert_eq!(c.server.as_ref().unwrap().path, Some(p("b.md")));
        }
        o => panic!("{o:?}"),
    }
    let r = s.ops(&t, vec![ren_op("a.md", "c.md", 1)]).await;
    let a = applied(&r.results[0]);
    let ch = s.changes(&t, 2).await;
    assert_eq!(ch.entries[0].path, Some(p("c.md")));
    assert_eq!(ch.entries[0].renamed_from, Some(p("a.md")));
    assert_eq!(ch.entries[0].seq, a.seq);
    assert!(ch.entries[1].deleted);
    // переименование только регистра
    let r = s.ops(&t, vec![ren_op("c.md", "C.md", a.rev)]).await;
    assert!(!applied(&r.results[0]).noop);
}

#[tokio::test]
async fn trash_restore_and_purge() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    s.write_file(&t, "keep.md", 0, b"v1").await;
    s.write_file(&t, "gone.md", 0, b"bye").await;
    s.ops(&t, vec![del_op("keep.md", 1), del_op("gone.md", 1)])
        .await;
    let d: pb::DeletedResponse = s.get("/v1/deleted", &t).await.proto();
    assert_eq!(d.items.len(), 2);
    let item = d
        .items
        .iter()
        .find(|i| i.entry.as_ref().unwrap().path == Some(p("keep.md")))
        .unwrap();
    assert!(item.expires_at > item.entry.as_ref().unwrap().deleted_at);
    // восстановление — обычный Put старого хэша с base_rev tombstone'а
    let last = item.last_live.as_ref().unwrap();
    let r = s
        .ops(
            &t,
            vec![put_op(
                "keep.md",
                item.entry.as_ref().unwrap().rev,
                Hash::from_slice(&last.hash).unwrap(),
                last.size,
            )],
        )
        .await;
    assert!(!applied(&r.results[0]).noop);
    // окончательное стирание
    let gone_hash = {
        let d: pb::DeletedResponse = s.get("/v1/deleted", &t).await.proto();
        assert_eq!(d.items.len(), 1);
        d.items[0].last_live.as_ref().unwrap().hash.clone()
    };
    let r: pb::PurgeResult = s
        .call(
            Method::DELETE,
            "/v1/deleted",
            Some(&t),
            pb::PathList {
                paths: vec![p("gone.md")],
                ..Default::default()
            }
            .encode_to_vec(),
            &[],
        )
        .await
        .proto();
    assert_eq!(r.purged, 1);
    let blob = s
        .get(
            &format!(
                "/v1/blobs/{}",
                Hash::from_slice(&gone_hash).unwrap().to_hex()
            ),
            &t,
        )
        .await;
    // Блоб — в карантине (SELFSYNC_PURGE_GRACE_DAYS), стирается позже или по
    // команде администратора.
    assert_eq!(blob.status, StatusCode::OK, "блоб в карантине");
    let after = s.changes(&t, 0).await.vault.unwrap();
    assert!(after.purged_seq > 0);
    selfsync_server::cmd::vault_drop_purges(s.config(), "notes", None).unwrap();
    let blob = s
        .get(
            &format!(
                "/v1/blobs/{}",
                Hash::from_slice(&gone_hash).unwrap().to_hex()
            ),
            &t,
        )
        .await;
    assert_eq!(blob.status, StatusCode::NOT_FOUND, "блоб освобождён");
}

/// Окончательное удаление с устройства — в карантин: украденный токен, очистивший
/// корзину, не стирает vault безвозвратно. Администратор видит стирание и
/// возвращает его; устройства получают новое поколение и сверяются заново.
#[tokio::test]
async fn purged_trash_can_be_restored_by_admin() {
    let s = TestServer::new();
    let t = s.token("notes", "thief");
    s.write_file(&t, "a.md", 0, b"one").await;
    s.write_file(&t, "b.md", 0, b"two").await;
    s.ops(&t, vec![del_op("a.md", 1), del_op("b.md", 1)]).await;
    let r: pb::PurgeResult = s
        .call(
            Method::DELETE,
            "/v1/deleted",
            Some(&t),
            pb::PathList {
                paths: vec![p("a.md"), p("b.md")],
                ..Default::default()
            }
            .encode_to_vec(),
            &[],
        )
        .await
        .proto();
    assert_eq!(r.purged, 2);
    let d: pb::DeletedResponse = s.get("/v1/deleted", &t).await.proto();
    assert!(d.items.is_empty());
    let before = s.changes(&t, 0).await.vault.unwrap().generation;

    let v = selfsync_server::state::open_vault(s.config(), "notes", 1).unwrap();
    let list = {
        let c = v.pool.get().unwrap();
        selfsync_server::db::vault::purges(&c).unwrap()
    };
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].kind.as_str(), list[0].files), ("deleted", 2));
    selfsync_server::cmd::vault_restore_purge(s.config(), "notes", list[0].id).unwrap();

    let d: pb::DeletedResponse = s.get("/v1/deleted", &t).await.proto();
    assert_eq!(d.items.len(), 2, "оба файла снова в корзине");
    for item in &d.items {
        let h = &item.last_live.as_ref().unwrap().hash;
        let blob = s
            .get(
                &format!("/v1/blobs/{}", Hash::from_slice(h).unwrap().to_hex()),
                &t,
            )
            .await;
        assert_eq!(blob.status, StatusCode::OK);
    }
    let after = s.changes(&t, 0).await.vault.unwrap().generation;
    assert_ne!(before, after, "новое поколение: устройства сверятся заново");
    let c = v.pool.get().unwrap();
    assert!(selfsync_server::db::vault::purges(&c).unwrap().is_empty());
}

/// Включение шифрования: открытые записи стираются сразу, поэтому только после
/// перезаливки. Иначе любой токен (запись ключа и маркер ставит кто угодно с
/// правом записи) стёр бы открытый vault безвозвратно.
#[tokio::test]
async fn plaintext_purge_needs_reupload() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    s.write_file(&t, "a.md", 0, b"one").await;
    s.write_file(&t, "b.md", 0, b"two").await;
    let r = s
        .call(
            Method::PUT,
            "/v1/vaultkey",
            Some(&t),
            pb::VaultKeyPut {
                record: b"record".to_vec(),
            }
            .encode_to_vec(),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = s
        .call(
            Method::PUT,
            "/v1/vaultkey/migration",
            Some(&t),
            pb::MigrationMarker::default().encode_to_vec(),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = s
        .post(
            "/v1/vaultkey/migration/purge",
            &t,
            &pb::MigrationPurge { max_seq: u64::MAX },
        )
        .await;
    assert_eq!(r.error().code, "bad_seq");
    let r = s
        .post(
            "/v1/vaultkey/migration/purge",
            &t,
            &pb::MigrationPurge { max_seq: 2 },
        )
        .await;
    assert_eq!(r.error().code, "migration_incomplete");
    let ch = s.changes(&t, 0).await;
    assert_eq!(ch.entries.len(), 2, "открытые записи на месте");
}

/// `DELETE /v1/deleted` с `seqs` (1.5) стирает только показанный tombstone: путь,
/// удалённый заново после показа, остаётся в корзине.
#[tokio::test]
async fn purge_deleted_checks_seq() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    s.write_file(&t, "x.md", 0, b"1").await;
    let r = s.ops(&t, vec![del_op("x.md", 1)]).await;
    assert!(!applied(&r.results[0]).noop);
    let shown = {
        let d: pb::DeletedResponse = s.get("/v1/deleted", &t).await.proto();
        d.items[0].entry.as_ref().unwrap().seq
    };
    // После показа путь восстановили и удалили снова — tombstone новый.
    s.write_file(&t, "x.md", 2, b"2").await;
    s.ops(&t, vec![del_op("x.md", 3)]).await;
    let purge = |seqs: Vec<u64>| pb::PathList {
        paths: vec![p("x.md")],
        seqs,
    };
    let call = |body: pb::PathList| {
        s.call(
            Method::DELETE,
            "/v1/deleted",
            Some(&t),
            body.encode_to_vec(),
            &[],
        )
    };
    let r: pb::PurgeResult = call(purge(vec![shown])).await.proto();
    assert_eq!(r.purged, 0, "показанного tombstone'а уже нет");
    let d: pb::DeletedResponse = s.get("/v1/deleted", &t).await.proto();
    let current = d.items[0].entry.as_ref().unwrap().seq;
    assert!(current > shown);
    // Число seqs не совпадает с путями — отказ.
    let bad = call(pb::PathList {
        paths: vec![p("x.md")],
        seqs: vec![1, 2],
    })
    .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let r: pb::PurgeResult = call(purge(vec![current])).await.proto();
    assert_eq!(r.purged, 1);
    let d: pb::DeletedResponse = s.get("/v1/deleted", &t).await.proto();
    assert!(d.items.is_empty());
}

#[tokio::test]
async fn history_endpoint() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    s.write_file(&t, "h.md", 0, b"1").await;
    s.write_file(&t, "h.md", 1, b"2").await;
    s.write_file(&t, "h.md", 2, b"3").await;
    let q = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(p("h.md").encode_to_vec());
    let h: pb::HistoryResponse = s.get(&format!("/v1/history?path={q}"), &t).await.proto();
    assert_eq!(
        h.revisions.iter().map(|r| r.rev).collect::<Vec<_>>(),
        vec![3, 2, 1]
    );
    let r = s.get("/v1/history?path=!!!", &t).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

/// История и корзина отдают размер файла из заголовка блоба: блоб больше файла на
/// заголовок, а зашифрованный — ещё на nonce и тег каждого чанка или меньше из-за
/// сжатия.
#[tokio::test]
async fn history_and_trash_report_file_size() {
    use selfsync_core::blob;
    use selfsync_core::crypto::MasterKey;
    let s = TestServer::new();
    let t = s.token("notes", "a");
    let keys = MasterKey::from_bytes([7; 32]).derive();
    let text = "строка заметки\n".repeat(200).into_bytes();
    let big: Vec<u8> = (0..(blob::DEFAULT_CHUNK_SIZE as usize + 5))
        .map(|i| (i % 251) as u8)
        .collect();
    let versions = [
        (b"plain".to_vec(), blob::encode(b"plain", None)),
        (text.clone(), blob::encode(&text, Some(&keys))),
        (big.clone(), blob::encode(&big, Some(&keys))),
        (Vec::new(), blob::encode(b"", Some(&keys))),
    ];
    for (i, (_, b)) in versions.iter().enumerate() {
        let (h, r) = s.put_blob(&t, b).await;
        assert!(r.status.is_success());
        let res = s
            .ops(&t, vec![put_op("f.bin", i as u64, h, b.len() as u64)])
            .await;
        applied(&res.results[0]);
    }
    // Блоб, который не разбирается как блоб selfsync: размера файла нет.
    let (h, _) = s.put_blob(&t, b"not a blob").await;
    s.ops(&t, vec![put_op("f.bin", 4, h, 10)]).await;

    let q = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(p("f.bin").encode_to_vec());
    let hist: pb::HistoryResponse = s.get(&format!("/v1/history?path={q}"), &t).await.proto();
    let got: Vec<_> = hist.revisions.iter().map(|r| r.plain_size).collect();
    let mut want = vec![None];
    want.extend(versions.iter().rev().map(|(f, _)| Some(f.len() as u64)));
    assert_eq!(got, want);
    for (r, (f, b)) in hist.revisions[1..].iter().zip(versions.iter().rev()) {
        assert_eq!(r.size, b.len() as u64, "size — по-прежнему размер блоба");
        if !f.is_empty() {
            assert_ne!(r.size, f.len() as u64);
        }
    }

    s.write_file(&t, "gone.md", 0, b"bye").await;
    s.ops(&t, vec![del_op("gone.md", 1)]).await;
    let d: pb::DeletedResponse = s.get("/v1/deleted", &t).await.proto();
    assert_eq!(d.items[0].last_live.as_ref().unwrap().plain_size, Some(3));
}

#[tokio::test]
async fn retention_setting() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    let r: pb::Retention = s.get("/v1/retention", &t).await.proto();
    assert_eq!(r.days, 30);
    let r: pb::Retention = s
        .call(
            Method::PUT,
            "/v1/retention",
            Some(&t),
            pb::Retention { days: 7 }.encode_to_vec(),
            &[],
        )
        .await
        .proto();
    assert_eq!(r.days, 7);
    assert_eq!(s.changes(&t, 0).await.vault.unwrap().retention_days, 7);
    let bad = s
        .call(
            Method::PUT,
            "/v1/retention",
            Some(&t),
            pb::Retention { days: 0 }.encode_to_vec(),
            &[],
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn vault_isolation() {
    let s = TestServer::new();
    let ta = s.token("alpha", "a");
    let tb = s.token("beta", "b");
    s.write_file(&ta, "secret.md", 0, b"alpha only").await;
    let b = s.changes(&tb, 0).await;
    assert!(b.entries.is_empty());
    let ea = s.changes(&ta, 0).await;
    let h = Hash::from_slice(&ea.entries[0].hash).unwrap();
    let r = s.get(&format!("/v1/blobs/{}", h.to_hex()), &tb).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "блобы vault'ов раздельны");
    let devs: pb::DevicesResponse = s.get("/v1/devices", &tb).await.proto();
    assert_eq!(devs.devices.len(), 1);
    assert_eq!(devs.vault, "beta");
    // отозвать чужое устройство нельзя
    let alpha_dev: pb::DevicesResponse = s.get("/v1/devices", &ta).await.proto();
    let r = s
        .call(
            Method::DELETE,
            &format!("/v1/devices/{}", alpha_dev.self_id),
            Some(&tb),
            vec![],
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(s.dir.path().join("vaults/alpha/meta.db").is_file());
    assert!(s.dir.path().join("vaults/beta/meta.db").is_file());
}

#[tokio::test]
async fn join_code_flow() {
    let s = TestServer::new();
    let t = s.token("notes", "laptop");
    let code: pb::JoinCode = s
        .call(
            Method::POST,
            "/v1/join",
            Some(&t),
            pb::JoinCreate {
                name: "phone".into(),
                ..Default::default()
            }
            .encode_to_vec(),
            &[
                ("host", "notes.example.com"),
                ("x-forwarded-proto", "https"),
            ],
        )
        .await
        .proto();
    assert_eq!(
        code.url,
        format!("https://notes.example.com/join/{}", code.code)
    );
    // HTML-страница не расходует код
    let page = s
        .send(
            http::Request::get(format!("/join/{}", code.code))
                .header("accept-language", "ru-RU,ru")
                .header("host", "notes.example.com")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(page.status, StatusCode::OK);
    let html = String::from_utf8(page.body.to_vec()).unwrap();
    assert!(html.contains("Подключить"));
    assert!(html.contains("obsidian://selfsync-connect?server="));
    assert!(!html.contains("<script"));
    // обмен
    let redeem = pb::JoinRedeem {
        code: code.code.clone(),
        name: String::new(),
    };
    let r = s
        .send(
            http::Request::post("/v1/join/redeem")
                .header("x-selfsync-proto", "1")
                .body(axum::body::Body::from(redeem.encode_to_vec()))
                .unwrap(),
        )
        .await;
    let tok: pb::JoinToken = r.proto();
    assert_eq!(tok.vault, "notes");
    assert_eq!(tok.device_name, "phone");
    assert_eq!(
        s.get("/v1/changes", &tok.token).await.status,
        StatusCode::OK
    );
    // повторно — нельзя
    let r = s
        .send(
            http::Request::post("/v1/join/redeem")
                .header("x-selfsync-proto", "1")
                .body(axum::body::Body::from(redeem.encode_to_vec()))
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let page = s
        .send(
            http::Request::get(format!("/join/{}", code.code))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn expired_join_code() {
    let s = TestServer::new();
    let t = s.token("notes", "laptop");
    let code: pb::JoinCode = s
        .post(
            "/v1/join",
            &t,
            &pb::JoinCreate {
                name: "x".into(),
                ..Default::default()
            },
        )
        .await
        .proto();
    {
        let pool = s.state.server_pool().unwrap();
        pool.get()
            .unwrap()
            .execute("UPDATE join_codes SET expires_at = 1", [])
            .unwrap();
    }
    let r = s
        .send(
            http::Request::post("/v1/join/redeem")
                .header("x-selfsync-proto", "1")
                .body(axum::body::Body::from(
                    pb::JoinRedeem {
                        code: code.code,
                        name: "x".into(),
                    }
                    .encode_to_vec(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn wait_wakes_on_change_and_times_out() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    // таймаут
    let start = std::time::Instant::now();
    let st: pb::VaultState = s.get("/v1/wait?since=0&timeout=1", &t).await.proto();
    assert_eq!(st.seq, 0);
    assert!(start.elapsed() >= Duration::from_millis(900));
    // пробуждение по изменению
    let waiter = {
        let app = s.app.clone();
        let t = t.clone();
        tokio::spawn(async move {
            let req = http::Request::get("/v1/wait?since=0&timeout=20")
                .header("authorization", format!("Bearer {t}"))
                .header("x-selfsync-proto", "1")
                .body(axum::body::Body::empty())
                .unwrap();
            let start = std::time::Instant::now();
            let resp = tower::ServiceExt::oneshot(app, req).await.unwrap();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            (pb::VaultState::decode(body).unwrap(), start.elapsed())
        })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    s.write_file(&t, "a.md", 0, b"x").await;
    let (st, took) = waiter.await.unwrap();
    assert_eq!(st.seq, 1);
    assert!(took < Duration::from_secs(5));
    // уже есть изменения — сразу
    let st: pb::VaultState = s.get("/v1/wait?since=0&timeout=20", &t).await.proto();
    assert_eq!(st.seq, 1);
}

#[tokio::test]
async fn wait_returns_immediately_in_cgi_mode() {
    let s = TestServer::with_mode(Mode::Cgi);
    let t = s.token("notes", "a");
    let start = std::time::Instant::now();
    let st: pb::VaultState = s.get("/v1/wait?since=0&timeout=20", &t).await.proto();
    assert_eq!(st.seq, 0);
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn vault_key_versioning_and_migration_purge() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    s.write_file(&t, "plain.md", 0, b"open text").await;
    let k: pb::VaultKeyResponse = s.get("/v1/vaultkey", &t).await.proto();
    assert_eq!(k.version, 0);
    assert!(k.record.is_empty());
    let put = pb::VaultKeyPut {
        record: b"opaque-record".to_vec(),
    };
    let r = s
        .call(
            Method::PUT,
            "/v1/vaultkey",
            Some(&t),
            put.encode_to_vec(),
            &[],
        )
        .await;
    let k: pb::VaultKeyResponse = r.proto();
    assert_eq!(k.version, 1);
    assert_eq!(r.headers["etag"], "\"1\"");
    // без If-Match повторно нельзя
    let r = s
        .call(
            Method::PUT,
            "/v1/vaultkey",
            Some(&t),
            put.encode_to_vec(),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    // смена пароля: If-Match текущей версии
    let put2 = pb::VaultKeyPut {
        record: b"rewrapped".to_vec(),
    };
    let r = s
        .call(
            Method::PUT,
            "/v1/vaultkey",
            Some(&t),
            put2.encode_to_vec(),
            &[("if-match", "\"1\"")],
        )
        .await;
    assert_eq!(r.proto::<pb::VaultKeyResponse>().version, 2);
    // ключ есть, миграции нет: открытые записи запрещены
    let r = s.write_file(&t, "plain2.md", 0, b"more").await;
    match r.result {
        Some(pb::op_result::Result::Rejected(rj)) => {
            assert_eq!(rj.code, "plaintext_in_encrypted_vault")
        }
        o => panic!("{o:?}"),
    }
    // маркер миграции
    let r = s
        .call(
            Method::PUT,
            "/v1/vaultkey/migration",
            Some(&t),
            pb::MigrationMarker {
                key_version: 2,
                ..Default::default()
            }
            .encode_to_vec(),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(s.changes(&t, 0).await.vault.unwrap().migration);
    // зашифрованная копия
    let enc_path = pb::Path {
        segments: vec![vec![0xAB; 32]],
        encrypted: true,
        key_epoch: 0,
    };
    let (h, _) = s.put_blob(&t, b"ciphertext").await;
    let resp = s
        .ops(
            &t,
            vec![pb::Op {
                kind: Some(pb::op::Kind::Put(pb::Put {
                    path: Some(enc_path),
                    base_rev: 0,
                    hash: h.to_vec(),
                    size: 10,
                    mtime: 0,
                    ..Default::default()
                })),
            }],
        )
        .await;
    applied(&resp.results[0]);
    // purge с устаревшим снимком — отказ
    let plain_hash = s.changes(&t, 0).await.entries[0].hash.clone();
    let r = s
        .post(
            "/v1/vaultkey/migration/purge",
            &t,
            &pb::MigrationPurge { max_seq: 0 },
        )
        .await;
    assert_eq!(r.error().code, "plaintext_changed");
    let r: pb::PurgeResult = s
        .post(
            "/v1/vaultkey/migration/purge",
            &t,
            &pb::MigrationPurge { max_seq: 2 },
        )
        .await
        .proto();
    assert_eq!(r.purged, 1);
    let ch = s.changes(&t, 0).await;
    assert_eq!(ch.entries.len(), 1);
    assert!(ch.entries[0].path.as_ref().unwrap().encrypted);
    let blob = s
        .get(
            &format!(
                "/v1/blobs/{}",
                Hash::from_slice(&plain_hash).unwrap().to_hex()
            ),
            &t,
        )
        .await;
    assert_eq!(blob.status, StatusCode::NOT_FOUND, "открытый блоб стёрт");
    let r = s
        .call(
            Method::DELETE,
            "/v1/vaultkey/migration",
            Some(&t),
            vec![],
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(!s.changes(&t, 0).await.vault.unwrap().migration);
}

#[tokio::test]
async fn stats_endpoint() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    s.token("notes", "b");
    s.write_file(&t, "a.md", 0, b"aaaa").await;
    s.write_file(&t, "b.md", 0, b"bb").await;
    s.ops(&t, vec![del_op("b.md", 1)]).await;
    let st: pb::Stats = s.get("/v1/stats", &t).await.proto();
    assert_eq!(st.files, 1);
    assert_eq!(st.deleted, 1);
    assert_eq!(st.seq, 3);
    assert_eq!(st.devices, 2);
    assert_eq!(st.blobs, 2);
    assert!(st.stored_bytes > 0);
}

#[tokio::test]
async fn unknown_route_is_404() {
    let s = TestServer::new();
    let r = s
        .send(
            http::Request::get("/nope")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

/// Обмен кода с адресом соединения `peer` и, если задан, `X-Forwarded-For`.
async fn redeem_from(s: &TestServer, code: &str, peer: &str, xff: Option<&str>) -> Resp {
    let mut b = http::Request::post("/v1/join/redeem")
        .header("x-selfsync-proto", "1")
        .extension(selfsync_server::throttle::PeerAddr(peer.parse().unwrap()));
    if let Some(x) = xff {
        b = b.header("x-forwarded-for", x);
    }
    let body = pb::JoinRedeem {
        code: code.into(),
        name: "x".into(),
    };
    s.send(
        b.body(axum::body::Body::from(body.encode_to_vec()))
            .unwrap(),
    )
    .await
}

const WRONG_CODE: &str = "aaaaaaaaaaaaaaaa";

#[tokio::test]
async fn redeem_rate_limited() {
    let s = TestServer::new();
    let t = s.token("notes", "laptop");
    let code: pb::JoinCode = s
        .post(
            "/v1/join",
            &t,
            &pb::JoinCreate {
                name: "x".into(),
                ..Default::default()
            },
        )
        .await
        .proto();
    for _ in 0..10 {
        let r = redeem_from(&s, WRONG_CODE, "198.51.100.1", None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    // 11-я попытка отвергается даже с верным кодом
    let r = redeem_from(&s, &code.code, "198.51.100.1", None).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.error().code, "rate_limited");
    let secs: u64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((899..=900).contains(&secs), "{secs}");
    // страница подключения с того же адреса — тоже 429
    let page = s
        .send(
            http::Request::get(format!("/join/{}", code.code))
                .header("accept-language", "ru")
                .extension(selfsync_server::throttle::PeerAddr(
                    "198.51.100.1".parse().unwrap(),
                ))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(page.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(page.headers.contains_key("retry-after"));
    assert!(String::from_utf8_lossy(&page.body).contains("Слишком много попыток"));
    // другой адрес не затронут
    let r = redeem_from(&s, WRONG_CODE, "198.51.100.2", None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // блокировка истекла — верный код снова работает
    {
        let pool = s.state.server_pool().unwrap();
        pool.get()
            .unwrap()
            .execute("UPDATE throttle SET blocked_until = 1", [])
            .unwrap();
    }
    let r = redeem_from(&s, &code.code, "198.51.100.1", None).await;
    let tok: pb::JoinToken = r.proto();
    assert_eq!(tok.vault, "notes");
}

#[tokio::test]
async fn redeem_global_limit_without_address() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = selfsync_server::Config::for_tests(dir.path().to_path_buf());
    config.rate.redeem_global = 3;
    let s = TestServer::with_config(dir, config, Mode::Serve);
    // без адреса (Unix-сокет без прокси) считается только общий ключ
    let send = || async {
        s.send(
            http::Request::post("/v1/join/redeem")
                .header("x-selfsync-proto", "1")
                .body(axum::body::Body::from(
                    pb::JoinRedeem {
                        code: WRONG_CODE.into(),
                        name: String::new(),
                    }
                    .encode_to_vec(),
                ))
                .unwrap(),
        )
        .await
    };
    for _ in 0..3 {
        assert_eq!(send().await.status, StatusCode::NOT_FOUND);
    }
    let r = send().await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers["retry-after"], "60");
    // общий ключ действует и на клиентов с адресом
    let r = redeem_from(&s, WRONG_CODE, "198.51.100.9", None).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn trusted_proxy_header() {
    // без флага X-Forwarded-For не влияет на ключ: все попытки — с адреса прокси
    let s = TestServer::new();
    for i in 0..10 {
        let xff = format!("203.0.113.{i}");
        let r = redeem_from(&s, WRONG_CODE, "127.0.0.1", Some(&xff)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    let r = redeem_from(&s, WRONG_CODE, "127.0.0.1", Some("203.0.113.99")).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);

    // с флагом ключ — крайний правый адрес из заголовка
    let dir = tempfile::tempdir().unwrap();
    let mut config = selfsync_server::Config::for_tests(dir.path().to_path_buf());
    config.trusted_proxy = true;
    let s = TestServer::with_config(dir, config, Mode::Serve);
    for _ in 0..10 {
        let r = redeem_from(&s, WRONG_CODE, "127.0.0.1", Some("10.9.9.9, 203.0.113.1")).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    let r = redeem_from(&s, WRONG_CODE, "127.0.0.1", Some("203.0.113.1")).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // подделанный левый адрес не помогает, другой правый — другой клиент
    let r = redeem_from(
        &s,
        WRONG_CODE,
        "127.0.0.1",
        Some("203.0.113.1, 203.0.113.2"),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn auth_rate_limited() {
    let s = TestServer::new();
    let good = s.token("notes", "laptop");
    let get = |token: String, peer: &'static str| {
        let s = &s;
        async move {
            s.send(
                http::Request::get("/v1/changes")
                    .header("x-selfsync-proto", "1")
                    .header("authorization", format!("Bearer {token}"))
                    .extension(selfsync_server::throttle::PeerAddr(peer.parse().unwrap()))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
        }
    };
    // запросы без токена не считаются
    for _ in 0..50 {
        let r = s
            .send(
                http::Request::get("/v1/changes")
                    .header("x-selfsync-proto", "1")
                    .extension(selfsync_server::throttle::PeerAddr(
                        "198.51.100.5".parse().unwrap(),
                    ))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        get(good.clone(), "198.51.100.5").await.status,
        StatusCode::OK
    );
    for _ in 0..30 {
        let r = get("ns_wrong".into(), "198.51.100.5").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let r = get("ns_wrong".into(), "198.51.100.5").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers["retry-after"], "60");
    // действующий токен с того же адреса блокировка не останавливает: перебор
    // неверных с общего адреса (прокси, NAT) не отрезает настоящие устройства
    assert_eq!(
        get(good.clone(), "198.51.100.5").await.status,
        StatusCode::OK
    );
    assert_eq!(get(good, "198.51.100.6").await.status, StatusCode::OK);
}

#[tokio::test]
async fn rate_limits_can_be_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = selfsync_server::Config::for_tests(dir.path().to_path_buf());
    config.rate.redeem.attempts = 0;
    config.rate.redeem_global = 0;
    let s = TestServer::with_config(dir, config, Mode::Serve);
    for _ in 0..30 {
        let r = redeem_from(&s, WRONG_CODE, "198.51.100.1", None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    let pool = s.state.server_pool().unwrap();
    let n: i64 = pool
        .get()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM throttle", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}

/// Маршруты роутера с методами — прямо из исходника, чтобы новый маршрут не ушёл
/// мимо проверки режима «только чтение».
fn router_routes() -> Vec<(String, Vec<&'static str>)> {
    let src = include_str!("../src/api/mod.rs");
    let mut out = Vec::new();
    for chunk in src.split(".route(").skip(1) {
        let body = &chunk[..chunk.find(".route(").unwrap_or(chunk.len())];
        let path = body.split('"').nth(1).unwrap().to_owned();
        let mut methods = Vec::new();
        for (needle, m) in [
            ("get(", "GET"),
            ("post(", "POST"),
            ("put(", "PUT"),
            ("delete(", "DELETE"),
        ] {
            if body.contains(needle) {
                methods.push(m);
            }
        }
        assert!(!methods.is_empty(), "{path}");
        out.push((path, methods));
    }
    out
}

#[tokio::test]
async fn read_only_token_rejects_writes() {
    let s = TestServer::new();
    let rw = s.token("notes", "laptop");
    s.write_file(&rw, "a.md", 0, b"hello").await;
    let ro = {
        let pool = s.state.server_pool().unwrap();
        let c = pool.get().unwrap();
        selfsync_server::db::server::add_device(&c, "notes", "mirror", true, 0)
            .unwrap()
            .1
    };
    let blob = Hash::of(&selfsync_core::blob::encode(b"hello", None)).to_hex();
    let path_q = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(selfsync_core::path::canonical_encode(&p("a.md")));
    let routes = router_routes();
    assert!(routes.len() >= 15, "{routes:?}");
    let (mut writes, mut reads) = (0, 0);
    for (path, methods) in &routes {
        let uri = path
            .replace("{hash}", &blob)
            .replace("{id}", "1")
            .replace("{code}", "aaaaaaaaaaaaaaaa");
        if uri == "/v1/health" || uri.starts_with("/join/") || uri == "/v1/join/redeem" {
            continue; // без авторизации
        }
        for m in methods {
            let method: Method = m.parse().unwrap();
            let uri = match (*m, uri.as_str()) {
                ("GET", "/v1/history") => format!("/v1/history?path={path_q}"),
                ("GET", "/v1/wait") => "/v1/wait?timeout=0".to_owned(),
                _ => uri.clone(),
            };
            let r = s.call(method.clone(), &uri, Some(&ro), vec![], &[]).await;
            if uri == "/v1/join/handoff" && matches!(*m, "PUT" | "DELETE") {
                // Единственное исключение: свой обмен ключом при подключении (1.4).
                let want = if *m == "PUT" {
                    "bad_handoff_key"
                } else {
                    "no_handoff"
                };
                assert_eq!(r.error().code, want, "{m} {uri}");
                continue;
            }
            if *m == "GET" {
                reads += 1;
                assert_ne!(r.status, StatusCode::FORBIDDEN, "{m} {uri}");
                assert_ne!(r.status, StatusCode::UNAUTHORIZED, "{m} {uri}");
            } else {
                writes += 1;
                assert_eq!(r.status, StatusCode::FORBIDDEN, "{m} {uri}");
                assert_eq!(r.error().code, "read_only", "{m} {uri}");
            }
        }
        // HEAD тоже разрешён
        if methods.contains(&"GET") && uri.starts_with("/v1/blobs/") && uri != "/v1/blobs/missing" {
            let r = s.call(Method::HEAD, &uri, Some(&ro), vec![], &[]).await;
            assert_eq!(r.status, StatusCode::OK);
        }
    }
    assert!(writes >= 13 && reads >= 10, "writes {writes} reads {reads}");
    // GET даёт данные, а операция записи с телом — тот же отказ, и ничего не меняет
    let ch = s.changes(&ro, 0).await;
    assert_eq!(ch.entries.len(), 1);
    assert!(ch.vault.unwrap().read_only);
    assert!(!s.changes(&rw, 0).await.vault.unwrap().read_only);
    let wait: pb::VaultState = s.get("/v1/wait?timeout=0", &ro).await.proto();
    assert!(wait.read_only);
    let r = s
        .post(
            "/v1/ops",
            &ro,
            &pb::OpsRequest {
                ops: vec![del_op("a.md", 1)],
            },
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(s.changes(&rw, 0).await.entries.len(), 1);
    // список устройств помечает режим
    let d: pb::DevicesResponse = s.get("/v1/devices", &rw).await.proto();
    let flags: Vec<(String, bool)> = d
        .devices
        .into_iter()
        .map(|d| (d.name, d.read_only))
        .collect();
    assert_eq!(flags, [("laptop".into(), false), ("mirror".into(), true)]);
}

#[tokio::test]
async fn read_only_join_code_yields_read_only_device() {
    let s = TestServer::new();
    let t = s.token("notes", "laptop");
    let code: pb::JoinCode = s
        .post(
            "/v1/join",
            &t,
            &pb::JoinCreate {
                name: "tablet".into(),
                read_only: true,
                ..Default::default()
            },
        )
        .await
        .proto();
    let page = s
        .send(
            http::Request::get(format!("/join/{}", code.code))
                .header("accept-language", "ru")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert!(String::from_utf8_lossy(&page.body).contains("только для чтения"));
    let redeem = |proto: &'static str| {
        http::Request::post("/v1/join/redeem")
            .header("x-selfsync-proto", proto)
            .body(axum::body::Body::from(
                pb::JoinRedeem {
                    code: code.code.clone(),
                    name: String::new(),
                }
                .encode_to_vec(),
            ))
            .unwrap()
    };
    // клиент 0.1.x режима не знает: отказ, а код не сгорает
    let r = s.send(redeem("1")).await;
    assert_eq!(r.status, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(r.error().code, "client_outdated");
    let r = s.send(redeem("1.1")).await;
    let tok: pb::JoinToken = r.proto();
    assert!(s.changes(&tok.token, 0).await.vault.unwrap().read_only);
    // ro-устройство не выписывает новых кодов — ни обычных, ни ro
    let r = s
        .post(
            "/v1/join",
            &tok.token,
            &pb::JoinCreate {
                name: "x".into(),
                read_only: true,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

/// Минорная версия протокола: сервер называет свою в каждом ответе, клиента
/// старее 1.1 с устройством только для чтения не пускает, остальных — пускает.
#[tokio::test]
async fn proto_minor_both_directions() {
    let s = TestServer::new();
    let rw = s.token("notes", "laptop");
    let ro = s.token_read_only("notes", "mirror");
    let want = selfsync_proto::proto_header();
    let header = |r: &Resp| {
        r.headers
            .get("x-selfsync-proto")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    // в любом ответе: успех, 401, 404, health
    let ok = s.get("/v1/changes", &rw).await;
    assert_eq!(header(&ok).as_deref(), Some(want.as_str()));
    let unauth = s.get("/v1/changes", "nope").await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);
    assert_eq!(header(&unauth).as_deref(), Some(want.as_str()));
    let missing = s.get("/v1/nowhere", &rw).await;
    assert_eq!(header(&missing).as_deref(), Some(want.as_str()));
    let health = s
        .send(
            http::Request::get("/v1/health")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(header(&health).as_deref(), Some(want.as_str()));
    let j: serde_json::Value = serde_json::from_slice(&health.body).unwrap();
    assert_eq!(j["proto"], 1);
    assert_eq!(j["proto_minor"], selfsync_proto::PROTO_MINOR);

    let old = |token: &str| {
        http::Request::get("/v1/changes")
            .header("x-selfsync-proto", "1")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap()
    };
    // клиент 0.1.x с обычным токеном работает как прежде
    assert_eq!(s.send(old(&rw)).await.status, StatusCode::OK);
    // с токеном только для чтения — 426: его клиент покажет «обновите плагин»
    let r = s.send(old(&ro)).await;
    assert_eq!(r.status, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(r.error().code, "client_outdated");
    assert_eq!(r.error().supported_proto, 1);
    // новый клиент с тем же токеном читает
    assert_eq!(s.get("/v1/changes", &ro).await.status, StatusCode::OK);
}

/// Заголовок клиента запоминается у устройства и виден в списке; мусор обрезается.
#[tokio::test]
async fn device_remembers_client() {
    let s = TestServer::new();
    let laptop = s.token("notes", "laptop");
    let phone = s.token("notes", "phone");
    async fn list(s: &TestServer, t: String) -> Vec<(String, String)> {
        let r: pb::DevicesResponse = s.get("/v1/devices", &t).await.proto();
        r.devices.into_iter().map(|d| (d.name, d.client)).collect()
    }
    // без заголовка — неизвестен
    assert_eq!(
        list(&s, laptop.clone()).await,
        [
            ("laptop".into(), String::new()),
            ("phone".into(), String::new())
        ]
    );
    let with_client = |t: &str, c: &str| {
        http::Request::get("/v1/changes")
            .header("x-selfsync-proto", selfsync_proto::proto_header())
            .header("authorization", format!("Bearer {t}"))
            .header("x-selfsync-client", c)
            .body(axum::body::Body::empty())
            .unwrap()
    };
    assert_eq!(
        s.send(with_client(&laptop, "plugin/0.3.0")).await.status,
        StatusCode::OK
    );
    // табуляция допустима в заголовке, но не в имени клиента; длина — до 64
    let junk = format!("cli/0.3.0\t{}", "x".repeat(100));
    assert_eq!(
        s.send(with_client(&phone, &junk)).await.status,
        StatusCode::OK
    );
    let got = list(&s, laptop.clone()).await;
    assert_eq!(got[0], ("laptop".into(), "plugin/0.3.0".into()));
    assert_eq!(got[1].1.len(), 64);
    assert!(got[1].1.starts_with("cli/0.3.0xxx"), "{:?}", got[1]);
    // новая версия того же устройства заменяет прежнюю
    s.send(with_client(&laptop, "plugin/0.3.1")).await;
    assert_eq!(list(&s, phone).await[0].1, "plugin/0.3.1");
}

/// Смена ключа на сервере: записи нового поколения — только во время смены,
/// purge стирает прежнее поколение и записывает новое, после — прежнее
/// поколение отклоняется, а клиент старее 1.2 получает 426.
#[tokio::test]
async fn rekey_epochs_and_purge() {
    let s = TestServer::new();
    let t = s.token("notes", "laptop");
    let path = |seg: u8, epoch: u32| pb::Path {
        segments: vec![vec![seg; 32]],
        encrypted: true,
        key_epoch: epoch,
    };
    let put = |p: pb::Path, h: &Hash, base_rev: u64| pb::Op {
        kind: Some(pb::op::Kind::Put(pb::Put {
            path: Some(p),
            base_rev,
            hash: h.to_vec(),
            size: 4,
            mtime: 0,
            ..Default::default()
        })),
    };
    let code = |r: &pb::OpResult| match &r.result {
        Some(pb::op_result::Result::Rejected(rj)) => rj.code.clone(),
        Some(pb::op_result::Result::Applied(_)) => "applied".into(),
        o => format!("{o:?}"),
    };
    // зашифрованный vault первого поколения
    let r = s
        .call(
            Method::PUT,
            "/v1/vaultkey",
            Some(&t),
            pb::VaultKeyPut {
                record: b"record-1".to_vec(),
            }
            .encode_to_vec(),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let (h, _) = s.put_blob(&t, b"old1").await;
    let res = s.ops(&t, vec![put(path(1, 0), &h, 0)]).await;
    assert_eq!(code(&res.results[0]), "applied");
    assert_eq!(s.changes(&t, 0).await.vault.unwrap().key_epoch, 0);
    // поколение 2 без смены ключа — отказ; маркер не на следующее поколение — тоже
    let (h2, _) = s.put_blob(&t, b"new2").await;
    let res = s.ops(&t, vec![put(path(2, 2), &h2, 0)]).await;
    assert_eq!(code(&res.results[0]), "stale_key_epoch");
    let marker = |to_epoch| pb::MigrationMarker {
        key_version: 1,
        to_epoch,
        ..Default::default()
    };
    let r = s
        .call(
            Method::PUT,
            "/v1/vaultkey/migration",
            Some(&t),
            marker(3).encode_to_vec(),
            &[],
        )
        .await;
    assert_eq!(r.error().code, "bad_epoch");
    // маркер следующего поколения — только после записи его ключа: иначе любой
    // токен поставил бы маркер, а purge стёр бы всё прежнее поколение
    let r = s
        .call(
            Method::PUT,
            "/v1/vaultkey/migration",
            Some(&t),
            marker(2).encode_to_vec(),
            &[],
        )
        .await;
    assert_eq!(r.error().code, "bad_epoch");
    let r = s
        .call(
            Method::PUT,
            "/v1/vaultkey",
            Some(&t),
            pb::VaultKeyPut {
                record: pb::VaultKeyRecord {
                    key_epoch: 2,
                    ..Default::default()
                }
                .encode_to_vec(),
            }
            .encode_to_vec(),
            &[("if-match", "\"1\"")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = s
        .call(
            Method::PUT,
            "/v1/vaultkey/migration",
            Some(&t),
            marker(2).encode_to_vec(),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    // во время смены принимаются оба поколения
    let res = s.ops(&t, vec![put(path(2, 2), &h2, 0)]).await;
    assert_eq!(code(&res.results[0]), "applied");
    let res = s.ops(&t, vec![put(path(3, 0), &h, 0)]).await;
    assert_eq!(code(&res.results[0]), "applied");
    // открытая запись — нет: в отличие от включения шифрования, vault уже
    // зашифрован, и перешифровка её не подберёт
    let plain = pb::Path {
        segments: vec![b"p.md".to_vec()],
        encrypted: false,
        key_epoch: 0,
    };
    let res = s.ops(&t, vec![put(plain, &h, 0)]).await;
    assert_eq!(code(&res.results[0]), "plaintext_in_encrypted_vault");
    let ch = s.changes(&t, 0).await;
    assert_eq!(ch.entries.len(), 3);
    assert!(
        ch.entries
            .iter()
            .any(|e| e.path.as_ref().unwrap().key_epoch == 2)
    );
    // прежнее поколение изменилось после снимка — перезалить ещё
    let r = s
        .post(
            "/v1/vaultkey/migration/purge",
            &t,
            &pb::MigrationPurge { max_seq: 1 },
        )
        .await;
    assert_eq!(r.error().code, "plaintext_changed");
    // запись, появившаяся посреди смены, ещё не перезалита: стирать рано
    let r = s
        .post(
            "/v1/vaultkey/migration/purge",
            &t,
            &pb::MigrationPurge { max_seq: 3 },
        )
        .await;
    assert_eq!(r.error().code, "migration_incomplete");
    let res = s.ops(&t, vec![put(path(3, 2), &h2, 0)]).await;
    assert_eq!(code(&res.results[0]), "applied");
    let r: pb::PurgeResult = s
        .post(
            "/v1/vaultkey/migration/purge",
            &t,
            &pb::MigrationPurge { max_seq: 3 },
        )
        .await
        .proto();
    assert_eq!(r.purged, 2);
    let ch = s.changes(&t, 0).await;
    let vs = ch.vault.unwrap();
    assert_eq!((vs.key_epoch, vs.migration), (2, false));
    assert_eq!(ch.entries.len(), 2);
    assert!(
        ch.entries
            .iter()
            .all(|e| e.path.as_ref().unwrap().key_epoch == 2)
    );
    let gone = s.get(&format!("/v1/blobs/{}", h.to_hex()), &t).await;
    assert_eq!(
        gone.status,
        StatusCode::NOT_FOUND,
        "блоб прежнего поколения стёрт"
    );
    // после смены прежнее поколение не принимается, текущее — да
    let res = s.ops(&t, vec![put(path(4, 0), &h2, 0)]).await;
    assert_eq!(code(&res.results[0]), "stale_key_epoch");
    let res = s.ops(&t, vec![put(path(4, 2), &h2, 0)]).await;
    assert_eq!(code(&res.results[0]), "applied");
    // клиенту 1.1 vault со сменённым ключом не открыть
    let r = s
        .send(
            http::Request::get("/v1/changes")
                .header("x-selfsync-proto", "1.1")
                .header("authorization", format!("Bearer {t}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(r.error().code, "client_outdated");
}

/// `/metrics`: без токена в конфигурации — 404, с чужим — 401; метрики
/// описывают vault, устройства, итог verify и счётчики отказов; опрос не продлевает
/// простой, а счётчики живут в server.db.
#[tokio::test]
async fn metrics_need_token_and_describe_server() {
    let get = |tok: Option<&str>| {
        let mut r = http::Request::get("/metrics");
        if let Some(t) = tok {
            r = r.header("authorization", format!("Bearer {t}"));
        }
        r.body(axum::body::Body::empty()).unwrap()
    };
    let off = TestServer::new();
    assert_eq!(off.send(get(None)).await.status, StatusCode::NOT_FOUND);

    let dir = tempfile::tempdir().unwrap();
    let mut config = selfsync_server::Config::for_tests(dir.path().to_path_buf());
    let secret = "metrics-secret-0123456789";
    config.metrics_token = Some(secret.to_owned());
    let s = TestServer::with_config(dir, config.clone(), Mode::Serve);
    let t = s.token("notes", "lap\"top\\1");
    s.write_file(&t, "a.md", 0, b"hello").await;
    assert_eq!(
        s.changes_status("ns_wrong-token").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(s.send(get(None)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        s.send(get(Some("metrics-secret-0123456780"))).await.status,
        StatusCode::UNAUTHORIZED
    );
    // битый блоб после verify
    let v = selfsync_server::state::open_vault(&config, "notes", 1).unwrap();
    let h = Hash::of(&selfsync_core::blob::encode(b"hello", None));
    std::fs::write(v.blobs.path_of(&h), b"rot").unwrap();
    selfsync_server::verify::verify_vault(&config, "notes", Default::default()).unwrap();

    s.state
        .activity
        .last
        .store(0, std::sync::atomic::Ordering::SeqCst);
    let r = s.send(get(Some(secret))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        s.state
            .activity
            .last
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "опрос метрик — не активность"
    );
    assert!(
        r.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain; version=0.0.4")
    );
    let text = String::from_utf8(r.body.to_vec()).unwrap();
    for want in [
        &format!(
            "selfsync_build_info{{version=\"{}\",proto=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION"),
            selfsync_proto::proto_header()
        ) as &str,
        "selfsync_vault_files{vault=\"notes\"} 1",
        "selfsync_vault_blobs_wanted{vault=\"notes\"} 1",
        "selfsync_verify_corrupt_blobs{vault=\"notes\"} 1",
        "selfsync_device_last_seen_timestamp_seconds{vault=\"notes\",device=\"lap\\\"top\\\\1\",id=\"1\",client=\"unknown\",read_only=\"false\"}",
        "selfsync_events_total{event=\"unauthorized\"} 3",
        "# TYPE selfsync_events_total counter",
    ] {
        assert!(text.contains(want), "нет «{want}» в\n{text}");
    }
    // счётчики — в server.db: новый процесс видит те же
    let s2 = TestServer::with_config(tempfile::tempdir().unwrap(), config, Mode::Socket);
    let text = String::from_utf8(s2.send(get(Some(secret))).await.body.to_vec()).unwrap();
    assert!(
        text.contains("selfsync_events_total{event=\"unauthorized\"} 3"),
        "{text}"
    );
}

/// Передача ключа по коду (1.4) через HTTP: источник обязуется ключом, новое
/// устройство (и только для чтения тоже) присылает свой после commit, обёртка
/// отдаётся один раз. Сервер только хранит: ключи и обёртка для него непрозрачны.
#[tokio::test]
async fn join_handoff_flow() {
    use selfsync_core::handoff::{self, Ephemeral, Labels};
    let s = &TestServer::new();
    let laptop = s.token("notes", "laptop");
    let other = s.token("notes", "desktop");
    let a = Ephemeral::generate().unwrap();
    let b = Ephemeral::generate().unwrap();
    let r = s
        .post(
            "/v1/join",
            &laptop,
            &pb::JoinCreate {
                name: "tablet".into(),
                read_only: true,
                commit: vec![1; 31],
            },
        )
        .await;
    assert_eq!(r.error().code, "bad_commit");
    let code: pb::JoinCode = s
        .post(
            "/v1/join",
            &laptop,
            &pb::JoinCreate {
                name: "tablet".into(),
                read_only: true,
                commit: handoff::commit(a.public()).to_vec(),
            },
        )
        .await
        .proto();
    let poll = |token: &str, pk: Vec<u8>, wrapped: Vec<u8>| {
        let m = pb::JoinHandoffSource {
            code: code.code.clone(),
            pk,
            wrapped,
            cancel: false,
        };
        let token = token.to_owned();
        async move { s.post("/v1/join/handoff", &token, &m).await }
    };
    let st: pb::JoinHandoffSourceState = poll(&laptop, vec![], vec![]).await.proto();
    assert_eq!((st.name.as_str(), st.pk.is_empty()), ("tablet", true));
    // Код — того устройства, что его создало.
    assert_eq!(
        poll(&other, vec![], vec![]).await.status,
        StatusCode::NOT_FOUND
    );

    let tok: pb::JoinToken = s
        .send(
            http::Request::post("/v1/join/redeem")
                .header("x-selfsync-proto", selfsync_proto::proto_header())
                .body(axum::body::Body::from(
                    pb::JoinRedeem {
                        code: code.code.clone(),
                        name: "my tablet".into(),
                    }
                    .encode_to_vec(),
                ))
                .unwrap(),
        )
        .await
        .proto();
    assert_eq!(tok.handoff_commit, handoff::commit(a.public()));
    let put = |pk: Vec<u8>, mac: Vec<u8>| {
        let body = pb::JoinHandoffJoiner { pk, mac }.encode_to_vec();
        let token = tok.token.clone();
        async move {
            s.call(Method::PUT, "/v1/join/handoff", Some(&token), body, &[])
                .await
        }
    };
    let r = put(vec![4; 65], vec![]).await;
    assert_eq!(r.error().code, "bad_handoff_key", "не точка на кривой");
    // Устройство только для чтения присылает свой ключ: это не запись в vault.
    let m = [5u8; 16];
    let r = put(
        b.public().to_vec(),
        handoff::link_mac(&m, b.public()).to_vec(),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    // Повтор (ответ потерялся) — 204, другой запрос — 409.
    let r = put(
        b.public().to_vec(),
        handoff::link_mac(&m, b.public()).to_vec(),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        put(b.public().to_vec(), vec![]).await.error().code,
        "handoff_key_set"
    );
    let joiner_get = || async { s.get("/v1/join/handoff", &tok.token).await };
    let j: pb::JoinHandoffJoinerState = joiner_get().await.proto();
    assert!(j.pk.is_empty() && j.wrapped.is_empty());

    let st: pb::JoinHandoffSourceState = poll(&laptop, vec![], vec![]).await.proto();
    assert_eq!(st.name, "my tablet");
    assert_eq!(st.device_id, tok.device_id);
    assert_eq!(st.pk, b.public());
    assert!(handoff::check_mac(&m, &st.pk, &st.mac));
    let r = poll(&laptop, b.public().to_vec(), vec![]).await;
    assert_eq!(
        r.error().code,
        "bad_commit",
        "раскрыть можно только обещанный ключ"
    );
    let master = [9u8; 32];
    let l = Labels::selfsync();
    let wrapped = handoff::wrap(&l, &a, &st.pk, &master).unwrap();
    let st: pb::JoinHandoffSourceState = poll(&laptop, a.public().to_vec(), wrapped).await.proto();
    assert!(st.delivered);

    let j: pb::JoinHandoffJoinerState = joiner_get().await.proto();
    assert!(handoff::check_commit(&j.pk, &tok.handoff_commit));
    assert_eq!(*handoff::unwrap(&l, &b, &j.pk, &j.wrapped).unwrap(), master);
    // Ответ мог потеряться: обёртка отдаётся снова, пока устройство не закроет обмен.
    let again: pb::JoinHandoffJoinerState = joiner_get().await.proto();
    assert_eq!(again, j);
    let del = || async {
        s.call(
            Method::DELETE,
            "/v1/join/handoff",
            Some(&tok.token),
            vec![],
            &[],
        )
        .await
    };
    assert_eq!(
        del().await.status,
        StatusCode::NO_CONTENT,
        "ro-устройство тоже"
    );
    assert_eq!(del().await.error().code, "no_handoff");
    assert_eq!(joiner_get().await.error().code, "no_handoff");
    assert_eq!(
        poll(&laptop, vec![], vec![]).await.status,
        StatusCode::NOT_FOUND
    );
    // Прочие записи ro-устройству по-прежнему закрыты.
    let r = s
        .post("/v1/join", &tok.token, &pb::JoinCreate::default())
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

/// Без обязательства в коде обмена нет: старый клиент источника — как раньше.
#[tokio::test]
async fn join_without_commit_has_no_handoff() {
    let s = TestServer::new();
    let t = s.token("notes", "laptop");
    let code: pb::JoinCode = s
        .post("/v1/join", &t, &pb::JoinCreate::default())
        .await
        .proto();
    let tok: pb::JoinToken = s
        .send(
            http::Request::post("/v1/join/redeem")
                .header("x-selfsync-proto", "1.3")
                .body(axum::body::Body::from(
                    pb::JoinRedeem {
                        code: code.code,
                        name: String::new(),
                    }
                    .encode_to_vec(),
                ))
                .unwrap(),
        )
        .await
        .proto();
    assert!(tok.handoff_commit.is_empty());
    assert_eq!(
        s.get("/v1/join/handoff", &tok.token).await.error().code,
        "no_handoff"
    );
}

/// Источник отменяет обмен (`cancel`): новое устройство получает 404, код, по
/// которому ещё не подключились, остаётся рабочим без обмена.
#[tokio::test]
async fn join_handoff_source_cancel() {
    use selfsync_core::handoff::{self, Ephemeral};
    let s = &TestServer::new();
    let laptop = s.token("notes", "laptop");
    let other = s.token("notes", "desktop");
    let a = Ephemeral::generate().unwrap();
    let create = || async {
        s.post(
            "/v1/join",
            &laptop,
            &pb::JoinCreate {
                name: "tablet".into(),
                commit: handoff::commit(a.public()).to_vec(),
                ..Default::default()
            },
        )
        .await
        .proto::<pb::JoinCode>()
        .code
    };
    let cancel = |token: &str, code: &str| {
        let m = pb::JoinHandoffSource {
            code: code.to_owned(),
            cancel: true,
            ..Default::default()
        };
        let token = token.to_owned();
        async move { s.post("/v1/join/handoff", &token, &m).await }
    };
    let redeem = |code: String| async move {
        s.send(
            http::Request::post("/v1/join/redeem")
                .header("x-selfsync-proto", selfsync_proto::proto_header())
                .body(axum::body::Body::from(
                    pb::JoinRedeem {
                        code,
                        name: String::new(),
                    }
                    .encode_to_vec(),
                ))
                .unwrap(),
        )
        .await
        .proto::<pb::JoinToken>()
    };
    // До входа: код без обмена остаётся рабочим.
    let code = create().await;
    assert_eq!(cancel(&other, &code).await.error().code, "code_invalid");
    assert_eq!(cancel(&laptop, &code).await.status, StatusCode::OK);
    assert!(redeem(code).await.handoff_commit.is_empty());
    // После входа: новое устройство обмена больше не видит.
    let code = create().await;
    let tok = redeem(code.clone()).await;
    assert!(!tok.handoff_commit.is_empty());
    assert_eq!(cancel(&laptop, &code).await.status, StatusCode::OK);
    assert_eq!(
        s.get("/v1/join/handoff", &tok.token).await.error().code,
        "no_handoff"
    );
    assert_eq!(cancel(&laptop, &code).await.error().code, "code_invalid");
}

/// Подписи записей (протокол 1.6): сервер хранит `tag` и `base_rev` каждой операции
/// как есть и отдаёт их в дельте и истории; подпись длиннее 32 байт — отказ.
#[tokio::test]
async fn entry_tags_stored_and_returned() {
    let s = TestServer::new();
    let t = s.token("notes", "a");
    let (h, _) = s.put_blob(&t, b"one").await;
    let op = |kind| pb::Op { kind: Some(kind) };
    let res = s
        .ops(
            &t,
            vec![
                op(pb::op::Kind::Mkdir(pb::Mkdir {
                    path: Some(p("dir")),
                    tag: vec![1; 16],
                })),
                op(pb::op::Kind::Put(pb::Put {
                    path: Some(p("a.md")),
                    base_rev: 0,
                    hash: h.to_vec(),
                    size: 3,
                    mtime: 1,
                    tag: vec![2; 16],
                })),
            ],
        )
        .await;
    assert!(
        res.results
            .iter()
            .all(|r| matches!(r.result, Some(pb::op_result::Result::Applied(_))))
    );
    let res = s
        .ops(
            &t,
            vec![op(pb::op::Kind::Rename(pb::Rename {
                from: Some(p("a.md")),
                to: Some(p("b.md")),
                base_rev: 1,
                tag: vec![3; 16],
                from_tag: vec![4; 16],
            }))],
        )
        .await;
    assert!(matches!(
        res.results[0].result,
        Some(pb::op_result::Result::Applied(_))
    ));
    s.ops(
        &t,
        vec![op(pb::op::Kind::Delete(pb::Delete {
            path: Some(p("b.md")),
            base_rev: 1,
            tag: vec![5; 16],
        }))],
    )
    .await;
    let ch = s.changes(&t, 0).await;
    let by = |name: &str| {
        ch.entries
            .iter()
            .find(|e| e.path == Some(p(name)))
            .unwrap()
            .clone()
    };
    assert_eq!((by("dir").tag, by("dir").base_rev), (vec![1; 16], 0));
    // источник переименования — tombstone с подписью from_tag и ревизией источника
    let a = by("a.md");
    assert!(a.deleted);
    assert_eq!((a.tag, a.base_rev), (vec![4; 16], 1));
    // назначение удалено: последняя запись — Delete
    let b = by("b.md");
    assert!(b.deleted);
    assert_eq!((b.tag, b.base_rev), (vec![5; 16], 1));
    let q = {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(p("b.md").encode_to_vec())
    };
    let hist: pb::HistoryResponse = s.get(&format!("/v1/history?path={q}"), &t).await.proto();
    let tags: Vec<(Vec<u8>, u64)> = hist
        .revisions
        .iter()
        .map(|r| (r.tag.clone(), r.base_rev))
        .collect();
    assert_eq!(tags, vec![(vec![5; 16], 1), (vec![3; 16], 1)]);
    let res = s
        .ops(
            &t,
            vec![op(pb::op::Kind::Mkdir(pb::Mkdir {
                path: Some(p("x")),
                tag: vec![0; 33],
            }))],
        )
        .await;
    match &res.results[0].result {
        Some(pb::op_result::Result::Rejected(r)) => assert_eq!(r.code, "bad_tag"),
        o => panic!("{o:?}"),
    }
}
