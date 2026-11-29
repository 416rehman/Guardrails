// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::Path;
use axum::http::HeaderMap;
use axum::routing::put;
use grdr_integrations::manifest::SecretRef;
use grdr_integrations::outbox::ExportStream;
use grdr_model::FindingSeverity;
use tokio::net::TcpListener;

use super::support::*;
use crate::auth::CONSOLE_TENANT_ID;
use crate::store::outbox::dispatch::OutboxSinkKind;

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

type Puts = Arc<Mutex<Vec<(String, bool, Vec<u8>)>>>;

#[tokio::test]
async fn a_bucket_destination_receives_one_signed_compressed_object_per_batch() {
    let puts: Puts = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&puts);
    let app = Router::new().route(
        "/archive/{*key}",
        put(
            move |Path(key): Path<String>, headers: HeaderMap, body: Bytes| {
                let log = Arc::clone(&log);
                async move {
                    let signed = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256"));
                    log.lock().expect("lock").push((key, signed, body.to_vec()));
                }
            },
        ),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let (state, worker, org) = started_state().await;
    worker
        .set_org_secret(&org, "access", "AKIDEXAMPLE".to_owned())
        .expect("secret");
    worker
        .set_org_secret(&org, "secret", "secret-access-key".to_owned())
        .expect("secret");
    let secret_ref = |key: &str| SecretRef {
        key: key.to_owned(),
        store: "keystore".to_owned(),
    };
    let mut bucket = destination(
        "archive",
        addr,
        OutboxSinkKind::ObjectStorage {
            access_key_id: secret_ref("access"),
            secret_access_key: secret_ref("secret"),
            region: "us-east-1".to_owned(),
        },
        subscription(&[ExportStream::Finding, ExportStream::Audit]),
    );
    bucket.endpoint_url = format!("http://{addr}/archive");
    worker.register_destination(&org, bucket).expect("register");
    {
        let mut guard = state.inner.write().await;
        guard
            .findings
            .insert(0, finding("fnd_1", FindingSeverity::High));
        guard.audit.insert(0, audit("aud_1"));
        state.persist_store(&guard).expect("persist");
    }
    let summary = worker.drain_once(Some(&state)).await.expect("drain");
    assert_eq!(summary.delivered, 2, "one object per stream: {summary:?}");

    let stored = puts.lock().expect("lock").clone();
    assert_eq!(stored.len(), 2);
    for (key, signed, body) in &stored {
        assert!(key.starts_with(&format!("{CONSOLE_TENANT_ID}/")), "{key}");
        assert!(key.ends_with(".ndjson.zst"), "{key}");
        assert!(*signed, "the request carries a SigV4 signature");
        assert_eq!(body.get(..4), Some(&ZSTD_MAGIC[..]));
    }
    let keys: Vec<&str> = stored.iter().map(|(k, _, _)| k.as_str()).collect();
    assert!(keys.iter().any(|k| k.contains("/finding/")));
    assert!(keys.iter().any(|k| k.contains("/audit/")));
}
