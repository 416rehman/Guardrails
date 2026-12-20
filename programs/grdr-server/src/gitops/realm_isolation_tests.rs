// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A REST change on the Operator Plane keeps its `Idempotency-Key` record in `operator_kv`; the
//! tenant store never holds one (`D-70`).

use axum::http::StatusCode;
use serde_json::Value;

use super::tests::{both_apps, git_binding_body, send_req};
use crate::routes::rest::idempotency::NAMESPACE;
use crate::store::{AppState, StorageBackend};

#[tokio::test]
async fn operator_rest_idempotency_records_live_in_operator_kv_only() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    state.kv.fail_writes_in(Some(NAMESPACE));
    let (_, op_app) = both_apps(state.clone());

    for _ in 0..2 {
        let (status, body) = send_req(
            &op_app,
            "PUT",
            "/v1/gitops-binding",
            "op-alice",
            Some("op-rest-key-1"),
            Some(git_binding_body()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    assert!(
        state.kv.list::<Value>(NAMESPACE, "").unwrap().is_empty(),
        "the tenant store holds no operator idempotency record"
    );
    assert_eq!(
        state
            .operator_kv
            .list::<Value>(NAMESPACE, "")
            .unwrap()
            .len(),
        1,
        "the retry replayed the one record the operator store kept"
    );
}
