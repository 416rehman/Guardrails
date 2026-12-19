// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The suppression list through the console router: each organisation reads and clears only its
//! own list, a clear is audited in that organisation's trail, and a role without integration
//! permissions is refused.

use super::*;

use grdr_integrations::mailer::{EmailDeliveryStatus, MailDeliveryReceipt};

use crate::store::outbox::OutboxWorker;

const LIST: &str = "/grdr.api.inventory.v1alpha1.InventoryService/ListSuppressedAddresses";
const DELETE: &str = "/grdr.api.inventory.v1alpha1.InventoryService/DeleteSuppressedAddress";
const BETA_TENANT: &str = "org-beta";
const ADDRESS: &str = "alerts@example.com";

fn bounce(worker: &OutboxWorker, tenant: &str, address: &str, status: EmailDeliveryStatus) {
    worker
        .suppression_list(&OrgId::new(tenant).unwrap())
        .record_receipt(&MailDeliveryReceipt {
            message_id: "m1".into(),
            recipient: address.into(),
            delivery_status: status,
            smtp_code: 550,
            downgrade_reported: false,
            mx_lookups_performed: 0,
            detail: String::new(),
        })
        .unwrap();
}

fn listed(reply: &Reply) -> Vec<(String, String)> {
    reply.body["addresses"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|row| {
                    (
                        row["address"].as_str().unwrap().to_owned(),
                        row["reason"].as_str().unwrap().to_owned(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn audit_kinds(state: &AppState, tenant: &str) -> Vec<String> {
    let store = state.inner.try_read().unwrap();
    state
        .audit_snapshot_for(&store, tenant)
        .unwrap()
        .into_iter()
        .map(|entry| entry.kind)
        .collect()
}

#[tokio::test]
async fn an_organisation_reads_and_clears_only_its_own_suppression_list() {
    let (state, app) = app();
    let worker = OutboxWorker::for_app_state(&state).unwrap();
    bounce(&worker, ALPHA_TENANT, ADDRESS, EmailDeliveryStatus::Bounced);
    bounce(
        &worker,
        BETA_TENANT,
        ADDRESS,
        EmailDeliveryStatus::Complained,
    );
    bounce(
        &worker,
        BETA_TENANT,
        "ops@example.com",
        EmailDeliveryStatus::Bounced,
    );

    let alpha = call(&app, ALPHA_TOK, LIST, json!({}), &[]).await;
    assert_eq!(alpha.status, StatusCode::OK, "{}", alpha.body);
    assert_eq!(listed(&alpha), [(ADDRESS.to_owned(), "bounced".to_owned())]);
    let beta = call(&app, BETA_TOK, LIST, json!({}), &[]).await;
    assert_eq!(listed(&beta).len(), 2, "{}", beta.body);

    let cleared = call(
        &app,
        BETA_TOK,
        DELETE,
        json!({"address": "Alerts@Example.com"}),
        &[],
    )
    .await;
    assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.body);
    assert_eq!(
        listed(&call(&app, ALPHA_TOK, LIST, json!({}), &[]).await).len(),
        1
    );
    assert_eq!(
        listed(&call(&app, BETA_TOK, LIST, json!({}), &[]).await).len(),
        1
    );

    let unknown = call(
        &app,
        ALPHA_TOK,
        DELETE,
        json!({"address": "ops@example.com"}),
        &[],
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.body);

    assert!(
        !audit_kinds(&state, ALPHA_TENANT)
            .iter()
            .any(|kind| kind == "integration.suppression.cleared")
    );
    assert!(
        audit_kinds(&state, BETA_TENANT)
            .iter()
            .any(|kind| kind == "integration.suppression.cleared")
    );
    let alpha_cleared = call(&app, ALPHA_TOK, DELETE, json!({"address": ADDRESS}), &[]).await;
    assert_eq!(
        alpha_cleared.status,
        StatusCode::OK,
        "{}",
        alpha_cleared.body
    );
    assert!(
        audit_kinds(&state, ALPHA_TENANT)
            .iter()
            .any(|kind| kind == "integration.suppression.cleared")
    );
    assert!(listed(&call(&app, ALPHA_TOK, LIST, json!({}), &[]).await).is_empty());
}

#[tokio::test]
async fn a_role_without_integration_permissions_cannot_read_or_clear_the_list() {
    let (state, app) = app();
    let worker = OutboxWorker::for_app_state(&state).unwrap();
    bounce(&worker, ALPHA_TENANT, ADDRESS, EmailDeliveryStatus::Bounced);

    let read = call(&app, ALPHA_RESPONDER_TOK, LIST, json!({}), &[]).await;
    assert_eq!(read.status, StatusCode::FORBIDDEN, "{}", read.body);
    let clear = call(
        &app,
        ALPHA_RESPONDER_TOK,
        DELETE,
        json!({"address": ADDRESS}),
        &[],
    )
    .await;
    assert_eq!(clear.status, StatusCode::FORBIDDEN, "{}", clear.body);
    assert_eq!(
        listed(&call(&app, ALPHA_TOK, LIST, json!({}), &[]).await).len(),
        1
    );
}
