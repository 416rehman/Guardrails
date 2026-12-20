// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::Path;

use grdr_egress::EgressPolicy;
use grdr_integrations::IntegrationError;
use grdr_integrations::mailer::{
    EmailDeliveryStatus, MailDeliveryReceipt, MailMessage, RenderedEmail, SmtpAuthMode,
    SmtpSmartHostConfig, SmtpSmartHostMailer, SmtpTlsMode, TextDirection,
};
use grdr_integrations::suppression::SuppressionReason;
use grdr_ports::OrgId;
use jiff::Timestamp;

use super::super::OutboxWorker;
use super::super::bootstrap::open_journal_and_store;
use crate::store::{AppState, StorageBackend};

const ADDRESS: &str = "alerts@example.com";

fn org(id: &str) -> OrgId {
    OrgId::new(id).expect("org")
}

fn worker_over(backend: &StorageBackend) -> OutboxWorker {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let (journal, store) = open_journal_and_store(backend).expect("store");
    OutboxWorker::new(
        "suppression".to_owned(),
        journal,
        std::sync::Arc::new(store),
        state.signing_key.clone(),
    )
    .expect("worker")
}

fn receipt(recipient: &str, delivery_status: EmailDeliveryStatus) -> MailDeliveryReceipt {
    MailDeliveryReceipt {
        message_id: "m1".to_owned(),
        recipient: recipient.to_owned(),
        delivery_status,
        smtp_code: 550,
        downgrade_reported: false,
        mx_lookups_performed: 0,
        detail: String::new(),
    }
}

fn scratch_dir(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("grdr-{name}-{}", uuid::Uuid::now_v7().simple()))
}

fn suppressed(worker: &OutboxWorker, org: &OrgId, address: &str) -> bool {
    worker
        .suppression_list(org)
        .is_suppressed(address)
        .expect("list readable")
}

#[test]
fn a_bounce_in_one_organisation_does_not_stop_another_organisations_mail() {
    let worker = worker_over(&StorageBackend::Memory);
    let (org_a, org_b) = (org("org_a"), org("org_b"));

    worker
        .suppression_list(&org_a)
        .record_receipt(&receipt(
            "Alerts@Example.com ",
            EmailDeliveryStatus::Bounced,
        ))
        .expect("record");

    assert!(suppressed(&worker, &org_a, ADDRESS));
    assert!(!suppressed(&worker, &org_b, ADDRESS));
    assert_eq!(worker.list_suppressed_addresses(&org_b).expect("list"), []);
}

#[tokio::test]
async fn the_mailer_refuses_a_suppressed_recipient_for_its_own_organisation_only() {
    let worker = worker_over(&StorageBackend::Memory);
    let (org_a, org_b) = (org("org_a"), org("org_b"));
    worker
        .suppression_list(&org_a)
        .record_receipt(&receipt(ADDRESS, EmailDeliveryStatus::Complained))
        .expect("record");
    let mailer = |organisation: &OrgId| SmtpSmartHostMailer {
        config: SmtpSmartHostConfig {
            host: "127.0.0.1".to_owned(),
            port: 587,
            ehlo_domain: "grdr.example".to_owned(),
            tls: SmtpTlsMode::StartTls,
            auth: SmtpAuthMode::None,
            dkim_signing_enabled: false,
        },
        secrets: BTreeMap::new(),
        suppressions: worker.suppression_list(organisation),
        custom_tls_config: None,
        egress: EgressPolicy::embedded().expect("embedded egress limits"),
    };
    let message = MailMessage {
        message_id: "m1".to_owned(),
        from_addr: "noreply@example.com".to_owned(),
        to_addrs: vec![ADDRESS.to_owned()],
        rendered: RenderedEmail {
            subject: "Alert".to_owned(),
            text_body: "body".to_owned(),
            html_body: "<p>body</p>".to_owned(),
            locale: "en".to_owned(),
            direction: TextDirection::Ltr,
            inline_logo_cid: None,
            inline_logo_png_b64: None,
        },
        created_at: Timestamp::UNIX_EPOCH,
    };

    let refused = mailer(&org_a)
        .send_mail(&message)
        .await
        .expect_err("suppressed");
    assert!(
        matches!(&refused, IntegrationError::OutboxState(detail) if detail.contains("suppressed")),
        "{refused:?}"
    );
    let not_suppressed = mailer(&org_b)
        .send_mail(&message)
        .await
        .expect_err("no relay");
    assert!(
        !matches!(&not_suppressed, IntegrationError::OutboxState(detail) if detail.contains("suppressed")),
        "{not_suppressed:?}"
    );
}

#[test]
fn the_suppression_list_survives_a_worker_restart() {
    let dir = scratch_dir("suppression-restart");
    let org_a = org("org_a");
    {
        let worker = worker_over(&StorageBackend::Disk(dir.clone()));
        worker
            .suppression_list(&org_a)
            .record_receipt(&receipt(ADDRESS, EmailDeliveryStatus::Bounced))
            .expect("record");
    }

    let restarted = worker_over(&StorageBackend::Disk(dir.clone()));
    assert!(suppressed(&restarted, &org_a, ADDRESS));
    let listed = restarted.list_suppressed_addresses(&org_a).expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed.first().map(|row| row.address.as_str()),
        Some(ADDRESS)
    );
    assert_eq!(
        listed.first().map(|row| row.reason),
        Some(SuppressionReason::Bounced)
    );
    cleanup(restarted, &dir);
}

#[test]
fn clearing_an_address_is_scoped_to_the_organisation_and_survives_a_restart() {
    let dir = scratch_dir("suppression-clear");
    let (org_a, org_b) = (org("org_a"), org("org_b"));
    {
        let worker = worker_over(&StorageBackend::Memory);
        for organisation in [&org_a, &org_b] {
            worker
                .suppression_list(organisation)
                .record_receipt(&receipt(ADDRESS, EmailDeliveryStatus::Bounced))
                .expect("record");
        }
        let cleared = worker
            .clear_suppressed_address(&org_a, " Alerts@EXAMPLE.com")
            .expect("clear")
            .expect("removed row");
        assert_eq!(cleared.address, ADDRESS);
        assert_eq!(cleared.reason, SuppressionReason::Bounced);
        assert!(
            worker
                .clear_suppressed_address(&org_a, ADDRESS)
                .expect("already clear")
                .is_none()
        );
        assert!(!suppressed(&worker, &org_a, ADDRESS));
        assert!(suppressed(&worker, &org_b, ADDRESS));
    }

    let worker = worker_over(&StorageBackend::Disk(dir.clone()));
    worker
        .suppression_list(&org_a)
        .record_receipt(&receipt(ADDRESS, EmailDeliveryStatus::Bounced))
        .expect("record");
    assert!(
        worker
            .clear_suppressed_address(&org_a, ADDRESS)
            .expect("clear")
            .is_some()
    );
    drop(worker);
    let restarted = worker_over(&StorageBackend::Disk(dir.clone()));
    assert!(!suppressed(&restarted, &org_a, ADDRESS));
    cleanup(restarted, &dir);
}

#[test]
fn restoring_a_suppressed_address_does_not_overwrite_a_newer_entry() {
    let worker = worker_over(&StorageBackend::Memory);
    let org_a = org("org_a");
    let older = super::SuppressedAddress {
        address: ADDRESS.to_owned(),
        reason: SuppressionReason::Bounced,
        suppressed_at: Timestamp::from_millisecond(1_700_000_000_000).expect("ts"),
    };
    worker
        .suppression_list(&org_a)
        .record_receipt(&receipt(ADDRESS, EmailDeliveryStatus::Complained))
        .expect("record");
    let before = worker.list_suppressed_addresses(&org_a).expect("list");
    worker
        .restore_suppressed_address(&org_a, &older)
        .expect("restore");
    let after = worker.list_suppressed_addresses(&org_a).expect("list");
    assert_eq!(after, before);

    assert!(
        worker
            .clear_suppressed_address(&org_a, ADDRESS)
            .expect("clear")
            .is_some()
    );
    worker
        .restore_suppressed_address(&org_a, &older)
        .expect("restore into empty slot");
    assert_eq!(
        worker.list_suppressed_addresses(&org_a).expect("list"),
        [older]
    );
}

#[test]
fn a_delivery_that_is_not_a_bounce_or_complaint_adds_nothing() {
    let worker = worker_over(&StorageBackend::Memory);
    let org_a = org("org_a");
    for status in [
        EmailDeliveryStatus::AcceptedByRelay,
        EmailDeliveryStatus::Deferred,
        EmailDeliveryStatus::Reverified,
    ] {
        worker
            .suppression_list(&org_a)
            .record_receipt(&receipt(ADDRESS, status))
            .expect("record");
    }
    assert!(!suppressed(&worker, &org_a, ADDRESS));
}

#[test]
fn a_list_that_cannot_be_read_defers_the_mail_instead_of_dropping_it() {
    let worker = worker_over(&StorageBackend::Memory);
    worker
        .store
        .lock()
        .expect("lock")
        .execute("DROP TABLE outbox_suppressed_address", [])
        .expect("drop");

    let refused = worker
        .suppression_list(&org("org_a"))
        .is_suppressed(ADDRESS)
        .expect_err("unreadable list");
    assert!(
        matches!(refused, IntegrationError::Transient(_)),
        "{refused:?}"
    );
}

fn cleanup(worker: OutboxWorker, dir: &Path) {
    drop(worker);
    std::fs::remove_dir_all(dir).expect("remove");
}
