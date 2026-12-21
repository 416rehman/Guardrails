// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "support/containers.rs"]
mod containers;

use std::collections::BTreeMap;
use std::sync::Arc;

use containers::{ServiceSpec, acquire, wait_http_ok};
use grdr_egress::{EgressError, EgressPolicy, OrgEgressSettings};
use grdr_integrations::{
    AddressSuppressionLedger, EmailDeliveryStatus, MailMessage, RenderedEmail, SmtpAuthMode,
    SmtpSmartHostConfig, SmtpSmartHostMailer, SmtpTlsMode, TextDirection,
};
use jiff::Timestamp;

const SMTP_PORT: u16 = 1025;
const API_PORT: u16 = 8025;
const MAILPIT: ServiceSpec = ServiceSpec {
    name: "mailpit",
    image: "axllent/mailpit:v1.34.0",
    entrypoint: None,
    ports: &[SMTP_PORT, API_PORT],
    env: &[],
    args: &[],
};

fn outgoing_message(subject: &str, body: &str) -> MailMessage {
    MailMessage {
        message_id: "msg-container-1".to_owned(),
        from_addr: "alerts@guardrails.test".to_owned(),
        to_addrs: vec!["secops@guardrails.test".to_owned()],
        rendered: RenderedEmail {
            subject: subject.to_owned(),
            text_body: body.to_owned(),
            html_body: format!("<p>{body}</p>"),
            locale: "en-US".to_owned(),
            direction: TextDirection::Ltr,
            inline_logo_cid: None,
            inline_logo_png_b64: None,
        },
        created_at: Timestamp::now(),
    }
}

fn mailer_for(port: u16) -> Result<SmtpSmartHostMailer, EgressError> {
    Ok(SmtpSmartHostMailer {
        config: SmtpSmartHostConfig {
            host: "127.0.0.1".to_owned(),
            port,
            ehlo_domain: "grdr.test".to_owned(),
            tls: SmtpTlsMode::None {
                allow_plaintext: true,
            },
            auth: SmtpAuthMode::None,
            dkim_signing_enabled: false,
        },
        secrets: BTreeMap::new(),
        suppressions: Arc::new(AddressSuppressionLedger::default()),
        custom_tls_config: None,
        egress: EgressPolicy::for_org(&OrgEgressSettings {
            allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
            ..OrgEgressSettings::default()
        })?,
    })
}

async fn mailbox(api_base: &str) -> Result<String, reqwest::Error> {
    reqwest::get(format!("{api_base}/api/v1/messages"))
        .await?
        .text()
        .await
}

fn first_message_id(mailbox_json: &str) -> Option<&str> {
    let (_, after) = mailbox_json.split_once("\"ID\":\"")?;
    after.split_once('"').map(|(id, _)| id)
}

#[tokio::test]
async fn smtp_relay_delivers_to_a_real_mail_server() {
    let Some(service) = acquire(&MAILPIT).expect("mailpit service") else {
        return;
    };
    let smtp = service.addr(SMTP_PORT).expect("smtp address");
    let api = service.addr(API_PORT).expect("api address");
    let api_base = format!("http://{api}");
    wait_http_ok(&format!("{api_base}/api/v1/info"))
        .await
        .expect("mailpit ready");
    reqwest::Client::new()
        .delete(format!("{api_base}/api/v1/messages"))
        .send()
        .await
        .expect("clear mailbox");

    let mailer = mailer_for(smtp.port()).expect("mailer");
    let receipt = mailer
        .send_mail(&outgoing_message(
            "Approval needed: essentials.egress",
            "Review the pending approval in the console.",
        ))
        .await
        .expect("relay accepted the message");
    assert_eq!(
        receipt.delivery_status,
        EmailDeliveryStatus::AcceptedByRelay
    );
    assert_eq!(receipt.smtp_code, 250);
    assert_eq!(receipt.mx_lookups_performed, 0);

    let inbox = mailbox(&api_base).await.expect("mailbox");
    assert!(inbox.contains("\"total\":1"), "{inbox}");
    assert!(inbox.contains("\"Subject\":\"Approval needed: essentials.egress\""));
    assert!(inbox.contains("\"Address\":\"alerts@guardrails.test\""));
    assert!(inbox.contains("\"Address\":\"secops@guardrails.test\""));
    let id = first_message_id(&inbox).expect("message id");
    let detail = reqwest::get(format!("{api_base}/api/v1/message/{id}"))
        .await
        .expect("message detail")
        .text()
        .await
        .expect("detail body");
    assert!(detail.contains("Review the pending approval in the console."));
    assert!(detail.contains("<p>Review") || detail.contains("\\u003cp\\u003eReview"));
}

#[tokio::test]
async fn smtp_relay_refuses_header_injection_before_the_wire() {
    let Some(service) = acquire(&MAILPIT).expect("mailpit service") else {
        return;
    };
    let smtp = service.addr(SMTP_PORT).expect("smtp address");
    let api = service.addr(API_PORT).expect("api address");
    let api_base = format!("http://{api}");
    wait_http_ok(&format!("{api_base}/api/v1/info"))
        .await
        .expect("mailpit ready");
    reqwest::Client::new()
        .delete(format!("{api_base}/api/v1/messages"))
        .send()
        .await
        .expect("clear mailbox");

    let mailer = mailer_for(smtp.port()).expect("mailer");
    let injected = outgoing_message(
        "Hello\r\nBcc: attacker@guardrails.test",
        "Body that must never be relayed.",
    );
    assert!(mailer.send_mail(&injected).await.is_err());
    assert!(
        mailbox(&api_base)
            .await
            .expect("mailbox")
            .contains("\"total\":0")
    );
}
