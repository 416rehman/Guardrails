// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "support/containers.rs"]
mod containers;

use std::collections::BTreeMap;
use std::sync::Arc;

use containers::{ServiceSpec, acquire, wait_http_ok};
use grdr_integrations::{
    AddressSuppressionLedger, EmailDeliveryStatus, MailMessage, RenderedEmail, SmtpAuthMode,
    SmtpSmartHostConfig, SmtpSmartHostMailer, SmtpTlsMode, TextDirection,
};
use jiff::Timestamp;
use serde_json::Value;

const SMTP_PORT: u16 = 1025;
const API_PORT: u16 = 8025;
const MAILPIT: ServiceSpec = ServiceSpec {
    name: "mailpit",
    image: "axllent/mailpit:v1.34.0",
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

fn mailer_for(port: u16) -> SmtpSmartHostMailer {
    SmtpSmartHostMailer {
        config: SmtpSmartHostConfig {
            host: "127.0.0.1".to_owned(),
            port,
            ehlo_domain: "grdr.test".to_owned(),
            tls: SmtpTlsMode::None {
                allow_plaintext: true,
            },
            auth: SmtpAuthMode::None,
            dkim_signing_enabled: false,
            allow_private_ranges: true,
        },
        secrets: BTreeMap::new(),
        ledger: Arc::new(AddressSuppressionLedger::default()),
        custom_tls_config: None,
    }
}

async fn mailbox(api_base: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let body = reqwest::get(format!("{api_base}/api/v1/messages"))
        .await?
        .text()
        .await?;
    Ok(serde_json::from_str(&body)?)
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

    let mailer = mailer_for(smtp.port());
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
    assert_eq!(inbox["total"], 1);
    let stored = &inbox["messages"][0];
    assert_eq!(stored["Subject"], "Approval needed: essentials.egress");
    assert_eq!(stored["From"]["Address"], "alerts@guardrails.test");
    assert_eq!(stored["To"][0]["Address"], "secops@guardrails.test");
    let id = stored["ID"].as_str().expect("message id");
    let detail: Value = serde_json::from_str(
        &reqwest::get(format!("{api_base}/api/v1/message/{id}"))
            .await
            .expect("message detail")
            .text()
            .await
            .expect("detail body"),
    )
    .expect("detail json");
    assert!(
        detail["Text"]
            .as_str()
            .is_some_and(|text| text.contains("Review the pending approval"))
    );
    assert!(
        detail["HTML"]
            .as_str()
            .is_some_and(|html| html.contains("<p>Review the pending approval"))
    );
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

    let mailer = mailer_for(smtp.port());
    let injected = outgoing_message(
        "Hello\r\nBcc: attacker@guardrails.test",
        "Body that must never be relayed.",
    );
    assert!(mailer.send_mail(&injected).await.is_err());
    assert_eq!(mailbox(&api_base).await.expect("mailbox")["total"], 0);
}
