// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::sha256_hex;
use grdr_export::redaction::embedded_brand_identity;
use grdr_integrations::mailer::{
    EmailTemplateArg, EmailTemplateRequest, MailMessage, TextDirection, compile_email_template,
};
use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_schema::brand::DataClass;
use grdr_strings::{Locale, MessageKey, lookup};

use super::alert::alert_for;
use super::record::{FeedEvent, FeedRecord};
use super::subscription::EmailPreferences;
use crate::store::outbox::dispatch::OutboxDispatchPayload;

const MESSAGE_ID_HEX_CHARS: usize = 32;
const TOKEN_FINDING: &str = "email.finding";
const TOKEN_APPROVAL: &str = "email.approval";

/// The mail for a record that needs a person's attention, written from the `email.*` language
/// tokens in the recipients' language. Records that do not need attention give nothing.
pub(super) fn mail_for(
    event: &FeedEvent,
    prefs: &EmailPreferences,
    console_base_url: Option<&str>,
) -> Result<Option<OutboxDispatchPayload>, CodedError> {
    let Some(alert) = alert_for(
        event,
        &prefs.finding_path,
        &prefs.approval_path,
        console_base_url,
    ) else {
        return Ok(None);
    };
    let locale = Locale::parse(&prefs.locale).map_err(|e| {
        CodedError::new(
            CODE_INVALID_INPUT,
            e.to_string(),
            "Use a language tag the catalogue has.",
        )
    })?;
    let (token_key, subject_key, body_key) = match &event.record {
        FeedRecord::Approval { .. } => (
            TOKEN_APPROVAL,
            MessageKey::EmailApprovalSubject,
            MessageKey::EmailApprovalBody,
        ),
        _ => (
            TOKEN_FINDING,
            MessageKey::EmailFindingSubject,
            MessageKey::EmailFindingBody,
        ),
    };
    let arg = |name: &str, value: &str, data_class: DataClass| EmailTemplateArg {
        name: name.to_owned(),
        value: value.to_owned(),
        data_class,
    };
    let rendered = compile_email_template(&EmailTemplateRequest {
        token_key: token_key.to_owned(),
        locale: prefs.locale.clone(),
        direction: if locale.direction() == "rtl" {
            TextDirection::Rtl
        } else {
            TextDirection::Ltr
        },
        args: vec![
            arg(
                "brand",
                &embedded_brand_identity().product_name,
                DataClass::Structural,
            ),
            arg("severity", &alert.severity_label, DataClass::Structural),
            arg("title", &alert.title, DataClass::Derived),
            arg("rule", &alert.rule_id, DataClass::Identifier),
            arg("summary", &alert.untrusted_summary, DataClass::Derived),
            arg(
                "url",
                console_address(&alert.console_url),
                DataClass::Structural,
            ),
        ],
        subject_pattern: pattern(locale, subject_key),
        body_pattern: pattern(locale, body_key),
        inline_logo_cid: None,
        inline_logo_png_b64: None,
    })
    .map_err(|e| {
        CodedError::new(
            CODE_INVALID_INPUT,
            e.to_string(),
            "Check the email tokens and arguments.",
        )
    })?;
    let digest = sha256_hex(event.dedup_key().as_bytes());
    Ok(Some(OutboxDispatchPayload::EmailMessage {
        message: MailMessage {
            message_id: format!(
                "grdr-{}",
                digest.get(..MESSAGE_ID_HEX_CHARS).unwrap_or(&digest)
            ),
            from_addr: prefs.from_addr.clone(),
            to_addrs: prefs.to_addrs.clone(),
            rendered,
            created_at: alert.created_at,
        },
    }))
}

/// The mail compiler refuses anything that looks like a link, so the console address is written
/// without its scheme.
fn console_address(url: &str) -> &str {
    url.strip_prefix("https://").unwrap_or(url)
}

/// The catalogue writes placeholders as `{$name}`; the mail compiler reads `{name}`.
fn pattern(locale: Locale, key: MessageKey) -> String {
    lookup(locale, key).replace("{$", "{")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_converted_for_the_mail_compiler() {
        let subject = pattern(Locale::EnUs, MessageKey::EmailFindingSubject);
        assert!(
            subject.contains("{severity}") && !subject.contains("{$"),
            "{subject}"
        );
    }
}
