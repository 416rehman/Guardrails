// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock, mpsc};

use grdr_egress::EgressPolicy;
use grdr_schema::DataClass;
use jiff::Timestamp;
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use tokio::runtime::{Handle, Runtime, RuntimeFlavor};

use crate::IntegrationError;
use crate::mailer_wire::deliver_smtp_wire;
use crate::manifest::SecretRef;
use crate::saas::sanitize_inert_text;
use crate::suppression::{SuppressionList, normalise_address};

type MailBridgeTx = mpsc::Sender<Box<dyn FnOnce() + Send>>;
static SHARED_MAIL_RT: OnceLock<Result<Runtime, String>> = OnceLock::new();
static CURRENT_THREAD_MAIL_BRIDGE: OnceLock<Result<MailBridgeTx, String>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    StartTls,
    ImplicitTls,
    None { allow_plaintext: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scheme", rename_all = "snake_case")]
pub enum SmtpAuthMode {
    None,
    Plain {
        username: String,
        secret_ref: SecretRef,
    },
    Login {
        username: String,
        secret_ref: SecretRef,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextDirection {
    Ltr,
    Rtl,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailTemplateArg {
    pub name: String,
    pub value: String,
    pub data_class: DataClass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailTemplateRequest {
    pub token_key: String,
    pub locale: String,
    pub direction: TextDirection,
    pub args: Vec<EmailTemplateArg>,
    pub subject_pattern: String,
    pub body_pattern: String,
    pub inline_logo_cid: Option<String>,
    pub inline_logo_png_b64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedEmail {
    pub subject: String,
    pub text_body: String,
    pub html_body: String,
    pub locale: String,
    pub direction: TextDirection,
    pub inline_logo_cid: Option<String>,
    pub inline_logo_png_b64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailMessage {
    pub message_id: String,
    pub from_addr: String,
    pub to_addrs: Vec<String>,
    pub rendered: RenderedEmail,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailDeliveryStatus {
    AcceptedByRelay,
    Deferred,
    Bounced,
    Complained,
    Reverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailDeliveryReceipt {
    pub message_id: String,
    pub recipient: String,
    pub delivery_status: EmailDeliveryStatus,
    pub smtp_code: u16,
    pub downgrade_reported: bool,
    pub mx_lookups_performed: u32,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpSmartHostConfig {
    pub host: String,
    pub port: u16,
    pub ehlo_domain: String,
    pub tls: SmtpTlsMode,
    pub auth: SmtpAuthMode,
    pub dkim_signing_enabled: bool,
}

#[derive(Debug, Default)]
pub struct AddressSuppressionLedger {
    suppressed: Mutex<BTreeSet<String>>,
    receipts: Mutex<Vec<MailDeliveryReceipt>>,
}

#[derive(Clone)]
pub struct SmtpSmartHostMailer {
    pub config: SmtpSmartHostConfig,
    pub secrets: BTreeMap<String, String>,
    pub suppressions: Arc<dyn SuppressionList>,
    pub custom_tls_config: Option<Arc<ClientConfig>>,
    /// The organisation's outbound rules; the smart host must satisfy them.
    pub egress: EgressPolicy,
}

pub trait MailerPort {
    fn adapter_name(&self) -> &'static str;
    fn send_mail_blocking(
        &self,
        msg: &MailMessage,
    ) -> Result<MailDeliveryReceipt, IntegrationError>;
}

impl SuppressionList for AddressSuppressionLedger {
    fn is_suppressed(&self, email: &str) -> Result<bool, IntegrationError> {
        Ok(Self::is_suppressed(self, email))
    }

    fn record_receipt(&self, receipt: &MailDeliveryReceipt) -> Result<(), IntegrationError> {
        Self::record_receipt(self, receipt.clone());
        Ok(())
    }
}

impl AddressSuppressionLedger {
    pub fn record_receipt(&self, receipt: MailDeliveryReceipt) {
        let recipient_l = normalise_address(&receipt.recipient);
        if matches!(
            receipt.delivery_status,
            EmailDeliveryStatus::Bounced | EmailDeliveryStatus::Complained
        ) && let Ok(mut set) = self.suppressed.lock()
        {
            set.insert(recipient_l);
        }
        if let Ok(mut list) = self.receipts.lock() {
            list.push(receipt);
        }
    }

    pub fn reverify_address(&self, email: &str) {
        let norm = normalise_address(email);
        if let Ok(mut set) = self.suppressed.lock() {
            set.remove(&norm);
        }
    }

    #[must_use]
    pub fn is_suppressed(&self, email: &str) -> bool {
        let norm = normalise_address(email);
        self.suppressed.lock().is_ok_and(|set| set.contains(&norm))
    }

    #[must_use]
    pub fn receipts(&self) -> Vec<MailDeliveryReceipt> {
        self.receipts.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

pub fn compile_email_template(
    req: &EmailTemplateRequest,
) -> Result<RenderedEmail, IntegrationError> {
    if !req.token_key.starts_with("email.") {
        return Err(IntegrationError::InvalidManifest(
            "D-69 email template key must start with `email.`".to_owned(),
        ));
    }
    if req.locale.trim().is_empty() {
        return Err(IntegrationError::InvalidManifest(
            "email template locale must not be empty".to_owned(),
        ));
    }
    let mut arg_values: BTreeMap<String, String> = BTreeMap::new();
    for arg in &req.args {
        if arg.data_class == DataClass::Content {
            return Err(IntegrationError::InvalidManifest(format!(
                "D-69 template `{}` rejects Content-class argument `{}`",
                req.token_key, arg.name
            )));
        }
        arg_values.insert(
            format!("{{{}}}", arg.name),
            sanitize_inert_text(&arg.value, 240),
        );
    }

    let subject = render_template_single_pass(&req.subject_pattern, &arg_values);
    let text_body = render_template_single_pass(&req.body_pattern, &arg_values);

    let dir_attr = match req.direction {
        TextDirection::Ltr => "ltr",
        TextDirection::Rtl => "rtl",
    };
    let html_escaped_body = escape_html(&text_body);
    let cid_markup = match req.inline_logo_cid.as_deref() {
        Some(cid) => {
            if !is_safe_cid(cid) {
                return Err(IntegrationError::InvalidManifest(
                    "inline_logo_cid contains unsafe characters".to_owned(),
                ));
            }
            format!("<img src=\"cid:{cid}\" alt=\"brand\"/>")
        }
        None => String::new(),
    };
    if let Some(ref b64) = req.inline_logo_png_b64
        && !is_safe_base64(b64)
    {
        return Err(IntegrationError::InvalidManifest(
            "inline_logo_png_b64 must contain valid base64 bytes only".to_owned(),
        ));
    }

    let html_body = format!(
        "<!doctype html><html lang=\"{}\" dir=\"{dir_attr}\"><body>{cid_markup}<p>{html_escaped_body}</p></body></html>",
        escape_html(&req.locale)
    );
    let html_lower = html_body.to_ascii_lowercase();
    if html_lower.contains("http://")
        || html_lower.contains("https://")
        || html_lower.contains("//")
        || html_lower.contains("javascript:")
        || html_lower.contains("data:")
    {
        return Err(IntegrationError::InvalidManifest(
            "email HTML template must not load remote images, links, or executable URIs".to_owned(),
        ));
    }

    Ok(RenderedEmail {
        subject: sanitize_inert_text(&subject, 200),
        text_body,
        html_body,
        locale: req.locale.clone(),
        direction: req.direction,
        inline_logo_cid: req.inline_logo_cid.clone(),
        inline_logo_png_b64: req.inline_logo_png_b64.clone(),
    })
}

impl SmtpSmartHostMailer {
    pub fn validate_config(&self) -> Result<bool, IntegrationError> {
        if self.config.host.trim().is_empty()
            || self.config.port == 0
            || self
                .config
                .host
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
            || self.config.ehlo_domain.trim().is_empty()
            || self
                .config
                .ehlo_domain
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';'))
        {
            return Err(IntegrationError::InvalidManifest(
                "valid SMTP smart host, port, and ehlo_domain are required (never lookup MX)"
                    .to_owned(),
            ));
        }
        match self.config.tls {
            SmtpTlsMode::None {
                allow_plaintext: false,
            } => Err(IntegrationError::EgressDenied(
                "SMTP plaintext mode rejected unless allow_plaintext = true".to_owned(),
            )),
            SmtpTlsMode::None {
                allow_plaintext: true,
            } => {
                if !matches!(self.config.auth, SmtpAuthMode::None) {
                    return Err(IntegrationError::EgressDenied(
                        "SMTP credentials must never be transmitted over plaintext transport"
                            .to_owned(),
                    ));
                }
                Ok(true)
            }
            SmtpTlsMode::StartTls | SmtpTlsMode::ImplicitTls => Ok(false),
        }
    }

    pub async fn send_mail(
        &self,
        msg: &MailMessage,
    ) -> Result<MailDeliveryReceipt, IntegrationError> {
        let downgrade_reported = self.validate_config()?;
        if msg.to_addrs.is_empty() {
            return Err(IntegrationError::InvalidManifest(
                "email recipient list must not be empty".to_owned(),
            ));
        }
        for rcpt in &msg.to_addrs {
            if self.suppressions.is_suppressed(rcpt)? {
                return Err(IntegrationError::OutboxState(format!(
                    "recipient `{rcpt}` is suppressed due to prior bounce or complaint until reverified"
                )));
            }
        }
        let smtp_code = deliver_smtp_wire(self, msg).await?;

        let first_recipient = msg.to_addrs.first().cloned().unwrap_or_default();
        let receipt = MailDeliveryReceipt {
            message_id: msg.message_id.clone(),
            recipient: first_recipient,
            delivery_status: EmailDeliveryStatus::AcceptedByRelay,
            smtp_code,
            downgrade_reported,
            mx_lookups_performed: 0,
            detail: format!("relayed via {}:{}", self.config.host, self.config.port),
        };
        self.suppressions.record_receipt(&receipt)?;
        Ok(receipt)
    }
}

impl MailerPort for SmtpSmartHostMailer {
    fn adapter_name(&self) -> &'static str {
        "smtp-smart-host-mailer"
    }

    fn send_mail_blocking(
        &self,
        msg: &MailMessage,
    ) -> Result<MailDeliveryReceipt, IntegrationError> {
        let cloned = self.clone();
        let msg_owned = msg.clone();
        run_blocking_mail(async move { cloned.send_mail(&msg_owned).await })
    }
}

fn render_template_single_pass(pattern: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut idx = 0_usize;
    let bytes = pattern.as_bytes();
    while idx < bytes.len() {
        let rest = pattern.get(idx..).unwrap_or("");
        if let Some(open_rel) = rest.find('{') {
            out.push_str(rest.get(..open_rel).unwrap_or(""));
            let after_open = rest.get(open_rel..).unwrap_or("");
            if let Some(close_rel) = after_open.find('}') {
                let token = after_open.get(..close_rel.saturating_add(1)).unwrap_or("");
                if let Some(val) = vars.get(token) {
                    out.push_str(val);
                    idx = idx
                        .saturating_add(open_rel)
                        .saturating_add(close_rel)
                        .saturating_add(1);
                    continue;
                }
            }
            out.push('{');
            idx = idx.saturating_add(open_rel).saturating_add(1);
        } else {
            out.push_str(rest);
            break;
        }
    }
    out
}

fn is_safe_cid(cid: &str) -> bool {
    !cid.is_empty()
        && cid.len() <= 128
        && cid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

fn is_safe_base64(b64: &str) -> bool {
    !b64.is_empty()
        && b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn run_blocking_mail<F, T>(fut: F) -> Result<T, IntegrationError>
where
    F: Future<Output = Result<T, IntegrationError>> + Send + 'static,
    T: Send + 'static,
{
    if let Ok(handle) = Handle::try_current() {
        if handle.runtime_flavor() == RuntimeFlavor::MultiThread {
            return tokio::task::block_in_place(|| handle.block_on(fut));
        }
        let sender_res = CURRENT_THREAD_MAIL_BRIDGE.get_or_init(|| {
            let (tx, rx) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
            std::thread::Builder::new()
                .name("grdr-mail-sync".to_owned())
                .spawn(move || {
                    for job in rx {
                        job();
                    }
                })
                .map(|_| tx)
                .map_err(|e| format!("shared mail worker thread failed: {e}"))
        });
        let sender = sender_res
            .as_ref()
            .map_err(|e| IntegrationError::OutboxState(e.clone()))?;
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        sender
            .send(Box::new(move || {
                let res = match shared_mail_runtime() {
                    Ok(rt) => rt.block_on(fut),
                    Err(e) => Err(e),
                };
                if let Err(err) = done_tx.send(res) {
                    drop(err);
                }
            }))
            .map_err(|_| IntegrationError::OutboxState("shared mail worker stopped".to_owned()))?;
        return done_rx
            .recv()
            .map_err(|_| IntegrationError::OutboxState("shared mail worker aborted".to_owned()))?;
    }
    shared_mail_runtime()?.block_on(fut)
}

fn shared_mail_runtime() -> Result<&'static Runtime, IntegrationError> {
    let res = SHARED_MAIL_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| format!("shared mail runtime init failed: {e}"))
    });
    res.as_ref()
        .map_err(|e| IntegrationError::OutboxState(e.clone()))
}

fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
