// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{encode_lower_hex, fill_random};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroize;

use crate::IntegrationError;
use crate::mailer::{MailMessage, SmtpAuthMode, SmtpSmartHostConfig, SmtpTlsMode};
use crate::transport::validate_ip_addrs;

const MAX_SMTP_LINE_BYTES: u64 = 4096;
const SMTP_IO_TIMEOUT_MS: u64 = 10_000;
const MAX_SMTP_CONTINUATION_LINES: usize = 32;

pub(crate) async fn deliver_smtp_wire(
    config: &SmtpSmartHostConfig,
    secrets: &BTreeMap<String, String>,
    custom_tls_config: &Option<Arc<ClientConfig>>,
    msg: &MailMessage,
) -> Result<u16, IntegrationError> {
    validate_smtp_token(&config.ehlo_domain, "ehlo_domain")?;
    validate_smtp_token(&msg.message_id, "message_id")?;
    validate_header_addr(&msg.from_addr)?;
    for rcpt in &msg.to_addrs {
        validate_header_addr(rcpt)?;
    }
    if msg.rendered.subject.chars().any(char::is_control) {
        return Err(IntegrationError::InvalidManifest(
            "email subject must not contain control characters".to_owned(),
        ));
    }
    if matches!(
        (&config.tls, &config.auth),
        (
            SmtpTlsMode::None {
                allow_plaintext: true
            },
            SmtpAuthMode::Plain { .. } | SmtpAuthMode::Login { .. }
        )
    ) {
        return Err(IntegrationError::EgressDenied(
            "SMTP plaintext authentication forbidden".to_owned(),
        ));
    }

    let mime_payload = build_mime_message(msg)?;
    let timeout = Duration::from_millis(SMTP_IO_TIMEOUT_MS);
    let resolved: Vec<SocketAddr> = tokio::time::timeout(
        timeout,
        tokio::net::lookup_host((config.host.as_str(), config.port)),
    )
    .await
    .map_err(|_| IntegrationError::Transient("SMTP DNS lookup timed out".to_owned()))?
    .map_err(|e| IntegrationError::Transient(format!("SMTP DNS lookup failed: {e}")))?
    .collect();
    validate_ip_addrs(&resolved, config.allow_private_ranges)?;
    let addr = *resolved
        .first()
        .ok_or_else(|| IntegrationError::EgressDenied("SMTP resolved zero addrs".to_owned()))?;

    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| IntegrationError::Transient("SMTP TCP connect timed out".to_owned()))?
        .map_err(|e| IntegrationError::Transient(format!("SMTP TCP connect failed: {e}")))?;

    match config.tls {
        SmtpTlsMode::ImplicitTls => {
            let mut tls = upgrade_tls(config, custom_tls_config, tcp, timeout).await?;
            run_smtp_session(
                &mut tls,
                config,
                secrets,
                msg,
                &mime_payload,
                false,
                timeout,
            )
            .await
        }
        SmtpTlsMode::StartTls => {
            let mut plain_tcp = tcp;
            {
                let mut reader = BufReader::new(&mut plain_tcp);
                read_smtp_reply(&mut reader, 220, timeout).await?;
                send_smtp_cmd(
                    &mut reader,
                    &format!("EHLO {}\r\n", config.ehlo_domain),
                    timeout,
                )
                .await?;
                read_smtp_reply(&mut reader, 250, timeout).await?;
                send_smtp_cmd(&mut reader, "STARTTLS\r\n", timeout).await?;
                read_smtp_reply(&mut reader, 220, timeout).await?;
            }
            let mut tls = upgrade_tls(config, custom_tls_config, plain_tcp, timeout).await?;
            run_smtp_session(&mut tls, config, secrets, msg, &mime_payload, true, timeout).await
        }
        SmtpTlsMode::None {
            allow_plaintext: true,
        } => {
            let mut plain = tcp;
            run_smtp_session(
                &mut plain,
                config,
                secrets,
                msg,
                &mime_payload,
                false,
                timeout,
            )
            .await
        }
        SmtpTlsMode::None {
            allow_plaintext: false,
        } => Err(IntegrationError::EgressDenied(
            "SMTP plaintext disallowed".to_owned(),
        )),
    }
}

async fn upgrade_tls(
    config: &SmtpSmartHostConfig,
    custom_tls_config: &Option<Arc<ClientConfig>>,
    stream: TcpStream,
    timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, IntegrationError> {
    let cfg = match custom_tls_config {
        Some(c) => Arc::clone(c),
        None => default_smtp_tls_config()?,
    };
    let connector = TlsConnector::from(cfg);
    let server_name = ServerName::try_from(config.host.clone()).map_err(|e| {
        IntegrationError::InvalidManifest(format!("invalid SMTP TLS hostname: {e}"))
    })?;
    tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| IntegrationError::Transient("SMTP TLS handshake timed out".to_owned()))?
        .map_err(|e| IntegrationError::Transient(format!("SMTP TLS handshake failed: {e}")))
}

async fn run_smtp_session<S>(
    stream: &mut S,
    config: &SmtpSmartHostConfig,
    secrets: &BTreeMap<String, String>,
    msg: &MailMessage,
    mime_payload: &str,
    skip_greeting: bool,
    timeout: Duration,
) -> Result<u16, IntegrationError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    if !skip_greeting {
        read_smtp_reply(&mut reader, 220, timeout).await?;
    }
    send_smtp_cmd(
        &mut reader,
        &format!("EHLO {}\r\n", config.ehlo_domain),
        timeout,
    )
    .await?;
    read_smtp_reply(&mut reader, 250, timeout).await?;

    match &config.auth {
        SmtpAuthMode::None => {}
        SmtpAuthMode::Plain {
            username,
            secret_ref,
        } => {
            let secret = secrets.get(&secret_ref.key).ok_or_else(|| {
                IntegrationError::UnknownConnector(format!(
                    "missing SMTP secret `{}`",
                    secret_ref.key
                ))
            })?;
            let mut token_bytes = format!("\0{username}\0{secret}");
            let mut cmd = format!("AUTH PLAIN {}\r\n", B64.encode(token_bytes.as_bytes()));
            token_bytes.zeroize();
            let send_res = send_smtp_cmd(&mut reader, &cmd, timeout).await;
            cmd.zeroize();
            send_res?;
            read_smtp_reply(&mut reader, 235, timeout).await?;
        }
        SmtpAuthMode::Login {
            username,
            secret_ref,
        } => {
            let secret = secrets.get(&secret_ref.key).ok_or_else(|| {
                IntegrationError::UnknownConnector(format!(
                    "missing SMTP secret `{}`",
                    secret_ref.key
                ))
            })?;
            send_smtp_cmd(&mut reader, "AUTH LOGIN\r\n", timeout).await?;
            read_smtp_reply(&mut reader, 334, timeout).await?;
            let mut user_cmd = format!("{}\r\n", B64.encode(username.as_bytes()));
            let u_res = send_smtp_cmd(&mut reader, &user_cmd, timeout).await;
            user_cmd.zeroize();
            u_res?;
            read_smtp_reply(&mut reader, 334, timeout).await?;
            let mut sec_cmd = format!("{}\r\n", B64.encode(secret.as_bytes()));
            let s_res = send_smtp_cmd(&mut reader, &sec_cmd, timeout).await;
            sec_cmd.zeroize();
            s_res?;
            read_smtp_reply(&mut reader, 235, timeout).await?;
        }
    }

    send_smtp_cmd(
        &mut reader,
        &format!("MAIL FROM:<{}>\r\n", msg.from_addr),
        timeout,
    )
    .await?;
    read_smtp_reply(&mut reader, 250, timeout).await?;
    for rcpt in &msg.to_addrs {
        send_smtp_cmd(&mut reader, &format!("RCPT TO:<{rcpt}>\r\n"), timeout).await?;
        read_smtp_reply(&mut reader, 250, timeout).await?;
    }
    send_smtp_cmd(&mut reader, "DATA\r\n", timeout).await?;
    read_smtp_reply(&mut reader, 354, timeout).await?;
    let stuffed = dot_stuff_smtp_body(mime_payload);
    send_smtp_cmd(&mut reader, &format!("{stuffed}\r\n.\r\n"), timeout).await?;
    let code = read_smtp_reply(&mut reader, 250, timeout).await?;
    send_smtp_cmd(&mut reader, "QUIT\r\n", timeout).await?;
    Ok(code)
}

async fn send_smtp_cmd<S>(
    reader: &mut BufReader<&mut S>,
    cmd: &str,
    timeout: Duration,
) -> Result<(), IntegrationError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout, reader.get_mut().write_all(cmd.as_bytes()))
        .await
        .map_err(|_| IntegrationError::Transient("SMTP write timed out".to_owned()))?
        .map_err(|e| IntegrationError::Transient(format!("SMTP write failed: {e}")))?;
    tokio::time::timeout(timeout, reader.get_mut().flush())
        .await
        .map_err(|_| IntegrationError::Transient("SMTP flush timed out".to_owned()))?
        .map_err(|e| IntegrationError::Transient(format!("SMTP flush failed: {e}")))
}

async fn read_smtp_reply<S>(
    reader: &mut BufReader<&mut S>,
    expected_code: u16,
    timeout: Duration,
) -> Result<u16, IntegrationError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut final_code = 0_u16;
    let mut terminated = false;
    for _ in 0..MAX_SMTP_CONTINUATION_LINES {
        let mut line = String::new();
        let n = tokio::time::timeout(
            timeout,
            reader
                .take(MAX_SMTP_LINE_BYTES.saturating_add(1))
                .read_line(&mut line),
        )
        .await
        .map_err(|_| IntegrationError::Transient("SMTP read timed out".to_owned()))?
        .map_err(|e| IntegrationError::Transient(format!("SMTP read failed: {e}")))?;
        if n == 0 || u64::try_from(line.len()).unwrap_or(u64::MAX) > MAX_SMTP_LINE_BYTES {
            return Err(IntegrationError::OutboxState(
                "unexpected EOF or oversized SMTP response line".to_owned(),
            ));
        }
        let code_str = line.get(..3).unwrap_or("");
        let code = code_str.parse::<u16>().map_err(|_| {
            IntegrationError::MalformedPayload(format!("invalid SMTP reply `{}`", line.trim()))
        })?;
        final_code = code;
        let sep = line.as_bytes().get(3).copied().unwrap_or(b' ');
        if sep != b'-' {
            terminated = true;
            break;
        }
    }
    if !terminated {
        return Err(IntegrationError::OutboxState(
            "SMTP reply exceeded maximum continuation lines".to_owned(),
        ));
    }
    if final_code != expected_code && (400..500).contains(&final_code) {
        return Err(IntegrationError::Transient(format!(
            "SMTP expected {expected_code}, received {final_code}"
        )));
    }
    if final_code != expected_code {
        return Err(IntegrationError::OutboxState(format!(
            "SMTP expected {expected_code}, received {final_code}"
        )));
    }
    Ok(final_code)
}

fn build_mime_message(msg: &MailMessage) -> Result<String, IntegrationError> {
    let to_hdr = msg.to_addrs.join(", ");
    let mut rand_bytes = [0_u8; 16];
    fill_random(&mut rand_bytes)
        .map_err(|e| IntegrationError::OutboxState(format!("CSPRNG failed: {e}")))?;
    let boundary = format!("grdr_{}", encode_lower_hex(&rand_bytes));
    if msg.rendered.text_body.contains(&boundary) || msg.rendered.html_body.contains(&boundary) {
        return Err(IntegrationError::InvalidManifest(
            "email body conflicts with MIME boundary".to_owned(),
        ));
    }

    let mut out = format!(
        "From: <{}>\r\nTo: {}\r\nSubject: {}\r\nMessage-ID: <{}@local.grdr>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n--{boundary}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{}\r\n",
        msg.from_addr,
        to_hdr,
        msg.rendered.subject,
        msg.message_id,
        msg.rendered.text_body,
        msg.rendered.html_body
    );
    if let (Some(cid), Some(png_b64)) = (
        &msg.rendered.inline_logo_cid,
        &msg.rendered.inline_logo_png_b64,
    ) {
        validate_smtp_token(cid, "inline_logo_cid")?;
        if !png_b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            return Err(IntegrationError::InvalidManifest(
                "inline_logo_png_b64 contains invalid base64 characters".to_owned(),
            ));
        }
        out.push_str(&format!(
            "--{boundary}\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\nContent-ID: <{cid}>\r\n\r\n{png_b64}\r\n"
        ));
    }
    out.push_str(&format!("--{boundary}--\r\n"));
    Ok(out)
}

fn dot_stuff_smtp_body(body: &str) -> String {
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    normalized
        .split('\n')
        .map(|l| {
            if l.starts_with('.') {
                format!(".{l}")
            } else {
                l.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn validate_smtp_token(val: &str, label: &str) -> Result<(), IntegrationError> {
    if val.is_empty()
        || val.len() > 253
        || val
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';'))
    {
        return Err(IntegrationError::InvalidManifest(format!(
            "invalid SMTP header token `{label}`"
        )));
    }
    Ok(())
}

fn validate_header_addr(addr: &str) -> Result<(), IntegrationError> {
    if addr.is_empty()
        || addr.len() > 254
        || addr
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';'))
        || !addr.contains('@')
    {
        return Err(IntegrationError::InvalidManifest(format!(
            "invalid email header address `{addr}`"
        )));
    }
    Ok(())
}

fn default_smtp_tls_config() -> Result<Arc<ClientConfig>, IntegrationError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| IntegrationError::OutboxState(format!("TLS init failed: {e}")))?
        .with_platform_verifier()
        .map_err(|e| IntegrationError::OutboxState(format!("TLS verifier failed: {e}")))?
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}
