// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Framing, field validation, locale detection, and offline-spool redaction helpers for the
//! `grdr.browser` native messaging host.

use std::io::{ErrorKind, Read, Write};
use std::process::ExitCode;

use grdr_crypto::sha256_hex;
use grdr_wire::browser_frames::{BrowserFieldCheck, validate_browser_fields};
use grdr_wire::browser_native::{
    MAX_NATIVE_MESSAGE_BYTES, NATIVE_FRAME_HEADER_LEN, NativeDecideRequest, NativeHostMessage,
    NativeVerdict, NativeVerdictReply, encode_native_frame,
};
use grdr_wire::limits::embedded_limits;

pub const CODE_HOOK_NATIVE_PROTOCOL: &str = "GRDR-HOOK-0011";
/// A BCP 47 tag with script and region subtags is well under this length.
const MAX_LOCALE_TAG_LEN: usize = 35;
const MAX_STARTUP_ERROR_CHARS: usize = 160;

pub(crate) enum Incoming {
    Message(Vec<u8>),
    EndOfInput,
}

pub(crate) fn protocol_error(detail: &str) -> String {
    format!("{CODE_HOOK_NATIVE_PROTOCOL}: {detail}")
}

pub(crate) fn refuse(message: &str) -> ExitCode {
    eprintln!("{message}");
    ExitCode::from(2)
}

pub(crate) fn deny_before_reply(
    request_id: String,
    rule_id: &str,
    detail: &str,
) -> NativeHostMessage {
    NativeHostMessage::Verdict(NativeVerdictReply {
        request_id,
        verdict: NativeVerdict::Deny,
        rule_id: rule_id.to_owned(),
        reason: protocol_error(detail),
        ui_locale: None,
        host_version: None,
    })
}

pub(crate) fn validate_decide_request(
    req: &NativeDecideRequest,
    organization_id: &str,
) -> Result<(), String> {
    let limits = embedded_limits().map_err(|err| err.to_string())?;
    validate_browser_fields(BrowserFieldCheck {
        hostname: &req.hostname,
        transport: &req.transport,
        tool_name: req.tool_name.as_deref().unwrap_or_default(),
        server_id: req.server_id.as_deref().unwrap_or_default(),
        organization_id,
        secret_rule_ids: &req.secret_rule_ids,
        file_extensions: &req.file_extensions,
        max_field_bytes: limits.browser_field_max_bytes,
        max_list_items: limits.browser_list_max_items,
    })
    .map_err(str::to_owned)?;
    if req.url_path.len() > limits.browser_url_path_max_bytes
        || req.url_path.chars().any(char::is_control)
    {
        return Err("browser url_path exceeds limit or contains control characters".to_owned());
    }
    Ok(())
}

pub(crate) fn sanitize_startup_error(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_STARTUP_ERROR_CHARS)
        .collect()
}

pub(crate) fn scrub_offline_token(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|ch| !ch.is_control() && !ch.is_whitespace())
        .take(128)
        .collect();
    let lower = cleaned.to_ascii_lowercase();
    if cleaned.contains('@')
        || cleaned.contains('?')
        || cleaned.contains('#')
        || ["token=", "password=", "secret=", "api_key="]
            .iter()
            .any(|marker| lower.contains(marker))
    {
        "<redacted>".to_owned()
    } else {
        cleaned
    }
}

pub(crate) fn offline_target_label(req: &NativeDecideRequest) -> String {
    let host = scrub_offline_token(&req.hostname);
    if let Some(tool) = req
        .tool_name
        .as_deref()
        .filter(|tool| !tool.trim().is_empty())
    {
        return format!("webmcp:{host}/{}", scrub_offline_token(tool));
    }
    let path_tag = if req.url_path.is_empty() || req.url_path == "/" {
        String::new()
    } else {
        let digest: String = sha256_hex(req.url_path.as_bytes())
            .chars()
            .take(12)
            .collect();
        format!("/path-sha256:{digest}")
    };
    format!("https://{host}{path_tag}")
}

pub(crate) fn read_frame<R: Read>(reader: &mut R) -> Result<Incoming, String> {
    let mut header = [0u8; NATIVE_FRAME_HEADER_LEN];
    let mut filled = 0usize;
    while let Some(rest) = header.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match reader.read(rest) {
            Ok(0) if filled == 0 => return Ok(Incoming::EndOfInput),
            Ok(0) => return Err("truncated length header".to_owned()),
            Ok(read) => filled = filled.saturating_add(read),
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(format!("length header unreadable: {err}")),
        }
    }
    let len = usize::try_from(u32::from_le_bytes(header)).unwrap_or(usize::MAX);
    if len == 0 || len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(format!("message length {len} is outside the allowed range"));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|err| format!("truncated message: {err}"))?;
    Ok(Incoming::Message(payload))
}

pub(crate) fn write_frame<W: Write>(
    writer: &mut W,
    message: &NativeHostMessage,
) -> Result<(), String> {
    let framed = encode_native_frame(message).map_err(|err| err.to_string())?;
    writer.write_all(&framed).map_err(|err| err.to_string())?;
    writer.flush().map_err(|err| err.to_string())
}

/// The person's language tag from the environment the host runs in (`en_GB.UTF-8` is `en-GB`).
pub(crate) fn user_locale() -> Option<String> {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok())
        .find_map(|raw| locale_tag(&raw))
}

pub(crate) fn locale_tag(raw: &str) -> Option<String> {
    let language = raw.split(['.', '@']).next()?.replace('_', "-");
    let plain = !language.is_empty()
        && language.len() <= MAX_LOCALE_TAG_LEN
        && language
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    (plain && language != "C" && language != "POSIX").then_some(language)
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_wire::browser_native::{NativeActionClass, NativeEventAckReply};

    fn decide(tool: Option<&str>, path: &str) -> NativeDecideRequest {
        NativeDecideRequest {
            request_id: "r1".into(),
            budget_ms: 0,
            action_class: NativeActionClass::NetRequest,
            hostname: "chat.example.test".into(),
            url_path: path.into(),
            transport: "fetch".into(),
            has_file_upload: false,
            file_extensions: Vec::new(),
            secret_rule_ids: Vec::new(),
            tool_name: tool.map(str::to_owned),
            server_id: None,
        }
    }

    #[test]
    fn a_posix_locale_becomes_a_language_tag() {
        assert_eq!(locale_tag("en_GB.UTF-8").as_deref(), Some("en-GB"));
        assert_eq!(locale_tag("de_DE@euro").as_deref(), Some("de-DE"));
        assert_eq!(locale_tag("C"), None);
        assert_eq!(locale_tag("POSIX"), None);
        assert_eq!(locale_tag(""), None);
        assert_eq!(locale_tag("../etc"), None);
    }

    #[test]
    fn frames_read_back_what_was_written_and_end_cleanly() {
        let msg = NativeHostMessage::EventAck(NativeEventAckReply {
            event_id: "e1".into(),
            accepted: true,
            attempt_id: None,
        });
        let mut wire = Vec::new();
        write_frame(&mut wire, &msg).expect("write");
        let mut reader = std::io::Cursor::new(wire);
        assert!(matches!(read_frame(&mut reader), Ok(Incoming::Message(_))));
        assert!(matches!(read_frame(&mut reader), Ok(Incoming::EndOfInput)));
    }

    #[test]
    fn a_truncated_header_and_an_oversized_length_are_refused() {
        assert!(read_frame(&mut std::io::Cursor::new([1u8, 0])).is_err());
        let huge = u32::try_from(MAX_NATIVE_MESSAGE_BYTES.saturating_add(1))
            .unwrap_or(u32::MAX)
            .to_le_bytes();
        assert!(read_frame(&mut std::io::Cursor::new(huge)).is_err());
        assert!(read_frame(&mut std::io::Cursor::new([0u8; 4])).is_err());
    }

    #[test]
    fn offline_target_omits_raw_url_path_and_scrubs_credentials() {
        let req = decide(None, "/private/tenant/secret-doc");
        let label = offline_target_label(&req);
        assert!(
            label.starts_with("https://chat.example.test/path-sha256:"),
            "{label}"
        );
        assert!(!label.contains("secret-doc"), "{label}");
        let mut dirty = decide(Some("token=abc"), "/");
        dirty.hostname = "alice:pw@example.test".into();
        assert_eq!(offline_target_label(&dirty), "webmcp:<redacted>/<redacted>");
    }

    #[test]
    fn decide_validation_rejects_empty_hostname_and_oversized_fields() {
        let mut empty = decide(None, "/");
        empty.hostname = "   ".into();
        assert!(validate_decide_request(&empty, "").is_err());
        let mut huge = decide(None, "/");
        huge.secret_rule_ids = vec!["r".to_owned(); 100];
        assert!(validate_decide_request(&huge, "").is_err());
    }
}
