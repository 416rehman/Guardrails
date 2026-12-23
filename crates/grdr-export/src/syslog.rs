// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_model::DecisionReceipt;
use serde::{Deserialize, Serialize};

use crate::ExportError;
use crate::mapping::{cef_severity_for, find_mapping_manifest};
use crate::redaction::{
    BrandExportIdentity, RedactionPolicy, redact_untrusted_text, strip_control_and_bidi,
};

const MAX_SYSLOG_FRAME_BYTES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSyslogEvent {
    pub format: String,
    pub vendor: String,
    pub product: String,
    pub version: String,
    pub event_class_id: String,
    pub name: String,
    pub severity: u8,
    pub extensions: BTreeMap<String, String>,
}

#[must_use]
pub fn format_cef_line(
    receipt: &DecisionReceipt,
    policy: RedactionPolicy,
    identity: &BrandExportIdentity,
) -> String {
    let safe_target = escape_cef_ext(&redact_untrusted_text(&receipt.target, policy));
    let safe_rule_raw = receipt.rule_id.as_deref().unwrap_or("none");
    let safe_rule = escape_cef_header(safe_rule_raw);
    let safe_rule_ext = escape_cef_ext(safe_rule_raw);
    let sev = find_mapping_manifest("ocsf", Some("1.9"))
        .map(|m| cef_severity_for(m, receipt.verdict))
        .unwrap_or(5);
    let vendor = escape_cef_header(&identity.publisher);
    let product = escape_cef_header(&identity.product_name.replace(' ', ""));
    let act = escape_cef_ext(&format!("{:?}", receipt.verdict));
    let agent = escape_cef_ext(&strip_control_and_bidi(&receipt.agent_name, 64));
    let dev = escape_cef_ext(&strip_control_and_bidi(&receipt.device_id, 64));
    let sess = escape_cef_ext(&strip_control_and_bidi(&receipt.session_id, 64));
    let rcpt = escape_cef_ext(&strip_control_and_bidi(&receipt.receipt_id, 64));
    let rt = receipt.decided_at.as_millisecond();

    format!(
        "CEF:0|{vendor}|{product}|1.0|{safe_rule}|Agent Decision|{sev}|rt={rt} act={act} deviceExternalId={dev} cs1={safe_rule_ext} cs1Label=RuleId cs2={sess} cs2Label=SessionId cs3={agent} cs3Label=AgentType cs4={rcpt} cs4Label=RecordId filePath={safe_target}"
    )
}

#[must_use]
pub fn format_leef_line(
    receipt: &DecisionReceipt,
    policy: RedactionPolicy,
    identity: &BrandExportIdentity,
) -> String {
    let safe_target = clean_leef_ext(&redact_untrusted_text(&receipt.target, policy), 256);
    let rule = clean_leef_header(receipt.rule_id.as_deref().unwrap_or("none"));
    let sev = find_mapping_manifest("ocsf", Some("1.9"))
        .map(|m| cef_severity_for(m, receipt.verdict))
        .unwrap_or(5);
    let vendor = clean_leef_header(&identity.publisher);
    let product = clean_leef_header(&identity.product_name);
    let act = clean_leef_ext(&format!("{:?}", receipt.verdict), 32);
    let dev = clean_leef_ext(&receipt.device_id, 64);
    let agent = clean_leef_ext(&receipt.agent_name, 64);

    format!(
        "LEEF:2.0|{vendor}|{product}|1.0|{rule}|0x09|devTime={}\tsev={sev}\tact={act}\tdevId={dev}\tagent={agent}\tfilePath={safe_target}",
        receipt.decided_at.as_millisecond()
    )
}

pub fn parse_cef_line(line: &str) -> Result<ParsedSyslogEvent, ExportError> {
    let rest = line
        .strip_prefix("CEF:0|")
        .ok_or_else(|| ExportError::Serialization("missing CEF:0| header".to_owned()))?;
    let mut parts = rest.splitn(7, '|');
    let vendor = parts
        .next()
        .ok_or_else(|| ExportError::Serialization("CEF missing vendor".to_owned()))?
        .to_owned();
    let product = parts
        .next()
        .ok_or_else(|| ExportError::Serialization("CEF missing product".to_owned()))?
        .to_owned();
    let version = parts
        .next()
        .ok_or_else(|| ExportError::Serialization("CEF missing version".to_owned()))?
        .to_owned();
    let event_class_id = parts
        .next()
        .ok_or_else(|| ExportError::Serialization("CEF missing event id".to_owned()))?
        .to_owned();
    let name = parts
        .next()
        .ok_or_else(|| ExportError::Serialization("CEF missing name".to_owned()))?
        .to_owned();
    let sev_raw = parts
        .next()
        .ok_or_else(|| ExportError::Serialization("CEF missing severity".to_owned()))?;
    let severity = sev_raw
        .parse::<u8>()
        .map_err(|_| ExportError::Serialization("invalid CEF severity".to_owned()))?;
    let ext_raw = parts.next().unwrap_or("");
    let extensions = parse_kv_tokens(ext_raw, ' ');

    Ok(ParsedSyslogEvent {
        format: "cef".to_owned(),
        vendor,
        product,
        version,
        event_class_id,
        name,
        severity,
        extensions,
    })
}

pub fn parse_leef_line(line: &str) -> Result<ParsedSyslogEvent, ExportError> {
    let rest = line
        .strip_prefix("LEEF:2.0|")
        .ok_or_else(|| ExportError::Serialization("missing LEEF:2.0| header".to_owned()))?;
    let mut parts = rest.splitn(6, '|');
    let vendor = parts
        .next()
        .ok_or_else(|| ExportError::Serialization("LEEF missing vendor".to_owned()))?
        .to_owned();
    let product = parts
        .next()
        .ok_or_else(|| ExportError::Serialization("LEEF missing product".to_owned()))?
        .to_owned();
    let version = parts
        .next()
        .ok_or_else(|| ExportError::Serialization("LEEF missing version".to_owned()))?
        .to_owned();
    let event_class_id = parts
        .next()
        .ok_or_else(|| ExportError::Serialization("LEEF missing event id".to_owned()))?
        .to_owned();
    let _delimiter_token = parts.next();
    let ext_raw = parts.next().unwrap_or("");
    let extensions = parse_kv_tokens(ext_raw.trim_start_matches('\t'), '\t');
    let severity = extensions
        .get("sev")
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(1);

    Ok(ParsedSyslogEvent {
        format: "leef".to_owned(),
        vendor,
        product,
        version,
        event_class_id: event_class_id.clone(),
        name: event_class_id,
        severity,
        extensions,
    })
}

#[must_use]
pub fn format_rfc5424_syslog(
    msg_body: &str,
    identity: &BrandExportIdentity,
    pri: u8,
    hostname: &str,
    timestamp_iso: &str,
    dedup_key: &str,
) -> String {
    let host_token = clean_syslog_token(hostname, "-");
    let app_token = clean_syslog_token(&identity.namespace, "grdr");
    let ts_token = timestamp_iso
        .trim()
        .parse::<jiff::Timestamp>()
        .map(|ts| ts.to_string())
        .unwrap_or_else(|_| "-".to_owned());
    let sd = match identity.iana_pen {
        Some(pen) => format!(
            "[{}@{pen} dedup=\"{}\"]",
            clean_syslog_token(&identity.namespace, "grdr"),
            escape_rfc5424_sd_param(dedup_key)
        ),
        None => "-".to_owned(),
    };
    let sanitized_body =
        strip_control_and_bidi(msg_body, MAX_SYSLOG_FRAME_BYTES).replace(['\r', '\n'], " ");
    format!("<{pri}>1 {ts_token} {host_token} {app_token} - ID1 {sd} {sanitized_body}")
}

pub fn frame_rfc6587_octet(rfc5424_msg: &str) -> Result<Vec<u8>, ExportError> {
    if rfc5424_msg.contains(['\r', '\n']) {
        return Err(ExportError::Serialization(
            "syslog frame must not contain CR or LF characters".to_owned(),
        ));
    }
    let bytes = rfc5424_msg.as_bytes();
    if bytes.len() > MAX_SYSLOG_FRAME_BYTES {
        return Err(ExportError::Serialization(format!(
            "syslog frame length {} exceeds 64 KiB cap",
            bytes.len()
        )));
    }
    let header = format!("{} ", bytes.len());
    let mut framed = Vec::with_capacity(header.len().saturating_add(bytes.len()));
    framed.extend_from_slice(header.as_bytes());
    framed.extend_from_slice(bytes);
    Ok(framed)
}

fn escape_cef_header(raw: &str) -> String {
    strip_control_and_bidi(raw, 128)
        .replace(['\r', '\n'], " ")
        .replace('\\', "\\\\")
        .replace('|', "\\|")
}

fn escape_cef_ext(raw: &str) -> String {
    strip_control_and_bidi(raw, 256)
        .replace(['\r', '\n'], " ")
        .replace('\\', "\\\\")
        .replace('=', "\\=")
}

fn clean_leef_header(raw: &str) -> String {
    strip_control_and_bidi(raw, 128)
        .replace(['\t', '\r', '\n'], " ")
        .replace('|', "/")
}

fn clean_leef_ext(raw: &str, max_chars: usize) -> String {
    strip_control_and_bidi(raw, max_chars).replace(['\t', '\r', '\n'], " ")
}

fn escape_rfc5424_sd_param(raw: &str) -> String {
    strip_control_and_bidi(raw, 128)
        .replace(['\r', '\n'], " ")
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(']', "\\]")
}

fn clean_syslog_token(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect();
    if cleaned.is_empty() {
        fallback.to_owned()
    } else {
        cleaned
    }
}

fn parse_kv_tokens(raw: &str, sep: char) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for tok in raw.split(sep) {
        if let Some((k, v)) = tok.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_owned(), v.trim().to_owned());
            }
        }
    }
    map
}
