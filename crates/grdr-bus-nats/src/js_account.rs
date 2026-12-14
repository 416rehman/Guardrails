// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::Deserialize;

use grdr_model::CodedError;

use crate::config::CODE_NATS_WIRE;
use crate::js_api::JsApiError;
use crate::wire::NatsWireConnection;

const ACCOUNT_INFO_SUBJECT: &str = "$JS.API.INFO";

/// What `$JS.API.INFO` reports for the connected account, with the server's release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JetStreamAccountReport {
    /// The `version` the server sent in its `INFO` greeting.
    pub server_version: Option<String>,
    pub streams: u64,
    pub consumers: u64,
    /// `-1` means unlimited.
    pub max_file_storage_bytes: i64,
}

#[derive(Debug, Default, Deserialize)]
struct JsAccountInfoResp {
    #[serde(default)]
    streams: u64,
    #[serde(default)]
    consumers: u64,
    #[serde(default)]
    limits: Option<JsAccountLimits>,
    #[serde(default)]
    error: Option<JsApiError>,
}

#[derive(Debug, Default, Deserialize)]
struct JsAccountLimits {
    #[serde(default)]
    max_storage: i64,
}

pub(crate) fn query_js_account(
    conn: &mut NatsWireConnection,
) -> Result<JetStreamAccountReport, CodedError> {
    let reply = conn.request(ACCOUNT_INFO_SUBJECT, b"")?;
    let mut report = parse_account_info(&reply.payload)?;
    report.server_version = conn.server_version().map(str::to_string);
    Ok(report)
}

pub(crate) fn parse_account_info(payload: &[u8]) -> Result<JetStreamAccountReport, CodedError> {
    let info: JsAccountInfoResp = serde_json::from_slice(payload).map_err(|e| {
        CodedError::new(
            CODE_NATS_WIRE,
            format!("Invalid JetStream account info response: {e}"),
            "Check that the NATS server runs JetStream.",
        )
    })?;
    if let Some(err) = info.error {
        return Err(CodedError::new(
            CODE_NATS_WIRE,
            format!(
                "JetStream is not available to this account ({}): {}",
                err.code, err.description
            ),
            "Enable JetStream for the account the server connects as.",
        ));
    }
    let limits = info.limits.ok_or_else(|| {
        CodedError::new(
            CODE_NATS_WIRE,
            "JetStream account info carried no limits.",
            "Check that the NATS server runs JetStream.",
        )
    })?;
    if limits.max_storage == 0 {
        return Err(CodedError::new(
            CODE_NATS_WIRE,
            "The JetStream account has no file storage; the server streams are file-backed.",
            "Give the account a max_storage limit above zero, or -1 for unlimited.",
        ));
    }
    Ok(JetStreamAccountReport {
        server_version: None,
        streams: info.streams,
        consumers: info.consumers,
        max_file_storage_bytes: limits.max_storage,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_info_accepts_jetstream_account_and_refuses_disabled_or_storageless() {
        let ok = br#"{"type":"io.nats.jetstream.api.v1.account_info_response","memory":0,"storage":0,"streams":2,"consumers":3,"limits":{"max_memory":-1,"max_storage":-1}}"#;
        let report = parse_account_info(ok).unwrap();
        assert_eq!(report.streams, 2);
        assert_eq!(report.max_file_storage_bytes, -1);

        let disabled = br#"{"error":{"code":503,"err_code":10039,"description":"jetstream not enabled for account"}}"#;
        assert_eq!(
            parse_account_info(disabled).unwrap_err().code,
            CODE_NATS_WIRE
        );

        let no_storage =
            br#"{"streams":0,"consumers":0,"limits":{"max_memory":-1,"max_storage":0}}"#;
        assert!(parse_account_info(no_storage).is_err());
        assert!(parse_account_info(b"{}").is_err());
        assert!(parse_account_info(b"not json").is_err());
    }
}
