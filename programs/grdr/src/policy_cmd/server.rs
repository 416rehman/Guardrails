// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Remote server context client for `grdr policy` using `/v1/packs` and `/v1/policy-changes`.

use std::io::Read as _;
use std::net::IpAddr;
use std::process::ExitCode;
use std::time::Duration;

use grdr_model::PolicyPack;
use grdr_model::eval::FourBucketSummary;
use reqwest::blocking::Client;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::redirect;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use crate::cli_contract::CliErrorDetail;
use crate::cli_ops::emit_cli_err;
use crate::cli_term::ExitStatusCode;
use crate::enrol_state::load_enrolled_server;
use crate::enrol_tls::{OriginTrust, https_origin};

const SERVER_HTTP_TIMEOUT_SECS: u64 = 15;
const MAX_SERVER_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const API_TOKEN_ENV: &str = "GRDR_API_TOKEN";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServerPolicyChangeRef {
    pub(crate) id: String,
    pub(crate) title: String,
    #[serde(rename = "state")]
    pub(crate) change_state: String,
    pub(crate) requires_human_approval: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) simulation_job_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) replay_summary: Option<FourBucketSummary>,
}

#[derive(Debug, Deserialize)]
struct ChangeEnvelope {
    change: Value,
}

#[derive(Debug)]
pub(crate) enum ServerClientError {
    Unreachable(String),
    Rejected { code: u16, message: String },
    Decode(String),
}

pub(crate) struct ServerPolicyClient {
    base_url: String,
    http: Client,
    bearer_token: Option<String>,
}

impl ServerPolicyClient {
    pub(crate) fn new(base_url: &str) -> Result<Self, ServerClientError> {
        let normalized = validate_policy_server_url(base_url).map_err(ServerClientError::Decode)?;
        let http = Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(SERVER_HTTP_TIMEOUT_SECS))
            .build()
            .map_err(|e| ServerClientError::Unreachable(format!("HTTP client init failed: {e}")))?;
        let token_allowed = configured_server_origin().as_deref() == Some(normalized.as_str());
        let bearer_token = if token_allowed {
            std::env::var(API_TOKEN_ENV)
                .ok()
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
        } else {
            None
        };
        Ok(Self {
            base_url: normalized,
            http,
            bearer_token,
        })
    }

    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    pub(crate) fn list_packs(&self) -> Result<Vec<PolicyPack>, ServerClientError> {
        let val = self.get_json("/v1/packs")?;
        let arr = val.get("packs").and_then(Value::as_array).ok_or_else(|| {
            ServerClientError::Decode("server /v1/packs missing `packs` array".into())
        })?;
        let mut packs = Vec::with_capacity(arr.len());
        for entry in arr {
            packs.push(parse_server_pack(entry)?);
        }
        Ok(packs)
    }

    pub(crate) fn list_policy_changes(
        &self,
    ) -> Result<Vec<ServerPolicyChangeRef>, ServerClientError> {
        let val = self.get_json("/v1/policy-changes")?;
        let arr = val
            .get("changes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(arr.iter().map(parse_change_ref).collect())
    }

    pub(crate) fn create_policy_change(
        &self,
        title: &str,
        description: &str,
        source_ref: &str,
        proposer_kind: &str,
        operations: Value,
    ) -> Result<ServerPolicyChangeRef, ServerClientError> {
        let body = json!({
            "title": title,
            "description": description,
            "proposerKind": proposer_kind,
            "sourceRef": source_ref,
            "operations": operations,
        });
        let val = self.post_json("/v1/policy-changes", &body, true)?;
        let env: ChangeEnvelope = serde_json::from_value(val)
            .map_err(|e| ServerClientError::Decode(format!("invalid create response: {e}")))?;
        Ok(parse_change_ref(&env.change))
    }

    pub(crate) fn check_policy_change(
        &self,
        change_id: &str,
    ) -> Result<ServerPolicyChangeRef, ServerClientError> {
        validate_change_id(change_id)?;
        let path = format!("/v1/policy-changes/{change_id}:check");
        let val = self.post_json(&path, &json!({}), false)?;
        let env: ChangeEnvelope = serde_json::from_value(val)
            .map_err(|e| ServerClientError::Decode(format!("invalid check response: {e}")))?;
        Ok(parse_change_ref(&env.change))
    }

    pub(crate) fn simulate_policy_change(
        &self,
        change_id: &str,
    ) -> Result<ServerPolicyChangeRef, ServerClientError> {
        validate_change_id(change_id)?;
        let path = format!("/v1/policy-changes/{change_id}:simulate");
        let val = self.post_json(&path, &json!({}), false)?;
        let env: ChangeEnvelope = serde_json::from_value(val)
            .map_err(|e| ServerClientError::Decode(format!("invalid simulate response: {e}")))?;
        Ok(parse_change_ref(&env.change))
    }

    pub(crate) fn apply_policy_change(
        &self,
        change_id: &str,
    ) -> Result<ServerPolicyChangeRef, ServerClientError> {
        validate_change_id(change_id)?;
        let path = format!("/v1/policy-changes/{change_id}:apply");
        let val = self.post_json(&path, &json!({}), true)?;
        let env: ChangeEnvelope = serde_json::from_value(val)
            .map_err(|e| ServerClientError::Decode(format!("invalid apply response: {e}")))?;
        Ok(parse_change_ref(&env.change))
    }

    pub(crate) fn cancel_policy_change(
        &self,
        change_id: &str,
    ) -> Result<ServerPolicyChangeRef, ServerClientError> {
        validate_change_id(change_id)?;
        let path = format!("/v1/policy-changes/{change_id}:cancel");
        let val = self.post_json(&path, &json!({}), true)?;
        let env: ChangeEnvelope = serde_json::from_value(val)
            .map_err(|e| ServerClientError::Decode(format!("invalid cancel response: {e}")))?;
        Ok(parse_change_ref(&env.change))
    }

    fn build_headers(&self, idempotent: bool) -> Result<HeaderMap, ServerClientError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(ref token) = self.bearer_token {
            let val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
                ServerClientError::Decode("invalid GRDR_API_TOKEN characters".into())
            })?;
            headers.insert(AUTHORIZATION, val);
        }
        if idempotent {
            let key = format!("cli-{}", Uuid::now_v7().simple());
            if let Ok(hv) = HeaderValue::from_str(&key) {
                headers.insert("Idempotency-Key", hv);
            }
        }
        Ok(headers)
    }

    fn get_json(&self, path: &str) -> Result<Value, ServerClientError> {
        let url = format!("{}{}", self.base_url, path);
        let headers = self.build_headers(false)?;
        let resp = self.http.get(&url).headers(headers).send().map_err(|e| {
            ServerClientError::Unreachable(format!("server GET {path} failed: {e}"))
        })?;
        read_json_response(resp)
    }

    fn post_json(
        &self,
        path: &str,
        body: &Value,
        idempotent: bool,
    ) -> Result<Value, ServerClientError> {
        let url = format!("{}{}", self.base_url, path);
        let headers = self.build_headers(idempotent)?;
        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .json(body)
            .send()
            .map_err(|e| {
                ServerClientError::Unreachable(format!("server POST {path} failed: {e}"))
            })?;
        read_json_response(resp)
    }
}

fn read_json_response(resp: reqwest::blocking::Response) -> Result<Value, ServerClientError> {
    let status = resp.status();
    let mut bytes = Vec::new();
    let cap = u64::try_from(MAX_SERVER_RESPONSE_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    resp.take(cap)
        .read_to_end(&mut bytes)
        .map_err(|e| ServerClientError::Unreachable(format!("reading server response: {e}")))?;
    if bytes.len() > MAX_SERVER_RESPONSE_BYTES {
        return Err(ServerClientError::Decode(
            "server response exceeded 8 MiB safety bound".into(),
        ));
    }
    if !status.is_success() {
        let msg = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| {
                v.get("message")
                    .or_else(|| v.get("error").and_then(|e| e.get("message")))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| format!("server returned HTTP {}", status.as_u16()));
        return Err(ServerClientError::Rejected {
            code: status.as_u16(),
            message: msg,
        });
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| ServerClientError::Decode(format!("invalid JSON from server: {e}")))
}

fn parse_change_ref(v: &Value) -> ServerPolicyChangeRef {
    ServerPolicyChangeRef {
        id: v
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        title: v
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        change_state: v
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN")
            .to_owned(),
        requires_human_approval: v
            .get("requiresHumanApproval")
            .or_else(|| v.get("requires_human_approval"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        simulation_job_id: v
            .get("simulationJobId")
            .or_else(|| v.get("simulation_job_id"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        replay_summary: v
            .get("replaySummary")
            .and_then(|summary| serde_json::from_value(summary.clone()).ok()),
    }
}

pub(crate) fn configured_server_origin() -> Option<String> {
    if let Ok(env_url) = std::env::var("GRDR_SERVER_URL") {
        let trimmed = env_url.trim();
        if !trimmed.is_empty() {
            return validate_policy_server_url(trimmed).ok();
        }
    }
    load_enrolled_server(None).and_then(|url| validate_policy_server_url(&url).ok())
}

pub(crate) fn validate_policy_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed =
        Url::parse(trimmed).map_err(|e| format!("invalid server context URL `{raw}`: {e}"))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
        || parsed.port() == Some(0)
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(
            "server context URL must be a bare origin without credentials, path, query, or fragment"
                .to_owned(),
        );
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("server context URL `{raw}` is missing a host"))?;
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match parsed.scheme() {
        "https" => {
            let trust = if is_loopback {
                OriginTrust::PinnedRoots
            } else {
                OriginTrust::PublicRoots
            };
            https_origin(trimmed, trust).map_err(|e| e.to_string())?;
            Ok(trimmed.to_owned())
        }
        "http" if is_loopback => Ok(trimmed.to_owned()),
        _ => Err(format!(
            "server context URL `{raw}` must use https:// (http:// is allowed only for loopback)"
        )),
    }
}

fn validate_change_id(change_id: &str) -> Result<(), ServerClientError> {
    if change_id.is_empty()
        || change_id.len() > 128
        || change_id.starts_with('.')
        || change_id.contains("..")
        || !change_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ServerClientError::Decode(
            "invalid server PolicyChange identifier".into(),
        ));
    }
    Ok(())
}

fn parse_server_pack(v: &Value) -> Result<PolicyPack, ServerClientError> {
    let pack: PolicyPack = serde_json::from_value(v.clone()).map_err(|e| {
        ServerClientError::Decode(format!("invalid server PolicyPack payload: {e}"))
    })?;
    if pack.id.trim().is_empty() {
        return Err(ServerClientError::Decode(
            "server PolicyPack is missing a non-empty `id`".into(),
        ));
    }
    Ok(pack)
}

pub(crate) fn server_err_to_exit(cmd: &str, err: ServerClientError, json: bool) -> ExitCode {
    match err {
        ServerClientError::Unreachable(msg) => emit_cli_err(
            cmd,
            CliErrorDetail {
                code: "GRDR-CLI-0005",
                reason: "SERVER_UNREACHABLE",
                class: "UNAVAILABLE",
                message: msg,
                message_id: "SERVER_UNREACHABLE",
                fix: "Check server URL and network reachability.",
            },
            ExitStatusCode::Unreachable,
            json,
        ),
        ServerClientError::Rejected { code, message } => {
            let exit = if code == 401 || code == 403 {
                ExitStatusCode::Refused
            } else {
                ExitStatusCode::NegativeAnswer
            };
            emit_cli_err(
                cmd,
                CliErrorDetail {
                    code: "GRDR-CLI-0005",
                    reason: "SERVER_REJECTED",
                    class: "REJECTED",
                    message,
                    message_id: "SERVER_REJECTED",
                    fix: "Verify GRDR_API_TOKEN permissions or PolicyChange state.",
                },
                exit,
                json,
            )
        }
        ServerClientError::Decode(msg) => emit_cli_err(
            cmd,
            CliErrorDetail {
                code: "GRDR-CLI-0004",
                reason: "SERVER_RESPONSE_INVALID",
                class: "INTERNAL",
                message: msg,
                message_id: "SERVER_RESPONSE_INVALID",
                fix: "Verify server API compatibility.",
            },
            ExitStatusCode::NegativeAnswer,
            json,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_change_id_traversal_and_lossy_server_packs() {
        assert!(validate_change_id("chg-1").is_ok());
        assert!(validate_change_id("chg_abc.1").is_ok());
        for bad in [
            "", "../admin", "chg/1", "chg\\1", "chg?x=1", "chg#f", ".hidden", "chg 1",
        ] {
            assert!(validate_change_id(bad).is_err(), "expected err for `{bad}`");
        }
        assert!(parse_server_pack(&json!({ "id": "p1", "rules": [{ "id": "r1" }] })).is_err());
    }
}
