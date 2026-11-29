// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_model::{ActionAttempt, AssuranceLevel, ProvenanceSource};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::IntegrationError;
use crate::importers::DeclaredSourceEntity;
use crate::saas::{
    RateBudgetTracker, parse_anthropic_compliance_page, parse_openai_compliance_page,
    sanitize_inert_text,
};
use crate::transport::{HttpRequestSpec, HttpTransportPolicy, execute_pinned_http};

const MAX_PAGE_ENTRIES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRegistryEntry {
    pub server_name: String,
    pub version: String,
    pub description: String,
    pub repository_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpRegistryPage {
    pub entries: Vec<McpRegistryEntry>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindowSlice {
    pub from_ms: i64,
    pub through_ms: i64,
}

pub fn parse_mcp_registry_page(raw_json: &str) -> Result<McpRegistryPage, IntegrationError> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| IntegrationError::MalformedPayload(format!("MCP registry JSON: {e}")))?;
    let arr = val
        .get("servers")
        .and_then(Value::as_array)
        .ok_or_else(|| IntegrationError::MalformedPayload("missing `servers` array".to_owned()))?;
    let mut entries = Vec::with_capacity(arr.len().min(MAX_PAGE_ENTRIES));
    for item in arr.iter().take(MAX_PAGE_ENTRIES) {
        let server_obj = item.get("server").unwrap_or(item);
        let name = server_obj
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                IntegrationError::MalformedPayload("MCP entry missing name".to_owned())
            })?;
        let version = server_obj
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("0.0.0");
        let desc = server_obj
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        let repo = server_obj
            .get("repository")
            .and_then(|r| r.get("url"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        entries.push(McpRegistryEntry {
            server_name: sanitize_inert_text(name, 128),
            version: sanitize_inert_text(version, 64),
            description: sanitize_inert_text(desc, 240),
            repository_url: repo,
        });
    }
    let next_cursor = val
        .get("metadata")
        .and_then(|m| m.get("nextCursor"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    Ok(McpRegistryPage {
        entries,
        next_cursor,
    })
}

pub async fn poll_mcp_registry_all(
    base_url: &str,
    policy: &HttpTransportPolicy,
    max_pages: usize,
) -> Result<Vec<McpRegistryEntry>, IntegrationError> {
    let mut all = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..max_pages.max(1) {
        let url = match &cursor {
            Some(c) => {
                let encoded = encode_cursor_param(c)?;
                format!(
                    "{}/v0.1/servers?cursor={encoded}",
                    base_url.trim_end_matches('/')
                )
            }
            None => format!("{}/v0.1/servers", base_url.trim_end_matches('/')),
        };
        let req = HttpRequestSpec {
            method: "GET".to_owned(),
            url,
            content_type: String::new(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let resp = execute_pinned_http(&req, policy).await?;
        if !(200..300).contains(&resp.http_status) {
            return Err(IntegrationError::OutboxState(format!(
                "MCP registry returned HTTP {}",
                resp.http_status
            )));
        }
        let body = String::from_utf8(resp.body)
            .map_err(|e| IntegrationError::MalformedPayload(e.to_string()))?;
        let page = parse_mcp_registry_page(&body)?;
        all.extend(page.entries);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(all)
}

pub fn parse_defender_agents_info(
    raw_json: &str,
    tenant_licensed: bool,
) -> Result<Vec<DeclaredSourceEntity>, IntegrationError> {
    if !tenant_licensed {
        return Err(IntegrationError::ForbiddenScope(
            "Defender for Endpoint Plan 2 licence absent; degrading gracefully".to_owned(),
        ));
    }
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| IntegrationError::MalformedPayload(format!("Defender AgentsInfo: {e}")))?;
    let rows = val
        .get("Results")
        .or_else(|| val.get("results"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            IntegrationError::MalformedPayload("Defender response missing Results array".to_owned())
        })?;
    let mut out = Vec::new();
    for row in rows.iter().take(MAX_PAGE_ENTRIES) {
        let platform = row.get("Platform").and_then(Value::as_str).unwrap_or("");
        if !platform.is_empty() && platform != "LocalAgents" {
            continue;
        }
        let name = row
            .get("AgentName")
            .or_else(|| row.get("Name"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                IntegrationError::MalformedPayload(
                    "Defender AgentsInfo missing AgentName/Name".to_owned(),
                )
            })?;
        let id = row
            .get("AgentId")
            .or_else(|| row.get("DeviceId"))
            .and_then(Value::as_str)
            .unwrap_or(name);
        out.push(DeclaredSourceEntity {
            entity_id: id.to_owned(),
            source_vendor: "microsoft-defender".to_owned(),
            kind: "local_agent".to_owned(),
            name: sanitize_inert_text(name, 128),
            assurance: AssuranceLevel::Al1Observed,
            provenance: ProvenanceSource::Claimed,
            attributes: BTreeMap::new(),
        });
    }
    Ok(out)
}

#[must_use]
pub fn plan_falcon_time_windows(
    from_ms: i64,
    through_ms: i64,
    max_window_ms: i64,
) -> Vec<TimeWindowSlice> {
    const MAX_TIME_WINDOWS: usize = 10_000;
    if from_ms >= through_ms || max_window_ms <= 0 {
        return Vec::new();
    }
    let mut slices = Vec::new();
    let mut cur = from_ms;
    while cur < through_ms && slices.len() < MAX_TIME_WINDOWS {
        let end = cur.saturating_add(max_window_ms).min(through_ms);
        slices.push(TimeWindowSlice {
            from_ms: cur,
            through_ms: end,
        });
        cur = end;
    }
    slices
}

pub fn parse_falcon_guardian_entities(
    raw_json: &str,
) -> Result<Vec<DeclaredSourceEntity>, IntegrationError> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| IntegrationError::MalformedPayload(format!("Falcon Guardian JSON: {e}")))?;
    let resources = val
        .get("resources")
        .and_then(Value::as_array)
        .ok_or_else(|| IntegrationError::MalformedPayload("Falcon missing resources".to_owned()))?;
    let mut out = Vec::with_capacity(resources.len().min(MAX_PAGE_ENTRIES));
    for item in resources.iter().take(MAX_PAGE_ENTRIES) {
        let id = item
            .get("id")
            .or_else(|| item.get("aid"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let name = item
            .get("name")
            .or_else(|| item.get("agent_name"))
            .and_then(Value::as_str)
            .unwrap_or("falcon-entity");
        out.push(DeclaredSourceEntity {
            entity_id: id.to_owned(),
            source_vendor: "crowdstrike-falcon".to_owned(),
            kind: "aidr_entity".to_owned(),
            name: sanitize_inert_text(name, 128),
            assurance: AssuranceLevel::Al1Observed,
            provenance: ProvenanceSource::Claimed,
            attributes: BTreeMap::new(),
        });
    }
    Ok(out)
}

pub async fn poll_anthropic_compliance_live(
    endpoint_url: &str,
    api_key: &str,
    policy: &HttpTransportPolicy,
    budget: &mut RateBudgetTracker,
    now: Timestamp,
) -> Result<(Vec<ActionAttempt>, AssuranceLevel), IntegrationError> {
    budget.try_acquire(1, now)?;
    let mut headers = BTreeMap::new();
    headers.insert("x-api-key".to_owned(), api_key.to_owned());
    let req = HttpRequestSpec {
        method: "GET".to_owned(),
        url: endpoint_url.to_owned(),
        content_type: String::new(),
        headers,
        body: Vec::new(),
    };
    let resp = execute_pinned_http(&req, policy).await?;
    if !(200..300).contains(&resp.http_status) {
        return Err(IntegrationError::OutboxState(format!(
            "Anthropic Compliance API returned HTTP {}",
            resp.http_status
        )));
    }
    let attempts =
        parse_anthropic_compliance_page(&resp.body, "anthropic-api", "Claude Enterprise")?;
    Ok((attempts, AssuranceLevel::Al1Observed))
}

pub async fn poll_openai_compliance_live(
    endpoint_url: &str,
    bearer_token: &str,
    policy: &HttpTransportPolicy,
    budget: &mut RateBudgetTracker,
    now: Timestamp,
) -> Result<(Vec<ActionAttempt>, AssuranceLevel), IntegrationError> {
    budget.try_acquire(1, now)?;
    let mut headers = BTreeMap::new();
    headers.insert("authorization".to_owned(), format!("Bearer {bearer_token}"));
    let req = HttpRequestSpec {
        method: "GET".to_owned(),
        url: endpoint_url.to_owned(),
        content_type: String::new(),
        headers,
        body: Vec::new(),
    };
    let resp = execute_pinned_http(&req, policy).await?;
    if !(200..300).contains(&resp.http_status) {
        return Err(IntegrationError::OutboxState(format!(
            "OpenAI Compliance API returned HTTP {}",
            resp.http_status
        )));
    }
    let attempts = parse_openai_compliance_page(&resp.body, "openai-api", "OpenAI Enterprise")?;
    Ok((attempts, AssuranceLevel::Al1Observed))
}

fn encode_cursor_param(cursor: &str) -> Result<String, IntegrationError> {
    if cursor.is_empty()
        || cursor.len() > 2048
        || cursor.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(IntegrationError::MalformedPayload(
            "invalid pagination nextCursor token".to_owned(),
        ));
    }
    let mut out = String::with_capacity(cursor.len());
    for byte in cursor.as_bytes() {
        let ch = *byte;
        if ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(ch));
        } else {
            out.push_str(&format!("%{ch:02X}"));
        }
    }
    Ok(out)
}
