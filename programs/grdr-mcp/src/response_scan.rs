// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded tracking for in-flight MCP requests and P8-safe response content observations (`D-10`, `P8`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use grdr_core::analyze::content_sources::OrgContentPolicy;
use grdr_core::analyze::mcp_content::sanitize_diag_label;
use grdr_core::analyze::types::AnalyzeFact;
use grdr_mcp_proto::{McpMethod, McpRequest, redacted_resource_source};

pub const MAX_PENDING_MCP_REQUESTS: usize = 1_024;
pub const MAX_RESPONSE_OBSERVATIONS: usize = 256;
pub const MAX_MCP_SESSION_LABELS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingMcpRequest {
    pub method: String,
    pub source_name: String,
}

/// P8-safe summary emitted after scanning an MCP response payload; never stores raw response body text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpResponseObservation {
    pub session_id: String,
    pub server_name: String,
    pub method: String,
    pub source_name: String,
    pub facts: Vec<AnalyzeFact>,
    pub labels: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct McpResponseTracker {
    pending: BTreeMap<String, PendingMcpRequest>,
    pending_order: VecDeque<String>,
    observations: VecDeque<McpResponseObservation>,
    session_labels: BTreeSet<String>,
    pub org_policy: OrgContentPolicy,
}

impl McpResponseTracker {
    #[must_use]
    pub fn from_embedded_catalog() -> Self {
        Self {
            org_policy: OrgContentPolicy::from_embedded_catalog(),
            ..Self::default()
        }
    }

    pub fn record_pending_request(&mut self, req: &McpRequest) {
        if !matches!(
            req.method,
            McpMethod::ToolsCall | McpMethod::ResourcesRead | McpMethod::PromptsGet
        ) {
            return;
        }
        let Some(ref id) = req.id else {
            return;
        };
        let key = canonical_rpc_id(id);
        let source_name = if req.method == McpMethod::ResourcesRead {
            redacted_resource_source(req.target_hint.as_deref().unwrap_or(""))
        } else {
            let source_raw = req
                .tool_name
                .as_deref()
                .or(req.target_hint.as_deref())
                .unwrap_or_else(|| req.method.as_wire());
            sanitize_source_label(source_raw)
        };
        let pending = PendingMcpRequest {
            method: req.method.as_wire().to_owned(),
            source_name,
        };
        if !self.pending.contains_key(&key) {
            while self.pending.len() >= MAX_PENDING_MCP_REQUESTS {
                let Some(oldest) = self.pending_order.pop_front() else {
                    break;
                };
                self.pending.remove(&oldest);
            }
            self.pending_order.push_back(key.clone());
        }
        self.pending.insert(key, pending);
    }

    pub fn take_pending(&mut self, id: Option<&Value>) -> Option<PendingMcpRequest> {
        let key = canonical_rpc_id(id?);
        let removed = self.pending.remove(&key)?;
        self.pending_order.retain(|existing| existing != &key);
        Some(removed)
    }

    pub fn discard_pending(&mut self, id: Option<&Value>) {
        let _ = self.take_pending(id);
    }

    pub fn resolve_response_origin<'a>(
        &mut self,
        rpc_obj: &'a Value,
    ) -> Option<(String, String, &'a Value)> {
        let pending = self.take_pending(rpc_obj.get("id"));
        if let Some(result) = rpc_obj.get("result") {
            if result.get("tools").is_some() {
                return None;
            }
            if let Some(req) = pending {
                return Some((req.method, req.source_name, result));
            }
            if result.get("content").is_some() || result.get("structuredContent").is_some() {
                return Some(("tools/call".into(), "tools/call".into(), result));
            }
            if result.get("contents").is_some() {
                return Some(("resources/read".into(), "resources/read".into(), result));
            }
            if result.get("messages").is_some() {
                return Some(("prompts/get".into(), "prompts/get".into(), result));
            }
            return None;
        }
        if let Some(error_val) = rpc_obj.get("error") {
            let (method, source_name) = match pending {
                Some(req) => (req.method, req.source_name),
                None => ("tools/call".into(), "tools/call".into()),
            };
            return Some((method, source_name, error_val));
        }
        None
    }

    pub fn record_observation(&mut self, obs: McpResponseObservation) {
        for label in &obs.labels {
            if self.session_labels.len() < MAX_MCP_SESSION_LABELS {
                self.session_labels.insert(label.clone());
            }
        }
        while self.observations.len() >= MAX_RESPONSE_OBSERVATIONS {
            self.observations.pop_front();
        }
        self.observations.push_back(obs);
    }

    #[must_use]
    pub fn observations(&self) -> &VecDeque<McpResponseObservation> {
        &self.observations
    }

    #[must_use]
    pub fn session_labels(&self) -> &BTreeSet<String> {
        &self.session_labels
    }
}

fn canonical_rpc_id(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_else(|_| "null".into())
}

pub(crate) fn sanitize_source_label(raw: &str) -> String {
    sanitize_diag_label(raw)
}
