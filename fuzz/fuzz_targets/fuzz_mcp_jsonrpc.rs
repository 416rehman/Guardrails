// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![no_main]

use std::sync::OnceLock;

use grdr_llm_proto::parse_mcp_jsonrpc_line;
use grdr_mcp_proto::{ToolDescriptor, detect_tool_poisoning, parse_mcp_request, verify_tool_pin};
use grdr_schema::limits::{EndpointMcpLimits, load_embedded_limits};
use libfuzzer_sys::fuzz_target;

static MCP_LIMITS: OnceLock<Option<EndpointMcpLimits>> = OnceLock::new();

fn mcp_limits() -> Option<&'static EndpointMcpLimits> {
    MCP_LIMITS
        .get_or_init(|| load_embedded_limits().ok().map(|cfg| cfg.endpoint.mcp))
        .as_ref()
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }
    let Some(limits) = mcp_limits() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = parse_mcp_request(text, limits.max_frame_bytes, limits.json_max_depth);
    let _ = parse_mcp_jsonrpc_line(text);

    let desc = ToolDescriptor {
        name: "fuzz_tool".into(),
        description: text.to_string(),
        input_schema: serde_json::json!({ "prompt": text }),
    };
    let _ = detect_tool_poisoning(&desc);
    let _ = verify_tool_pin(&desc, None);
});
