// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { CONNECT_PATHS, connectPost } from "./connect";
import { num, rec, recArr, str, type RawRecord } from "./normalize";

export interface AgentKindCount {
  kind: string;
  count: number;
}

/** Totals over every machine in the organisation, independent of any list filter or page. */
export interface InventorySummary {
  device_count: number;
  online_device_count: number;
  agent_count: number;
  agent_discovery_only_count: number;
  agent_hook_count: number;
  agent_sandboxed_count: number;
  mcp_server_count: number;
  mcp_pinned_count: number;
  mcp_stdio_count: number;
  artifact_count: number;
  artifact_flagged_count: number;
  artifact_pinned_count: number;
  agent_kinds: AgentKindCount[];
}

export function normInventorySummary(raw: RawRecord): InventorySummary {
  return {
    device_count: num(raw.deviceCount ?? raw.device_count),
    online_device_count: num(raw.onlineDeviceCount ?? raw.online_device_count),
    agent_count: num(raw.agentCount ?? raw.agent_count),
    agent_discovery_only_count: num(
      raw.agentDiscoveryOnlyCount ?? raw.agent_discovery_only_count,
    ),
    agent_hook_count: num(raw.agentHookCount ?? raw.agent_hook_count),
    agent_sandboxed_count: num(raw.agentSandboxedCount ?? raw.agent_sandboxed_count),
    mcp_server_count: num(raw.mcpServerCount ?? raw.mcp_server_count),
    mcp_pinned_count: num(raw.mcpPinnedCount ?? raw.mcp_pinned_count),
    mcp_stdio_count: num(raw.mcpStdioCount ?? raw.mcp_stdio_count),
    artifact_count: num(raw.artifactCount ?? raw.artifact_count),
    artifact_flagged_count: num(raw.artifactFlaggedCount ?? raw.artifact_flagged_count),
    artifact_pinned_count: num(raw.artifactPinnedCount ?? raw.artifact_pinned_count),
    agent_kinds: recArr(raw.agentKinds ?? raw.agent_kinds).map((entry) => ({
      kind: str(entry.kind),
      count: num(entry.count),
    })),
  };
}

export const inventoryApi = {
  getInventorySummary: async (): Promise<InventorySummary> =>
    normInventorySummary(rec(await connectPost<RawRecord>(CONNECT_PATHS.getInventorySummary, {}))),
};
