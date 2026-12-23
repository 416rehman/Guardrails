// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ComponentProps } from "react";
import type { SessionLabelBadge, VerdictBadge } from "./VerdictBadge";

export type TraceSpanKind =
  | "invoke_agent"
  | "chat"
  | "execute_tool"
  | "mcp_call"
  | "os_effect"
  | "subagent_spawn"
  | "compaction";

export interface TraceSession {
  id: string;
  device_id: string;
  device_name: string;
  agent_name: string;
  user_id?: string | null;
  user_display?: string | null;
  turn_count?: number;
  total_actions: number;
  blocked_count: number;
  step_up_count: number;
  labels?: ComponentProps<typeof SessionLabelBadge>["label"][];
}

export interface TraceDevice {
  id: string;
  hostname: string;
  os: string;
}

export interface TraceSpan {
  id: string;
  action_class: string;
  target: string;
  summary: string;
  turn_index?: number;
  duration_ms?: number;
  span_kind?: TraceSpanKind;
  provenance?: string;
  secondary_actions?: { command: string; action_class: string }[];
  skill_used?: string | null;
  compaction?: boolean;
}

export interface TraceReceipt {
  attempt_id: string;
  verdict: ComponentProps<typeof VerdictBadge>["verdict"];
  rule_id: string | null;
}

export interface TraceTurn {
  turn_index: number;
  has_compaction: boolean;
  has_subagent_handoff: boolean;
}

export interface TraceDetail {
  session: TraceSession;
  attempts: TraceSpan[];
  receipts: TraceReceipt[];
  turns?: TraceTurn[];
}

export interface TracePageQuery {
  page_size?: number;
  page_token?: string;
  filter?: string;
  order_by?: string;
}

export interface TracePage {
  items: TraceSession[];
  page_info: { next_page_token: string; total_size_estimate: number };
}

/** What the viewer reads. `createTraceSource` in `@grdr/api` returns one for a Guardrails server. */
export interface TraceSource {
  listSessions(query: TracePageQuery): Promise<TracePage>;
  getSession(id: string): Promise<TraceDetail>;
}
