// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

export interface SuppressionScope {
  observable: string | null;
  agent_type: string | null;
  group_id: string | null;
  device_id: string | null;
}

export interface Suppression {
  suppression_id: string;
  rule_id: string;
  owner: string;
  justification: string;
  expires_at: string;
  scope: SuppressionScope;
  created_at: string | null;
  renewed_at: string | null;
  renewal_count: number;
  suppressed_count: number;
  last_matched_at: string | null;
  approver_id: string | null;
}

export type TunableValue =
  | { kind: "integer"; value: number }
  | { kind: "duration_secs"; value: number }
  | { kind: "list"; value: string[] };

export type TunableLayer = "provider" | "org" | "group" | "device" | "user";

export type TunablePolarity = "unchanged" | "tighter" | "looser";

export interface RuleTunable {
  rule_id: string;
  rule_title: string;
  name: string;
  description: string;
  default_value: TunableValue;
  effective_value: TunableValue;
  overridden: boolean;
  source_layer: TunableLayer | "pack_default";
  scope_id: string | null;
  locked: boolean;
  min_bound: number | null;
  max_bound: number | null;
  polarity: TunablePolarity;
}
