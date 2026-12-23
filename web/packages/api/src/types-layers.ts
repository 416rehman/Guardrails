// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { Mode } from "./types";

/** Where an effective setting came from: the pack's own mode, or one policy layer. */
export type SettingLayer = "pack" | "provider" | "org" | "group" | "device";

/** A layer that can hold settings. */
export type EditableLayer = Exclude<SettingLayer, "pack">;

export interface EffectiveRule {
  rule_id: string;
  pack_id: string;
  mode: Mode;
  locked: boolean;
  source_layer: SettingLayer;
  source_scope_id: string | null;
}

/** A setting dropped because it widened a locked setting above it. */
export interface LayerViolation {
  layer: EditableLayer;
  scope_id: string | null;
  rule_id: string;
  attempted_mode: Mode;
  detail: string;
}

export interface EffectivePolicy {
  effective_hash: string;
  rules: EffectiveRule[];
  violations: LayerViolation[];
  etag: string;
}

export type SetLayerRuleResult =
  | { kind: "applied"; rule: EffectiveRule }
  | { kind: "dropped"; violation: LayerViolation };
