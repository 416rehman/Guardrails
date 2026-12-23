// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { CONNECT_PATHS, connectConfirmedPost, connectPost } from "./connect";
import { normMode, optStr, rec, recArr, str, type RawRecord } from "./normalize";
import type {
  EditableLayer,
  EffectivePolicy,
  EffectiveRule,
  LayerViolation,
  SetLayerRuleResult,
  SettingLayer,
} from "./types-layers";
import type { Mode } from "./types";

type Raw = RawRecord;

const EDITABLE_LAYERS: readonly string[] = ["provider", "org", "group", "device"];

function normSourceLayer(raw: unknown): SettingLayer {
  const layer = str(raw, "pack");
  return EDITABLE_LAYERS.includes(layer) ? (layer as EditableLayer) : "pack";
}

export function normEffectiveRule(raw: Raw): EffectiveRule {
  return {
    rule_id: str(raw.ruleId ?? raw.rule_id),
    pack_id: str(raw.packId ?? raw.pack_id),
    mode: normMode(raw.mode),
    locked: raw.locked === true,
    source_layer: normSourceLayer(raw.sourceLayer ?? raw.source_layer),
    source_scope_id: optStr(raw.sourceScopeId ?? raw.source_scope_id),
  };
}

export function normLayerViolation(raw: Raw): LayerViolation {
  const layer = str(raw.layer, "org");
  return {
    layer: (EDITABLE_LAYERS.includes(layer) ? layer : "org") as EditableLayer,
    scope_id: optStr(raw.scopeId ?? raw.scope_id),
    rule_id: str(raw.ruleId ?? raw.rule_id),
    attempted_mode: normMode(raw.attemptedMode ?? raw.attempted_mode),
    detail: str(raw.detail),
  };
}

export const layerApi = {
  getEffectivePolicy: async (opts?: {
    group_id?: string;
    device_id?: string;
  }): Promise<EffectivePolicy> => {
    const res = await connectPost<Raw>(CONNECT_PATHS.getEffectivePolicy, {
      groupId: opts?.group_id,
      deviceId: opts?.device_id,
    });
    return {
      effective_hash: str(res.effectiveHash ?? res.effective_hash),
      rules: recArr(res.rules).map(normEffectiveRule),
      violations: recArr(res.violations).map(normLayerViolation),
      etag: str(rec(res.revision).etag).trim(),
    };
  },

  setLayerRule: async (body: {
    layer: EditableLayer;
    scope_id?: string;
    rule_id: string;
    mode: Mode;
    locked: boolean;
    reset?: boolean;
    etag?: string;
  }): Promise<SetLayerRuleResult> => {
    const res = await connectConfirmedPost<Raw>(
      CONNECT_PATHS.setLayerRule,
      {
        layer: body.layer,
        scopeId: body.scope_id,
        ruleId: body.rule_id,
        mode: body.mode,
        locked: body.locked,
        reset: body.reset,
      },
      "confirmed",
      body.etag ? { ifMatch: body.etag } : {},
    );
    if (res.violation) {
      return { kind: "dropped", violation: normLayerViolation(rec(res.violation)) };
    }
    return { kind: "applied", rule: normEffectiveRule(rec(res.rule)) };
  },
};
