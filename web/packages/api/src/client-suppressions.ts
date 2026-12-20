// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { CONNECT_PATHS, connectConfirmedPost, connectPost } from "./connect";
import { num, optStr, rec, recArr, str, strArr, type RawRecord } from "./normalize";
import type {
  RuleTunable,
  Suppression,
  SuppressionScope,
  TunableLayer,
  TunablePolarity,
  TunableValue,
} from "./types-suppressions";

type Raw = RawRecord;

const TUNABLE_LAYERS: readonly string[] = ["provider", "org", "group", "device", "user"];
const TUNABLE_POLARITIES: readonly string[] = ["unchanged", "tighter", "looser"];

function extractEtag(res: Raw): string {
  const rev = rec(res.revision);
  return str(rev.etag).trim();
}

function normScope(raw: Raw): SuppressionScope {
  return {
    observable: optStr(raw.observable),
    agent_type: optStr(raw.agentType ?? raw.agent_type),
    group_id: optStr(raw.groupId ?? raw.group_id),
    device_id: optStr(raw.deviceId ?? raw.device_id),
  };
}

export function normSuppression(raw: Raw): Suppression {
  return {
    suppression_id: str(raw.suppressionId ?? raw.suppression_id),
    rule_id: str(raw.ruleId ?? raw.rule_id),
    owner: str(raw.owner),
    justification: str(raw.justification),
    expires_at: str(raw.expiresAt ?? raw.expires_at),
    scope: normScope(rec(raw.scope)),
    created_at: optStr(raw.createdAt ?? raw.created_at),
    renewed_at: optStr(raw.renewedAt ?? raw.renewed_at),
    renewal_count: num(raw.renewalCount ?? raw.renewal_count),
    suppressed_count: num(raw.suppressedCount ?? raw.suppressed_count),
    last_matched_at: optStr(raw.lastMatchedAt ?? raw.last_matched_at),
    approver_id: optStr(raw.approverId ?? raw.approver_id),
  };
}

function normTunableValue(raw: Raw): TunableValue {
  const kind = str(raw.valueKind ?? raw.value_kind);
  if (kind === "duration_secs") {
    return { kind, value: num(raw.durationSecs ?? raw.duration_secs) };
  }
  if (kind === "list") {
    return { kind, value: strArr(raw.listValues ?? raw.list_values) };
  }
  return { kind: "integer", value: num(raw.integerValue ?? raw.integer_value) };
}

function tunableValueBody(value: TunableValue): Raw {
  switch (value.kind) {
    case "integer":
      return { valueKind: value.kind, integerValue: value.value };
    case "duration_secs":
      return { valueKind: value.kind, durationSecs: value.value };
    case "list":
      return { valueKind: value.kind, listValues: value.value };
  }
}

export function normRuleTunable(raw: Raw): RuleTunable {
  const layer = str(raw.sourceLayer ?? raw.source_layer, "pack_default");
  const polarity = str(raw.polarity, "unchanged");
  return {
    rule_id: str(raw.ruleId ?? raw.rule_id),
    rule_title: str(raw.ruleTitle ?? raw.rule_title),
    name: str(raw.name),
    description: str(raw.description),
    default_value: normTunableValue(rec(raw.defaultValue ?? raw.default_value)),
    effective_value: normTunableValue(rec(raw.effectiveValue ?? raw.effective_value)),
    overridden: raw.overridden === true,
    source_layer: TUNABLE_LAYERS.includes(layer) ? (layer as TunableLayer) : "pack_default",
    scope_id: optStr(raw.scopeId ?? raw.scope_id),
    locked: raw.locked === true,
    min_bound: raw.minBound === undefined && raw.min_bound === undefined ? null : num(raw.minBound ?? raw.min_bound),
    max_bound: raw.maxBound === undefined && raw.max_bound === undefined ? null : num(raw.maxBound ?? raw.max_bound),
    polarity: (TUNABLE_POLARITIES.includes(polarity) ? polarity : "unchanged") as TunablePolarity,
  };
}

export const suppressionApi = {
  listSuppressionsWithRevision: async (opts?: {
    rule_id?: string;
    include_expired?: boolean;
  }): Promise<{ items: Suppression[]; etag: string }> => {
    const res = await connectPost<Raw>(CONNECT_PATHS.listSuppressions, {
      ruleId: opts?.rule_id,
      includeExpired: opts?.include_expired ?? false,
    });
    return {
      items: recArr(res.suppressions).map(normSuppression),
      etag: extractEtag(res),
    };
  },

  listSuppressions: async (opts?: {
    rule_id?: string;
    include_expired?: boolean;
  }): Promise<Suppression[]> => {
    const { items } = await suppressionApi.listSuppressionsWithRevision(opts);
    return items;
  },

  createSuppression: async (body: {
    rule_id: string;
    scope: Partial<SuppressionScope>;
    justification: string;
    expires_at: string;
    receipt_ref?: string;
    etag?: string;
  }): Promise<Suppression> => {
    const res = await connectConfirmedPost<Raw>(
      CONNECT_PATHS.createSuppression,
      {
        ruleId: body.rule_id,
        scope: {
          observable: body.scope.observable ?? undefined,
          agentType: body.scope.agent_type ?? undefined,
          groupId: body.scope.group_id ?? undefined,
          deviceId: body.scope.device_id ?? undefined,
        },
        justification: body.justification,
        expiresAt: body.expires_at,
        receiptRef: body.receipt_ref,
      },
      "confirmed",
      body.etag ? { ifMatch: body.etag } : {},
    );
    return normSuppression(rec(res.suppression ?? res));
  },

  renewSuppression: async (body: {
    suppression_id: string;
    justification: string;
    expires_at: string;
    etag?: string;
  }): Promise<Suppression> => {
    const res = await connectConfirmedPost<Raw>(
      CONNECT_PATHS.renewSuppression,
      {
        suppressionId: body.suppression_id,
        justification: body.justification,
        expiresAt: body.expires_at,
      },
      "confirmed",
      body.etag ? { ifMatch: body.etag } : {},
    );
    return normSuppression(rec(res.suppression ?? res));
  },

  deleteSuppression: async (
    suppression_id: string,
    reason?: string,
    etag?: string,
  ): Promise<void> => {
    await connectConfirmedPost<Raw>(
      CONNECT_PATHS.deleteSuppression,
      {
        suppressionId: suppression_id,
        reason,
      },
      "confirmed",
      etag ? { ifMatch: etag } : {},
    );
  },

  listRuleTunablesWithRevision: async (opts?: {
    rule_id?: string;
    group_id?: string;
    device_id?: string;
  }): Promise<{ items: RuleTunable[]; etag: string }> => {
    const res = await connectPost<Raw>(CONNECT_PATHS.listRuleTunables, {
      ruleId: opts?.rule_id,
      groupId: opts?.group_id,
      deviceId: opts?.device_id,
    });
    return {
      items: recArr(res.tunables).map(normRuleTunable),
      etag: extractEtag(res),
    };
  },

  listRuleTunables: async (opts?: {
    rule_id?: string;
    group_id?: string;
    device_id?: string;
  }): Promise<RuleTunable[]> => {
    const { items } = await suppressionApi.listRuleTunablesWithRevision(opts);
    return items;
  },

  setRuleTunable: async (body: {
    rule_id: string;
    name: string;
    layer: TunableLayer;
    scope_id?: string;
    value?: TunableValue;
    locked: boolean;
    reset?: boolean;
    reason?: string;
    etag?: string;
  }): Promise<RuleTunable> => {
    const res = await connectConfirmedPost<Raw>(
      CONNECT_PATHS.setRuleTunable,
      {
        ruleId: body.rule_id,
        name: body.name,
        layer: body.layer,
        scopeId: body.scope_id,
        value: body.value ? tunableValueBody(body.value) : undefined,
        locked: body.locked,
        reset: body.reset,
        reason: body.reason,
      },
      "confirmed",
      body.etag ? { ifMatch: body.etag } : {},
    );
    return normRuleTunable(rec(res.tunable ?? res));
  },
};
