// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { CONNECT_PATHS, connectGet, connectPost } from "./connect";
import { enumWireValueOr } from "./enum_helpers";
import { MODE_VALUES, VERDICT_VALUES } from "./enum_tables";
import { optStr, recArr, str, type RawRecord } from "./normalize";
import type { ActionClass, Mode, Verdict } from "./types";

const POLICY_CHANGES_PATH = "/v1/policy-changes";
const TESTABLE_CHANGE_STATES = new Set(["DRAFT", "CHECKED", "AWAITING_APPROVAL"]);

/** What a policy would decide for an action. Nothing about it is stored or signed. */
export interface DryRunVerdict {
  verdict: Verdict;
  would_be: Verdict | null;
  rule_id: string | null;
  pack_id: string | null;
  mode_applied: Mode | null;
  grant_id: string | null;
  reason: string;
  next_step: string;
}

/** A proposed policy change that can be tried before it is applied. */
export interface DraftPolicyChange {
  id: string;
  title: string;
}

export interface DryRunRequest {
  agent_name: string;
  action_class: ActionClass;
  target: string;
  session_id?: string;
  device_id?: string;
  /** Absent tests the live policy. */
  policy_change_id?: string;
}

function parseStrictVerdict(raw: unknown, field: string): Verdict {
  const parsed = enumWireValueOr(VERDICT_VALUES, raw, undefined);
  if (!parsed) {
    throw new Error(`Unknown ${field} returned by policy tester.`);
  }
  return parsed as Verdict;
}

function parseStrictMode(raw: unknown): Mode {
  const parsed = enumWireValueOr(MODE_VALUES, raw, undefined);
  if (!parsed) {
    throw new Error("Unknown mode returned by policy tester.");
  }
  return parsed as Mode;
}

function trimmedOrUndefined(value?: string): string | undefined {
  const trimmed = value?.trim();
  return trimmed ? trimmed : undefined;
}

export function normDryRunVerdict(raw: RawRecord): DryRunVerdict {
  const wouldBe = raw.wouldBe ?? raw.would_be;
  const mode = raw.modeApplied ?? raw.mode_applied;
  return {
    verdict: parseStrictVerdict(raw.verdict, "verdict"),
    would_be: wouldBe !== undefined && wouldBe !== null ? parseStrictVerdict(wouldBe, "would_be") : null,
    rule_id: optStr(raw.ruleId ?? raw.rule_id),
    pack_id: optStr(raw.packId ?? raw.pack_id),
    mode_applied: mode !== undefined && mode !== null ? parseStrictMode(mode) : null,
    grant_id: optStr(raw.grantId ?? raw.grant_id),
    reason: str(raw.reason),
    next_step: str(raw.nextStep ?? raw.next_step),
  };
}

/** Answers "what would happen" without recording anything or spending a grant. */
export const testerApi = {
  evaluateDryRun: async (body: DryRunRequest): Promise<DryRunVerdict> =>
    normDryRunVerdict(
      await connectPost<RawRecord>(CONNECT_PATHS.evaluateDryRun, {
        agentName: body.agent_name,
        actionClass: body.action_class,
        target: body.target,
        sessionId: trimmedOrUndefined(body.session_id),
        deviceId: trimmedOrUndefined(body.device_id),
        policyChangeId: trimmedOrUndefined(body.policy_change_id),
      }),
    ),

  listDraftPolicyChanges: async (): Promise<DraftPolicyChange[]> => {
    const res = await connectGet<RawRecord>(POLICY_CHANGES_PATH);
    return recArr(res.changes)
      .filter((change) => TESTABLE_CHANGE_STATES.has(str(change.state)))
      .map((change) => ({ id: str(change.id), title: str(change.title) }));
  },
};
