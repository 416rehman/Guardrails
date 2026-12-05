// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { CONNECT_PATHS, connectConfirmedPost, connectGet, connectPasskeyPost } from "./connect";
import { num, rec, recArr, str, type RawRecord } from "./normalize";
import { normAudit } from "./normalize-ops";
import type { AuditEntry } from "./types";

export type SupportGrantKind = "support" | "break_glass";
export type SupportGrantState = "pending" | "active" | "expired" | "denied" | "withdrawn" | "revoked";

export interface SupportGrant {
  grant_id: string;
  org_id: string;
  kind: SupportGrantKind;
  state: SupportGrantState;
  ticket_ref: string;
  reason: string;
  requested_by: string;
  requested_at: string;
  approved_by: string;
  approved_at: string;
  expires_at: string;
  ended_by: string;
  ended_at: string;
  duration_hours: number;
}

export interface SupportAccess {
  grants: SupportGrant[];
  break_glass_allowed: boolean;
}

export interface OperatorSupportGrants {
  grants: SupportGrant[];
  activity: AuditEntry[];
}

const STATES: readonly SupportGrantState[] = ["pending", "active", "expired", "denied", "withdrawn", "revoked"];

function normGrant(raw: RawRecord): SupportGrant {
  const state = str(raw.state);
  return {
    grant_id: str(raw.grantId ?? raw.grant_id),
    org_id: str(raw.orgId ?? raw.org_id),
    kind: str(raw.kind) === "break_glass" ? "break_glass" : "support",
    state: STATES.find((known) => known === state) ?? "pending",
    ticket_ref: str(raw.ticketRef ?? raw.ticket_ref),
    reason: str(raw.reason),
    requested_by: str(raw.requestedBy ?? raw.requested_by),
    requested_at: str(raw.requestedAt ?? raw.requested_at),
    approved_by: str(raw.approvedBy ?? raw.approved_by),
    approved_at: str(raw.approvedAt ?? raw.approved_at),
    expires_at: str(raw.expiresAt ?? raw.expires_at),
    ended_by: str(raw.endedBy ?? raw.ended_by),
    ended_at: str(raw.endedAt ?? raw.ended_at),
    duration_hours: num(raw.durationHours ?? raw.duration_hours),
  };
}

function grantOf(res: RawRecord): SupportGrant {
  return normGrant(rec(res.grant));
}

export const supportApi = {
  listSupportAccess: async (): Promise<SupportAccess> => {
    const res = await connectGet<RawRecord>(CONNECT_PATHS.listSupportAccess);
    return {
      grants: recArr(res.grants).map(normGrant),
      break_glass_allowed: Boolean(res.breakGlassAllowed ?? res.break_glass_allowed),
    };
  },

  approveSupportAccess: async (grantId: string, passkey: boolean): Promise<SupportGrant> => {
    const path = CONNECT_PATHS.approveSupportAccess;
    const body = { grantId };
    const res = passkey
      ? await connectPasskeyPost<RawRecord>(path, body)
      : await connectConfirmedPost<RawRecord>(path, body, "step-up");
    return grantOf(res);
  },

  denySupportAccess: async (grantId: string): Promise<SupportGrant> =>
    grantOf(await connectConfirmedPost<RawRecord>(CONNECT_PATHS.denySupportAccess, { grantId })),

  revokeSupportAccess: async (grantId: string): Promise<SupportGrant> =>
    grantOf(await connectConfirmedPost<RawRecord>(CONNECT_PATHS.revokeSupportAccess, { grantId })),

  updateSupportAccessSettings: async (breakGlassAllowed: boolean, passkey: boolean): Promise<boolean> => {
    const path = CONNECT_PATHS.updateSupportAccessSettings;
    const body = { breakGlassAllowed };
    const res =
      breakGlassAllowed && passkey
        ? await connectPasskeyPost<RawRecord>(path, body)
        : await connectConfirmedPost<RawRecord>(path, body, breakGlassAllowed ? "step-up" : "confirmed");
    return Boolean(res.breakGlassAllowed ?? res.break_glass_allowed);
  },

  requestSupportAccess: async (body: {
    org_id: string;
    kind: SupportGrantKind;
    ticket_ref: string;
    reason: string;
    duration_hours: number;
  }): Promise<SupportGrant> =>
    grantOf(
      await connectConfirmedPost<RawRecord>(CONNECT_PATHS.requestSupportAccess, {
        orgId: body.org_id,
        kind: body.kind,
        ticketRef: body.ticket_ref,
        reason: body.reason,
        durationHours: body.duration_hours,
      }),
    ),

  approveBreakGlass: async (grantId: string, passkey: boolean): Promise<SupportGrant> => {
    const path = CONNECT_PATHS.approveBreakGlass;
    const body = { grantId };
    const res = passkey
      ? await connectPasskeyPost<RawRecord>(path, body)
      : await connectConfirmedPost<RawRecord>(path, body, "step-up");
    return grantOf(res);
  },

  endSupportAccess: async (grantId: string): Promise<SupportGrant> =>
    grantOf(await connectConfirmedPost<RawRecord>(CONNECT_PATHS.endSupportAccess, { grantId })),

  listSupportGrants: async (): Promise<OperatorSupportGrants> => {
    const res = await connectGet<RawRecord>(CONNECT_PATHS.listSupportGrants);
    return {
      grants: recArr(res.grants).map(normGrant),
      activity: recArr(res.activity).map(normAudit),
    };
  },
};

