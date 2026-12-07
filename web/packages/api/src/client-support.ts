// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { CONNECT_PATHS, connectConfirmedPost, connectGet, connectPasskeyPost, connectPost } from "./connect";
import { num, normPageInfo, rec, recArr, str, type RawRecord } from "./normalize";
import { normAudit, normOverview } from "./normalize-ops";
import type { AuditEntry, OverviewResponse, PagedResult } from "./types";

export type SupportGrantKind = "support" | "break_glass";
/** `unknown` is a state this client does not know yet: it is shown neutrally and offers no actions. */
export type SupportGrantState =
  | "pending"
  | "active"
  | "expired"
  | "lapsed"
  | "denied"
  | "withdrawn"
  | "revoked"
  | "unknown";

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
  read_count: number;
  last_read_at: string;
}

export interface SupportAccess {
  grants: SupportGrant[];
  break_glass_allowed: boolean;
}

export interface ActiveSupportAccess {
  grants: SupportGrant[];
  pending_support_count: number;
}

export interface OperatorSupportGrants {
  grants: SupportGrant[];
  activity: AuditEntry[];
  /** The organisation this server serves, the one support access can reach. */
  served_org_id: string;
  default_hours: number;
  max_hours: number;
  break_glass_hours: number;
  /** The operator this list was read as. */
  caller_id: string;
}

const STATES: readonly SupportGrantState[] = [
  "pending",
  "active",
  "expired",
  "lapsed",
  "denied",
  "withdrawn",
  "revoked",
];

function normGrant(raw: RawRecord): SupportGrant {
  const state = str(raw.state);
  return {
    grant_id: str(raw.grantId ?? raw.grant_id),
    org_id: str(raw.orgId ?? raw.org_id),
    kind: str(raw.kind) === "break_glass" ? "break_glass" : "support",
    state: STATES.find((known) => known === state) ?? "unknown",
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
    read_count: num(raw.readCount ?? raw.read_count),
    last_read_at: str(raw.lastReadAt ?? raw.last_read_at),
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

  listActiveSupportAccess: async (): Promise<ActiveSupportAccess> => {
    const res = await connectGet<RawRecord>(CONNECT_PATHS.listActiveSupportAccess);
    return {
      grants: recArr(res.grants).map(normGrant),
      pending_support_count: num(res.pendingSupportCount ?? res.pending_support_count),
    };
  },

  /** Only an owner signed in to the Console approves, confirming with their passkey. */
  approveSupportAccess: async (grantId: string): Promise<SupportGrant> =>
    grantOf(await connectPasskeyPost<RawRecord>(CONNECT_PATHS.approveSupportAccess, { grantId })),

  denySupportAccess: async (grantId: string): Promise<SupportGrant> =>
    grantOf(await connectConfirmedPost<RawRecord>(CONNECT_PATHS.denySupportAccess, { grantId })),

  revokeSupportAccess: async (grantId: string): Promise<SupportGrant> =>
    grantOf(await connectConfirmedPost<RawRecord>(CONNECT_PATHS.revokeSupportAccess, { grantId })),

  /** Allowing break-glass again is an owner approval, confirmed with a passkey; turning it off is not. */
  updateSupportAccessSettings: async (breakGlassAllowed: boolean): Promise<boolean> => {
    const path = CONNECT_PATHS.updateSupportAccessSettings;
    const body = { breakGlassAllowed };
    const res = breakGlassAllowed
      ? await connectPasskeyPost<RawRecord>(path, body)
      : await connectConfirmedPost<RawRecord>(path, body, "confirmed");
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

  /** Break-glass opens only for a person who confirms with their passkey. */
  approveBreakGlass: async (grantId: string): Promise<SupportGrant> =>
    grantOf(await connectPasskeyPost<RawRecord>(CONNECT_PATHS.approveBreakGlass, { grantId })),

  revokeBreakGlass: async (grantId: string): Promise<SupportGrant> =>
    grantOf(await connectConfirmedPost<RawRecord>(CONNECT_PATHS.revokeBreakGlass, { grantId })),

  getOrganisationOverview: async (grantId: string): Promise<OverviewResponse> =>
    normOverview(await connectPost<RawRecord>(CONNECT_PATHS.getOrganisationOverview, { grantId })),

  listOrganisationAuditEvents: async (
    grantId: string,
    pageToken = "",
    pageSize?: number,
  ): Promise<PagedResult<AuditEntry>> => {
    const res = await connectPost<RawRecord>(CONNECT_PATHS.listOrganisationAuditEvents, {
      grantId,
      ...(pageSize ? { pageSize } : {}),
      pageToken,
    });
    return {
      items: recArr(res.entries).map(normAudit),
      page_info: normPageInfo(res.pageInfo ?? res.page_info),
    };
  },

  endSupportAccess: async (grantId: string): Promise<SupportGrant> =>
    grantOf(await connectConfirmedPost<RawRecord>(CONNECT_PATHS.endSupportAccess, { grantId })),

  listSupportGrants: async (): Promise<OperatorSupportGrants> => {
    const res = await connectGet<RawRecord>(CONNECT_PATHS.listSupportGrants);
    return {
      grants: recArr(res.grants).map(normGrant),
      activity: recArr(res.activity).map(normAudit),
      served_org_id: str(res.servedOrgId ?? res.served_org_id),
      default_hours: num(res.defaultHours ?? res.default_hours),
      max_hours: num(res.maxHours ?? res.max_hours),
      break_glass_hours: num(res.breakGlassHours ?? res.break_glass_hours),
      caller_id: str(res.callerId ?? res.caller_id),
    };
  },
};

