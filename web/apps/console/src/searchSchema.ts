// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// The shared search bag that WEB-83 replaces with per-route search fragments.
export interface ConsoleSearchParams {
  q?: string;
  device?: string;
  sessionId?: string;
  turn?: number;
  attemptId?: string;
  userId?: string;
  ruleId?: string;
  view?: string;
  os?: string;
  agent?: string;
  outliers?: boolean;
  assurance?: string;
  hook?: string;
  transport?: string;
  pin?: string;
  kind?: string;
  scope?: string;
  signal?: string;
  dept?: string;
  tier?: string;
  incidentSeverity?: string;
  findingSeverity?: string;
  findingLifecycle?: string;
  pageToken?: string;
  page?: number;
  pageSize?: number;
  approvalsPageToken?: string;
  approvalsPage?: number;
  incidentsPageToken?: string;
  incidentsPage?: number;
  findingsPageToken?: string;
  findingsPage?: number;
}

function optStr(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function optInt(raw: unknown): number | undefined {
  if (typeof raw === "number" && Number.isFinite(raw)) return Math.trunc(raw);
  if (typeof raw === "string" && raw.trim() !== "") {
    const parsed = Number(raw);
    if (Number.isFinite(parsed)) return Math.trunc(parsed);
  }
  return undefined;
}

function optBool(raw: unknown): boolean | undefined {
  if (raw === true || raw === "true" || raw === "1") return true;
  if (raw === false || raw === "false" || raw === "0") return false;
  return undefined;
}

export function validateConsoleSearch(
  raw: Record<string, unknown>,
): ConsoleSearchParams {
  const pageSizeRaw = optInt(raw.pageSize);
  const pageSize =
    pageSizeRaw && pageSizeRaw > 0 ? pageSizeRaw : undefined;

  const pageRaw = optInt(raw.page);
  const page = pageRaw !== undefined && pageRaw >= 0 ? pageRaw : undefined;

  const turnRaw = optInt(raw.turn);
  const turn = turnRaw !== undefined && turnRaw > 0 ? turnRaw : undefined;

  return {
    q: optStr(raw.q),
    device: optStr(raw.device),
    sessionId: optStr(raw.sessionId),
    turn,
    attemptId: optStr(raw.attemptId),
    userId: optStr(raw.userId),
    ruleId: optStr(raw.ruleId),
    view: optStr(raw.view),
    os: optStr(raw.os),
    agent: optStr(raw.agent),
    outliers: optBool(raw.outliers),
    assurance: optStr(raw.assurance),
    hook: optStr(raw.hook),
    transport: optStr(raw.transport),
    pin: optStr(raw.pin),
    kind: optStr(raw.kind),
    scope: optStr(raw.scope),
    signal: optStr(raw.signal),
    dept: optStr(raw.dept),
    tier: optStr(raw.tier),
    incidentSeverity: optStr(raw.incidentSeverity),
    findingSeverity: optStr(raw.findingSeverity),
    findingLifecycle: optStr(raw.findingLifecycle),
    pageToken: optStr(raw.pageToken),
    page,
    pageSize,
    approvalsPageToken: optStr(raw.approvalsPageToken),
    approvalsPage: optInt(raw.approvalsPage),
    incidentsPageToken: optStr(raw.incidentsPageToken),
    incidentsPage: optInt(raw.incidentsPage),
    findingsPageToken: optStr(raw.findingsPageToken),
    findingsPage: optInt(raw.findingsPage),
  };
}
