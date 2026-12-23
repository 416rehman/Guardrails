// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { AuditActorKind, AuditExportPeriod } from "@grdr/api";
import { aipQuote } from "../components/useServerPage";

/** A calendar day as the date field reads it: YYYY-MM-DD. */
export type IsoDay = `${number}${number}${number}${number}-${number}${number}-${number}${number}`;

/** What the person typed into the filter bar; empty text and "all" mean no filter. */
export interface AuditFilters {
  actor: string;
  action: string;
  target: string;
  actorKind: AuditActorKind | "all";
  /** First day of the period, in the viewer's time zone. */
  from: IsoDay | undefined;
  /** Last day of the period, inclusive, in the viewer's time zone. */
  until: IsoDay | undefined;
}

export const EMPTY_AUDIT_FILTERS: AuditFilters = {
  actor: "",
  action: "",
  target: "",
  actorKind: "all",
  from: undefined,
  until: undefined,
};

/** The actor kinds a person can filter by, in the order the filter lists them. */
export const AUDIT_ACTOR_KIND_OPTIONS: readonly AuditActorKind[] = [
  "person",
  "service_account",
  "agent_session",
  "device",
  "anonymous",
  "system",
];

function localMidnight(day: string, offsetDays: number): string | undefined {
  const [year, month, date] = day.split("-").map(Number);
  if (!year || !month || !date) return undefined;
  const instant = new Date(year, month - 1, date + offsetDays);
  return Number.isFinite(instant.getTime()) ? instant.toISOString() : undefined;
}

/** The period as the server reads it: the first day starts it, the day after the last ends it. */
export function auditPeriod(filters: AuditFilters): AuditExportPeriod {
  const from = filters.from ? localMidnight(filters.from, 0) : undefined;
  const until = filters.until ? localMidnight(filters.until, 1) : undefined;
  return { ...(from && { from }), ...(until && { until }) };
}

/** The AIP-160 filter the audit history list is queried with. */
export function auditFilterExpression(filters: AuditFilters): string {
  const { from, until } = auditPeriod(filters);
  const clauses = [
    filters.actor.trim() && `actor : ${aipQuote(filters.actor.trim())}`,
    filters.action.trim() && `kind : ${aipQuote(filters.action.trim())}`,
    filters.target.trim() && `target = ${aipQuote(filters.target.trim())}`,
    filters.actorKind !== "all" && `actor_kind = ${aipQuote(filters.actorKind)}`,
    from && `timestamp >= ${aipQuote(from)}`,
    until && `timestamp < ${aipQuote(until)}`,
  ];
  return clauses.filter(Boolean).join(" AND ");
}

export function hasAuditFilters(filters: AuditFilters): boolean {
  return auditFilterExpression(filters) !== "";
}
