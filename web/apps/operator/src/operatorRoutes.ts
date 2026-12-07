// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { OPERATOR_HOME, OPERATOR_ROUTES, type OperatorRouteId } from "@grdr/i18n";

const ROUTE_BY_PATH: ReadonlyMap<string, OperatorRouteId> = new Map(
  (Object.keys(OPERATOR_ROUTES) as OperatorRouteId[])
    .filter((id) => OPERATOR_ROUTES[id].web !== null)
    .map((id) => [OPERATOR_ROUTES[id].path, id] as const),
);

/** The registry id of a matched route, from its TanStack `fullPath`; the home otherwise. */
export function operatorRouteForPath(fullPath: string): OperatorRouteId {
  const trimmed = fullPath.length > 1 ? fullPath.replace(/\/$/, "") : fullPath;
  return ROUTE_BY_PATH.get(trimmed) ?? OPERATOR_HOME;
}
