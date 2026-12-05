// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { CONSOLE_ROUTES, type ConsoleRouteId } from "@grdr/i18n";

const ROUTE_BY_PATH: ReadonlyMap<string, ConsoleRouteId> = new Map(
  (Object.keys(CONSOLE_ROUTES) as ConsoleRouteId[])
    .filter((id) => CONSOLE_ROUTES[id].web !== null)
    .map((id) => [CONSOLE_ROUTES[id].path, id] as const),
);

/** The registry id of a matched route, from its TanStack `fullPath`. */
export function consoleRouteForPath(fullPath: string | undefined): ConsoleRouteId | null {
  if (!fullPath) return null;
  return ROUTE_BY_PATH.get(fullPath.length > 1 ? fullPath.replace(/\/$/, "") : fullPath) ?? null;
}

/** The area a route belongs to: the first row of its trail. */
export function consoleAreaOf(id: ConsoleRouteId): ConsoleRouteId {
  const head = CONSOLE_ROUTES[id].trail[0];
  return head && head in CONSOLE_ROUTES ? (head as ConsoleRouteId) : id;
}

/** Flows that start from a page and render on the web, in registry order. */
export function consoleFlowsOf(id: ConsoleRouteId): ConsoleRouteId[] {
  return (Object.keys(CONSOLE_ROUTES) as ConsoleRouteId[]).filter((child) => {
    const def = CONSOLE_ROUTES[child];
    return def.parent === id && def.kind === "flow" && def.web === "screen";
  });
}
