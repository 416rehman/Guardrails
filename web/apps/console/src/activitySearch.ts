// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { retainSearchParams, type SearchMiddleware } from "@tanstack/react-router";
import { RETAINED_SEARCH_KEYS } from "@grdr/api";

/**
 * Router search middleware for a route: keeps `range` and `filter` from the page you came from
 * when the route declares them, so drilling in and zooming out never drop them.
 */
export function retainedSearchMiddleware<TSearch extends object>(
  declared: readonly string[],
): SearchMiddleware<TSearch>[] {
  const keys = RETAINED_SEARCH_KEYS.filter((key) => declared.includes(key));
  return keys.length === 0 ? [] : [retainSearchParams<TSearch>(keys as (keyof TSearch)[])];
}
