// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useQuery } from "@tanstack/react-query";
import { api, type InventorySummary } from "@grdr/api";
import { consoleQueryKeys } from "../queries";

/** Totals for the whole organisation, so a reader can tell "loading" and "could not look" from zero. */
export type InventorySummaryState =
  | { kind: "loading" }
  | { kind: "ready"; summary: InventorySummary }
  | { kind: "error"; message: string };

const LOADING_TEXT = "…";
const UNAVAILABLE_TEXT = "Unavailable";

export function useInventorySummary(): InventorySummaryState {
  const query = useQuery({
    queryKey: consoleQueryKeys.inventorySummary(),
    queryFn: () => api.getInventorySummary(),
  });
  if (query.data) return { kind: "ready", summary: query.data };
  if (query.error) {
    return {
      kind: "error",
      message: query.error instanceof Error ? query.error.message : "Failed loading totals",
    };
  }
  return { kind: "loading" };
}

function placeholderText(state: InventorySummaryState): string {
  return state.kind === "error" ? UNAVAILABLE_TEXT : LOADING_TEXT;
}

/** A value as a tile shows it: built from the totals when known, never a zero standing in for a missing total. */
export function totalText(
  state: InventorySummaryState,
  build: (summary: InventorySummary) => number | string,
): string {
  return state.kind === "ready" ? String(build(state.summary)) : placeholderText(state);
}

/** A supporting line under a value; empty until the totals are known. */
export function detailText(
  state: InventorySummaryState,
  build: (summary: InventorySummary) => string,
): string {
  return state.kind === "ready" ? build(state.summary) : "";
}
