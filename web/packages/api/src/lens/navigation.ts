// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

/** What changed in an Activity view; each kind has one history rule (docs/design/27 section 3.6). */
export type ViewChange =
  | "page"
  | "tab"
  | "object-enter"
  | "object-leave"
  | "filter-term"
  | "facet-click"
  | "brush-apply"
  | "query-submit"
  | "typing"
  | "selection-move"
  | "inspector-tab";

export type HistoryMode = "push" | "replace";

/**
 * Committed changes push an entry, so Back is "undo the last step". Typing, moving the
 * selection with j and k and switching the inspector's tab replace it, so pressing j two
 * hundred times does not fill history.
 */
export const HISTORY_RULES = {
  page: "push",
  tab: "push",
  "object-enter": "push",
  "object-leave": "push",
  "filter-term": "push",
  "facet-click": "push",
  "brush-apply": "push",
  "query-submit": "push",
  typing: "replace",
  "selection-move": "replace",
  "inspector-tab": "replace",
} as const satisfies Record<ViewChange, HistoryMode>;

export function historyMode(change: ViewChange): HistoryMode {
  return HISTORY_RULES[change];
}

/** The `replace` option of the router's `navigate` for this change. */
export function navigateOptions(change: ViewChange): { readonly replace: boolean } {
  return { replace: historyMode(change) === "replace" };
}

/** The keys that survive a move between Activity's pages and into an object's Activity tab. */
export const RETAINED_SEARCH_KEYS = ["range", "filter"] as const;

export type QueryKeyParams = Readonly<Record<string, string | number | boolean | null>>;

/**
 * The cache key of an Activity read: `[scope, resource, params]` with the canonical Lens string
 * among the params, so equal filters share one entry across levels.
 */
export function activityQueryKey(
  scope: string,
  resource: string,
  lensKey: string,
  params: QueryKeyParams = {},
) {
  return [scope, resource, { ...params, lens: lensKey }] as const;
}
