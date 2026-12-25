// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { MessageKey } from "@grdr/i18n";
import type { ViewStateKind } from "../ViewStateFrame";

export type EmptyReason = "nothing-yet" | "could-not-look" | "no-match";
export type UnavailableReason = "requires-server" | "requires-internet" | "not-configured";

export type ViewState =
  | { kind: "loading" }
  | { kind: "ready" }
  | { kind: "empty"; reason: EmptyReason }
  | { kind: "partial" }
  | { kind: "stale" }
  | { kind: "lagging" }
  | { kind: "unreachable" }
  | { kind: "unavailable"; reason: UnavailableReason }
  | { kind: "error" }
  | { kind: "read-only" };

const EMPTY_TITLE: Record<EmptyReason, MessageKey> = {
  "nothing-yet": "kit.view-state.empty",
  "could-not-look": "kit.view-state.could_not_look",
  "no-match": "kit.view-state.no_match",
};

const UNAVAILABLE_TITLE: Record<UnavailableReason, MessageKey> = {
  "requires-server": "kit.view-state.requires_server",
  "requires-internet": "kit.view-state.requires_internet",
  "not-configured": "kit.view-state.not_configured",
};

/** The frame kind and the default heading token a state draws. */
export function viewStateFrame(state: ViewState): { kind: ViewStateKind; titleKey?: MessageKey } {
  switch (state.kind) {
    case "empty":
      return { kind: "empty", titleKey: EMPTY_TITLE[state.reason] };
    case "unavailable":
      return { kind: "unavailable", titleKey: UNAVAILABLE_TITLE[state.reason] };
    default:
      return { kind: state.kind };
  }
}
