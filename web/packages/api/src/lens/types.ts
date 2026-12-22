// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

/** The shapes `grdr-ui-model` serialises for the Activity Lens; the Rust types are the source. */

export type LensScope =
  | { readonly kind: "local" }
  | { readonly kind: "organisation"; readonly id: string }
  | { readonly kind: "provider"; readonly id: string };

export type LensWindow =
  | { readonly kind: "live" }
  | { readonly kind: "relative"; readonly seconds: number }
  | { readonly kind: "absolute"; readonly from_ms: number; readonly to_ms: number };

export type LensCompare =
  | { readonly kind: "previous" }
  | { readonly kind: "baseline"; readonly from_ms: number; readonly to_ms: number };

export interface Lens {
  readonly scope: LensScope;
  readonly window: LensWindow;
  /** Canonical AIP-160, or empty for no filter. */
  readonly filter: string;
  readonly group: readonly string[];
  readonly compare: LensCompare | null;
}

export interface Focus {
  readonly session: string | null;
  readonly turn: number | null;
  readonly event: string | null;
}

export interface ActivityLocation {
  readonly lens: Lens;
  readonly focus: Focus;
  readonly detail: string | null;
  readonly only: boolean;
  readonly saved_view: string | null;
}

export type LensPatch =
  | { readonly kind: "range"; readonly window: LensWindow }
  | { readonly kind: "filter"; readonly filter: string }
  | { readonly kind: "add" | "exclude" | "only"; readonly field: string; readonly value: string }
  | { readonly kind: "remove"; readonly field: string }
  | { readonly kind: "group"; readonly fields: readonly string[] }
  | { readonly kind: "compare"; readonly compare: LensCompare | null }
  | { readonly kind: "reset" };

/** A language token with its arguments, rendered with `t(id, args)` from `@grdr/i18n`. */
export interface LensToken {
  readonly id: string;
  readonly args: Readonly<Record<string, string>>;
}

export type FilterIssueKind =
  | "unknown_field"
  | "content_field"
  | "syntax"
  | "bare_literal"
  | "too_long"
  | "too_deep"
  | "too_many_terms"
  | "expects_number"
  | "expects_bool"
  | "expects_time"
  | "expects_choice"
  | "invalid_choice";

export type FilterCheck =
  | { readonly kind: "empty" }
  | { readonly kind: "valid"; readonly canonical: string }
  | {
      readonly kind: "invalid";
      readonly issue: { readonly kind: FilterIssueKind; readonly [detail: string]: unknown };
    };

export interface FilterCheckReply {
  readonly check: FilterCheck;
  /** Why the filter was refused, present exactly when `check` is `invalid`. */
  readonly message: LensToken | null;
}

export interface LocationReply {
  readonly location: ActivityLocation;
  /** The search keys in canonical order, defaults left out. */
  readonly pairs: readonly (readonly [string, string])[];
  readonly query: string;
  /** The canonical Lens string that keys caches. */
  readonly lens_key: string;
}

export interface LensFailure {
  readonly code: string;
  readonly message: LensToken;
}

export type LensResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly failure: LensFailure };

export interface DecodeRequest {
  readonly scope: LensScope;
  readonly session: string | null;
  readonly pairs: readonly (readonly [string, string])[];
}
