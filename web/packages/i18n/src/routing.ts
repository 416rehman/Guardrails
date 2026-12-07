// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { BRAND_SHORT_NAME, t } from "./generated";
import {
  SEARCH_KEYS,
  type RouteDef,
  type RouteScope,
  type SearchKey,
} from "./routes.generated";

/** Path parameter names (`$name` segments) of a route path. */
type PathParamNames<P extends string> = P extends `${string}$${infer Name}/${infer Rest}`
  ? Name | PathParamNames<`/${Rest}`>
  : P extends `${string}$${infer Name}`
    ? Name
    : never;

export type RouteParams<Def extends RouteDef> = {
  readonly [K in PathParamNames<Def["path"]>]: string;
};

type SearchValue<K extends SearchKey, Def extends RouteDef> = K extends "view"
  ? Def["views"][number]
  : (typeof SEARCH_KEYS)[K] extends "count"
    ? number
    : string;

/** The typed search state a route accepts: the keys of its fragments, all optional. */
export type RouteSearch<Def extends RouteDef> = {
  [K in Def["search"][number]]?: SearchValue<K, Def>;
};

const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:-]*$/;
const PARAM_PATTERN = /\$([A-Za-z][A-Za-z0-9]*)/g;

/** The route's title in the person's language, using the scope's title when it has one. */
export function routeTitle(def: RouteDef, scope?: RouteScope): string {
  const key = (scope && def.titleByScope[scope]) || def.title;
  return t(key);
}

/** The question the page answers: its subtitle, palette hint and docs line. */
export function routePurpose(def: RouteDef): string {
  return t(def.purpose);
}

/** The URL path of a route with its `$param` segments filled in. */
export function routePath<Def extends RouteDef>(def: Def, params?: RouteParams<Def>): string {
  const values = (params ?? {}) as Readonly<Record<string, string>>;
  return def.path.replace(PARAM_PATTERN, (_whole, name: string) =>
    encodeURIComponent(values[name] ?? ""),
  );
}

/**
 * Keeps only the search keys the route's fragments declare, with valid values. A view equal
 * to the route's first (default) view is dropped so links stay short.
 */
export function validateRouteSearch<Def extends RouteDef>(
  def: Def,
  raw: Readonly<Record<string, unknown>>,
): RouteSearch<Def> {
  const out: Record<string, string | number> = {};
  for (const key of def.search) {
    const value = raw[key];
    switch (SEARCH_KEYS[key]) {
      case "text": {
        if (typeof value === "string" && value.trim() !== "") out[key] = value.trim();
        break;
      }
      case "id": {
        if (typeof value === "string" && ID_PATTERN.test(value)) out[key] = value;
        break;
      }
      case "count": {
        const count = typeof value === "number" ? value : Number(value);
        if (Number.isInteger(count) && count > 0) out[key] = count;
        break;
      }
      case "view": {
        if (typeof value === "string" && def.views.includes(value) && value !== def.views[0]) {
          out[key] = value;
        }
        break;
      }
    }
  }
  return out as RouteSearch<Def>;
}

/**
 * The browser tab title: the route's trail from the innermost row outwards, without the
 * area, then the brand (`<Tab> · <Object> · <Page> · <brand>`). An object row shows
 * `objectLabel` when one is given.
 */
export function documentTitle(
  table: Readonly<Record<string, RouteDef>>,
  def: RouteDef,
  options?: { readonly scope?: RouteScope; readonly objectLabel?: string },
): string {
  const trail = def.trail.length > 1 ? def.trail.slice(1) : def.trail;
  const parts = [...trail].reverse().map((id) => {
    const row = table[id];
    if (!row) return id;
    if (row.kind === "object" && options?.objectLabel) return options.objectLabel;
    return routeTitle(row, options?.scope);
  });
  return [...parts, BRAND_SHORT_NAME].join(" · ");
}
