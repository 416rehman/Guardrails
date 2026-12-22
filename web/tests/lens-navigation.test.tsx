// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { describe, expect, it } from "vitest";
import {
  HISTORY_RULES,
  activityQueryKey,
  historyMode,
  navigateOptions,
  type ViewChange,
} from "@grdr/api";
import { CONSOLE_ROUTES } from "@grdr/i18n";
import { retainedSearchMiddleware } from "../apps/console/src/activitySearch";

describe("history rules (design/27 section 3.6)", () => {
  const committed: ViewChange[] = [
    "page",
    "tab",
    "object-enter",
    "object-leave",
    "filter-term",
    "facet-click",
    "brush-apply",
    "query-submit",
  ];
  const transient: ViewChange[] = ["typing", "selection-move", "inspector-tab"];

  it("pushes an entry for every committed change", () => {
    for (const change of committed) {
      expect(historyMode(change), change).toBe("push");
      expect(navigateOptions(change), change).toEqual({ replace: false });
    }
  });

  it("replaces the entry while typing, moving with j and k and switching inspector tabs", () => {
    for (const change of transient) {
      expect(historyMode(change), change).toBe("replace");
      expect(navigateOptions(change), change).toEqual({ replace: true });
    }
  });

  it("covers every change kind once", () => {
    expect(Object.keys(HISTORY_RULES).sort()).toEqual([...committed, ...transient].sort());
  });
});

describe("Activity query keys", () => {
  it("carries the canonical Lens string so equal filters share one entry", () => {
    const a = activityQueryKey("o/acme", "events", "filter=verdict%20%3D%20%22deny%22", { page: 1 });
    const b = activityQueryKey("o/acme", "events", "filter=verdict%20%3D%20%22deny%22", { page: 1 });
    expect(a).toEqual(b);
    expect(a).toEqual(["o/acme", "events", { page: 1, lens: "filter=verdict%20%3D%20%22deny%22" }]);
    expect(activityQueryKey("o/acme", "events", "range=7d")).not.toEqual(
      activityQueryKey("o/acme", "events", "range=1h"),
    );
  });
});

describe("retained search keys", () => {
  type Middleware = (context: {
    search: Record<string, unknown>;
    next: () => { search: Record<string, unknown>; meta: Record<string, unknown> };
  }) => Record<string, unknown>;
  const leaving = { range: "7d", filter: "verdict = \"deny\"", selected: "evt_1", group: "verdict" };
  const arrive = () => ({ search: {}, meta: {} });

  it("carries range and filter, and nothing else, into the next Activity page", () => {
    const [middleware] = retainedSearchMiddleware(["range", "filter", "selected", "group"]);
    const next = (middleware as unknown as Middleware)({ search: leaving, next: arrive });
    expect(next).toEqual({ range: "7d", filter: "verdict = \"deny\"" });
  });

  it("carries only the key a route declares", () => {
    const [middleware] = retainedSearchMiddleware(["filter", "selected"]);
    const next = (middleware as unknown as Middleware)({ search: leaving, next: arrive });
    expect(next).toEqual({ filter: "verdict = \"deny\"" });
  });

  it("adds nothing to a route that declares neither", () => {
    expect(retainedSearchMiddleware(["selected", "view"])).toEqual([]);
    expect(retainedSearchMiddleware([])).toEqual([]);
  });
});

describe("Activity routes in the registry", () => {
  const activity = Object.entries(CONSOLE_ROUTES).filter(
    ([id, def]) => id.startsWith("activity") && (def.kind === "page" || def.kind === "tab"),
  );
  const lensKeys = ["range", "filter"];
  const activityKeys = ["cmp", "turn", "detail", "only"];

  it("lets every Activity page and tab carry the Lens, so no level drops it", () => {
    expect(activity.length).toBeGreaterThan(10);
    for (const [id, def] of activity) {
      for (const key of lensKeys) expect(def.search, `${id} accepts ${key}`).toContain(key);
    }
  });

  it("lets the pages that zoom into a session carry the Focus and the view keys", () => {
    for (const id of ["activity.events", "activity.sessions", "activity.sessions.session.trace"] as const) {
      for (const key of [...activityKeys, "selected", "sv"]) {
        expect(CONSOLE_ROUTES[id].search, `${id} accepts ${key}`).toContain(key);
      }
    }
  });

  it("gives every route that declares both Lens keys the retention middleware", () => {
    for (const [id, def] of activity) {
      expect(retainedSearchMiddleware(def.search), id).toHaveLength(1);
    }
  });
});
