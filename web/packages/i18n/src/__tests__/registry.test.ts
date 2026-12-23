// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { describe, expect, it } from "vitest";
import {
  ACTIONS,
  CONSOLE_ROUTES,
  ENTITIES,
  SHORTCUTS,
  entityKindForId,
  entityOpenTarget,
  lookupMessage,
  type EntityKind,
} from "../index";

describe("action registry", () => {
  it("binds every shortcut to an action that exists", () => {
    for (const shortcut of SHORTCUTS) {
      expect(ACTIONS[shortcut.action]).toBeDefined();
    }
  });

  it("resolves the chords of the console to navigation actions", () => {
    const bound = (keys: string) => SHORTCUTS.find((s) => s.keys === keys)?.action;
    expect(bound("G then H")).toBe("nav.home");
    expect(bound("G then S")).toBe("nav.activity");
    expect(bound("G then R")).toBe("nav.respond");
  });

  it("generates one navigation action per palette route", () => {
    for (const [id, route] of Object.entries(CONSOLE_ROUTES)) {
      expect(Boolean(ACTIONS[`nav.${id}` as keyof typeof ACTIONS])).toBe(route.palette);
    }
  });

  it("never states a confirmation on a plain click that a critical method needs", () => {
    for (const action of Object.values(ACTIONS)) {
      if (action.effect.kind === "rpc") {
        expect(action.confirm).toBe("none");
      }
    }
  });
});

describe("entity registry", () => {
  it("recognises a pasted id by its registered prefix", () => {
    expect(entityKindForId("dev_01HZ")).toBe("device");
    expect(entityKindForId("ses_9f3a")).toBe("session");
    expect(entityKindForId("nothing")).toBeNull();
  });

  it("opens an object on the page and search key its row names", () => {
    expect(entityOpenTarget("device", "dev_1", "build-mac-07")).toEqual({
      route: "inventory.devices",
      search: { device: "dev_1" },
    });
    expect(entityOpenTarget("agent", "agt_x", "Claude Code")?.search).toEqual({
      agent: "claude code",
    });
    expect(entityOpenTarget("finding", "fnd_1", "A finding")).toBeNull();
  });

  it("names every kind with a language token", () => {
    for (const kind of Object.keys(ENTITIES) as EntityKind[]) {
      expect(lookupMessage("en-US", ENTITIES[kind].noun)).not.toBe(ENTITIES[kind].noun);
    }
  });
});
