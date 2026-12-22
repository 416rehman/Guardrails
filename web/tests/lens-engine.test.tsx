// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import {
  createLensClient,
  loadLensEngine,
  serveLensRequest,
  type ActivityLocation,
  type LensEngine,
  type LensScope,
  type LensWorkerReply,
  type LensWorkerRequest,
} from "@grdr/api";

const here = dirname(fileURLToPath(import.meta.url));
const MODULE = resolve(here, "../wasm/ui-model/target/wasm32-unknown-unknown/release/grdr_ui_model_wasm.wasm");
const FIXTURE = resolve(here, "../../crates/grdr-ui-model/tests/fixtures/lens_filters.json");

interface FixtureCase {
  readonly name: string;
  readonly filter: string;
  readonly accepted: boolean;
  readonly canonical?: string;
  readonly issue?: string;
}

const organisation: LensScope = { kind: "organisation", id: "acme" };
let engine: LensEngine;

beforeAll(async () => {
  engine = await loadLensEngine(readFileSync(MODULE));
});

describe("the Lens module in the browser worker", () => {
  const cases = (JSON.parse(readFileSync(FIXTURE, "utf8")) as { cases: FixtureCase[] }).cases;

  it.each(cases)("decides the shared fixture case: $name", (fixture) => {
    const result = engine.checkFilter(fixture.filter);
    if (!result.ok) throw new Error(result.failure.code);
    const { check, message } = result.value;
    if (fixture.accepted) {
      expect(check.kind === "valid" ? check.canonical : "").toBe(fixture.canonical);
      expect(message).toBeNull();
    } else {
      expect(check.kind).toBe("invalid");
      expect(check.kind === "invalid" ? check.issue.kind : "").toBe(fixture.issue);
      expect(message?.id).toMatch(/^ui\.lens\.issue\./);
    }
  });

  it("names the field it would have accepted", () => {
    const result = engine.checkFilter("agnt = x");
    expect(result.ok && result.value.message).toEqual({
      id: "ui.lens.issue.unknown_field_suggest",
      args: { field: "agnt", suggestion: "agent_name" },
    });
  });

  it("round trips a link: decode, encode, decode", () => {
    const pairs: [string, string][] = [
      ["range", "1440m"],
      ["filter", "watch_hit = true verdict = DENY"],
      ["group", "verdict"],
      ["selected", "evt_142"],
    ];
    const first = engine.decode({ scope: organisation, session: "ses_8f2", pairs });
    if (!first.ok) throw new Error(first.failure.code);
    expect(first.value.query).toBe(
      "filter=verdict%20%3D%20%22deny%22%20AND%20watch_hit%20%3D%20true&group=verdict&selected=evt_142",
    );
    const again = engine.encode(first.value.location);
    expect(again.ok && again.value.query).toBe(first.value.query);
    const second = engine.decode({
      scope: organisation,
      session: "ses_8f2",
      pairs: first.value.pairs.map(([k, v]) => [k, v]),
    });
    expect(second.ok && second.value.location).toEqual(first.value.location);
  });

  it("applies a patch and reports a bad link value with its token", () => {
    const base = engine.decode({ scope: organisation, session: null, pairs: [] });
    if (!base.ok) throw new Error(base.failure.code);
    const patched = engine.patch(base.value.location, {
      kind: "add",
      field: "verdict",
      value: "deny",
    });
    expect(patched.ok && patched.value.location.lens.filter).toBe('verdict = "deny"');

    const bad = engine.decode({ scope: organisation, session: null, pairs: [["range", "soon"]] });
    expect(bad).toEqual({
      ok: false,
      failure: {
        code: "GRDR-LENS-0002",
        message: { id: "ui.lens.issue.bad_link_value", args: { key: "range", value: "soon" } },
      },
    });
  });

  it("lists the range presets and describes a location", () => {
    const presets = engine.presets();
    expect(presets.ok && presets.value.presets).toEqual(["15m", "1h", "24h", "7d", "30d"]);
    const schema = engine.schema();
    expect(schema.ok && (schema.value as { $id: string }).$id).toBe("grdr.ui.v1alpha1/ActivityLocation");
  });
});

describe("the Lens client", () => {
  function workerOver(engineToServe: LensEngine) {
    const listeners: ((event: { data: LensWorkerReply }) => void)[] = [];
    const sent: LensWorkerRequest[] = [];
    let stopped = false;
    return {
      sent,
      get stopped() {
        return stopped;
      },
      port: {
        postMessage(request: LensWorkerRequest) {
          sent.push(request);
          const reply = serveLensRequest(engineToServe, request);
          queueMicrotask(() => listeners.forEach((listener) => listener({ data: reply })));
        },
        addEventListener(_type: "message", listener: (event: { data: LensWorkerReply }) => void) {
          listeners.push(listener);
        },
        terminate() {
          stopped = true;
        },
      },
    };
  }

  it("answers concurrent requests each with its own result", async () => {
    const worker = workerOver(engine);
    const client = createLensClient(worker.port);
    const [valid, invalid, presets] = await Promise.all([
      client.checkFilter("verdict = deny"),
      client.checkFilter("agnt = x"),
      client.presets(),
    ]);
    expect(valid.ok && valid.value.check.kind).toBe("valid");
    expect(invalid.ok && invalid.value.check.kind).toBe("invalid");
    expect(presets.ok && presets.value.presets).toHaveLength(5);
    expect(worker.sent.map((r) => r.id)).toEqual([1, 2, 3]);
  });

  it("rejects when the worker crashes and when it is stopped", async () => {
    const broken = { ...engine, presets: () => { throw new Error("module trapped"); } } as LensEngine;
    const client = createLensClient(workerOver(broken).port);
    await expect(client.presets()).rejects.toThrow("module trapped");

    const silent = { postMessage() {}, addEventListener() {}, terminate() {} };
    const stoppable = createLensClient(silent);
    const waiting = stoppable.presets();
    stoppable.dispose();
    await expect(waiting).rejects.toThrow("stopped");
  });

  it("keeps a location a plain value that survives structured cloning", () => {
    const decoded = engine.decode({ scope: { kind: "local" }, session: null, pairs: [] });
    const location: ActivityLocation | null = decoded.ok ? decoded.value.location : null;
    expect(structuredClone(location)).toEqual(location);
  });
});
