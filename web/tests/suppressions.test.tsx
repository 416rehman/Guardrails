// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CONNECT_PATHS, type Finding } from "@grdr/api";
import {
  formatTunableValue,
  parseTunableInput,
} from "../apps/console/src/pages/RuleTunablesCard";
import { SuppressFindingDialog } from "../apps/console/src/pages/SuppressFindingDialog";

const finding: Finding = {
  id: "fnd_1",
  session_id: "sess-1",
  device_id: "dev-a",
  device_name: "host-a",
  agent_name: "claude-code",
  class: "policy_violation",
  severity: "high",
  lifecycle: "open",
  rule_id: "grdr.det.core.r04.credential-read",
  title: "Blocked file.read on claude-code",
  summary: "credential read",
  target: "/home/alice/.aws/credentials",
  detected_at: "2026-11-24T00:00:00Z",
} as Finding;

function isDisabled(el: HTMLElement): boolean {
  return el.hasAttribute("disabled") || el.getAttribute("aria-disabled") === "true";
}

function jsonResp(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("suppress a finding", () => {
  it("sends a scoped, expiring suppression with the reason the analyst typed", async () => {
    const posts: { path: string; body: Record<string, unknown> }[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const path = String(input).split("?")[0];
      if (new Headers(init?.headers).get("x-grdr-confirm-preview") === "true") {
        return jsonResp({ nonce: "n1", confirm_class: "consequence", method: path, summary: "x" });
      }
      posts.push({ path, body: JSON.parse(String(init?.body ?? "{}")) });
      return jsonResp({ suppression: { suppressionId: "sup_1", ruleId: finding.rule_id } });
    });
    const onCreated = vi.fn();
    const onClose = vi.fn();
    render(<SuppressFindingDialog finding={finding} onClose={onClose} onCreated={onCreated} />);

    const submit = screen.getByRole("button", { name: "Suppress" });
    expect(isDisabled(submit)).toBe(true);
    fireEvent.change(screen.getByLabelText("Why is this safe?"), {
      target: { value: "expected nightly backup" },
    });
    await waitFor(() => expect(isDisabled(submit)).toBe(false));
    fireEvent.click(submit);

    await waitFor(() => expect(onCreated).toHaveBeenCalledTimes(1));
    const sent = posts.find((p) => p.path === CONNECT_PATHS.createSuppression);
    expect(sent?.body.ruleId).toBe(finding.rule_id);
    expect(sent?.body.justification).toBe("expected nightly backup");
    expect(sent?.body.scope).toEqual({
      observable: finding.target,
      deviceId: "dev-a",
    });
    const expiresAt = Date.parse(String(sent?.body.expiresAt));
    const days = (expiresAt - Date.now()) / 86_400_000;
    expect(days).toBeGreaterThan(29);
    expect(days).toBeLessThanOrEqual(30);
    expect(onClose).toHaveBeenCalled();
  });

  it("keeps the dialog open and shows the refusal when the server rejects it", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const path = String(input).split("?")[0];
      if (new Headers(init?.headers).get("x-grdr-confirm-preview") === "true") {
        return jsonResp({ nonce: "n1", confirm_class: "consequence", method: path, summary: "x" });
      }
      return new Response(
        JSON.stringify({ code: "invalid_argument", message: "GRDR-DETECT-0008: invalid suppression" }),
        { status: 400, headers: { "Content-Type": "application/json" } },
      );
    });
    const onClose = vi.fn();
    render(<SuppressFindingDialog finding={finding} onClose={onClose} onCreated={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("Why is this safe?"), { target: { value: "reason" } });
    fireEvent.click(screen.getByRole("button", { name: "Suppress" }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(onClose).not.toHaveBeenCalled();
  });
});

describe("rule tunable values", () => {
  it("parses a typed value against the declared kind and refuses the rest", () => {
    const count = { kind: "integer", value: 200 } as const;
    expect(parseTunableInput(count, " 400 ")).toEqual({ kind: "integer", value: 400 });
    expect(parseTunableInput(count, "four")).toBeNull();
    expect(parseTunableInput(count, "-1")).toBeNull();
    expect(parseTunableInput({ kind: "duration_secs", value: 60 }, "120")).toEqual({
      kind: "duration_secs",
      value: 120,
    });
    expect(parseTunableInput({ kind: "list", value: [] }, "a, b,,c")).toEqual({
      kind: "list",
      value: ["a", "b", "c"],
    });
  });

  it("shows a value with its unit", () => {
    expect(formatTunableValue({ kind: "duration_secs", value: 60 })).toBe("60 s");
    expect(formatTunableValue({ kind: "list", value: [] })).toBe("empty");
  });
});
