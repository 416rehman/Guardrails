// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  api,
  CONNECT_PATHS,
  connectConfirmedPost,
  previewAction,
  setApiToken,
} from "@grdr/api";
import { KillSwitchSection } from "../apps/console/src/pages/KillSwitchControls";
import { ProtectDeleteDialog } from "../apps/console/src/pages/ProtectDeleteDialog";

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Server-checked confirmations web client and UI", () => {
  afterEach(() => {
    setApiToken("");
    vi.restoreAllMocks();
  });

  it("obtains a preview nonce before executing and never sends X-Grdr-Confirm or auto-fills typed text", async () => {
    setApiToken("console-test-token");
    const calls: Array<{ url: string; headers: Headers; body: string }> = [];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const headers = new Headers(init?.headers);
      calls.push({ url, headers, body: String(init?.body ?? "") });
      if (headers.get("x-grdr-confirm-preview") === "true") {
        return jsonResp({
          nonce: "nonce-single-use-1",
          confirm_class: "typed",
          method: CONNECT_PATHS.deleteRule,
          request_digest: "sha256:abc",
          expected_typed_name: "server-secret-rule-id",
          summary: "Delete rule server-secret-rule-id",
          expires_in_secs: 300,
        });
      }
      return jsonResp({});
    });

    await connectConfirmedPost(CONNECT_PATHS.deleteRule, { id: "rule-1" });
    expect(calls).toHaveLength(2);
    expect(calls[0].headers.get("x-grdr-confirm-preview")).toBe("true");
    expect(calls[0].headers.get("x-grdr-confirm")).toBeNull();
    expect(calls[1].headers.get("x-grdr-confirm")).toBeNull();
    expect(calls[1].headers.get("x-grdr-confirm-nonce")).toBe("nonce-single-use-1");
    expect(calls[1].headers.get("x-grdr-confirm-typed")).toBeNull();

    await connectConfirmedPost(
      CONNECT_PATHS.deleteRule,
      { id: "rule-1" },
      "confirmed",
      { typedText: "rule-1" },
    );
    expect(calls[3].headers.get("x-grdr-confirm-nonce")).toBe("nonce-single-use-1");
    expect(calls[3].headers.get("x-grdr-confirm-typed")).toBe("rule-1");

    const prev = await previewAction(CONNECT_PATHS.setKillSwitch, { action: "kill" });
    expect(prev.expected_typed_name).toBe("server-secret-rule-id");
  });

  it("sends quorum approvals without a preview request or legacy confirm header", async () => {
    setApiToken("approver-2-token");
    const calls: Array<{ url: string; headers: Headers }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const headers = new Headers(init?.headers);
      calls.push({ url, headers });
      return jsonResp({ hold: { hold_id: "hold-1", matter_ref: "m1", lifecycle: "active", approvers: ["a", "b"] } });
    });

    await api.approveLegalHold({
      hold_id: "hold-1",
      step_up_token: "stepup-proof-2",
    });

    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(CONNECT_PATHS.approveLegalHold);
    expect(calls[0].headers.get("x-grdr-confirm")).toBeNull();
    expect(calls[0].headers.get("x-grdr-confirm-preview")).toBeNull();
    expect(calls[0].headers.get("x-grdr-step-up")).toBe("stepup-proof-2");
  });

  it("collects typed kill-switch phrase in UI without client equality validation", async () => {
    const triggers: Array<{ action: string; typed?: string }> = [];
    render(
      <KillSwitchSection
        killSwitch={{
          state: "killed",
          scope: "organisation",
          target_id: "*",
          reason: "Drill",
          issued_at: "2026-11-24T00:00:00Z",
        }}
        scope="organisation"
        targetId="*"
        killReason="Drill"
        flow={{
          kind: "armedConfirming",
          blockedAgents: ["Claude Code"],
          blockedModels: [],
          blockedGateways: [],
          query: "",
          confirmPhrase: "wrong-phrase",
        }}
        onScopeChange={() => {}}
        onTargetIdChange={() => {}}
        onKillReasonChange={() => {}}
        onFlowChange={() => {}}
        onTrigger={async (action, _sel, typedText) => {
          triggers.push({ action, typed: typedText });
          return true;
        }}
      />,
    );

    const activateBtn = screen.getByRole("button", { name: "Activate kill switch (1)" });
    expect((activateBtn as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(activateBtn);

    await waitFor(() => {
      expect(triggers).toContainEqual({ action: "kill", typed: "wrong-phrase" });
    });

    fireEvent.click(screen.getByRole("button", { name: "Release" }));
    fireEvent.change(screen.getByLabelText("Type release to confirm"), {
      target: { value: "release" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Confirm release" }));

    await waitFor(() => {
      expect(triggers).toContainEqual({ action: "release", typed: "release" });
    });
  });

  it("forwards typed rule ID from ProtectDeleteDialog verbatim", () => {
    let submitted: { id: string; typed: string } | null = null;
    render(
      <ProtectDeleteDialog
        ruleId="rule-abc-123"
        phrase="typed-by-user"
        onChangePhrase={() => {}}
        onClose={() => {}}
        onConfirm={(id, typed) => {
          submitted = { id, typed };
        }}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Confirm delete" }));
    expect(submitted).toEqual({ id: "rule-abc-123", typed: "typed-by-user" });
  });
});
