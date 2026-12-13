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
import { ConnectWaveKeysSection } from "../apps/console/src/pages/ConnectWaveKeysSection";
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

  it("sends quorum approvals with Ed25519 challenge-proof or WebAuthn passkey headers instead of X-Grdr-Step-Up", async () => {
    setApiToken("approver-2-token");
    const calls: Array<{ url: string; headers: Headers }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const headers = new Headers(init?.headers);
      calls.push({ url, headers });
      if (url === "/auth/webauthn/step-up/start") {
        return jsonResp({ id: "chl-webauthn-1", options: { publicKey: { challenge: "dGVzdA" } } });
      }
      if (url === "/auth/webauthn/step-up/finish") {
        return jsonResp({ proof: "passkey-proof-99" });
      }
      return jsonResp({ hold: { hold_id: "hold-1", matter_ref: "m1", lifecycle: "active", approvers: ["a", "b"] } });
    });

    await api.approveLegalHold({
      hold_id: "hold-1",
      step_up_proof: { challenge: "chl-ed25519-2", proof: "sig-ed25519-2" },
    });

    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(CONNECT_PATHS.approveLegalHold);
    expect(calls[0].headers.get("x-grdr-confirm")).toBeNull();
    expect(calls[0].headers.get("x-grdr-confirm-preview")).toBeNull();
    expect(calls[0].headers.get("x-grdr-step-up")).toBeNull();
    expect(calls[0].headers.get("x-grdr-step-up-challenge")).toBe("chl-ed25519-2");
    expect(calls[0].headers.get("x-grdr-step-up-proof")).toBe("sig-ed25519-2");

    // Browser passkey quorum path emits X-Grdr-Passkey-Proof without preview or X-Grdr-Step-Up.
    calls.length = 0;
    const origPublicKeyCredential = globalThis.PublicKeyCredential;
    const origCredentials = navigator.credentials;
    class FakePublicKeyCredential {
      static parseRequestOptionsFromJSON(v: unknown) {
        return v;
      }
      toJSON() {
        return { id: "cred-1", type: "public-key" };
      }
    }
    Object.defineProperty(globalThis, "PublicKeyCredential", {
      configurable: true,
      value: FakePublicKeyCredential,
    });
    Object.defineProperty(navigator, "credentials", {
      configurable: true,
      value: { get: vi.fn().mockResolvedValue(new FakePublicKeyCredential()) },
    });
    try {
      await api.approveLegalHold({ hold_id: "hold-1", passkey: true });
      const approveCall = calls.find((c) => c.url === CONNECT_PATHS.approveLegalHold);
      expect(approveCall).toBeTruthy();
      expect(approveCall?.headers.get("x-grdr-passkey-proof")).toBe("passkey-proof-99");
      expect(approveCall?.headers.get("x-grdr-step-up")).toBeNull();
      expect(approveCall?.headers.get("x-grdr-confirm-preview")).toBeNull();
    } finally {
      Object.defineProperty(globalThis, "PublicKeyCredential", {
        configurable: true,
        value: origPublicKeyCredential,
      });
      Object.defineProperty(navigator, "credentials", {
        configurable: true,
        value: origCredentials,
      });
    }
  });

  it("supports displaying preview summaries before consuming Consequence nonces", async () => {
    setApiToken("console-test-token");
    const seenPreviews: string[] = [];
    const calls: Array<{ headers: Headers }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const headers = new Headers(init?.headers);
      calls.push({ headers });
      if (headers.get("x-grdr-confirm-preview") === "true") {
        return jsonResp({
          nonce: "nonce-preview-abort-1",
          confirm_class: "consequence",
          method: CONNECT_PATHS.createRule,
          request_digest: "sha256:def",
          summary: "Create rule Watch SSH keys",
          expires_in_secs: 300,
        });
      }
      return jsonResp({});
    });

    await expect(
      connectConfirmedPost(CONNECT_PATHS.createRule, { title: "Watch SSH keys" }, "confirmed", {
        onPreview: (p) => {
          seenPreviews.push(p.summary);
          return false;
        },
      }),
    ).rejects.toThrow("Confirmation cancelled.");
    expect(seenPreviews).toEqual(["Create rule Watch SSH keys"]);
    expect(calls).toHaveLength(1);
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

  it("keeps ConnectWaveKeysSection revoke dialog open with inline error banner when confirmation fails", async () => {
    let attempts = 0;
    const onRevokeKey = vi.fn(async (_id: string, typedText: string) => {
      attempts += 1;
      return typedText === "key-wave-01";
    });

    render(
      <ConnectWaveKeysSection
        keys={[
          {
            id: "key-wave-01",
            label: "Finance Pilot",
            token_preview: "grdr_wk_abc123",
            wave: "wave-1",
            install_profile: "standard",
            max_uses: 50,
            used_count: 1,
            status: "active",
            created_at: "2026-11-24T10:00:00Z",
            expires_at: "2026-12-24T10:00:00Z",
            created_by: "alice",
          },
        ]}
        profileOptions={[{ value: "standard", label: "Standard" }]}
        keyLabel=""
        onChangeKeyLabel={() => {}}
        keyWave=""
        onChangeKeyWave={() => {}}
        keyProfile="standard"
        onChangeKeyProfile={() => {}}
        keyMaxUses="10"
        onChangeKeyMaxUses={() => {}}
        keyTtlDays="30"
        onChangeKeyTtlDays={() => {}}
        issuingKey={false}
        onIssueKey={() => {}}
        onRevokeKey={onRevokeKey}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    const input = await screen.findByLabelText("Type key ID to confirm");
    fireEvent.change(input, { target: { value: "wrong-key-id" } });
    fireEvent.click(screen.getByRole("button", { name: "Revoke deployment key" }));

    expect(await screen.findByRole("alert")).toBeTruthy();
    expect((screen.getByLabelText("Type key ID to confirm") as HTMLInputElement).value).toBe("wrong-key-id");
    expect(attempts).toBe(1);

    fireEvent.change(screen.getByLabelText("Type key ID to confirm"), {
      target: { value: "key-wave-01" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Revoke deployment key" }));

    await waitFor(() => {
      expect(screen.queryByLabelText("Type key ID to confirm")).toBeNull();
    });
    expect(attempts).toBe(2);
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
