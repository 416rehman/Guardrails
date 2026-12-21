// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CONNECT_PATHS,
  api,
  buildDecideApprovalRequest,
  setApiToken,
  setPendingCsrfToken,
  sha256Hex,
  type ApprovalRequest,
} from "@grdr/api";
import { GrdrThemeProvider } from "@grdr/ui";
import {
  ApprovalStepUpDialog,
  RESPOND_APPROVAL_NOTE,
} from "../apps/console/src/pages/ApprovalStepUpDialog";

class FakePasskeyCredential {
  static parseRequestOptionsFromJSON(json: unknown) {
    return json;
  }
  toJSON() {
    return { id: "cred-approval-1", type: "public-key", response: {} };
  }
}

const SAMPLE_APPROVAL: ApprovalRequest = {
  id: "apr-step-up-1",
  session_id: "sess-1",
  receipt_id: "rcpt-1",
  device_id: "dev-1",
  device_name: "workstation-1",
  agent_name: "Claude Code",
  action_class: "file.read",
  target: "~/.ssh/id_rsa",
  rule_id: "rule-ssh",
  rule_title: "Protect SSH keys",
  reason: "Private key access requires confirmation",
  required_grade: "G1",
  requested_at: "2026-12-20T00:00:00Z",
  state: { status: "pending", expires_at: "2026-12-20T01:00:00Z" },
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("approval step-up decisions", () => {
  afterEach(() => {
    setApiToken("");
    setPendingCsrfToken(undefined);
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("sends step-up proof for bearer approve and omits step-up headers on deny", async () => {
    setApiToken("tok-approver");
    const recorded: Array<{ path: string; headers: Record<string, string>; body: string }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const path = (typeof input === "string" ? input : input.toString()).split("?")[0];
      const headers: Record<string, string> = {};
      new Headers(init?.headers).forEach((v, k) => {
        headers[k.toLowerCase()] = v;
      });
      recorded.push({ path, headers, body: typeof init?.body === "string" ? init.body : "" });
      if (headers["x-grdr-confirm-preview"] === "true") {
        return json({
          nonce: "nonce-apr-1",
          confirm_class: "confirmed",
          method: CONNECT_PATHS.decideApproval,
          request_digest: "sha256:apr",
          summary: "Decide approval",
        });
      }
      return json({ approval: { id: "apr-step-up-1", state: { status: "approved" } } });
    });

    await api.decideApproval("apr-step-up-1", true, "once", RESPOND_APPROVAL_NOTE, {
      step_up_proof: { challenge: "chal-123", proof: "sig-xyz" },
    });
    await api.decideApproval("apr-step-up-1", false, "once", "Denied", {
      passkey: true,
      step_up_proof: { challenge: "chal-unused", proof: "sig-unused" },
    });

    const finalPosts = recorded.filter((c) => c.headers["x-grdr-confirm-preview"] !== "true");
    expect(finalPosts).toHaveLength(2);
    expect(finalPosts[0].headers["x-grdr-confirm-nonce"]).toBe("nonce-apr-1");
    expect(finalPosts[0].headers["x-grdr-step-up-challenge"]).toBe("chal-123");
    expect(finalPosts[0].headers["x-grdr-step-up-proof"]).toBe("sig-xyz");
    expect(finalPosts[1].headers["x-grdr-confirm-nonce"]).toBe("nonce-apr-1");
    expect(finalPosts[1].headers["x-grdr-step-up-challenge"]).toBeUndefined();
    expect(finalPosts[1].headers["x-grdr-step-up-proof"]).toBeUndefined();
    expect(finalPosts[1].headers["x-grdr-passkey-proof"]).toBeUndefined();
  });

  it("uses passkey proof when approve is called with passkey option", async () => {
    vi.stubGlobal("PublicKeyCredential", FakePasskeyCredential);
    Object.defineProperty(navigator, "credentials", {
      configurable: true,
      value: { get: vi.fn(async () => new FakePasskeyCredential()) },
    });
    setPendingCsrfToken("csrf-1");
    const recorded: Array<{ path: string; headers: Record<string, string> }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const path = (typeof input === "string" ? input : input.toString()).split("?")[0];
      const headers: Record<string, string> = {};
      new Headers(init?.headers).forEach((v, k) => {
        headers[k.toLowerCase()] = v;
      });
      recorded.push({ path, headers });
      if (path === "/auth/webauthn/step-up/start") {
        return json({ id: "wa-1", options: { publicKey: {} } });
      }
      if (path === "/auth/webauthn/step-up/finish") {
        return json({ proof: "pk-proof-1" });
      }
      if (headers["x-grdr-confirm-preview"] === "true") {
        return json({
          nonce: "nonce-pk-1",
          confirm_class: "confirmed",
          method: CONNECT_PATHS.decideApproval,
          request_digest: "sha256:pk",
          summary: "Decide approval",
        });
      }
      return json({ approval: { id: "apr-step-up-1", state: { status: "approved" } } });
    });

    await api.decideApproval("apr-step-up-1", true, "once", RESPOND_APPROVAL_NOTE, {
      passkey: true,
    });

    const finalPost = recorded.find(
      (c) =>
        c.path === CONNECT_PATHS.decideApproval &&
        c.headers["x-grdr-confirm-preview"] !== "true",
    );
    expect(finalPost?.headers["x-grdr-confirm-nonce"]).toBe("nonce-pk-1");
    expect(finalPost?.headers["x-grdr-passkey-proof"]).toBe("pk-proof-1");
  });

  it("collects a bearer challenge proof, displays the exact request hash, and clears proof on error", async () => {
    setApiToken("tok-approver");
    const expectedHash = await sha256Hex(
      JSON.stringify(
        buildDecideApprovalRequest("apr-step-up-1", true, "once", RESPOND_APPROVAL_NOTE),
      ),
    );
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const path = (typeof input === "string" ? input : input.toString()).split("?")[0];
      if (path === "/v1/step-up:challenge") {
        return json({ challenge: { challenge: "nonce-from-server", expiresUnix: 2_000_000_000 } });
      }
      return json({}, 404);
    });
    const onSubmit = vi
      .fn()
      .mockRejectedValueOnce(new Error("GRDR-POLICY-0002: Invalid proof"))
      .mockResolvedValueOnce(undefined);
    const onClose = vi.fn();

    render(
      <GrdrThemeProvider>
        <ApprovalStepUpDialog
          action={{ approval: SAMPLE_APPROVAL, scope: "once", note: RESPOND_APPROVAL_NOTE }}
          onClose={onClose}
          onSubmit={onSubmit}
        />
      </GrdrThemeProvider>,
    );

    const dialog = await screen.findByRole("alertdialog", { name: "Confirm approval" });
    await waitFor(() => {
      expect(dialog.textContent).toContain(expectedHash);
    });
    const confirmBtn = screen.getByRole("button", { name: "Confirm Allow once" });
    expect(
      (confirmBtn as HTMLButtonElement).disabled ||
        confirmBtn.getAttribute("aria-disabled") === "true",
    ).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: "Request step-up challenge" }));
    const challengeInput = screen.getByLabelText(
      "Step-up challenge (X-Grdr-Step-Up-Challenge)",
    ) as HTMLInputElement;
    await waitFor(() => {
      expect(challengeInput.value).toBe("nonce-from-server");
    });

    const proofInput = screen.getByLabelText(
      "Step-up signature proof (X-Grdr-Step-Up-Proof)",
    ) as HTMLInputElement;
    fireEvent.change(proofInput, { target: { value: "bad-sig" } });
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(screen.getByRole("alert").textContent).toContain("GRDR-POLICY-0002");
    });
    expect(proofInput.value).toBe("");
    expect(onClose).not.toHaveBeenCalled();

    fireEvent.change(proofInput, { target: { value: "good-sig" } });
    fireEvent.click(confirmBtn);
    await waitFor(() => {
      expect(onClose).toHaveBeenCalledTimes(1);
    });
    expect(onSubmit).toHaveBeenLastCalledWith(
      expect.objectContaining({ scope: "once" }),
      { step_up_proof: { challenge: "nonce-from-server", proof: "good-sig" } },
    );
  });
});
