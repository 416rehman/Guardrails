// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CONNECT_PATHS,
  api,
  canUseBrowserPasskey,
  connectConfirmedPost,
  previewAction,
  setApiToken,
  type ComplianceWorkspaceResponse,
  type PolicyPack,
} from "@grdr/api";
import { App } from "@grdr/console";
import { CONSOLE_ROUTES } from "@grdr/i18n";
import { ComplianceGovernanceSection } from "../apps/console/src/pages/ComplianceGovernanceSection";
import {
  ConnectWaveKeysSection,
  DEFAULT_WAVE_KEY_FORM,
  type RevokeKeyResult,
} from "../apps/console/src/pages/ConnectWaveKeysSection";
import { KillSwitchSection } from "../apps/console/src/pages/KillSwitchControls";
import { ProtectDeleteDialog } from "../apps/console/src/pages/ProtectDeleteDialog";
import { ProtectPage } from "../apps/console/src/pages/ProtectPage";
import { RespondPage } from "../apps/console/src/pages/RespondPage";
import { OperatorRuntimeConfigPanel } from "../apps/operator/src/OperatorRuntimeConfigPanel";
import type { OperatorSnapshot } from "../apps/operator/src/queries";

function installFakeWebAuthn() {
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
  return () => {
    Object.defineProperty(globalThis, "PublicKeyCredential", {
      configurable: true,
      value: origPublicKeyCredential,
    });
    Object.defineProperty(navigator, "credentials", {
      configurable: true,
      value: origCredentials,
    });
  };
}

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function assertOnlyDialogErrorAlert(dialog: HTMLElement, textPattern: RegExp): HTMLElement {
  const alert = within(dialog).getByRole("alert");
  expect(alert.textContent).toMatch(textPattern);
  const nonEmptyAlerts = screen
    .getAllByRole("alert")
    .filter((el) => (el.textContent ?? "").trim().length > 0);
  expect(nonEmptyAlerts).toEqual([alert]);
  expect(screen.getAllByText(textPattern)).toHaveLength(1);
  return alert;
}

function expectButtonDisabled(btn: HTMLElement): void {
  const isDisabled =
    (btn as HTMLButtonElement).disabled || btn.getAttribute("aria-disabled") === "true";
  expect(isDisabled).toBe(true);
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
    setApiToken("");
    const restoreWebAuthn = installFakeWebAuthn();
    try {
      await api.approveLegalHold({ hold_id: "hold-1", passkey: true });
      const approveCall = calls.find((c) => c.url === CONNECT_PATHS.approveLegalHold);
      expect(approveCall).toBeTruthy();
      expect(approveCall?.headers.get("x-grdr-passkey-proof")).toBe("passkey-proof-99");
      expect(approveCall?.headers.get("x-grdr-step-up")).toBeNull();
      expect(approveCall?.headers.get("x-grdr-confirm-preview")).toBeNull();
    } finally {
      restoreWebAuthn();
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
    const onRevokeKey = vi.fn(async (_id: string, typedText: string): Promise<RevokeKeyResult> => {
      attempts += 1;
      if (typedText === "server-error") {
        return { ok: false, error: "412 GRDR-AUTH-0011: Confirmation nonce has expired." };
      }
      return typedText === "key-wave-01" ? { ok: true } : { ok: false };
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
            requires_approval: false,
            readers: [],
          },
        ]}
        profileOptions={[{ value: "standard", label: "Standard" }]}
        form={{
          ...DEFAULT_WAVE_KEY_FORM,
          label: "",
          profile: "standard",
          maxUses: "10",
          ttlDays: "30",
        }}
        onChangeForm={() => {}}
        issuingKey={false}
        onIssueKey={() => {}}
        onRevokeKey={onRevokeKey}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    const input = await screen.findByLabelText("Type key ID to confirm");
    fireEvent.change(input, { target: { value: "server-error" } });
    fireEvent.click(screen.getByRole("button", { name: "Revoke deployment key" }));

    const serverAlert = await screen.findByRole("alert");
    expect(serverAlert.textContent).toContain("412 GRDR-AUTH-0011: Confirmation nonce has expired.");
    expect(attempts).toBe(1);

    fireEvent.change(screen.getByLabelText("Type key ID to confirm"), {
      target: { value: "wrong-key-id" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Revoke deployment key" }));

    const fallbackAlert = await screen.findByRole("alert");
    expect(fallbackAlert.textContent).toContain("Typed confirmation did not match this key ID.");
    expect((screen.getByLabelText("Type key ID to confirm") as HTMLInputElement).value).toBe("wrong-key-id");
    expect(attempts).toBe(2);

    fireEvent.change(screen.getByLabelText("Type key ID to confirm"), {
      target: { value: "key-wave-01" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Revoke deployment key" }));

    await waitFor(() => {
      expect(screen.queryByLabelText("Type key ID to confirm")).toBeNull();
    });
    expect(attempts).toBe(3);
  });

  it("invalidates rollback previewNonce when editing rollbackReason and clears stale nonces on retry", async () => {
    setApiToken("operator-test-token");
    let previewSeq = 0;
    let rollbackCalls = 0;
    const submittedNonces: string[] = [];
    const previewReasons: string[] = [];

    const baselineCfg = {
      revision_id: "cfg-rev-1",
      version: 1,
      capture_level: "metadata",
      privacy_profile: "standard",
      retention_preset: "default",
      hot_days: 30,
      activity_days: 90,
      decision_days: 365,
      audit_days: 365,
      otlp_enabled: false,
      release_channel: "stable",
      summary: "Baseline",
    };
    const activeCfg = {
      ...baselineCfg,
      revision_id: "cfg-rev-2",
      version: 2,
      summary: "Updated",
    };

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const headers = new Headers(init?.headers);
      const parsedBody = JSON.parse(String(init?.body ?? "{}")) as { reason?: string };

      if (url === CONNECT_PATHS.rollbackConfigRevision && headers.get("x-grdr-confirm-preview") === "true") {
        previewSeq += 1;
        previewReasons.push(parsedBody.reason ?? "");
        return jsonResp({
          nonce: `nonce-rb-${previewSeq}`,
          confirm_class: "consequence",
          method: CONNECT_PATHS.rollbackConfigRevision,
          request_digest: `sha256:rb-${previewSeq}`,
          summary: `Preview restore: ${parsedBody.reason ?? ""}`,
          expires_in_secs: 300,
        });
      }

      if (url === CONNECT_PATHS.rollbackConfigRevision) {
        rollbackCalls += 1;
        submittedNonces.push(headers.get("x-grdr-confirm-nonce") ?? "");
        if (rollbackCalls === 1) {
          return jsonResp(
            {
              code: "failed_precondition",
              message: "Simulated transient confirmation failure",
              details: [{ debug: { reason: "CONFIRMATION_NONCE_INVALID", metadata: { code: "GRDR-AUTH-0011" } } }],
            },
            412,
          );
        }
        return jsonResp({
          runtimeConfig: baselineCfg,
          rolledBackRevision: {
            revision_id: "cfg-rev-1",
            version: 1,
            state: "applied",
            author: "op-admin",
            summary: "Baseline",
            created_at: "2026-11-24T10:00:00Z",
            applied_at: "2026-11-24T10:05:00Z",
            diff_lines: [],
            config: baselineCfg,
          },
        });
      }
      return jsonResp({});
    });

    const snapshot: OperatorSnapshot = {
      signIn: "bearer",
      session: null,
      passkeys: [],
      health: { status: "ok", version: "0.2.0", timestamp: "2026-11-24T10:00:00Z" },
      keys: [],
      operatorState: {
        runtime_config: activeCfg,
        revisions: [
          {
            revision_id: "cfg-rev-2",
            version: 2,
            state: "applied",
            author: "op-admin",
            summary: "Updated",
            created_at: "2026-11-24T10:01:00Z",
            applied_at: "2026-11-24T10:02:00Z",
            diff_lines: [],
            config: activeCfg,
          },
          {
            revision_id: "cfg-rev-1",
            version: 1,
            state: "superseded",
            author: "op-admin",
            summary: "Baseline",
            created_at: "2026-11-24T10:00:00Z",
            applied_at: "2026-11-24T10:00:30Z",
            diff_lines: [],
            config: baselineCfg,
          },
        ],
        preflight_matrix: [],
        target_version: "0.2.0",
        overall_compatible: true,
        targets: [],
        drills: [],
        config_options: {
          install_profiles: [],
          capture_levels: [],
          operator_capture_levels: [
            { value: "metadata", label: "Metadata only" },
            { value: "redacted_arguments", label: "Metadata and signals" },
            { value: "full_content", label: "Content grant only" },
          ],
          privacy_profiles: [],
          retention_presets: [],
          release_channels: [],
          residency_zones: [],
          deployment_key_profiles: [],
        },
      },
    };

    render(<OperatorRuntimeConfigPanel snapshot={snapshot} onMutated={async () => {}} />);

    fireEvent.click(screen.getByRole("button", { name: "Rollback to previous" }));
    expect(await screen.findByText("Preview restore: Reverting to verified runtime revision")).toBeTruthy();

    // Editing rollbackReason clears previewSummary and invalidates nonce-rb-1.
    fireEvent.change(screen.getByLabelText("Rollback reason"), {
      target: { value: "Incident containment restore" },
    });
    expect(screen.queryByText("Preview restore: Reverting to verified runtime revision")).toBeNull();

    // First submit fetches nonce-rb-2 for the edited reason and fails with 412.
    fireEvent.click(screen.getByRole("button", { name: "Confirm restore" }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(submittedNonces).toEqual(["nonce-rb-2"]);

    // Retrying fetches a fresh nonce-rb-3 instead of reusing failed nonce-rb-2.
    fireEvent.click(screen.getByRole("button", { name: "Confirm restore" }));
    await waitFor(() => {
      expect(screen.queryByLabelText("Rollback reason")).toBeNull();
    });
    expect(previewReasons).toEqual([
      "Reverting to verified runtime revision",
      "Incident containment restore",
      "Incident containment restore",
    ]);
    expect(submittedNonces).toEqual(["nonce-rb-2", "nonce-rb-3"]);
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

  it("blocks browser passkey step-up under bearer sessions without exposing raw headers", async () => {
    const restoreWebAuthn = installFakeWebAuthn();
    try {
      setApiToken("");
      expect(canUseBrowserPasskey()).toBe(true);

      setApiToken("bearer-session-token");
      expect(canUseBrowserPasskey()).toBe(false);

      const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResp({}));

      let holdError = "";
      try {
        await api.approveLegalHold({ hold_id: "hold-1", passkey: true });
      } catch (err) {
        holdError = err instanceof Error ? err.message : String(err);
      }
      expect(holdError).toContain("grdrctl");
      expect(holdError).not.toMatch(/X-Grdr-Step-Up/i);

      let reidError = "";
      try {
        await api.approveReidentification({ request_id: "reid-1", passkey: true });
      } catch (err) {
        reidError = err instanceof Error ? err.message : String(err);
      }
      expect(reidError).toContain("grdrctl");
      expect(reidError).not.toMatch(/X-Grdr-Step-Up/i);
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      restoreWebAuthn();
    }
  });

  it("gates SettingsPrivacyPage quorum sign-off and shows CLI fallback for bearer sessions", async () => {
    const restoreWebAuthn = installFakeWebAuthn();
    const workspaceFixture: ComplianceWorkspaceResponse = {
      frameworks: [],
      evidence_items: [],
      retention: {
        organisation: "org-default",
        privacy_profile: "works-council",
        presets: ["strict-gdpr"],
        content_days: 0,
        activity_days: 30,
        decision_days: 90,
        audit_days: 365,
        hot_days: 30,
        backup_days_max: 90,
        legal_basis: ["GDPR Art. 6(1)(c)"],
        conflict_note: "",
        capture_level: "metadata",
      },
      legal_holds: [],
      subject_requests: [],
      connectors: [],
      reid_requests: [
        {
          request_id: "reid-req-1",
          pseudonym_id: "pseudo-42",
          requester: "alice",
          reason: "Security investigation",
          legal_basis: "GDPR Art. 6(1)(f)",
          status: "pending_quorum",
          approvers: ["alice"],
          required_approvals: 2,
          resolved_identity: null,
          created_at: "2026-11-24T10:00:00Z",
          resolved_at: null,
        },
      ],
      disclosures: [],
      disclosure_metrics: {
        quarter: "2026-Q4",
        total_reidentifications: 1,
        total_holds: 0,
        total_erasures: 0,
        total_exports: 0,
      },
      first_run: {
        selected_profile: "protected",
        confirmed: true,
        step_up_enabled: true,
        steps: [],
      },
      config_options: {
        install_profiles: [],
        capture_levels: [{ value: "metadata", label: "Metadata only" }],
        operator_capture_levels: [],
        privacy_profiles: [
          { value: "works-council", label: "Works council" },
          { value: "standard", label: "Standard" },
        ],
        retention_presets: [{ value: "strict-gdpr", label: "Strict GDPR" }],
        release_channels: [],
        residency_zones: [],
        deployment_key_profiles: [],
      },
    };

    const origMatchMedia = window.matchMedia;
    class MockEventSource {
      addEventListener() {}
      removeEventListener() {}
      close() {}
    }
    vi.stubGlobal("EventSource", MockEventSource);
    Object.defineProperty(window, "matchMedia", {
      writable: true,
      value: () => ({
        matches: false,
        media: "",
        onchange: null,
        addListener: () => {},
        removeListener: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
        dispatchEvent: () => false,
      }),
    });

    function defaultAppPayload(url: string) {
      if (url === CONNECT_PATHS.getOverview) {
        return {
          server_status: "ok",
          total_devices: 0,
          online_devices: 0,
          total_agents: 0,
          total_mcp_servers: 0,
          active_sessions: 0,
          pending_approvals: 0,
          open_findings: 0,
          open_incidents: 0,
          kill_switch: { state: "inactive" },
          tiles: [],
          setup_steps: [{ id: "scan", label: "Scan", done: true, detail: "Ready", action: "" }],
        };
      }
      if (url === CONNECT_PATHS.getComplianceWorkspace) {
        return workspaceFixture;
      }
      if (url === CONNECT_PATHS.getPrivacyConfig) {
        return { config: { identity_mode: "named", user_risk_scoring: true } };
      }
      if (url === CONNECT_PATHS.getKillSwitch) {
        return { state: { state: "inactive" } };
      }
      return {
        users: [],
        devices: [],
        sessions: [],
        packs: [],
        approvals: [],
        findings: [],
        incidents: [],
        items: [],
        requests: [],
        grants: [],
        credentials: [],
        pageInfo: { totalSizeEstimate: 0 },
      };
    }

    try {
      setApiToken("bearer-console-token");
      window.history.replaceState(null, "", CONSOLE_ROUTES["settings.privacy"].path);
      const calledUrls: string[] = [];
      vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
        const rawUrl = typeof input === "string" ? input : input.toString();
        const path = rawUrl.split("?")[0];
        calledUrls.push(path);
        return jsonResp(defaultAppPayload(path));
      });

      const rendered = render(<App />);

      const signOffBtn = await screen.findByRole("button", { name: "Sign off (quorum)" });
      fireEvent.click(screen.getByRole("radio", { name: "Standard" }));
      fireEvent.change(screen.getByLabelText("Explicit legal basis override (required)"), {
        target: { value: "Works council agreement #2026-4" },
      });
      const saveBtn = screen.getByRole("button", { name: "Save privacy & retention regime" });
      expect(saveBtn.getAttribute("aria-disabled")).toBeNull();
      fireEvent.click(saveBtn);

      expect(calledUrls).not.toContain("/auth/webauthn/step-up/start");
      expect(calledUrls).not.toContain(CONNECT_PATHS.updateCompliancePolicy);

      const regimeDialog = await screen.findByRole("alertdialog", {
        name: "Confirm privacy regime change",
      });
      expect(within(regimeDialog).getByText("Browser passkey unavailable")).toBeTruthy();
      expect(within(regimeDialog).getByText(/grdrctl --step-up/)).toBeTruthy();
      expectButtonDisabled(within(regimeDialog).getByRole("button", { name: "Confirm and apply" }));
      fireEvent.click(within(regimeDialog).getByRole("button", { name: "Cancel" }));

      fireEvent.click(signOffBtn);

      expect(calledUrls).not.toContain("/auth/webauthn/step-up/start");
      expect(calledUrls).not.toContain(CONNECT_PATHS.approveReidentification);

      const bearerDialog = await screen.findByRole("alertdialog", {
        name: "Confirm re-identification sign-off",
      });
      expect(within(bearerDialog).getByText("Browser passkey unavailable")).toBeTruthy();
      expect(within(bearerDialog).getByText(/grdrctl --step-up/)).toBeTruthy();
      const bearerConfirmBtn = within(bearerDialog).getByRole("button", {
        name: "Confirm and sign off",
      });
      expectButtonDisabled(bearerConfirmBtn);
      fireEvent.click(bearerConfirmBtn);
      expect(calledUrls).not.toContain(CONNECT_PATHS.approveReidentification);

      rendered.unmount();
      setApiToken("");
      calledUrls.length = 0;

      vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
        const rawUrl = typeof input === "string" ? input : input.toString();
        const path = rawUrl.split("?")[0];
        calledUrls.push(path);
        if (path === "/bff/session") {
          return jsonResp({
            account: { id: "alice", tenant: "org-default", scopes: ["operator:write"] },
            sign_in_method: "passkey",
            csrf_token: "csrf-1",
            expires_at: 2_000_000_000,
            idle_expires_at: 2_000_000_000,
          });
        }
        if (path === "/auth/webauthn/credentials") {
          return jsonResp([{ id: "cred-1", label: "Laptop", created_at: 1_700_000_000, removable: true }]);
        }
        if (path === "/auth/webauthn/step-up/start") {
          return jsonResp({ id: "chl-1", options: { publicKey: { challenge: "dGVzdA" } } });
        }
        if (path === "/auth/webauthn/step-up/finish") {
          return jsonResp({ proof: "passkey-proof-1" });
        }
        if (path === CONNECT_PATHS.approveReidentification) {
          return jsonResp(
            { code: "permission_denied", message: "Two distinct principals are required." },
            403,
          );
        }
        return jsonResp(defaultAppPayload(path));
      });

      window.history.replaceState(null, "", CONSOLE_ROUTES["settings.privacy"].path);
      const passkeyRender = render(<App />);

      const passkeySignOffBtn = await screen.findByRole("button", { name: "Sign off (quorum)" });
      fireEvent.click(passkeySignOffBtn);

      const passkeyDialog = await screen.findByRole("alertdialog", {
        name: "Confirm re-identification sign-off",
      });
      fireEvent.click(within(passkeyDialog).getByRole("button", { name: "Verify with passkey and sign off" }));

      await within(passkeyDialog).findByRole("alert");
      assertOnlyDialogErrorAlert(passkeyDialog, /Two distinct principals are required\./);
      passkeyRender.unmount();
    } finally {
      window.history.replaceState(null, "", "/");
      window.matchMedia = origMatchMedia;
      vi.unstubAllGlobals();
      restoreWebAuthn();
    }
  });

  it("gates ComplianceGovernanceSection Co-sign hold behind confirmation dialog with CLI fallback", async () => {
    const restoreWebAuthn = installFakeWebAuthn();
    const cosignSpy = vi.fn().mockResolvedValue({ ok: false, error: "Hold already signed by this principal." });
    const pendingHold = {
      hold_id: "hold-9",
      matter_ref: "Matter 2026-09",
      reason: "Preservation notice",
      lifecycle: "pending_quorum",
      created_by: "alice",
      approvers: ["alice"],
      created_at: "2026-11-24T10:00:00Z",
      review_by: "2026-12-24T10:00:00Z",
      notice_mode: "quiet",
      scope_summary: "pseudo-42",
    };

    try {
      setApiToken("bearer-token");
      const firstRender = render(
        <ComplianceGovernanceSection
          matterRef=""
          onChangeMatterRef={() => {}}
          holdTarget=""
          onChangeHoldTarget={() => {}}
          holdReason=""
          onChangeHoldReason={() => {}}
          busy={false}
          legalHolds={[pendingHold]}
          subjectRequests={[]}
          onSubmitHold={() => {}}
          onCosignHold={cosignSpy}
        />,
      );

      fireEvent.click(screen.getByRole("button", { name: "Co-sign hold (quorum)" }));
      expect(cosignSpy).not.toHaveBeenCalled();

      const bearerDialog = await screen.findByRole("alertdialog", { name: "Confirm legal hold co-sign" });
      expect(within(bearerDialog).getByText("Browser passkey unavailable")).toBeTruthy();
      expect(within(bearerDialog).getByText(/grdrctl --step-up/)).toBeTruthy();
      const disabledBtn = within(bearerDialog).getByRole("button", {
        name: "Confirm and co-sign",
      });
      expectButtonDisabled(disabledBtn);
      fireEvent.click(disabledBtn);
      expect(cosignSpy).not.toHaveBeenCalled();

      firstRender.unmount();
      setApiToken("");

      render(
        <ComplianceGovernanceSection
          matterRef=""
          onChangeMatterRef={() => {}}
          holdTarget=""
          onChangeHoldTarget={() => {}}
          holdReason=""
          onChangeHoldReason={() => {}}
          busy={false}
          legalHolds={[pendingHold]}
          subjectRequests={[]}
          onSubmitHold={() => {}}
          onCosignHold={cosignSpy}
        />,
      );

      fireEvent.click(screen.getByRole("button", { name: "Co-sign hold (quorum)" }));
      expect(cosignSpy).not.toHaveBeenCalled();

      const passkeyDialog = await screen.findByRole("alertdialog", { name: "Confirm legal hold co-sign" });
      fireEvent.click(within(passkeyDialog).getByRole("button", { name: "Verify with passkey and co-sign" }));

      expect(cosignSpy).toHaveBeenCalledWith("hold-9");
      const alert = await within(passkeyDialog).findByRole("alert");
      expect(alert.textContent).toContain("Hold already signed by this principal.");
    } finally {
      restoreWebAuthn();
    }
  });

  it("isolates ProtectDeleteDialog typed confirmation errors and clears them on edit and close", async () => {
    setApiToken("console-test-token");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const headers = new Headers(init?.headers);
      if (headers.get("x-grdr-confirm-preview") === "true") {
        return jsonResp({
          nonce: "nonce-del-1",
          confirm_class: "typed",
          method: CONNECT_PATHS.deleteRule,
          request_digest: "sha256:del",
          expected_typed_name: "rule-custom-1",
          summary: "Delete rule-custom-1",
          expires_in_secs: 300,
        });
      }
      return jsonResp(
        {
          code: "failed_precondition",
          message: "Typed confirmation mismatch",
          details: [{ debug: { code: "GRDR-AUTH-0012" } }],
        },
        412,
      );
    });

    const pack: PolicyPack = {
      id: "pack-custom",
      name: "Custom Rules",
      description: "Test custom rules",
      version: "1.0.0",
      channel: "custom",
      rules: [
        {
          id: "rule-custom-1",
          title: "Block personal uploads",
          description: "Stop personal cloud uploads",
          mode: "block",
          min_grade: "AL1",
          enabled: true,
          locked: false,
          matcher: {
            action_classes: ["file.write"],
            target_prefixes: [],
            target_contains: ["dropbox"],
            agents: [],
          },
          hits: 0,
          would_ask_hits: 0,
          would_block_hits: 0,
          reason_template: "Blocked upload",
        },
      ],
    };

    render(
      <ProtectPage
        packs={[pack]}
        devices={[]}
        page="protect.rules"
        prefillAttempt={null}
        onClearPrefill={() => {}}
        onUpdated={() => {}}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Delete rule Block personal uploads" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Confirm rule deletion" });

    fireEvent.change(within(dialog).getByLabelText("Type rule ID to confirm"), {
      target: { value: "wrong-id" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm delete" }));

    await within(dialog).findByRole("alert");
    assertOnlyDialogErrorAlert(dialog, /Typed confirmation mismatch/);

    fireEvent.change(within(dialog).getByLabelText("Type rule ID to confirm"), {
      target: { value: "wrong-id-2" },
    });
    expect(within(dialog).queryByRole("alert")).toBeNull();

    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm delete" }));
    expect(await within(dialog).findByRole("alert")).toBeTruthy();

    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByRole("alertdialog", { name: "Confirm rule deletion" })).toBeNull();
    });
    expect(screen.queryByText(/Typed confirmation mismatch/)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Delete rule Block personal uploads" }));
    const reopened = await screen.findByRole("alertdialog", { name: "Confirm rule deletion" });
    expect(within(reopened).queryByRole("alert")).toBeNull();
  });

  it("isolates kill switch dialog errors with role=alert and clears them on edit and close", async () => {
    setApiToken("console-test-token");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const headers = new Headers(init?.headers);
      if (headers.get("x-grdr-confirm-preview") === "true") {
        return jsonResp({
          nonce: "nonce-ks-1",
          confirm_class: "typed",
          method: CONNECT_PATHS.setKillSwitch,
          request_digest: "sha256:ks",
          expected_typed_name: "fleet-kill",
          summary: "Update kill switch",
          expires_in_secs: 300,
        });
      }
      return jsonResp(
        {
          code: "failed_precondition",
          message: "Typed phrase did not match.",
          details: [{ debug: { code: "GRDR-AUTH-0012" } }],
        },
        412,
      );
    });

    render(
      <RespondPage
        page="respond.kill_switch"
        approvals={[]}
        findings={[]}
        incidents={[]}
        devices={[
          {
            id: "dev-1",
            hostname: "workstation-1",
            os: "windows",
            arch: "x86_64",
            install_profile: "protected",
            daemon_version: "0.2.0",
            online: true,
            hook_effective: true,
            agents: [
              {
                id: "agent-1",
                name: "Claude Code",
                kind: "coding",
                config_path: "~/.claude",
                hook_installed: true,
                mcp_count: 1,
                assurance: {
                  visibility: "full",
                  control: "enforced",
                  on_failure: "block",
                  tamper: "monitored",
                },
                assurance_level: "AL3",
                sponsor: null,
                detected_at: "2026-11-24T10:00:00Z",
              },
            ],
            mcp_servers: [],
            last_seen: "2026-11-24T10:00:00Z",
          },
        ]}
        killSwitch={{
          state: "killed",
          scope: "organisation",
          target_id: "*",
          reason: "Active incident containment",
          issued_at: "2026-11-24T09:00:00Z",
        }}
        defaultSessionId="sess-1"
        onUpdated={() => {}}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Emergency controls" }));
    const scopedDialog = await screen.findByRole("dialog", { name: "Scoped Kill Switch Matrix" });
    fireEvent.click(within(scopedDialog).getByText("Claude Code", { selector: "span" }));

    fireEvent.change(within(scopedDialog).getByLabelText("Type fleet-kill to confirm"), {
      target: { value: "bad-phrase" },
    });
    fireEvent.click(within(scopedDialog).getByRole("button", { name: "Activate kill switch (1)" }));

    await within(scopedDialog).findByRole("alert");
    assertOnlyDialogErrorAlert(scopedDialog, /Typed phrase did not match\./);

    fireEvent.change(within(scopedDialog).getByLabelText("Type fleet-kill to confirm"), {
      target: { value: "bad-phrase-2" },
    });
    expect(within(scopedDialog).queryByRole("alert")).toBeNull();

    fireEvent.click(within(scopedDialog).getByRole("button", { name: "Activate kill switch (1)" }));
    expect(await within(scopedDialog).findByRole("alert")).toBeTruthy();

    fireEvent.click(within(scopedDialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Scoped Kill Switch Matrix" })).toBeNull();
    });
    expect(screen.queryByText(/Typed phrase did not match\./)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Release" }));
    const releaseDialog = await screen.findByRole("alertdialog", { name: "Confirm kill switch release" });
    expect(within(releaseDialog).queryByRole("alert")).toBeNull();

    fireEvent.change(within(releaseDialog).getByLabelText("Type release to confirm"), {
      target: { value: "wrong-release" },
    });
    fireEvent.click(within(releaseDialog).getByRole("button", { name: "Confirm release" }));

    await within(releaseDialog).findByRole("alert");
    assertOnlyDialogErrorAlert(releaseDialog, /Typed phrase did not match\./);

    fireEvent.change(within(releaseDialog).getByLabelText("Type release to confirm"), {
      target: { value: "wrong-release-2" },
    });
    expect(within(releaseDialog).queryByRole("alert")).toBeNull();

    fireEvent.click(within(releaseDialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByRole("alertdialog", { name: "Confirm kill switch release" })).toBeNull();
    });
    expect(screen.queryByText(/Typed phrase did not match\./)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Emergency controls" }));
    const reopenedScoped = await screen.findByRole("dialog", { name: "Scoped Kill Switch Matrix" });
    expect(within(reopenedScoped).queryByRole("alert")).toBeNull();
  });
});
