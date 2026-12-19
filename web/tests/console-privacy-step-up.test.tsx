// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CONNECT_PATHS, setApiToken, setPendingCsrfToken } from "@grdr/api";
import { App } from "@grdr/console";
import { CONSOLE_ROUTES } from "@grdr/i18n";

interface CallRecord {
  path: string;
  headers: Record<string, string>;
}

class FakePasskeyCredential {
  static parseRequestOptionsFromJSON(json: unknown) {
    return json;
  }
  toJSON() {
    return { id: "cred-1", type: "public-key", response: {} };
  }
}

const WORKSPACE = {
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
    legal_basis: [],
    conflict_note: "",
    capture_level: "metadata-only",
  },
  legal_holds: [],
  subject_requests: [],
  connectors: [],
  reid_requests: [],
  disclosures: [],
  first_run: { selected_profile: "protected", confirmed: true, step_up_enabled: true, steps: [] },
  config_options: {
    install_profiles: [],
    capture_levels: [{ value: "metadata-only", label: "Metadata only" }],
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

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function installBrowser(passkeys: unknown[]) {
  const calls: CallRecord[] = [];
  vi.stubGlobal("EventSource", class { addEventListener() {} removeEventListener() {} close() {} });
  vi.stubGlobal("PublicKeyCredential", FakePasskeyCredential);
  Object.defineProperty(navigator, "credentials", {
    configurable: true,
    value: { get: vi.fn(async () => new FakePasskeyCredential()) },
  });
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    value: () => ({
      matches: false,
      media: "",
      onchange: null,
      addListener() {},
      removeListener() {},
      addEventListener() {},
      removeEventListener() {},
      dispatchEvent: () => false,
    }),
  });
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const raw = typeof input === "string" ? input : input.toString();
    const path = raw.split("?")[0];
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
    calls.push({ path, headers });
    if (path === "/bff/session") {
      return json({ account: { id: "alice" }, csrf_token: "csrf-1", expires_at: 2_000_000_000 });
    }
    if (path === "/auth/webauthn/credentials") return json(passkeys);
    if (path === "/auth/webauthn/step-up/start") {
      return json({ id: "su-1", options: { publicKey: { challenge: "dGVzdA" } } });
    }
    if (path === "/auth/webauthn/step-up/finish") return json({ proof: "passkey-proof-1" });
    if (path === CONNECT_PATHS.getComplianceWorkspace) return json(WORKSPACE);
    if (path === CONNECT_PATHS.updateCompliancePolicy && headers["x-grdr-confirm-preview"]) {
      return json({ nonce: "nonce-1", summary: "Switch to the standard privacy mode." });
    }
    if (path === CONNECT_PATHS.updateCompliancePolicy) {
      return json({ retention: { ...WORKSPACE.retention, privacy_profile: "standard" } });
    }
    return json({ users: [], devices: [], sessions: [], approvals: [], items: [], requests: [] });
  });
  return calls;
}

afterEach(() => {
  window.history.replaceState(null, "", "/");
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  setApiToken("");
  setPendingCsrfToken(undefined);
});

async function openPrivacyChange() {
  window.history.replaceState(null, "", CONSOLE_ROUTES["settings.privacy"].path);
  render(<App />);
  fireEvent.click(await screen.findByRole("radio", { name: "Standard" }));
  fireEvent.change(screen.getByLabelText("Explicit legal basis override (required)"), {
    target: { value: "Works council agreement #2026-4" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Save privacy & retention regime" }));
  return screen.findByRole("alertdialog", { name: "Confirm privacy regime change" });
}

describe("privacy mode change with a passkey", () => {
  it("sends the passkey proof, never a shared token, with the one request it covers", async () => {
    const calls = installBrowser([
      { id: "cred-1", label: "Laptop", created_at: 1_700_000_000, removable: true },
    ]);
    const dialog = await openPrivacyChange();
    fireEvent.click(within(dialog).getByRole("button", { name: "Verify with passkey and apply" }));

    await waitFor(() => {
      const applied = calls.filter(
        (c) => c.path === CONNECT_PATHS.updateCompliancePolicy && !c.headers["x-grdr-confirm-preview"],
      );
      expect(applied).toHaveLength(1);
      expect(applied[0].headers["x-grdr-passkey-proof"]).toBe("passkey-proof-1");
      expect(applied[0].headers["x-grdr-step-up"]).toBeUndefined();
    });
  });

  it("points a person with no passkey to registration instead of a token field", async () => {
    const calls = installBrowser([]);
    const dialog = await openPrivacyChange();
    expect(within(dialog).getByText("Browser passkey unavailable")).toBeTruthy();
    expect(within(dialog).getByText(/Register an approval passkey/)).toBeTruthy();
    expect(within(dialog).queryByLabelText(/token/i)).toBeNull();
    expect(calls.some((c) => c.path === "/auth/webauthn/step-up/start")).toBe(false);
  });
});
