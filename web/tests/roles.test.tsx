// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { QueryClient, QueryClientProvider } from "../apps/console/src/queries";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CONNECT_PATHS,
  api,
  setApiToken,
  setPendingCsrfToken,
} from "@grdr/api";
import { GrdrThemeProvider } from "@grdr/ui";
import { RolesSection } from "../apps/console/src/pages/RolesSection";

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

class FakePasskeyCredential {
  static parseRequestOptionsFromJSON(json: unknown) {
    return json;
  }

  toJSON() {
    return { id: "cred-1", type: "public-key", response: {} };
  }
}

interface CallRecord {
  path: string;
  headers: Record<string, string>;
  body: Record<string, unknown> | null;
}

function installPasskeyStub() {
  vi.stubGlobal("PublicKeyCredential", FakePasskeyCredential);
  Object.defineProperty(navigator, "credentials", {
    configurable: true,
    value: {
      get: vi.fn(async () => new FakePasskeyCredential()),
    },
  });
}

function headerRecord(init?: RequestInit): Record<string, string> {
  const out: Record<string, string> = {};
  const headers = new Headers(init?.headers);
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

function installRolesMock(opts?: {
  accountRoles?: string[];
  passkeys?: unknown[];
  challengeError?: string;
}) {
  const calls: CallRecord[] = [];
  let roles = [
    {
      id: "owner",
      name: "Owner",
      summary: "Runs the organisation.",
      builtIn: true,
      permissions: ["audit.read", "role.read", "role.assign"],
      version: 0,
      boundPrincipals: ["acc_owner"],
    },
    {
      id: "custom-auditor",
      name: "Custom auditor",
      summary: "Reads audit logs.",
      builtIn: false,
      permissions: ["audit.read"],
      version: 3,
      boundPrincipals: [],
    },
  ];
  const permissions = [
    { id: "audit.read", resourceType: "AuditLog", kind: "read", widens: false, summary: "Read audit log" },
    { id: "role.read", resourceType: "Role", kind: "read", widens: false, summary: "Read roles" },
    { id: "finding.read", resourceType: "Finding", kind: "read", widens: false, summary: "Read findings" },
    { id: "role.assign", resourceType: "Role", kind: "write", widens: true, summary: "Manage roles" },
    { id: "policy.draft.write", resourceType: "PolicyChange", kind: "write", widens: true, summary: "Write policy" },
  ];

  const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const rawUrl = typeof input === "string" ? input : input.toString();
    const path = rawUrl.split("?")[0];
    const body = typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : null;
    const headers = headerRecord(init);
    calls.push({ path, headers, body });

    if (path === "/bff/session") {
      return jsonResp({
        account: {
          id: "acc_owner",
          tenant: "org-default",
          roles: opts?.accountRoles ?? ["owner"],
        },
        sign_in_method: "passkey",
        csrf_token: "csrf-1",
        expires_at: 2_000_000_000,
        idle_expires_at: 2_000_000_000,
      });
    }
    if (path === "/auth/webauthn/credentials") {
      return jsonResp(
        opts?.passkeys ?? [{ id: "cred-1", label: "Owner passkey", created_at: 1_700_000_000, removable: false }],
      );
    }
    if (path === "/auth/webauthn/step-up/start") {
      return jsonResp({ id: "chg-1", options: { publicKey: { challenge: "abc" } } });
    }
    if (path === "/auth/webauthn/step-up/finish") {
      return jsonResp({ proof: "passkey-proof-xyz" });
    }
    if (path === "/v1/step-up:challenge") {
      if (opts?.challengeError) {
        return jsonResp(
          {
            code: "failed_precondition",
            message: opts.challengeError,
            details: [
              {
                debug: {
                  reason: "STEP_UP_KEY_NOT_REGISTERED",
                  metadata: { code: "GRDR-AUTH-0003" },
                },
              },
            ],
          },
          412,
        );
      }
      return jsonResp({
        challenge: { challenge: "nonce-hex-123", expiresUnix: 2_000_000_120 },
      });
    }
    if (path === CONNECT_PATHS.listRoles) {
      return jsonResp({ roles, permissions });
    }
    if (headers["x-grdr-confirm-preview"] === "true") {
      return jsonResp({
        nonce: "cn_role_preview",
        confirm_class: "consequence",
        method: path,
        request_digest: "sha256:role",
        summary: "Confirm role change",
        expires_in_secs: 300,
      });
    }
    if (path === CONNECT_PATHS.createRole) {
      const created = {
        id: String(body?.id ?? ""),
        name: String(body?.name ?? ""),
        summary: String(body?.summary ?? ""),
        builtIn: false,
        permissions: Array.isArray(body?.permissions) ? (body.permissions as string[]) : [],
        version: 1,
        boundPrincipals: [],
      };
      roles = [...roles, created];
      return jsonResp({ role: created });
    }
    if (path === CONNECT_PATHS.updateRole) {
      const updated = {
        id: String(body?.id ?? ""),
        name: String(body?.name ?? ""),
        summary: String(body?.summary ?? ""),
        builtIn: false,
        permissions: Array.isArray(body?.permissions) ? (body.permissions as string[]) : [],
        version: Number(body?.version ?? 0) + 1,
        boundPrincipals: [],
      };
      roles = roles.map((r) => (r.id === updated.id ? updated : r));
      return jsonResp({ role: updated });
    }
    if (path === CONNECT_PATHS.deleteRole) {
      roles = roles.filter((r) => r.id !== body?.id);
      return jsonResp({});
    }
    return jsonResp({}, 404);
  });
  return { calls, spy };
}

function renderRolesSection() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <GrdrThemeProvider>
      <QueryClientProvider client={queryClient}>
        <RolesSection />
      </QueryClientProvider>
    </GrdrThemeProvider>,
  );
}

describe("roleApi and RolesSection", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    setApiToken("");
    setPendingCsrfToken(undefined);
  });

  it("supports createRole, updateRole, and deleteRole with optional passkey step-up", async () => {
    installPasskeyStub();
    const { calls } = installRolesMock();
    setApiToken("bearer-tok");

    const created = await api.createRole({
      id: "triage-custom",
      name: "Triage custom",
      summary: "Handles findings",
      permissions: ["finding.read"],
      passkey: true,
    });
    expect(created.id).toBe("triage-custom");

    const signedRole = await api.createRole({
      id: "triage-signed",
      name: "Triage signed",
      summary: "Handles findings",
      permissions: ["finding.read"],
      step_up_proof: { challenge: "nonce-api-1", proof: "sig-api-1" },
    });
    expect(signedRole.id).toBe("triage-signed");
    const signedCreateCall = calls.find(
      (c) =>
        c.path === CONNECT_PATHS.createRole &&
        c.headers["x-grdr-confirm-preview"] !== "true" &&
        c.body?.id === "triage-signed",
    );
    expect(signedCreateCall?.headers["x-grdr-confirm"]).toBeUndefined();
    expect(signedCreateCall?.headers["x-grdr-confirm-nonce"]).toBe("cn_role_preview");
    expect(signedCreateCall?.headers["x-grdr-step-up-challenge"]).toBe("nonce-api-1");
    expect(signedCreateCall?.headers["x-grdr-step-up-proof"]).toBe("sig-api-1");
    expect(signedCreateCall?.headers["x-grdr-step-up"]).toBeUndefined();

    const updated = await api.updateRole({
      id: "triage-custom",
      name: "Triage custom",
      summary: "Updated",
      permissions: ["finding.read", "audit.read"],
      version: created.version,
      passkey: true,
    });
    expect(updated.version).toBe(2);

    await api.deleteRole("triage-custom");

    const createCall = calls.find(
      (c) => c.path === CONNECT_PATHS.createRole && c.headers["x-grdr-confirm-preview"] !== "true",
    );
    expect(createCall?.headers["x-grdr-passkey-proof"]).toBe("passkey-proof-xyz");
    expect(createCall?.headers["x-grdr-confirm-nonce"]).toBe("cn_role_preview");
    expect(createCall?.body).toEqual({
      id: "triage-custom",
      name: "Triage custom",
      summary: "Handles findings",
      permissions: ["finding.read"],
    });

    const updateCall = calls.find(
      (c) => c.path === CONNECT_PATHS.updateRole && c.headers["x-grdr-confirm-preview"] !== "true",
    );
    expect(updateCall?.headers["x-grdr-passkey-proof"]).toBe("passkey-proof-xyz");
    expect(updateCall?.headers["x-grdr-confirm-nonce"]).toBe("cn_role_preview");
    expect(updateCall?.body).toEqual({
      id: "triage-custom",
      name: "Triage custom",
      summary: "Updated",
      permissions: ["finding.read", "audit.read"],
      version: 1,
    });

    const deleteCall = calls.find(
      (c) => c.path === CONNECT_PATHS.deleteRole && c.headers["x-grdr-confirm-preview"] !== "true",
    );
    expect(deleteCall?.headers["x-grdr-confirm"]).toBeUndefined();
    expect(deleteCall?.headers["x-grdr-confirm-nonce"]).toBe("cn_role_preview");
  });

  it("uses passkey step-up in RolesSection when creating or updating with widening or unheld permissions", async () => {
    installPasskeyStub();
    setApiToken("");
    const { calls } = installRolesMock();
    renderRolesSection();

    expect(await screen.findByRole("heading", { name: "Roles and permissions" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "New role from Owner" }));
    expect(await screen.findByText(/Added permissions widen access or go beyond your own/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Confirm with passkey and create/ }));

    await waitFor(() => {
      expect(
        calls.some(
          (c) => c.path === CONNECT_PATHS.createRole && c.headers["x-grdr-confirm-preview"] !== "true",
        ),
      ).toBe(true);
    });
    const firstCreate = calls.find(
      (c) => c.path === CONNECT_PATHS.createRole && c.headers["x-grdr-confirm-preview"] !== "true",
    );
    expect(firstCreate?.headers["x-grdr-passkey-proof"]).toBe("passkey-proof-xyz");
    expect(firstCreate?.headers["x-grdr-confirm-nonce"]).toBe("cn_role_preview");

    // Creating a role with only non-widening held permissions uses confirmed post without passkey.
    const callsBeforeNarrow = calls.length;
    fireEvent.click(await screen.findByRole("button", { name: /New role from/ }));
    const roleAssignTile = await screen.findByRole("checkbox", { name: "role.assign (widens access)" });
    fireEvent.click(roleAssignTile);
    fireEvent.click(screen.getByRole("button", { name: /^Create role with / }));
    await waitFor(() => {
      expect(
        calls
          .slice(callsBeforeNarrow)
          .some((c) => c.path === CONNECT_PATHS.createRole && c.headers["x-grdr-confirm-preview"] !== "true"),
      ).toBe(true);
    });
    const narrowCalls = calls.slice(callsBeforeNarrow);
    expect(narrowCalls.some((c) => c.path === "/auth/webauthn/step-up/start")).toBe(false);
    const secondCreate = narrowCalls.find(
      (c) => c.path === CONNECT_PATHS.createRole && c.headers["x-grdr-confirm-preview"] !== "true",
    );
    expect(secondCreate?.headers["x-grdr-confirm"]).toBeUndefined();
    expect(secondCreate?.headers["x-grdr-confirm-nonce"]).toBe("cn_role_preview");

    // Updating an existing custom role by removing a permission does not require passkey step-up.
    const callsBeforeNarrowEdit = calls.length;
    fireEvent.click(screen.getByRole("listitem", { name: "Custom auditor" }));
    fireEvent.click(await screen.findByRole("button", { name: "Edit role" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "audit.read" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "role.read" }));
    fireEvent.click(screen.getByRole("button", { name: /^Save changes / }));
    await waitFor(() => {
      expect(
        calls
          .slice(callsBeforeNarrowEdit)
          .some((c) => c.path === CONNECT_PATHS.updateRole && c.headers["x-grdr-confirm-preview"] !== "true"),
      ).toBe(true);
    });
    const narrowEdit = calls
      .slice(callsBeforeNarrowEdit)
      .find((c) => c.path === CONNECT_PATHS.updateRole && c.headers["x-grdr-confirm-preview"] !== "true");
    expect(narrowEdit?.headers["x-grdr-confirm"]).toBeUndefined();
    expect(narrowEdit?.headers["x-grdr-confirm-nonce"]).toBe("cn_role_preview");
    expect(calls.slice(callsBeforeNarrowEdit).some((c) => c.path === "/auth/webauthn/step-up/start")).toBe(false);

    // Selecting ONLY an unheld non-widening permission still triggers passkey step-up.
    const callsBeforeUnheld = calls.length;
    fireEvent.click(screen.getByRole("listitem", { name: "Custom auditor" }));
    fireEvent.click(await screen.findByRole("button", { name: "Edit role" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "finding.read" }));
    fireEvent.click(screen.getByRole("button", { name: /Confirm with passkey and save/ }));
    await waitFor(() => {
      expect(
        calls
          .slice(callsBeforeUnheld)
          .some((c) => c.path === CONNECT_PATHS.updateRole && c.headers["x-grdr-confirm-preview"] !== "true"),
      ).toBe(true);
    });
    const unheldCall = calls
      .slice(callsBeforeUnheld)
      .find((c) => c.path === CONNECT_PATHS.updateRole && c.headers["x-grdr-confirm-preview"] !== "true");
    expect(unheldCall?.headers["x-grdr-passkey-proof"]).toBe("passkey-proof-xyz");
    expect(unheldCall?.headers["x-grdr-confirm-nonce"]).toBe("cn_role_preview");

    // Adding a widening permission triggers passkey step-up and passes version.
    const callsBeforeUpdate = calls.length;
    fireEvent.click(screen.getByRole("listitem", { name: "Custom auditor" }));
    fireEvent.click(await screen.findByRole("button", { name: "Edit role" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "policy.draft.write (widens access)" }));
    fireEvent.click(screen.getByRole("button", { name: /Confirm with passkey and save/ }));
    await waitFor(() => {
      expect(
        calls
          .slice(callsBeforeUpdate)
          .some((c) => c.path === CONNECT_PATHS.updateRole && c.headers["x-grdr-confirm-preview"] !== "true"),
      ).toBe(true);
    });
    const updateCall = calls
      .slice(callsBeforeUpdate)
      .find((c) => c.path === CONNECT_PATHS.updateRole && c.headers["x-grdr-confirm-preview"] !== "true");
    expect(updateCall?.headers["x-grdr-passkey-proof"]).toBe("passkey-proof-xyz");
    expect(updateCall?.headers["x-grdr-confirm-nonce"]).toBe("cn_role_preview");
    expect(updateCall?.body?.version).toBe(5);
  });

  it("requests and sends signed challenge step-up headers on RolesSection for API bearer tokens", async () => {
    setApiToken("bearer-tok");
    const { calls } = installRolesMock();
    renderRolesSection();

    fireEvent.click(await screen.findByRole("button", { name: "New role from Owner" }));
    expect(await screen.findByText(/Body SHA-256:/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Request step-up challenge" }));
    const challengeInput = await screen.findByLabelText(
      "Step-up challenge (X-Grdr-Step-Up-Challenge)",
    );
    await waitFor(() => {
      if (!(challengeInput instanceof HTMLInputElement)) {
        throw new Error("Expected HTMLInputElement");
      }
      expect(challengeInput.value).toBe("nonce-hex-123");
    });

    const proofInput = screen.getByLabelText("Step-up signature proof (X-Grdr-Step-Up-Proof)");
    fireEvent.change(proofInput, { target: { value: "sig-b64-proof-1" } });
    fireEvent.click(screen.getByRole("button", { name: /Create role with / }));

    await waitFor(() => {
      expect(
        calls.some(
          (c) => c.path === CONNECT_PATHS.createRole && c.headers["x-grdr-confirm-preview"] !== "true",
        ),
      ).toBe(true);
    });
    const createCall = calls.find(
      (c) => c.path === CONNECT_PATHS.createRole && c.headers["x-grdr-confirm-preview"] !== "true",
    );
    expect(createCall?.headers["x-grdr-confirm"]).toBeUndefined();
    expect(createCall?.headers["x-grdr-confirm-nonce"]).toBe("cn_role_preview");
    expect(createCall?.headers["x-grdr-step-up-challenge"]).toBe("nonce-hex-123");
    expect(createCall?.headers["x-grdr-step-up-proof"]).toBe("sig-b64-proof-1");
    expect(createCall?.headers["x-grdr-step-up"]).toBeUndefined();
  });

  it("surfaces step-up challenge errors when the bearer principal lacks a registered approval key", async () => {
    setApiToken("bearer-tok");
    installRolesMock({
      challengeError: "Register step_up_public_key for your Console principal in --principals-file to enable step-up.",
    });
    renderRolesSection();

    fireEvent.click(await screen.findByRole("button", { name: "New role from Owner" }));
    fireEvent.click(await screen.findByRole("button", { name: "Request step-up challenge" }));

    expect(
      await screen.findByText(/GRDR-AUTH-0003: Register step_up_public_key/),
    ).toBeTruthy();
  });
});
