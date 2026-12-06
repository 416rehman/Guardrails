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
  setStepUpToken,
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

function installRolesMock(opts?: { accountRoles?: string[]; passkeys?: unknown[] }) {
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
    if (path === CONNECT_PATHS.listRoles) {
      return jsonResp({ roles, permissions });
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
    setStepUpToken("");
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

    const createCall = calls.find((c) => c.path === CONNECT_PATHS.createRole);
    expect(createCall?.headers["x-grdr-passkey-proof"]).toBe("passkey-proof-xyz");
    expect(createCall?.body).toEqual({
      id: "triage-custom",
      name: "Triage custom",
      summary: "Handles findings",
      permissions: ["finding.read"],
    });

    const updateCall = calls.find((c) => c.path === CONNECT_PATHS.updateRole);
    expect(updateCall?.headers["x-grdr-passkey-proof"]).toBe("passkey-proof-xyz");
    expect(updateCall?.body).toEqual({
      id: "triage-custom",
      name: "Triage custom",
      summary: "Updated",
      permissions: ["finding.read", "audit.read"],
      version: 1,
    });

    const deleteCall = calls.find((c) => c.path === CONNECT_PATHS.deleteRole);
    expect(deleteCall?.headers["x-grdr-confirm"]).toBe("confirmed");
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
      expect(calls.some((c) => c.path === CONNECT_PATHS.createRole)).toBe(true);
    });
    const firstCreate = calls.find((c) => c.path === CONNECT_PATHS.createRole);
    expect(firstCreate?.headers["x-grdr-passkey-proof"]).toBe("passkey-proof-xyz");

    // Creating a role with only non-widening held permissions uses confirmed post without passkey.
    const callsBeforeNarrow = calls.length;
    fireEvent.click(await screen.findByRole("button", { name: /New role from/ }));
    const roleAssignTile = await screen.findByRole("checkbox", { name: "role.assign (widens access)" });
    fireEvent.click(roleAssignTile);
    fireEvent.click(screen.getByRole("button", { name: /^Create role with / }));
    await waitFor(() => {
      expect(calls.slice(callsBeforeNarrow).some((c) => c.path === CONNECT_PATHS.createRole)).toBe(true);
    });
    const narrowCalls = calls.slice(callsBeforeNarrow);
    expect(narrowCalls.some((c) => c.path === "/auth/webauthn/step-up/start")).toBe(false);
    const secondCreate = narrowCalls.find((c) => c.path === CONNECT_PATHS.createRole);
    expect(secondCreate?.headers["x-grdr-confirm"]).toBe("confirmed");

    // Updating an existing custom role by removing a permission does not require passkey step-up.
    const callsBeforeNarrowEdit = calls.length;
    fireEvent.click(screen.getByRole("listitem", { name: "Custom auditor" }));
    fireEvent.click(await screen.findByRole("button", { name: "Edit role" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "audit.read" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "role.read" }));
    fireEvent.click(screen.getByRole("button", { name: /^Save changes / }));
    await waitFor(() => {
      expect(calls.slice(callsBeforeNarrowEdit).some((c) => c.path === CONNECT_PATHS.updateRole)).toBe(true);
    });
    const narrowEdit = calls.slice(callsBeforeNarrowEdit).find((c) => c.path === CONNECT_PATHS.updateRole);
    expect(narrowEdit?.headers["x-grdr-confirm"]).toBe("confirmed");
    expect(calls.slice(callsBeforeNarrowEdit).some((c) => c.path === "/auth/webauthn/step-up/start")).toBe(false);

    // Selecting ONLY an unheld non-widening permission still triggers passkey step-up.
    const callsBeforeUnheld = calls.length;
    fireEvent.click(screen.getByRole("listitem", { name: "Custom auditor" }));
    fireEvent.click(await screen.findByRole("button", { name: "Edit role" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "finding.read" }));
    fireEvent.click(screen.getByRole("button", { name: /Confirm with passkey and save/ }));
    await waitFor(() => {
      expect(calls.slice(callsBeforeUnheld).some((c) => c.path === CONNECT_PATHS.updateRole)).toBe(true);
    });
    const unheldCall = calls.slice(callsBeforeUnheld).find((c) => c.path === CONNECT_PATHS.updateRole);
    expect(unheldCall?.headers["x-grdr-passkey-proof"]).toBe("passkey-proof-xyz");

    // Adding a widening permission triggers passkey step-up and passes version.
    const callsBeforeUpdate = calls.length;
    fireEvent.click(screen.getByRole("listitem", { name: "Custom auditor" }));
    fireEvent.click(await screen.findByRole("button", { name: "Edit role" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "policy.draft.write (widens access)" }));
    fireEvent.click(screen.getByRole("button", { name: /Confirm with passkey and save/ }));
    await waitFor(() => {
      expect(calls.slice(callsBeforeUpdate).some((c) => c.path === CONNECT_PATHS.updateRole)).toBe(true);
    });
    const updateCall = calls.slice(callsBeforeUpdate).find((c) => c.path === CONNECT_PATHS.updateRole);
    expect(updateCall?.headers["x-grdr-passkey-proof"]).toBe("passkey-proof-xyz");
    expect(updateCall?.body?.version).toBe(5);
  });

  it("collects a fresh step-up token on RolesSection when signed in with an API bearer token", async () => {
    setApiToken("bearer-tok");
    const { calls } = installRolesMock();
    renderRolesSection();

    fireEvent.click(await screen.findByRole("button", { name: "New role from Owner" }));
    const input = await screen.findByLabelText("Fresh step-up verification credential");
    fireEvent.change(input, { target: { value: "step-up-bearer-1" } });
    fireEvent.click(screen.getByRole("button", { name: /Create role with / }));

    await waitFor(() => {
      expect(calls.some((c) => c.path === CONNECT_PATHS.createRole)).toBe(true);
    });
    const createCall = calls.find((c) => c.path === CONNECT_PATHS.createRole);
    expect(createCall?.headers["x-grdr-step-up"]).toBe("step-up-bearer-1");
  });
});
