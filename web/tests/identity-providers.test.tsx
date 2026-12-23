// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { QueryClient, QueryClientProvider } from "../apps/console/src/queries";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setApiToken } from "@grdr/api";
import { IdentityProvidersPage } from "../apps/console/src/pages/IdentityProvidersPage";

const SERVICE = "/grdr.api.tenancy.v1alpha1.IdentityProviderService";
const SECRET = "grdr_scim_one-time-secret";

const PROVIDER = {
  id: "idp_1",
  name: "Okta",
  kind: "scim",
  state: "active",
  credential_preview: "grdr_scim_ab12",
  created_by: "acc_1",
  created_at: "2026-12-18T10:00:00Z",
};

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
}

function install(initial: unknown[]) {
  let providers = initial;
  const calls: Array<{ path: string; body: Record<string, unknown> }> = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const path = (typeof input === "string" ? input : input.toString()).split("?")[0] ?? "";
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    calls.push({ path, body });
    if (path === `${SERVICE}/ListIdentityProviders`) {
      return json({ providers, scim_base_path: "/scim/v2" });
    }
    if (path === `${SERVICE}/CreateIdentityProvider`) {
      providers = [PROVIDER];
      return json({ provider: PROVIDER, plaintext_credential: SECRET });
    }
    if (path === `${SERVICE}/RotateIdentityProviderCredential`) {
      return json({ provider: PROVIDER, plaintext_credential: SECRET });
    }
    if (path === `${SERVICE}/RevokeIdentityProvider`) {
      providers = [{ ...PROVIDER, state: "revoked" }];
      return json({ provider: providers[0] });
    }
    if (path === `${SERVICE}/DeleteIdentityProvider`) {
      providers = [];
      return json({ deleted_id: "idp_1" });
    }
    return json({});
  });
  return calls;
}

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <IdentityProvidersPage />
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  setApiToken("");
});

describe("identity providers", () => {
  it("lists each connection with its state and a masked credential", async () => {
    setApiToken("console-token");
    install([PROVIDER]);
    renderPage();
    await screen.findByText("Okta");
    expect(screen.getByText("Active")).toBeTruthy();
    expect(screen.getByText("Credential grdr_scim_ab12")).toBeTruthy();
    expect(screen.getByText(/Never used/)).toBeTruthy();
    expect(screen.queryByText(SECRET)).toBeNull();
  });

  it("says plainly when nothing is connected", async () => {
    setApiToken("console-token");
    install([]);
    renderPage();
    await screen.findByText("No identity providers connected");
  });

  it("shows the credential once after creating a connection", async () => {
    setApiToken("console-token");
    const calls = install([]);
    renderPage();
    await screen.findByText("No identity providers connected");
    fireEvent.change(screen.getByLabelText("Connection name"), { target: { value: "Okta" } });
    fireEvent.click(screen.getByRole("button", { name: "Add connection" }));
    await screen.findByText("Copy this credential now");
    expect(screen.getByText(SECRET)).toBeTruthy();
    expect(calls.find((c) => c.path === `${SERVICE}/CreateIdentityProvider`)?.body).toMatchObject({
      name: "Okta",
      credentialTtlDays: 90,
    });
    fireEvent.click(screen.getByRole("button", { name: "I have saved it" }));
    await waitFor(() => expect(screen.queryByText(SECRET)).toBeNull());
    await screen.findByText("Okta");
    expect(screen.queryByText(SECRET)).toBeNull();
  });

  it("rotates only after the person confirms and shows the new credential", async () => {
    setApiToken("console-token");
    const calls = install([PROVIDER]);
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Rotate credential" }));
    expect(calls.some((c) => c.path === `${SERVICE}/RotateIdentityProviderCredential`)).toBe(false);
    fireEvent.click(await screen.findByRole("button", { name: "Rotate" }));
    await screen.findByText("New credential issued");
    expect(screen.getByText(SECRET)).toBeTruthy();
    expect(calls.find((c) => c.path === `${SERVICE}/RotateIdentityProviderCredential`)?.body).toMatchObject({
      id: "idp_1",
    });
  });

  it("revokes then deletes a connection", async () => {
    setApiToken("console-token");
    const calls = install([PROVIDER]);
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Revoke" }));
    fireEvent.click(await screen.findAllByRole("button", { name: "Revoke" }).then((all) => all[all.length - 1]!));
    await screen.findByText("Revoked");
    expect(calls.some((c) => c.path === `${SERVICE}/RevokeIdentityProvider`)).toBe(true);
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    fireEvent.click(await screen.findAllByRole("button", { name: "Delete" }).then((all) => all[all.length - 1]!));
    await screen.findByText("No identity providers connected");
    expect(calls.find((c) => c.path === `${SERVICE}/DeleteIdentityProvider`)?.body).toMatchObject({
      id: "idp_1",
    });
  });
});
