// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { QueryClient, QueryClientProvider } from "../apps/console/src/queries";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setApiToken, setPendingCsrfToken } from "@grdr/api";
import { GrdrThemeProvider } from "@grdr/ui";
import { ConsolePasskeysCard } from "../apps/console/src/pages/ConsolePasskeysCard";

interface CallRecord {
  method: string;
  path: string;
  headers: Record<string, string>;
}

class FakePasskeyCredential {
  static parseRequestOptionsFromJSON(json: unknown) {
    return json;
  }
  static parseCreationOptionsFromJSON(json: unknown) {
    return json;
  }
  toJSON() {
    return { id: "cred-new", type: "public-key", response: {} };
  }
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function installBrowser(initial: Array<{ id: string; label: string }>) {
  const calls: CallRecord[] = [];
  const stored = initial.map((p) => ({ ...p, created_at: 1_700_000_000, removable: true }));
  vi.stubGlobal("PublicKeyCredential", FakePasskeyCredential);
  Object.defineProperty(navigator, "credentials", {
    configurable: true,
    value: {
      get: vi.fn(async () => new FakePasskeyCredential()),
      create: vi.fn(async () => new FakePasskeyCredential()),
    },
  });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = typeof input === "string" ? input : input instanceof URL ? input.pathname : input.url;
      const headers: Record<string, string> = {};
      new Headers(init?.headers).forEach((v, k) => {
        headers[k.toLowerCase()] = v;
      });
      const method = init?.method ?? "GET";
      calls.push({ method, path, headers });
      if (path === "/bff/session") return json({ csrf_token: "csrf-1", principal_id: "acc_1" });
      if (path === "/auth/webauthn/credentials" && method === "GET") return json(stored);
      if (path === "/auth/webauthn/step-up/start") return json({ id: "su-1", options: { publicKey: {} } });
      if (path === "/auth/webauthn/step-up/finish") return json({ proof: "proof-1" });
      if (path === "/auth/webauthn/register/start") return json({ id: "reg-1", options: { publicKey: {} } });
      if (path === "/auth/webauthn/register/finish") {
        stored.push({ id: "cred-new", label: "Work laptop", created_at: 1_700_000_100, removable: true });
        return new Response(null, { status: 204 });
      }
      if (path.startsWith("/auth/webauthn/credentials/") && method === "DELETE") {
        stored.splice(0, stored.length);
        return new Response(null, { status: 204 });
      }
      return json({}, 404);
    }),
  );
  return calls;
}

function renderCard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <GrdrThemeProvider>
        <ConsolePasskeysCard />
      </GrdrThemeProvider>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
  setApiToken("");
  setPendingCsrfToken(undefined);
});

describe("ConsolePasskeysCard", () => {
  it("registers the first passkey without a step-up proof", async () => {
    const calls = installBrowser([]);
    renderCard();
    expect(await screen.findByText("No approval passkey registered yet")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Register passkey" }));
    await waitFor(() => expect(screen.getByText("Registered passkey \"Browser passkey\".")).toBeTruthy());
    const start = calls.find((c) => c.path === "/auth/webauthn/register/start");
    expect(start?.headers["x-grdr-passkey-proof"]).toBeUndefined();
    expect(calls.some((c) => c.path === "/auth/webauthn/step-up/start")).toBe(false);
    expect(calls.some((c) => c.path === "/auth/webauthn/register/finish")).toBe(true);
  });

  it("asks the existing passkey to sign before adding another and before removing one", async () => {
    const calls = installBrowser([{ id: "cred-1", label: "Laptop" }]);
    renderCard();
    expect(await screen.findByText("Laptop")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Register passkey" }));
    await waitFor(() => expect(screen.getByText(/Registered passkey/)).toBeTruthy());
    const start = calls.find((c) => c.path === "/auth/webauthn/register/start");
    expect(start?.headers["x-grdr-passkey-proof"]).toBe("proof-1");

    fireEvent.click(screen.getAllByRole("button", { name: "Remove" })[0]);
    await waitFor(() => expect(screen.getByText(/Removed passkey/)).toBeTruthy());
    const del = calls.find((c) => c.method === "DELETE");
    expect(del?.headers["x-grdr-passkey-proof"]).toBe("proof-1");
  });

  it("stays hidden for a bearer-token session, which signs with an approval key instead", async () => {
    installBrowser([]);
    setApiToken("tok");
    const { container } = renderCard();
    await new Promise((r) => setTimeout(r, 20));
    expect(container.textContent).toBe("");
  });
});
