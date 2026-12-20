// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactElement } from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CONNECT_PATHS, setApiToken, type SupportGrant } from "@grdr/api";
import { GrdrThemeProvider } from "@grdr/ui";
import { QueryClient, QueryClientProvider } from "../apps/console/src/queries";
import { SupportAccessSection } from "../apps/console/src/pages/SupportAccessSection";
import { OperatorSupportReadDrawer } from "../apps/operator/src/OperatorSupportReadDrawer";
import { OperatorSupportView } from "../apps/operator/src/OperatorSupportView";
import type { OperatorSessionSnapshot } from "../apps/operator/src/queries";

function renderWithQuery(node: ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <GrdrThemeProvider>
      <QueryClientProvider client={client}>{node}</QueryClientProvider>
    </GrdrThemeProvider>,
  );
}

function jsonResp(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
}

function failResp(): Response {
  return new Response(JSON.stringify({ code: "unavailable", message: "down" }), {
    status: 503,
    headers: { "Content-Type": "application/json" },
  });
}

function pending<T>(): Promise<T> {
  return new Promise<T>(() => {});
}

const wire = {
  grantId: "sgr_1",
  orgId: "org-default",
  kind: "support",
  state: "pending",
  ticketRef: "SUP-1",
  reason: "Check-ins fail",
  requestedBy: "opr_alice",
  requestedAt: "2026-12-05T10:00:00Z",
  approvedBy: "",
  approvedAt: "",
  expiresAt: "2026-12-05T14:00:00Z",
  durationHours: 1,
  readCount: 0,
  lastReadAt: "",
};

const operatorSnapshot: OperatorSessionSnapshot = {
  signIn: "bearer",
  session: null,
  passkeys: [],
  deployment: null,
};

const listPayload = (grants: unknown[], activity: unknown[] = []) =>
  jsonResp({ grants, activity, servedOrgId: "org-default", defaultHours: 4, maxHours: 24, breakGlassHours: 4, callerId: "opr_zed" });

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  setApiToken("");
});

describe("Console SupportAccessSection states", () => {
  it("shows a loading state, then an error with a retry that reloads", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementationOnce(() => pending<Response>())
      .mockResolvedValue(failResp());
    const first = renderWithQuery(<SupportAccessSection />);
    expect(screen.getByText("Loading support access...")).toBeTruthy();
    first.unmount();

    fetchMock.mockReset().mockResolvedValueOnce(failResp()).mockResolvedValueOnce(jsonResp({ grants: [wire], breakGlassAllowed: true }));
    renderWithQuery(<SupportAccessSection />);
    expect(await screen.findByText("Support access could not be loaded.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText(/Support access for opr_alice, ticket SUP-1/)).toBeTruthy();
    expect(screen.queryByText("Support access could not be loaded.")).toBeNull();
  });

  it("gives every row action a name that identifies its grant, with plural hours", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResp({
        grants: [
          wire,
          { ...wire, grantId: "sgr_2", ticketRef: "SUP-2", requestedBy: "opr_bob", durationHours: 4 },
          { ...wire, grantId: "sgr_3", ticketRef: "SUP-3", state: "active", readCount: 1, lastReadAt: "2026-12-05T11:00:00Z" },
          { ...wire, grantId: "sgr_4", ticketRef: "SUP-4", state: "active", readCount: 5, lastReadAt: "2026-12-05T11:00:00Z" },
        ],
        breakGlassAllowed: true,
      }),
    );
    renderWithQuery(<SupportAccessSection />);
    await screen.findByText(/SUP-2/);
    expect(screen.getByRole("button", { name: "Approve for 1 hour, request from opr_alice, ticket SUP-1" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Approve for 4 hours, request from opr_bob, ticket SUP-2" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Decline request from opr_bob, ticket SUP-2" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "End access now for opr_alice, ticket SUP-3" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "End access now for opr_alice, ticket SUP-4" })).toBeTruthy();
    const names = screen.getAllByRole("button").map((b) => b.getAttribute("aria-label") ?? b.textContent);
    expect(new Set(names).size).toBe(names.length);
    expect(screen.getByText(/^Read once, last/)).toBeTruthy();
    expect(screen.getByText(/^Read 5 times, last/)).toBeTruthy();
  }, 20_000);
});

describe("OperatorSupportView", () => {
  it("keeps an emptied organisation field empty instead of snapping back to the served one", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(listPayload([]));
    renderWithQuery(<OperatorSupportView snapshot={operatorSnapshot} />);
    const org = (await screen.findByLabelText("Organisation")) as HTMLInputElement;
    await waitFor(() => expect(org.value).toBe("org-default"));
    fireEvent.change(org, { target: { value: "" } });
    expect(org.value).toBe("");
    fireEvent.change(org, { target: { value: "org-b" } });
    expect(org.value).toBe("org-b");
  });

  it("shows loading, then error with retry, for both grants and activity", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementationOnce(() => pending<Response>());
    const first = renderWithQuery(<OperatorSupportView snapshot={operatorSnapshot} />);
    expect(screen.getByText("Loading support grants...")).toBeTruthy();
    expect(screen.getByText("Loading support activity...")).toBeTruthy();
    first.unmount();

    fetchMock.mockReset().mockResolvedValueOnce(failResp()).mockResolvedValueOnce(listPayload([], []));
    renderWithQuery(<OperatorSupportView snapshot={operatorSnapshot} />);
    expect(await screen.findByText("Support grants could not be loaded.")).toBeTruthy();
    expect(screen.getByText("Support activity could not be loaded.")).toBeTruthy();
    fireEvent.click(screen.getAllByRole("button", { name: "Retry" })[0]!);
    expect(await screen.findByText("No support grants")).toBeTruthy();
    expect(screen.getByText("No support activity")).toBeTruthy();
  });

  it("names each row action after its grant", async () => {
    const mine = (id: string, ticket: string, state: string, kind: string) => ({
      ...wire,
      grantId: id,
      ticketRef: ticket,
      state,
      kind,
      requestedBy: "opr_zed",
      approvedBy: "opr_bob",
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      listPayload([
        mine("sgr_1", "SUP-1", "active", "support"),
        mine("sgr_2", "SUP-2", "active", "support"),
        mine("sgr_3", "SUP-3", "pending", "support"),
      ]),
    );
    renderWithQuery(<OperatorSupportView snapshot={operatorSnapshot} />);
    await screen.findByText(/SUP-2/);
    expect(screen.getByRole("button", { name: "View organisation org-default, ticket SUP-1" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "View organisation org-default, ticket SUP-2" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "End access for opr_zed, ticket SUP-2" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Withdraw request for opr_zed, ticket SUP-3" })).toBeTruthy();
    const names = screen.getAllByRole("button").map((b) => b.getAttribute("aria-label") ?? b.textContent);
    expect(new Set(names).size).toBe(names.length);
  });
});

describe("OperatorSupportReadDrawer", () => {
  const grant = { grant_id: "sgr_1", org_id: "org-b", ticket_ref: "SUP-9", expires_at: "2026-12-05T14:00:00Z" } as SupportGrant;

  it("shows loading while the overview and audit log load", async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => (release = resolve));
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      await gate;
      return failResp();
    });
    renderWithQuery(<OperatorSupportReadDrawer grant={{ ...grant, grant_id: "sgr_loading" }} onClose={() => {}} />);
    expect(screen.getByText("Loading the organisation overview...")).toBeTruthy();
    expect(screen.getByText("Loading the organisation audit log...")).toBeTruthy();
    release();
    await screen.findByText("The organisation overview could not be read.");
  });

  it("offers a retry on each failed section", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async () => failResp());
    renderWithQuery(<OperatorSupportReadDrawer grant={grant} onClose={() => {}} />);
    expect(await screen.findByText("The organisation overview could not be read.", {}, { timeout: 5000 })).toBeTruthy();
    expect(await screen.findByText("The organisation audit log could not be read.", {}, { timeout: 5000 })).toBeTruthy();
    const before = fetchMock.mock.calls.length;
    for (const retry of screen.getAllByRole("button", { name: "Retry" })) fireEvent.click(retry);
    await waitFor(() => expect(fetchMock.mock.calls.length).toBeGreaterThan(before));
    expect(fetchMock.mock.calls.some(([url]) => String(url) === CONNECT_PATHS.getOrganisationOverview)).toBe(true);
  }, 20_000);
});
