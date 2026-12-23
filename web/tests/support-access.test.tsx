// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactElement } from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CONNECT_PATHS, api, setApiToken } from "@grdr/api";
import { OperatorApp } from "@grdr/operator";
import { GrdrThemeProvider } from "@grdr/ui";
import { QueryClient, QueryClientProvider } from "../apps/console/src/queries";
import { SupportAccessBanner } from "../apps/console/src/pages/SupportAccessSection";
import { OperatorSupportView } from "../apps/operator/src/OperatorSupportView";
import type { OperatorSessionSnapshot } from "../apps/operator/src/queries";

function renderWithQuery(node: ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <GrdrThemeProvider>
      <QueryClientProvider client={client}>{node}</QueryClientProvider>
    </GrdrThemeProvider>,
  );
}

function makeOperatorSnapshot(
  id: string,
  roles: string[],
  signIn: OperatorSessionSnapshot["signIn"] = "browser",
): OperatorSessionSnapshot {
  return {
    signIn,
    session: {
      account: { id, tenant: "operator", roles },
      sign_in_method: "passkey",
      csrf_token: "csrf-test",
      expires_at: 4_102_444_800,
      idle_expires_at: 4_102_444_800,
    },
    passkeys: [],
    deployment: null,
  };
}

function jsonResp(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
}

const grant = {
  grantId: "sgr_1",
  orgId: "org-default",
  kind: "break_glass",
  state: "active",
  ticketRef: "SUP-1042",
  reason: "Device check-ins fail",
  requestedBy: "opr_alice",
  requestedAt: "2026-12-05T10:00:00Z",
  approvedBy: "opr_bob",
  approvedAt: "2026-12-05T10:05:00Z",
  expiresAt: "2026-12-05T14:05:00Z",
  durationHours: 4,
  readCount: 3,
  lastReadAt: "2026-12-05T11:00:00Z",
};

describe("support access client", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    setApiToken("");
  });

  it("reads the organisation's grants and break-glass setting", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResp({ grants: [grant], breakGlassAllowed: false }));
    const access = await api.listSupportAccess();
    expect(access.break_glass_allowed).toBe(false);
    expect(access.grants[0]).toMatchObject({
      grant_id: "sgr_1",
      kind: "break_glass",
      state: "active",
      approved_by: "opr_bob",
      duration_hours: 4,
      read_count: 3,
      last_read_at: "2026-12-05T11:00:00Z",
    });
  });

  it("keeps a state it does not know as unknown, never as pending or active", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResp({ grants: [{ ...grant, state: "granted" }] }));
    const access = await api.listSupportAccess();
    expect(access.grants[0]?.state).toBe("unknown");
  });

  it("reads lapsed requests", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResp({ grants: [{ ...grant, state: "lapsed" }] }));
    const access = await api.listSupportAccess();
    expect(access.grants[0]?.state).toBe("lapsed");
  });

  it("reads the active grants every console user sees in the banner", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(jsonResp({ grants: [grant], pendingSupportCount: 2 }));
    const active = await api.listActiveSupportAccess();
    expect(active.grants).toHaveLength(1);
    expect(active.grants[0]).toMatchObject({ requested_by: "opr_alice", state: "active" });
    expect(active.pending_support_count).toBe(2);
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain(CONNECT_PATHS.listActiveSupportAccess);
  });

  it("Console SupportAccessBanner never calls ListSupportAccess and displays server-gated pending counts", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(jsonResp({ grants: [], pendingSupportCount: 0 }))
      .mockResolvedValueOnce(jsonResp({ grants: [], pendingSupportCount: 2 }))
      .mockResolvedValueOnce(jsonResp({ grants: [grant], pendingSupportCount: 0 }));

    const viewerRender = renderWithQuery(<SupportAccessBanner onReview={() => {}} />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole("status")).toBeNull();
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain(CONNECT_PATHS.listActiveSupportAccess);
    viewerRender.unmount();

    const ownerRender = renderWithQuery(<SupportAccessBanner onReview={() => {}} />);
    expect(await screen.findByText(/Operator support asked for access to this organisation \(2\)\./)).toBeTruthy();
    ownerRender.unmount();

    renderWithQuery(<SupportAccessBanner onReview={() => {}} />);
    expect(await screen.findByText(/Emergency access is on: opr_alice/)).toBeTruthy();
    for (const [url] of fetchMock.mock.calls) {
      expect(String(url)).not.toContain(CONNECT_PATHS.listSupportAccess);
    }
  });

  it("OperatorSupportView gates emergency approval on on-call scope, bootstrap exclusion, and requester mismatch", async () => {
    const pendingBg = {
      ...grant,
      grantId: "sgr_bg_pending",
      kind: "break_glass",
      state: "pending",
      ticketRef: "SUP-PENDING",
      requestedBy: "opr_alice",
      approvedBy: "",
    };
    const activeApprovedByBob = {
      ...grant,
      grantId: "sgr_bg_active_bob",
      kind: "break_glass",
      state: "active",
      ticketRef: "SUP-ACTIVE",
      requestedBy: "opr_alice",
      approvedBy: "opr_bob",
    };

    const listPayload = (callerId: string) =>
      jsonResp({
        grants: [pendingBg, activeApprovedByBob],
        activity: [],
        servedOrgId: "org-default",
        defaultHours: 4,
        maxHours: 24,
        breakGlassHours: 4,
        callerId,
      });

    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input, init) => {
        const url = String(input);
        if (new Headers(init?.headers).get("X-Grdr-Confirm-Preview") === "true") {
          return jsonResp({ nonce: "cn_preview" });
        }
        if (url === CONNECT_PATHS.endSupportAccess) {
          return jsonResp({ grant: { ...activeApprovedByBob, state: "withdrawn" } });
        }
        return jsonResp({ grants: [], activity: [] });
      });

    fetchMock.mockResolvedValueOnce(listPayload("opr_bob"));
    const nonOnCall = renderWithQuery(
      <OperatorSupportView snapshot={makeOperatorSnapshot("opr_bob", ["support-staff"])} />,
    );
    await screen.findByText(/SUP-PENDING/);
    expect(screen.queryByRole("button", { name: /^Approve emergency access/ })).toBeNull();
    const endButtons = screen.getAllByRole("button", { name: /^End emergency access/ });
    fireEvent.click(endButtons[0]!);
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([url]) => String(url) === CONNECT_PATHS.endSupportAccess)).toBe(true),
    );
    expect(fetchMock.mock.calls.some(([url]) => String(url) === CONNECT_PATHS.revokeBreakGlass)).toBe(false);
    nonOnCall.unmount();

    fetchMock.mockResolvedValueOnce(listPayload("opr_bootstrap_owner"));
    const bootstrapView = renderWithQuery(
      <OperatorSupportView
        snapshot={makeOperatorSnapshot("opr_bootstrap_owner", ["platform-operator", "support-staff", "security-oncall"])}
      />,
    );
    await screen.findByText(/SUP-PENDING/);
    expect(screen.queryByRole("button", { name: /^Approve emergency access/ })).toBeNull();
    bootstrapView.unmount();

    fetchMock.mockResolvedValueOnce(listPayload("opr_bootstrap_owner"));
    const bootstrapFromServer = renderWithQuery(
      <OperatorSupportView snapshot={makeOperatorSnapshot("", ["platform-operator", "support-staff", "security-oncall"])} />,
    );
    await screen.findByText(/SUP-PENDING/);
    expect(screen.queryByRole("button", { name: /^Approve emergency access/ })).toBeNull();
    bootstrapFromServer.unmount();

    fetchMock.mockResolvedValueOnce(listPayload(""));
    const unknownCallerView = renderWithQuery(
      <OperatorSupportView snapshot={makeOperatorSnapshot("", ["security-oncall"])} />,
    );
    await screen.findByText(/SUP-PENDING/);
    expect(screen.queryByRole("button", { name: /^Approve emergency access/ })).toBeNull();
    unknownCallerView.unmount();

    fetchMock.mockResolvedValueOnce(listPayload("opr_Alice"));
    const requesterView = renderWithQuery(
      <OperatorSupportView snapshot={makeOperatorSnapshot("opr_Alice", ["security-oncall"])} />,
    );
    await screen.findByText(/SUP-PENDING/);
    expect(screen.queryByRole("button", { name: /^Approve emergency access/ })).toBeNull();
    requesterView.unmount();

    fetchMock.mockResolvedValueOnce(listPayload("opr_dave"));
    renderWithQuery(
      <OperatorSupportView snapshot={makeOperatorSnapshot("opr_dave", ["security-oncall"])} />,
    );
    expect(await screen.findByRole("button", { name: /^Approve emergency access/ })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "Ask for support access" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Send request" })).toBeNull();
  });

  it("lets a security-oncall session navigate the real OperatorApp router and act without deployment.read or support_access.request", async () => {
    window.history.replaceState(null, "", "/");
    let pendingState: "pending" | "active" | "revoked" = "pending";
    const pendingRow = () => ({
      ...grant,
      grantId: "sgr_bg_only",
      kind: "break_glass",
      state: pendingState,
      ticketRef: "INC-901",
      requestedBy: "opr_alice",
      approvedBy: pendingState === "pending" ? "" : "opr_dave",
      approvedAt: pendingState === "pending" ? "" : "2026-12-05T10:05:00Z",
    });

    const denied = () =>
      new Response(JSON.stringify({ code: "permission_denied", message: "Missing required scope" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      });

    class MockPublicKeyCredential {
      static parseRequestOptionsFromJSON(options: unknown) {
        return options;
      }
      toJSON() {
        return { id: "cred-dave", rawId: "cred-dave", type: "public-key", response: {} };
      }
    }
    vi.stubGlobal("PublicKeyCredential", MockPublicKeyCredential);
    Object.defineProperty(navigator, "credentials", {
      configurable: true,
      value: {
        get: vi.fn(async () => new MockPublicKeyCredential()),
      },
    });

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const path = (typeof input === "string" ? input : input.toString()).split("?")[0] ?? "";
      if (path === "/bff/session") {
        return jsonResp({
          account: { id: "opr_dave", tenant: "operator", roles: ["security-oncall"] },
          sign_in_method: "passkey",
          csrf_token: "csrf-test",
          expires_at: 4_102_444_800,
          idle_expires_at: 4_102_444_800,
        });
      }
      if (path === "/auth/webauthn/credentials") {
        return jsonResp([{ id: "cred-dave", label: "Security key", created_at: 1_700_000_000, removable: false }]);
      }
      if (path === "/auth/webauthn/step-up/start") {
        return jsonResp({ id: "step-1", options: { publicKey: { challenge: "abc" } } });
      }
      if (path === "/auth/webauthn/step-up/finish") {
        return jsonResp({ proof: "passkey-proof-1" });
      }
      if (
        path === CONNECT_PATHS.getDeploymentHealth ||
        path === CONNECT_PATHS.listDeploymentKeys ||
        path === CONNECT_PATHS.getOperatorState ||
        path === CONNECT_PATHS.requestSupportAccess ||
        path === CONNECT_PATHS.endSupportAccess ||
        path === CONNECT_PATHS.getOrganisationOverview ||
        path === CONNECT_PATHS.listOrganisationAuditEvents
      ) {
        return denied();
      }
      if (new Headers(init?.headers).get("X-Grdr-Confirm-Preview") === "true") {
        return jsonResp({ nonce: "cn_preview" });
      }
      if (path === CONNECT_PATHS.listSupportGrants) {
        return jsonResp({
          grants: [pendingRow()],
          activity: [],
          servedOrgId: "org-default",
          defaultHours: 4,
          maxHours: 24,
          breakGlassHours: 4,
          callerId: "opr_dave",
        });
      }
      if (path === CONNECT_PATHS.approveBreakGlass) {
        pendingState = "active";
        return jsonResp({ grant: pendingRow() });
      }
      if (path === CONNECT_PATHS.revokeBreakGlass) {
        pendingState = "revoked";
        return jsonResp({ grant: pendingRow() });
      }
      return denied();
    });

    const app = render(<OperatorApp />);
    expect(await screen.findByText("Deployment read access required")).toBeTruthy();
    expect(screen.queryByRole("heading", { name: /Sign in/i })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Open Support access" }));

    expect(await screen.findByText(/INC-901/)).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "Ask for support access" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /^Approve emergency access/ }));
    expect(await screen.findByRole("button", { name: /^End emergency access/ })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^End emergency access/ }));
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([url]) => String(url) === CONNECT_PATHS.revokeBreakGlass)).toBe(true),
    );
    app.unmount();

    // Bearer mode hitting 403 on operator:read must remain signed in rather than resetting to SignInGate.
    setApiToken("break-glass-bearer-token");
    window.history.replaceState(null, "", "/support");
    render(<OperatorApp />);
    expect(await screen.findByText(/INC-901/)).toBeTruthy();
    expect(screen.queryByRole("heading", { name: /Sign in/i })).toBeNull();
  });

  it("reads the operator list with the server's served organisation and duration limits", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResp({ grants: [grant], activity: [], servedOrgId: "org-default", defaultHours: 24, maxHours: 72, breakGlassHours: 4, callerId: "opr_alice" }),
    );
    const list = await api.listSupportGrants();
    expect(list).toMatchObject({ served_org_id: "org-default", default_hours: 24, max_hours: 72, break_glass_hours: 4, caller_id: "opr_alice" });
  });

  it("ends break-glass through its own method", async () => {
    setApiToken("operator-token");
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      if (new Headers(init?.headers).get("X-Grdr-Confirm-Preview") === "true") {
        return jsonResp({ nonce: "cn_preview" });
      }
      return jsonResp({ grant: { ...grant, state: "revoked" } });
    });
    const ended = await api.revokeBreakGlass("sgr_1");
    expect(ended.state).toBe("revoked");
    expect(fetchMock.mock.calls[0]?.[0]).toBe(CONNECT_PATHS.revokeBreakGlass);
    expect(fetchMock.mock.calls[1]?.[0]).toBe(CONNECT_PATHS.revokeBreakGlass);
  });

  it("reads an organisation's audit log page by page under a grant", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      jsonResp({
        entries: [{ id: "aud_1", timestamp: "2026-12-05T10:00:00Z", kind: "policy.updated", actor: "usr_1", summary: "s", target: "t" }],
        pageInfo: { nextPageToken: "p2", hasMore: true },
      }),
    );
    const page = await api.listOrganisationAuditEvents("sgr_1", "p1");
    expect(page.items).toHaveLength(1);
    expect(page.page_info).toMatchObject({ next_page_token: "p2", has_more: true });
    expect(JSON.parse(String(fetchMock.mock.calls.at(-1)?.[1]?.body))).toMatchObject({ grantId: "sgr_1", pageToken: "p1" });
  });

  it("sends a support request with a server-issued preview nonce", async () => {
    setApiToken("operator-token");
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      if (new Headers(init?.headers).get("X-Grdr-Confirm-Preview") === "true") {
        return jsonResp({ nonce: "cn_support_1" });
      }
      return jsonResp({ grant: { ...grant, state: "pending" } });
    });
    const created = await api.requestSupportAccess({
      org_id: "org-default",
      kind: "support",
      ticket_ref: "SUP-1042",
      reason: "Device check-ins fail",
      duration_hours: 0,
    });
    expect(created.state).toBe("pending");
    const [previewUrl, previewInit] = fetchMock.mock.calls[0] ?? [];
    const [url, init] = fetchMock.mock.calls[1] ?? [];
    expect(previewUrl).toBe(CONNECT_PATHS.requestSupportAccess);
    expect(new Headers(previewInit?.headers).get("X-Grdr-Confirm-Preview")).toBe("true");
    expect(url).toBe(CONNECT_PATHS.requestSupportAccess);
    expect(new Headers(init?.headers).get("X-Grdr-Confirm")).toBeNull();
    expect(new Headers(init?.headers).get("X-Grdr-Confirm-Nonce")).toBe("cn_support_1");
    expect(JSON.parse(String(init?.body))).toMatchObject({ orgId: "org-default", ticketRef: "SUP-1042" });
  });
});
