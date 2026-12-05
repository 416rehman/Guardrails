// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { afterEach, describe, expect, it, vi } from "vitest";
import { CONNECT_PATHS, api, setApiToken } from "@grdr/api";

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
    vi.restoreAllMocks();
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
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResp({ grants: [grant] }));
    const active = await api.listActiveSupportAccess();
    expect(active).toHaveLength(1);
    expect(active[0]).toMatchObject({ requested_by: "opr_alice", state: "active" });
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain(CONNECT_PATHS.listActiveSupportAccess);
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
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResp({ grant: { ...grant, state: "revoked" } }));
    const ended = await api.revokeBreakGlass("sgr_1");
    expect(ended.state).toBe("revoked");
    expect(fetchMock.mock.calls[0]?.[0]).toBe(CONNECT_PATHS.revokeBreakGlass);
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

  it("sends a support request with a confirmation header", async () => {
    setApiToken("operator-token");
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResp({ grant: { ...grant, state: "pending" } }));
    const created = await api.requestSupportAccess({
      org_id: "org-default",
      kind: "support",
      ticket_ref: "SUP-1042",
      reason: "Device check-ins fail",
      duration_hours: 0,
    });
    expect(created.state).toBe("pending");
    const [url, init] = fetchMock.mock.calls[0] ?? [];
    expect(url).toBe(CONNECT_PATHS.requestSupportAccess);
    expect(new Headers(init?.headers).get("X-Grdr-Confirm")).toBe("confirmed");
    expect(JSON.parse(String(init?.body))).toMatchObject({ orgId: "org-default", ticketRef: "SUP-1042" });
  });
});
