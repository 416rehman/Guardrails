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
    });
  });

  it("treats an unknown state as pending rather than active", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResp({ grants: [{ ...grant, state: "granted" }] }));
    const access = await api.listSupportAccess();
    expect(access.grants[0]?.state).toBe("pending");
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
