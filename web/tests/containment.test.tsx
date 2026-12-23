// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { isContainmentActive, type ContainmentRecord } from "@grdr/api";
import { GrdrThemeProvider } from "@grdr/ui";
import { normContainmentRecord } from "../packages/api/src/normalize-ops";
import {
  ContainmentRecordsList,
  pendingDuration,
} from "../apps/console/src/pages/ContainmentRecordsList";

function record(overrides: Partial<ContainmentRecord> & { id: string }): ContainmentRecord {
  return {
    scope: "device",
    target_id: "dev-a",
    action: "freeze",
    reason: "Suspicious tool calls",
    actor: "responder",
    issued_at: "2026-12-01T10:00:00Z",
    expires_at: "2099-12-01T11:00:00Z",
    status: "pending",
    enforced_at: null,
    released_at: null,
    released_by: null,
    expired_at: null,
    device_acks: [],
    ...overrides,
  };
}

function renderList(containments: ContainmentRecord[], onRelease = vi.fn()) {
  render(
    <GrdrThemeProvider>
      <ContainmentRecordsList containments={containments} devices={[]} onRelease={onRelease} />
    </GrdrThemeProvider>,
  );
  return onRelease;
}

describe("containment records", () => {
  it("normalises the wire form of a record, enums and timestamps included", () => {
    const parsed = normContainmentRecord({
      id: "cnt-1",
      scope: "KILL_SCOPE_SESSION",
      targetId: "sess-1",
      action: "CONTAINMENT_ACTION_KILL",
      reason: "drill",
      actor: "responder",
      issuedAt: "2026-12-01T10:00:00Z",
      status: "CONTAINMENT_STATUS_IN_FORCE",
      enforcedAt: "2026-12-01T10:00:04Z",
      deviceAcks: [{ deviceId: "dev-a", enforcedAt: "2026-12-01T10:00:04Z" }],
    });
    expect(parsed.scope).toBe("session");
    expect(parsed.action).toBe("kill");
    expect(parsed.status).toBe("in_force");
    expect(parsed.enforced_at).toBe("2026-12-01T10:00:04Z");
    expect(parsed.expires_at).toBeNull();
    expect(parsed.device_acks).toEqual([{ device_id: "dev-a", enforced_at: "2026-12-01T10:00:04Z" }]);
  });

  it("measures how long a record has waited for confirmation", () => {
    const issued = "2026-12-01T10:00:00Z";
    const at = (seconds: number) => Date.parse(issued) + seconds * 1000;
    expect(pendingDuration(issued, at(12))).toBe("12s");
    expect(pendingDuration(issued, at(185))).toBe("3m 05s");
    expect(pendingDuration("not a time", at(5))).toBe("");
  });

  it("shows each record with its own state and confirmation time", () => {
    renderList([
      record({ id: "cnt-pending", target_id: "dev-a" }),
      record({
        id: "cnt-force",
        target_id: "dev-b",
        status: "in_force",
        enforced_at: "2026-12-01T10:00:07Z",
        device_acks: [{ device_id: "dev-b", enforced_at: "2026-12-01T10:00:07Z" }],
      }),
    ]);
    const rows = screen.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    const text = rows.map((row) => row.textContent ?? "");
    expect(text.some((t) => t.includes("dev-a") && /Pending/.test(t))).toBe(true);
    expect(text.some((t) => t.includes("dev-b") && t.includes("In force") && t.includes("Confirmed"))).toBe(
      true,
    );
  });

  it("releases one record and leaves the others in place", () => {
    const onRelease = renderList([
      record({ id: "cnt-a", target_id: "dev-a" }),
      record({ id: "cnt-b", target_id: "dev-b" }),
    ]);
    const row = screen.getAllByRole("row").find((r) => r.textContent?.includes("dev-b"));
    expect(row).toBeDefined();
    fireEvent.click(within(row as HTMLElement).getByRole("button", { name: "Release" }));
    expect(onRelease).toHaveBeenCalledTimes(1);
    expect(onRelease.mock.calls[0][0].id).toBe("cnt-b");
  });

  it("keeps released and expired records out of the active view and out of the controls", () => {
    renderList([
      record({ id: "cnt-open", target_id: "dev-a" }),
      record({ id: "cnt-gone", target_id: "dev-b", status: "released", released_at: "2026-12-01T10:30:00Z" }),
    ]);
    expect(screen.getAllByRole("row").slice(1)).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "History" }));
    const rows = screen.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(1);
    expect(rows[0].textContent).toContain("Released");
    expect(within(rows[0]).queryByRole("button", { name: "Release" })).toBeNull();
  });

  it("treats open records past expires_at as inactive and rejects unknown wire enums or wildcards", () => {
    const expiredOpen = record({ id: "cnt-past", expires_at: "2026-12-01T10:05:00Z" });
    expect(isContainmentActive(expiredOpen, Date.parse("2026-12-01T10:04:59Z"))).toBe(true);
    expect(isContainmentActive(expiredOpen, Date.parse("2026-12-01T10:05:00Z"))).toBe(false);

    expect(() =>
      normContainmentRecord({
        id: "cnt-bad",
        scope: "UNKNOWN_SCOPE",
        targetId: "dev-a",
        action: "CONTAINMENT_ACTION_FREEZE",
        status: "CONTAINMENT_STATUS_PENDING",
      }),
    ).toThrow(/containment\.scope/);
    expect(() =>
      normContainmentRecord({
        id: "cnt-wild",
        scope: "KILL_SCOPE_DEVICE",
        targetId: "*",
        action: "CONTAINMENT_ACTION_FREEZE",
        status: "CONTAINMENT_STATUS_PENDING",
      }),
    ).toThrow(/Wildcard/);
  });
});
