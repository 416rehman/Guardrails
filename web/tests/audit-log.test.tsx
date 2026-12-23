// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, type AuditEntry } from "@grdr/api";
import { GrdrThemeProvider } from "@grdr/ui";
import { QueryClient, QueryClientProvider } from "../apps/console/src/queries";
import { AuditLogPage } from "../apps/console/src/pages/AuditLogPage";
import {
  EMPTY_AUDIT_FILTERS,
  auditFilterExpression,
  auditPeriod,
} from "../apps/console/src/pages/auditLogFilters";

function entry(overrides: Partial<AuditEntry> & { id: string }): AuditEntry {
  return {
    timestamp: "2026-12-01T10:00:00Z",
    kind: "approval.granted",
    actor: "acc_alice",
    actor_kind: "person",
    repeat_count: 1,
    summary: "Approved `git push` for Claude Code",
    target: "apr_1",
    target_kind: "approval",
    ...overrides,
  };
}

function page(items: AuditEntry[]) {
  return {
    items,
    page_info: { next_page_token: "", prev_page_token: "", total_size_estimate: items.length, has_more: false },
  };
}

function renderPage(handlers: { onNavigateRoute?: (route: string) => void } = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <GrdrThemeProvider>
      <QueryClientProvider client={client}>
        <AuditLogPage onOpenEntity={() => {}} onNavigateRoute={handlers.onNavigateRoute ?? (() => {})} />
      </QueryClientProvider>
    </GrdrThemeProvider>,
  );
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("audit log filters", () => {
  it("builds one AIP-160 expression from every filter that is set", () => {
    const expression = auditFilterExpression({
      ...EMPTY_AUDIT_FILTERS,
      actor: "alice",
      action: "policy.rule",
      target: 'rule "x"',
      actorKind: "service_account",
    });
    expect(expression).toBe(
      'actor : "alice" AND kind : "policy.rule" AND target = "rule \\"x\\"" AND actor_kind = "service_account"',
    );
    expect(auditFilterExpression(EMPTY_AUDIT_FILTERS)).toBe("");
  });

  it("reads the period as whole local days, the last day included", () => {
    const period = auditPeriod({ ...EMPTY_AUDIT_FILTERS, from: "2026-12-01", until: "2026-12-03" });
    expect(period.from).toBe(new Date(2026, 11, 1).toISOString());
    expect(period.until).toBe(new Date(2026, 11, 4).toISOString());
    const expression = auditFilterExpression({ ...EMPTY_AUDIT_FILTERS, from: "2026-12-01" });
    expect(expression).toBe(`timestamp >= "${new Date(2026, 11, 1).toISOString()}"`);
    expect(auditPeriod(EMPTY_AUDIT_FILTERS)).toEqual({});
  });
});

describe("AuditLogPage", () => {
  it("names who acted, their kind of account and what they acted as", async () => {
    vi.spyOn(api, "listAuditEventsPage").mockResolvedValue(
      page([
        entry({ id: "aud_1" }),
        entry({
          id: "aud_2",
          kind: "provider.acting_as.entered",
          actor: "acc_msp",
          acting_as: "org_client",
          target: "org_client",
          target_kind: "",
        }),
        entry({
          id: "aud_3",
          kind: "device.enrolled",
          actor: "dev_1",
          actor_kind: "device",
          repeat_count: 1000,
          target: "dev_1",
          target_kind: "device",
        }),
      ]),
    );
    renderPage();

    expect(await screen.findByText("acc_alice")).toBeTruthy();
    expect(screen.getByText("acc_msp")).toBeTruthy();
    expect(screen.getByText("Acting as org_client")).toBeTruthy();
    expect(screen.getAllByText("Person").length).toBeGreaterThan(0);
    expect(screen.getByText(/^1.?000 events$/)).toBeTruthy();
  });

  it("asks the server for the typed filter", async () => {
    const list = vi.spyOn(api, "listAuditEventsPage").mockResolvedValue(page([entry({ id: "aud_1" })]));
    renderPage();
    await screen.findByText("acc_alice");

    fireEvent.change(screen.getByLabelText("Who acted"), { target: { value: "alice" } });

    await waitFor(() =>
      expect(list).toHaveBeenLastCalledWith(expect.objectContaining({ filter: 'actor : "alice"' })),
    );
  });

  it("opens the page that lists the target of an approval", async () => {
    vi.spyOn(api, "listAuditEventsPage").mockResolvedValue(page([entry({ id: "aud_1" })]));
    const onNavigateRoute = vi.fn();
    renderPage({ onNavigateRoute });

    fireEvent.click(await screen.findByRole("button", { name: /apr_1/ }));

    expect(onNavigateRoute).toHaveBeenCalledWith("respond.approvals");
  });

  it("says when nothing matches and when nothing is recorded yet", async () => {
    vi.spyOn(api, "listAuditEventsPage").mockResolvedValue(page([]));
    renderPage();
    expect(await screen.findByText("Nothing recorded yet")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Who acted"), { target: { value: "nobody" } });
    expect(await screen.findByText("No entries match these filters")).toBeTruthy();
  });

  it("exports the period it shows", async () => {
    vi.spyOn(api, "listAuditEventsPage").mockResolvedValue(page([entry({ id: "aud_1" })]));
    const exported = vi.spyOn(api, "exportAuditJsonl").mockResolvedValue();
    renderPage();
    await screen.findByText("acc_alice");

    fireEvent.click(screen.getByRole("button", { name: "Export this period" }));

    await waitFor(() => expect(exported).toHaveBeenCalledWith({}));
  });

  it("says when the export did not finish", async () => {
    vi.spyOn(api, "listAuditEventsPage").mockResolvedValue(page([entry({ id: "aud_1" })]));
    vi.spyOn(api, "exportAuditJsonl").mockRejectedValue(new Error("network"));
    renderPage();
    await screen.findByText("acc_alice");

    fireEvent.click(screen.getByRole("button", { name: "Export this period" }));

    expect(await screen.findByText("The export did not finish. Try it again.")).toBeTruthy();
  });
});
