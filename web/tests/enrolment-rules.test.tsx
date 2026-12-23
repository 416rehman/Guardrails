// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { QueryClient, QueryClientProvider } from "../apps/console/src/queries";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setApiToken } from "@grdr/api";
import { EnrolmentRulesSection } from "../apps/console/src/pages/EnrolmentRulesSection";

const SERVICE = "/grdr.api.connect.v1alpha1.ConnectService";

const RULE = {
  id: "enr_1",
  name: "Release pipelines",
  description: "Main branch builds",
  kind: "workload_oidc",
  source: "git_hub_actions_oidc",
  issuer: "https://token.actions.githubusercontent.com",
  claim_matchers: [{ claim: "repository", value: "org/app", operator: "exact" }],
  created_at: "2026-12-18T10:00:00Z",
  total_joins: 2,
  last_joins: [
    {
      device_id: "dev-gha-1",
      hostname: "gha-runner",
      identity_summary: "https://token.actions.githubusercontent.com",
      subject: "repo:org/app:ref:refs/heads/main",
      key_id: "wk_1",
      joined_at: "2026-12-18T11:00:00Z",
    },
  ],
};

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
}

function install(initial: unknown[]) {
  let rules = initial;
  const calls: Array<{ path: string; body: Record<string, unknown> }> = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const path = (typeof input === "string" ? input : input.toString()).split("?")[0] ?? "";
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    calls.push({ path, body });
    if (path === `${SERVICE}/ListEnrolmentRules`) {
      return json({
        rules,
        trusted_issuers: ["https://token.actions.githubusercontent.com"],
        hardware_roots: [],
        hardware_vendors: [{ id: "tpm2", reports_model: true }],
      });
    }
    if (path === `${SERVICE}/DeleteEnrolmentRule`) {
      rules = [];
      return json({ deleted_id: "enr_1" });
    }
    if (path === `${SERVICE}/CreateEnrolmentRule`) {
      rules = [RULE];
      return json({ rule: RULE });
    }
    return json({});
  });
  return calls;
}

function renderSection() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <EnrolmentRulesSection onSelectDevice={() => undefined} />
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  setApiToken("");
});

describe("enrolment rules", () => {
  it("lists each rule with what it admits and its last joins", async () => {
    setApiToken("console-token");
    install([RULE]);
    renderSection();
    await waitFor(() => expect(screen.getByText("Release pipelines")).toBeTruthy());
    expect(screen.getByText(/repository is org\/app/)).toBeTruthy();
    expect(screen.getByText("2 joined")).toBeTruthy();
    expect(screen.getByText("gha-runner")).toBeTruthy();
    expect(screen.getByText(/repo:org\/app:ref:refs\/heads\/main/)).toBeTruthy();
  });

  it("says plainly that nothing can join on its own yet", async () => {
    setApiToken("console-token");
    install([]);
    renderSection();
    await waitFor(() => expect(screen.getByText("No machine can join on its own yet")).toBeTruthy());
  });

  it("creates a workload rule from the issuer the organisation already trusts", async () => {
    setApiToken("console-token");
    const calls = install([]);
    renderSection();
    await screen.findByText("No machine can join on its own yet");
    fireEvent.click(screen.getByRole("button", { name: "New rule" }));
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Release pipelines" } });
    fireEvent.change(screen.getByLabelText("Value"), { target: { value: "org/app" } });
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }));
    await waitFor(() => expect(calls.some((c) => c.path === `${SERVICE}/CreateEnrolmentRule`)).toBe(true));
    const created = calls.find((c) => c.path === `${SERVICE}/CreateEnrolmentRule`);
    expect(created?.body).toMatchObject({
      name: "Release pipelines",
      kind: "workload_oidc",
      source: "git_hub_actions_oidc",
      issuer: "https://token.actions.githubusercontent.com",
      claim_matchers: [{ claim: "repository", value: "org/app", "operator": "exact" }],
    });
    await waitFor(() => expect(screen.getByText("Release pipelines")).toBeTruthy());
  });

  it("deletes a rule only after the person confirms", async () => {
    setApiToken("console-token");
    const calls = install([RULE]);
    renderSection();
    await waitFor(() => expect(screen.getByRole("button", { name: "Delete" })).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    expect(calls.some((c) => c.path === `${SERVICE}/DeleteEnrolmentRule`)).toBe(false);
    fireEvent.click(await screen.findByRole("button", { name: "Delete rule" }));
    await waitFor(() => expect(screen.getByText("No machine can join on its own yet")).toBeTruthy());
    expect(calls.find((c) => c.path === `${SERVICE}/DeleteEnrolmentRule`)?.body).toEqual({ id: "enr_1" });
  });
});
