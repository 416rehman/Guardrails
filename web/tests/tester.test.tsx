// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CONNECT_PATHS } from "@grdr/api";
import { normDryRunVerdict } from "../packages/api/src/client-tester";
import { GrdrThemeProvider } from "@grdr/ui";
import { TesterPage } from "../apps/console/src/pages/TesterPage";

const verdictBody = {
  verdict: "step_up",
  wouldBe: "deny",
  ruleId: "essentials.credential-stores",
  packId: "essentials",
  modeApplied: "ask",
  reason: "Reading a private key needs approval.",
  nextStep: "Ask a reviewer to approve the read.",
};

const draftsBody = {
  changes: [
    { id: "pc_1", title: "Block credential reads", state: "DRAFT" },
    { id: "pc_2", title: "Old change", state: "APPLIED" },
  ],
};

function stubFetch(drafts: unknown) {
  const calls: Array<{ url: string; body: unknown }> = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
      calls.push({ url, body });
      const payload = url.includes(CONNECT_PATHS.evaluateDryRun) ? verdictBody : drafts;
      return new Response(JSON.stringify(payload), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }),
  );
  return calls;
}

function renderTester() {
  return render(
    <GrdrThemeProvider>
      <TesterPage />
    </GrdrThemeProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("policy tester", () => {
  it("tests the live policy without a session, a device or a draft", async () => {
    const calls = stubFetch({ changes: [] });
    renderTester();

    fireEvent.click(screen.getByRole("button", { name: "Test action" }));

    await screen.findByText("Reading a private key needs approval.");
    const dryRun = calls.find((call) => call.url.includes(CONNECT_PATHS.evaluateDryRun));
    expect(dryRun?.body).toEqual({
      agentName: "claude-code",
      actionClass: "file.write",
      target: ".claude/settings.json",
    });
    expect(calls.some((call) => call.url.endsWith(CONNECT_PATHS.evaluate))).toBe(false);
    expect(screen.getByText("Dry run: nothing was recorded.")).toBeTruthy();
    expect(screen.queryByText(/SHA-256/)).toBeNull();
  });

  it("offers only drafts that can still be tried and sends the chosen one", async () => {
    const calls = stubFetch(draftsBody);
    renderTester();

    fireEvent.click(await screen.findByRole("combobox", { name: "Policy to test" }));
    expect(screen.queryByRole("option", { name: "Draft: Old change" })).toBeNull();
    fireEvent.click(screen.getByRole("option", { name: "Draft: Block credential reads" }));
    fireEvent.click(screen.getByRole("button", { name: "Test action" }));

    await waitFor(() => {
      const dryRun = calls.find((call) => call.url.includes(CONNECT_PATHS.evaluateDryRun));
      expect(dryRun?.body).toMatchObject({ policyChangeId: "pc_1" });
    });
  });

  it("hides the policy choice while there is no draft", async () => {
    const calls = stubFetch({ changes: [] });
    renderTester();

    await waitFor(() => expect(calls.length).toBeGreaterThan(0));
    expect(screen.queryByRole("combobox", { name: "Policy to test" })).toBeNull();
  });

  it("surfaces draft loading errors instead of hiding them", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(JSON.stringify({ message: "Unavailable" }), {
          status: 500,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );
    renderTester();

    await screen.findByText(/Draft policy changes could not be loaded/);
  });

  it("fails closed on unknown verdicts or modes", () => {
    expect(() =>
      normDryRunVerdict({
        verdict: "VERDICT_FUTURE_UNKNOWN",
        reason: "x",
        nextStep: "y",
      }),
    ).toThrow(/Unknown verdict/);
    expect(() =>
      normDryRunVerdict({
        verdict: "VERDICT_ALLOW",
        modeApplied: "MODE_UNKNOWN",
        reason: "x",
        nextStep: "y",
      }),
    ).toThrow(/Unknown mode/);
  });
});
