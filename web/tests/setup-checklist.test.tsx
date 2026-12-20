// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { QueryClient, QueryClientProvider } from "../apps/console/src/queries";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { OverviewResponse, SetupStep } from "@grdr/api";
import { GrdrThemeProvider } from "@grdr/ui";
import { HomePage } from "../apps/console/src/pages/HomePage";
import { SetupChecklist, setupProgress } from "../apps/console/src/pages/SetupChecklist";

const STEPS: SetupStep[] = [
  { id: "enrol-devices", label: "Connect a machine", done: false, detail: "No machine has reported yet.", action: "inventory.devices.add" },
  { id: "confirm-mode", label: "Confirm the install mode", done: true, detail: "The install mode is confirmed.", action: "setup" },
  { id: "prove-hook", label: "Prove a hook fires", done: false, detail: "No hook has fired yet.", action: "not-a-route" },
];

const EMPTY_OVERVIEW = {
  server_status: "healthy",
  total_devices: 0,
  online_devices: 0,
  total_agents: 0,
  total_mcp_servers: 0,
  active_sessions: 0,
  pending_approvals: 0,
  open_findings: 0,
  open_incidents: 0,
  kill_switch: { state: "inactive", reason: "" },
  tiles: [],
  setup_steps: STEPS,
} as unknown as OverviewResponse;

describe("setup checklist", () => {
  it("counts only steps the server marked done", () => {
    expect(setupProgress(STEPS)).toEqual({ done: 1, total: 3, pct: 33 });
    expect(setupProgress([])).toEqual({ done: 0, total: 0, pct: 0 });
  });

  it("opens a pending step's route and offers no button for an unknown route", () => {
    const onNavigate = vi.fn();
    render(
      <GrdrThemeProvider>
        <SetupChecklist steps={STEPS} onNavigate={onNavigate} />
      </GrdrThemeProvider>,
    );
    const buttons = screen.getAllByRole("button");
    expect(buttons).toHaveLength(1);
    fireEvent.click(buttons[0]);
    expect(onNavigate).toHaveBeenCalledWith("inventory.devices.add");
    expect(screen.getAllByText("Done")).toHaveLength(1);
  });

  it("offers no link to the page that already shows the list", () => {
    render(
      <GrdrThemeProvider>
        <SetupChecklist
          steps={[{ ...STEPS[0], action: "setup" }]}
          onNavigate={() => undefined}
          currentRoute="setup"
        />
      </GrdrThemeProvider>,
    );
    expect(screen.queryAllByRole("button")).toHaveLength(0);
  });

  it("shows the home setup card and an unmeasured boundary when no machine is enrolled", () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <GrdrThemeProvider>
          <HomePage
            overview={EMPTY_OVERVIEW}
            devices={[]}
            packs={[]}
            approvals={[]}
            findings={[]}
            onNavigate={() => undefined}
            onOpenEntity={() => undefined}
            onDecideApproval={async () => undefined}
          />
        </GrdrThemeProvider>
      </QueryClientProvider>,
    );
    expect(screen.getByText("1 of 3 done")).toBeTruthy();
    expect(screen.getByText("Boundary not measured")).toBeTruthy();
    expect(screen.queryByText(/0 of 0/)).toBeNull();
    expect(screen.queryByText("0%")).toBeNull();
  });
});
