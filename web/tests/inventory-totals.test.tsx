// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import { api, type InventorySummary, type PagedResult } from "@grdr/api";
import { GrdrThemeProvider } from "@grdr/ui";
import { QueryClient, QueryClientProvider } from "../apps/console/src/queries";
import { InventoryAgentsSection } from "../apps/console/src/pages/InventoryAgentsSection";
import { InventoryEndpointsSection } from "../apps/console/src/pages/InventoryEndpointsSection";
import { InventoryMcpAndSkills } from "../apps/console/src/pages/InventoryMcpAndSkills";
import { SkillsAndRulesView } from "../apps/console/src/pages/InventorySkillsSection";
import { signalClause } from "../apps/console/src/pages/inventorySignals";

const FLEET: InventorySummary = {
  device_count: 500,
  online_device_count: 333,
  agent_count: 1000,
  agent_discovery_only_count: 450,
  agent_hook_count: 350,
  agent_sandboxed_count: 200,
  mcp_server_count: 500,
  mcp_pinned_count: 125,
  mcp_stdio_count: 250,
  artifact_count: 1500,
  artifact_flagged_count: 550,
  artifact_pinned_count: 500,
  agent_kinds: [
    { kind: "claude", count: 500 },
    { kind: "cursor", count: 500 },
  ],
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function emptyPage<T>(total = 0): PagedResult<T> {
  return {
    items: [],
    page_info: {
      next_page_token: "",
      prev_page_token: "",
      total_size_estimate: total,
      has_more: false,
    },
  };
}

function renderWithProviders(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <GrdrThemeProvider>
      <QueryClientProvider client={qc}>{ui}</QueryClientProvider>
    </GrdrThemeProvider>,
  );
}

function tile(region: HTMLElement, title: string): HTMLElement {
  const card = within(region).getByText(title).closest(".fleet-card");
  if (!(card instanceof HTMLElement)) throw new Error(`no tile titled ${title}`);
  return card;
}

describe("inventory totals come from the server", () => {
  it("shows artifact totals for the whole fleet, not for the loaded page", async () => {
    vi.spyOn(api, "getInventorySummary").mockResolvedValue(FLEET);
    vi.spyOn(api, "listArtifactsPage").mockResolvedValue(emptyPage(550));
    renderWithProviders(<SkillsAndRulesView globalQuery="" onSelectDevice={() => {}} />);

    const strip = await screen.findByLabelText("Skills and rules summary");
    await waitFor(() => {
      expect(within(tile(strip, "Discovered artifacts")).getByText("1500")).toBeTruthy();
    });
    const risk = tile(strip, "Risk signals");
    expect(within(risk).getByText("550")).toBeTruthy();
    expect(within(risk).getByText("950 clean artifacts")).toBeTruthy();
    const pinned = tile(strip, "Digest pinned");
    expect(within(pinned).getByText("500")).toBeTruthy();
    expect(within(pinned).getByText("1000 unpinned")).toBeTruthy();
  });

  it("sends the risk signal choice to the server instead of filtering a loaded page", async () => {
    vi.spyOn(api, "getInventorySummary").mockResolvedValue(FLEET);
    const listSpy = vi.spyOn(api, "listArtifactsPage").mockResolvedValue(emptyPage(950));
    renderWithProviders(
      <SkillsAndRulesView
        globalQuery=""
        onSelectDevice={() => {}}
        urlSearch={{ signal: "clean" }}
      />,
    );
    await waitFor(() => expect(listSpy).toHaveBeenCalled());
    expect(listSpy.mock.calls.at(-1)?.[0]?.filter).toBe("NOT risk_signals:*");
    await screen.findByText("Skills, rules & plugins (950)");
  });

  it("maps every risk signal to one server clause", () => {
    expect(signalClause("all")).toBeNull();
    expect(signalClause("flagged")).toBe("risk_signals:*");
    expect(signalClause("clean")).toBe("NOT risk_signals:*");
    expect(signalClause("has-scripts")).toBe("risk_signals:has-scripts");
    expect(signalClause("-leading-dash")).toBeNull();
    expect(signalClause("not_a_flag")).toBeNull();
  });

  it("shows MCP server totals from the summary", async () => {
    vi.spyOn(api, "getInventorySummary").mockResolvedValue(FLEET);
    vi.spyOn(api, "listMcpServersPage").mockResolvedValue(emptyPage());
    renderWithProviders(
      <InventoryMcpAndSkills mode="mcps" globalQuery="" onSelectDevice={() => {}} />,
    );
    const strip = await screen.findByLabelText("MCP server summary");
    await waitFor(() => {
      const total = tile(strip, "Discovered MCP servers");
      expect(within(total).getByText("500")).toBeTruthy();
      expect(within(total).getByText("Across 500 endpoints")).toBeTruthy();
    });
    expect(within(tile(strip, "Digest pinning")).getByText("125 pinned")).toBeTruthy();
    expect(within(tile(strip, "Transport mix")).getByText("250 stdio")).toBeTruthy();
  });

  it("counts agents by hook and containment state", async () => {
    vi.spyOn(api, "getInventorySummary").mockResolvedValue(FLEET);
    vi.spyOn(api, "listAgentsPage").mockResolvedValue(emptyPage());
    renderWithProviders(<InventoryAgentsSection globalQuery="" onSelectDevice={() => {}} />);
    const strip = await screen.findByLabelText("Agent fleet summary");
    await waitFor(() => {
      expect(within(tile(strip, "Discovered agents")).getByText("1000")).toBeTruthy();
    });
    expect(within(tile(strip, "Distinct harnesses")).getByText("2")).toBeTruthy();
    expect(within(tile(strip, "Boundary protected")).getByText("200")).toBeTruthy();
    const hooked = tile(strip, "Hook, no boundary");
    expect(within(hooked).getByText("350")).toBeTruthy();
    expect(within(hooked).getByText("450 discovery only")).toBeTruthy();
  });

  it("splits the endpoint protection breakdown into sandboxed, hook and discovery only", async () => {
    vi.spyOn(api, "getInventorySummary").mockResolvedValue(FLEET);
    vi.spyOn(api, "listDevicesPage").mockResolvedValue(emptyPage());
    renderWithProviders(
      <InventoryEndpointsSection
        devices={[]}
        searchQuery=""
        agentFilter="all"
        selectedDeviceId={null}
        onAgentFilterChange={() => {}}
        onSelectDevice={() => {}}
        onNavigatePage={() => {}}
      />,
    );
    const strip = await screen.findByLabelText("Fleet telemetry distribution");
    await waitFor(() => {
      expect(
        within(tile(strip, "Protection breakdown")).getByText(
          "200 Sandboxed · 350 Hook · 450 Discovery only",
        ),
      ).toBeTruthy();
    });
    expect(within(tile(strip, "Active endpoints")).getByText("333 online")).toBeTruthy();
    expect(within(tile(strip, "Active endpoints")).getByText("167 dormant")).toBeTruthy();
    expect(within(tile(strip, "Discovered MCP servers")).getByText("500")).toBeTruthy();
    expect(screen.queryByText(/Hook only/)).toBeNull();
  });

  it("does not draw a failed lookup as zero", async () => {
    vi.spyOn(api, "getInventorySummary").mockRejectedValue(new Error("unreachable"));
    vi.spyOn(api, "listMcpServersPage").mockResolvedValue(emptyPage());
    renderWithProviders(
      <InventoryMcpAndSkills mode="mcps" globalQuery="" onSelectDevice={() => {}} />,
    );
    const strip = await screen.findByLabelText("MCP server summary");
    await waitFor(() => {
      expect(within(tile(strip, "Discovered MCP servers")).getByText("Unavailable")).toBeTruthy();
    });
    expect(within(strip).queryByText("0")).toBeNull();
  });
});
