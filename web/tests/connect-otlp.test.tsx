// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CONNECT_PATHS, setApiToken } from "@grdr/api";
import { ConnectSection } from "../apps/console/src/pages/ConnectSection";

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

function serveConnectConfig(otlp: Record<string, unknown>) {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const path = (typeof input === "string" ? input : input.toString()).split("?")[0] ?? "";
    if (path === CONNECT_PATHS.getConnectConfig) {
      return json({
        serverOrigin: "https://guardrails.example.com:8443",
        installers: [],
        deploymentKeys: [],
        integrations: [],
        otlp,
      });
    }
    if (path === CONNECT_PATHS.listDeviceAdmissions) return json({ admissions: [] });
    return json({});
  });
}

async function fanOutCard(): Promise<HTMLElement> {
  const heading = await screen.findByText("OTLP collector fan-out");
  const card = heading.parentElement?.parentElement?.parentElement;
  if (!card) throw new Error("fan-out card not found");
  return card;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  setApiToken("");
});

describe("OTLP collector fan-out", () => {
  it("reads Disabled with no spans when the server has no active fan-out", async () => {
    setApiToken("console-token");
    serveConnectConfig({
      enabled: false,
      grpcPort: 0,
      httpPort: 0,
      bindAddress: "",
      downstreamTargets: [],
      loopbackOnly: false,
      acceptedSpans24h: 0,
    });
    render(<ConnectSection />);

    const card = await fanOutCard();
    await waitFor(() => expect(card.textContent).toContain("Disabled"));
    expect(card.textContent).toContain("Accepted spans (24h)");
    expect(card.textContent).toMatch(/Accepted spans \(24h\)0/);
    expect(card.textContent).not.toContain("OTLP gRPC endpoint");
    expect(card.textContent).not.toContain("OTLP HTTP endpoint");
    expect(card.textContent).toContain("No downstream collectors configured yet");
  });

  it("shows the live span count and the collectors when fan-out is active", async () => {
    setApiToken("console-token");
    serveConnectConfig({
      enabled: true,
      grpcPort: 0,
      httpPort: 8443,
      bindAddress: "guardrails.example.com",
      downstreamTargets: ["https://otel.example:4318"],
      loopbackOnly: false,
      acceptedSpans24h: 12345,
    });
    render(<ConnectSection />);

    const card = await fanOutCard();
    await waitFor(() => expect(card.textContent).toContain("Active"));
    expect(card.textContent).not.toContain("Disabled");
    expect(card.textContent).toContain(`${(12345).toLocaleString()}`);
    expect(card.textContent).toContain("guardrails.example.com:8443");
    expect(card.textContent).toContain("https://otel.example:4318");
    expect(card.textContent).not.toContain("OTLP gRPC endpoint");
  });
});
