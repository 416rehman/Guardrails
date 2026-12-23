// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it } from "vitest";
import { createTraceSource } from "@grdr/api";
import brandManifest from "./embed/brand.json";
import { EmbedHost } from "./embed/EmbedHost";

const SESSION = {
  id: "ses_host_1",
  deviceId: "dev_1",
  deviceName: "build-01",
  agentName: "claude-code",
  totalActions: 2,
  blockedCount: 1,
};

function reply(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
}

function fakeServer() {
  const calls: { url: string; auth: string | null; body: Record<string, unknown> }[] = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    const headers = new Headers(init?.headers);
    const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    calls.push({ url: String(input), auth: headers.get("Authorization"), body });
    if (String(input).endsWith("/ListSessions")) {
      return reply({
        sessions: [SESSION],
        pageInfo: { nextPageToken: body.pageToken ? "" : "page-2", totalSizeEstimate: 2 },
      });
    }
    return reply({
      session: SESSION,
      attempts: [
        {
          id: "att_1",
          sessionId: SESSION.id,
          actionClass: "ACTION_CLASS_FILE_READ",
          target: "/etc/hosts",
          summary: "read hosts",
          durationMs: 40,
        },
      ],
      receipts: [],
      turns: [],
    });
  };
  return { calls, fetchImpl };
}

it("renders for a host with its own brand, token and server address", async () => {
  const { calls, fetchImpl } = fakeServer();
  const source = createTraceSource({
    baseUrl: "https://grdr.partner.example/",
    getToken: () => "grdr_sk_host",
    fetchImpl,
  });
  const { container } = render(<EmbedHost source={source} brand={brandManifest.tokens} />);

  await waitFor(() => expect(screen.getByText("/etc/hosts")).toBeTruthy());
  expect(screen.getByRole("button", { name: "ses_host_1" })).toBeTruthy();

  const themed = container.querySelector<HTMLElement>("[data-script]");
  expect(themed?.style.getPropertyValue("--accent-primary")).toBe("#0F766E");
  expect(themed?.style.getPropertyValue("--bg-surface")).toBe("#FAFAF7");

  expect(calls.every((c) => c.url.startsWith("https://grdr.partner.example/grdr.api."))).toBe(true);
  expect(calls.every((c) => c.auth === "Bearer grdr_sk_host")).toBe(true);
  expect(calls.map((c) => c.url.split("/").pop())).toEqual(["ListSessions", "GetSession"]);
});

it("pages sessions with the token the server returned", async () => {
  const { calls, fetchImpl } = fakeServer();
  const source = createTraceSource({ baseUrl: "https://grdr.partner.example", getToken: () => "t", fetchImpl });
  render(<EmbedHost source={source} brand={brandManifest.tokens} />);

  const next = await screen.findByRole("button", { name: "Next page" });
  await waitFor(() => expect((next as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(next);
  await waitFor(() => expect(calls.some((c) => c.body.pageToken === "page-2")).toBe(true));
});
