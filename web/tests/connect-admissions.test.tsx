// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CONNECT_PATHS, setApiToken } from "@grdr/api";
import { ConnectAdmissionsSection } from "../apps/console/src/pages/ConnectAdmissionsSection";

const WAITING = {
  deviceId: "dev-7f3a",
  hostname: "finance-laptop-12",
  deploymentKeyId: "key-finance",
  deploymentKeyLabel: "Finance Pilot",
  os: "macos",
};

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

function installQueue() {
  const calls: Array<{
    path: string;
    body: Record<string, unknown>;
    preview: string | null;
    nonce: string | null;
    confirm: string | null;
  }> = [];
  let waiting = [WAITING];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const path = (typeof input === "string" ? input : input.toString()).split("?")[0] ?? "";
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    const headers = new Headers(init?.headers);
    const preview = headers.get("X-Grdr-Confirm-Preview");
    calls.push({
      path,
      body,
      preview,
      nonce: headers.get("X-Grdr-Confirm-Nonce"),
      confirm: headers.get("X-Grdr-Confirm"),
    });
    if (preview === "true") return json({ nonce: "cn-admit-1" });
    if (path === CONNECT_PATHS.listDeviceAdmissions) return json({ admissions: waiting });
    if (path === CONNECT_PATHS.approveDeviceAdmission || path === CONNECT_PATHS.releaseDevice) {
      waiting = [];
      return json({ admission: WAITING });
    }
    return json({});
  });
  return calls;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  setApiToken("");
});

describe("admission queue", () => {
  it("approves a waiting machine only after the person confirms", async () => {
    setApiToken("console-token");
    const calls = installQueue();
    render(<ConnectAdmissionsSection />);

    await waitFor(() => expect(screen.getByText("finance-laptop-12")).toBeTruthy());
    expect(screen.getByText("Finance Pilot")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    expect(calls.some((c) => c.path === CONNECT_PATHS.approveDeviceAdmission)).toBe(false);
    await waitFor(() => expect(screen.getByText("Approve this machine")).toBeTruthy());
    fireEvent.click(screen.getAllByRole("button", { name: "Approve" }).at(-1)!);

    await waitFor(() => expect(screen.getByText("No machines waiting")).toBeTruthy());
    const approve = calls.find(
      (c) => c.path === CONNECT_PATHS.approveDeviceAdmission && c.preview === null,
    );
    expect(approve?.body).toEqual({ deviceId: "dev-7f3a" });
    expect(approve?.nonce).toBe("cn-admit-1");
    expect(approve?.confirm).toBeNull();
  });

  it("declining releases the machine", async () => {
    setApiToken("console-token");
    const calls = installQueue();
    render(<ConnectAdmissionsSection />);

    await waitFor(() => expect(screen.getByText("finance-laptop-12")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Decline" }));
    await waitFor(() => expect(screen.getByText("Decline this machine")).toBeTruthy());
    fireEvent.click(screen.getAllByRole("button", { name: "Decline" }).at(-1)!);

    await waitFor(() => expect(screen.getByText("No machines waiting")).toBeTruthy());
    const release = calls.find((c) => c.path === CONNECT_PATHS.releaseDevice && c.preview === null);
    expect(release?.body).toEqual({ deviceId: "dev-7f3a" });
    expect(release?.nonce).toBe("cn-admit-1");
    expect(release?.confirm).toBeNull();
  });
});
