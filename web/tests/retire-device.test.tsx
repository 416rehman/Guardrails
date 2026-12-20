// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CONNECT_PATHS, setApiToken } from "@grdr/api";
import { DeviceRetireDialog } from "../apps/console/src/pages/DeviceRetireDialog";

type Call = {
  path: string;
  body: Record<string, unknown>;
  preview: string | null;
  nonce: string | null;
  typed: string | null;
  idempotencyKey: string | null;
};

function isDisabled(name: string): boolean {
  const button = screen.getByRole("button", { name }) as HTMLButtonElement;
  return button.disabled || button.getAttribute("aria-disabled") === "true";
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function installServer(expectedTyped: string, retireStatus = 200) {
  const calls: Call[] = [];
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
      typed: headers.get("X-Grdr-Confirm-Typed"),
      idempotencyKey: headers.get("Idempotency-Key"),
    });
    if (preview === "true") {
      return json({
        nonce: "cn-retire-1",
        confirm_class: "typed",
        method: "RetireDevice",
        request_digest: "digest",
        expected_typed_name: expectedTyped,
        summary: "Retire",
      });
    }
    if (retireStatus !== 200) {
      return json({ code: "permission_denied", message: "Not allowed to retire machines." }, retireStatus);
    }
    return json({ retiredDeviceIds: body.deviceIds });
  });
  return calls;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  setApiToken("");
});

describe("retire dialog", () => {
  it("retires only after the person types what the server asks for", async () => {
    setApiToken("console-token");
    const calls = installServer("dev-7f3a");
    const onRetired = vi.fn();
    render(<DeviceRetireDialog deviceIds={["dev-7f3a"]} onClose={() => {}} onRetired={onRetired} />);

    await waitFor(() => expect(screen.getByLabelText("Type to confirm")).toBeTruthy());
    expect(isDisabled("Retire")).toBe(true);

    fireEvent.change(screen.getByLabelText("Type to confirm"), { target: { value: "dev-other" } });
    expect(isDisabled("Retire")).toBe(true);
    expect(calls.some((c) => c.preview === null)).toBe(false);

    fireEvent.change(screen.getByLabelText("Type to confirm"), { target: { value: "dev-7f3a" } });
    fireEvent.click(screen.getByRole("button", { name: "Retire" }));

    await waitFor(() => expect(onRetired).toHaveBeenCalledWith(["dev-7f3a"]));
    const retired = calls.find((c) => c.path === CONNECT_PATHS.retireDevice && c.preview === null);
    expect(retired?.body).toEqual({ deviceIds: ["dev-7f3a"] });
    expect(retired?.nonce).toBe("cn-retire-1");
    expect(retired?.typed).toBe("dev-7f3a");
  });

  it("asks for the count when several machines are selected", async () => {
    setApiToken("console-token");
    const calls = installServer("2 devices");
    render(<DeviceRetireDialog deviceIds={["a", "b"]} onClose={() => {}} onRetired={() => {}} />);

    await waitFor(() => expect(screen.getByText("Retire 2 machines")).toBeTruthy());
    await waitFor(() => expect(screen.getByLabelText("Type to confirm")).toBeTruthy());
    const preview = calls.find((c) => c.preview === "true");
    expect(preview?.body).toEqual({ deviceIds: ["a", "b"] });
  });

  it("keeps the dialog open, says why, and reuses the same Idempotency-Key on retry", async () => {
    setApiToken("console-token");
    const calls = installServer("dev-7f3a", 403);
    const onRetired = vi.fn();
    render(<DeviceRetireDialog deviceIds={["dev-7f3a"]} onClose={() => {}} onRetired={onRetired} />);

    await waitFor(() => expect(screen.getByLabelText("Type to confirm")).toBeTruthy());
    fireEvent.change(screen.getByLabelText("Type to confirm"), { target: { value: "dev-7f3a" } });
    fireEvent.click(screen.getByRole("button", { name: "Retire" }));

    await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());
    expect(onRetired).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Retire" }));
    await waitFor(() =>
      expect(calls.filter((c) => c.path === CONNECT_PATHS.retireDevice && c.preview === null)).toHaveLength(2),
    );
    const submits = calls.filter((c) => c.path === CONNECT_PATHS.retireDevice && c.preview === null);
    expect(submits[0]?.idempotencyKey).toBeTruthy();
    expect(submits[1]?.idempotencyKey).toBe(submits[0]?.idempotencyKey);
  });

  it("preserves device IDs containing newlines without splitting them", async () => {
    setApiToken("console-token");
    const ids = ["dev-line1\nline2", "dev-second"];
    const calls = installServer("2 devices");
    const onRetired = vi.fn();
    render(<DeviceRetireDialog deviceIds={ids} onClose={() => {}} onRetired={onRetired} />);

    await waitFor(() => expect(screen.getByText("Retire 2 machines")).toBeTruthy());
    await waitFor(() => expect(screen.getByLabelText("Type to confirm")).toBeTruthy());
    const preview = calls.find((c) => c.preview === "true");
    expect(preview?.body).toEqual({ deviceIds: ids });
    fireEvent.change(screen.getByLabelText("Type to confirm"), { target: { value: "2 devices" } });
    fireEvent.click(screen.getByRole("button", { name: "Retire" }));
    await waitFor(() => expect(onRetired).toHaveBeenCalledWith(ids));
    const submit = calls.find((c) => c.preview === null);
    expect(submit?.body).toEqual({ deviceIds: ids });
    expect(submit?.idempotencyKey).toBeTruthy();
  });
});
