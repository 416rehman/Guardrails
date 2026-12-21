// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ConnectConfigResponse, InstallerSpec } from "@grdr/api";
import { ConnectInstallersCard } from "../apps/console/src/pages/ConnectInstallersCard";

const ORIGIN = "https://guardrails.example.test:8443";
const DIGEST = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

function installer(platform: string, label: string, command: string): InstallerSpec {
  return {
    platform,
    label,
    version: "1.2.3",
    command,
    sha256: DIGEST,
    doctor_command: "grdr doctor",
    notes: "Place the enrolment file beside the command.",
  };
}

function config(overrides: Partial<ConnectConfigResponse>): ConnectConfigResponse {
  return {
    server_origin: ORIGIN,
    installers: [],
    deployment_keys: [],
    otlp: {
      enabled: false,
      grpc_port: 4317,
      http_port: 4318,
      bind_address: "127.0.0.1",
      downstream_targets: [],
      loopback_only: true,
      accepted_spans_24h: 0,
    },
    integrations: [],
    ...overrides,
  };
}

afterEach(cleanup);

describe("endpoint installers", () => {
  it("explains a missing server address and offers no commands", () => {
    render(
      <ConnectInstallersCard
        config={config({ server_origin: "" })}
        copiedId={null}
        onCopy={vi.fn()}
      />,
    );
    expect(screen.getByText("The server address is not configured")).toBeTruthy();
    expect(screen.getByText(/server\.public_url/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Copy install command" })).toBeNull();
  });

  it("explains an empty release manifest while showing the configured address", () => {
    render(<ConnectInstallersCard config={config({})} copiedId={null} onCopy={vi.fn()} />);
    expect(screen.getByText("No endpoint installers to list")).toBeTruthy();
    expect(screen.getByText(/server\.release_manifest/)).toBeTruthy();
    expect(screen.getByText(ORIGIN)).toBeTruthy();
  });

  it("shows the published installer with its version and digest, and copies its command", () => {
    const onCopy = vi.fn();
    const command = `curl -fsSL -o 'a.pkg' 'https://dl.example.test/a.pkg' && grdr join '${ORIGIN}'`;
    render(
      <ConnectInstallersCard
        config={config({ installers: [installer("macos", "macOS installer package", command)] })}
        copiedId={null}
        onCopy={onCopy}
      />,
    );
    expect(screen.getByText("macOS installer package v1.2.3")).toBeTruthy();
    expect(screen.getByText(command)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Copy install command" }));
    expect(onCopy).toHaveBeenCalledWith("installer-cmd", command);
    fireEvent.click(screen.getByRole("button", { name: "Copy SHA-256" }));
    expect(onCopy).toHaveBeenCalledWith("installer-sha", DIGEST);
  });

  it("offers only the platforms the release publishes and switches between its packages", () => {
    render(
      <ConnectInstallersCard
        config={config({
          installers: [
            installer("windows", "Windows installer (x86_64)", "msiexec-command"),
            installer("linux", "Debian package (x86_64)", "apt-command"),
            installer("linux", "Fedora package (x86_64)", "dnf-command"),
          ],
        })}
        copiedId={null}
        onCopy={vi.fn()}
      />,
    );
    expect(screen.getByText("msiexec-command")).toBeTruthy();
    expect(screen.queryByRole("radio", { name: /macOS/ })).toBeNull();
    fireEvent.click(screen.getByRole("radio", { name: /Linux/ }));
    expect(screen.getByText("apt-command")).toBeTruthy();
    fireEvent.click(screen.getByRole("radio", { name: "Fedora package (x86_64)" }));
    expect(screen.getByText("dnf-command")).toBeTruthy();
  });
});
