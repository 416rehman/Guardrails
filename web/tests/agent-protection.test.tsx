// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { AgentProtection } from "@grdr/api";
import { GrdrThemeProvider } from "@grdr/ui";
import {
  AgentProtectionStatus,
  hookFixCommand,
  isProtected,
} from "../apps/console/src/agentProtection";

function show(protection: AgentProtection) {
  render(
    <GrdrThemeProvider>
      <AgentProtectionStatus agent={{ kind: "claude-code", protection }} />
    </GrdrThemeProvider>,
  );
}

describe("agent protection state", () => {
  it("shows a protected agent without a fix command", () => {
    show("protected");
    expect(screen.getByText("Protected")).toBeTruthy();
    expect(screen.queryByText(/grdr hook install/)).toBeNull();
  });

  it("shows an out-of-date hook as needing repair with the one-line fix", () => {
    show("needs-repair");
    expect(screen.getByText("Needs repair")).toBeTruthy();
    expect(screen.getByText("grdr hook install --agent claude-code --apply")).toBeTruthy();
  });

  it("shows a missing hook as not protected with the install command", () => {
    show("not-protected");
    expect(screen.getByText("Not protected")).toBeTruthy();
    expect(screen.getByText(hookFixCommand({ kind: "claude-code" }))).toBeTruthy();
  });

  it("shows an agent without a hook format as such, with no command to run", () => {
    show("no-hook-format");
    expect(screen.getByText("No hook format")).toBeTruthy();
    expect(screen.queryByText(/grdr hook install/)).toBeNull();
  });

  it("counts only a working hook as protected", () => {
    expect(isProtected({ protection: "protected" })).toBe(true);
    for (const p of ["needs-repair", "not-protected", "no-hook-format"] as const) {
      expect(isProtected({ protection: p })).toBe(false);
    }
  });
});
