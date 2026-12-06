// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { INTERFACE_LIMITS } from "@grdr/i18n";
import { Quoted } from "@grdr/kit";
import { GrdrThemeProvider } from "@grdr/ui";

const CAP = INTERFACE_LIMITS.quotedMaxChars;

function view(text: string) {
  return render(
    <GrdrThemeProvider>
      <Quoted text={text} />
    </GrdrThemeProvider>,
  );
}

describe("Quoted inert-text suite", () => {
  it("uses the natural direction of the text", () => {
    const { container } = view("\u05E9\u05DC\u05D5\u05DD ls");
    expect(container.querySelector("bdi")?.getAttribute("dir")).toBe("auto");
  });

  it.each([
    ["Markdown", "[click](javascript:alert(1)) **bold** `code`"],
    ["HTML", '<a href="https://evil.example">x</a><script>alert(1)</script>'],
    ["javascript URL", "javascript:alert(document.cookie)"],
    ["homoglyphs", "p\u0430ypal.com \u0441url"],
  ])("renders %s as plain text and never as a link", (_name, payload) => {
    const { container } = view(payload);
    expect(container.querySelector("a, script, img, strong, code")).toBeNull();
    expect(container.textContent).toContain(payload);
  });

  it("shows bidi overrides and zero-width characters as visible code points", () => {
    const { container } = view("rm\u202E-rf\u200B ~/.ssh");
    const text = container.querySelector("bdi")?.textContent ?? "";
    expect(text).not.toMatch(/[\u202E\u200B]/);
    expect(text).toContain("U+202E");
    expect(text).toContain("U+200B");
    expect(container.querySelectorAll("[data-hidden-char]")).toHaveLength(2);
    expect(screen.getByRole("status").textContent).toContain("2 hidden characters shown");
    expect(screen.getAllByRole("img", { name: "Hidden character U+202E" })).toHaveLength(1);
  });

  it("raises no flag for plain text", () => {
    view("git status");
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("flags hidden characters even when they sit beyond the cap", () => {
    view(`${"a".repeat(CAP + 5)}\u202E`);
    expect(screen.getByText("1 hidden character shown")).toBeTruthy();
  });

  it("cuts 100 kB of padding to the cap and expands on request", () => {
    const padded = "x".repeat(100_000);
    const { container } = view(padded);
    expect(container.querySelector("bdi")?.textContent).toBe(`${"x".repeat(CAP)}\u2026`);
    fireEvent.click(screen.getByRole("button", { name: "Show full (100000 characters)" }));
    expect(container.querySelector("bdi")?.textContent).toBe(padded);
    fireEvent.click(screen.getByRole("button", { name: "Show less" }));
    expect(container.querySelector("bdi")?.textContent).toBe(`${"x".repeat(CAP)}\u2026`);
  });

  it("offers no expansion for text within the cap", () => {
    view("x".repeat(CAP));
    expect(screen.queryByRole("button")).toBeNull();
  });
});
