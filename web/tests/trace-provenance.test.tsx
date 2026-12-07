// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { GrdrThemeProvider } from "@grdr/ui";
import { TraceWaterfall } from "../apps/console/src/pages/TraceWaterfall";
import { normAttempt } from "../packages/api/src/normalize";

it("distinguishes unverified steps from claimed and observed steps", () => {
  const attempts = [
    normAttempt({ id: "missing" }),
    normAttempt({ id: "zero", provenance: "PROVENANCE_SOURCE_UNSPECIFIED" }),
    normAttempt({ id: "unknown", provenance: "PROVENANCE_SOURCE_FUTURE" }),
    normAttempt({ id: "claimed", provenance: "PROVENANCE_SOURCE_CLAIMED" }),
    normAttempt({ id: "observed", provenance: "PROVENANCE_SOURCE_OBSERVED" }),
  ];
  render(
    <GrdrThemeProvider>
      <TraceWaterfall
        attempts={attempts}
        receipts={[]}
        turns={[]}
        activeTurn={null}
        selectedAttemptId={null}
        onSelectTurn={() => {}}
        onSelectAttempt={() => {}}
      />
    </GrdrThemeProvider>,
  );

  const unverified = screen.getAllByText("Unverified");
  expect(unverified).toHaveLength(3);
  const unverifiedStatus = unverified[0].closest("[data-tone]");
  const observedStatus = screen.getByText("Observed OS").closest("[data-tone]");
  expect(unverifiedStatus?.getAttribute("data-tone")).toBe("neutral");
  expect(observedStatus?.getAttribute("data-tone")).toBe("allow");
  expect(unverifiedStatus?.querySelector(".lucide-circle-question-mark")).toBeTruthy();
  expect(observedStatus?.querySelector(".lucide-radar")).toBeTruthy();
  expect(screen.getByText("Claimed only")).toBeTruthy();
});

it("shows a neutral no-receipt bar instead of an Allow fallback", () => {
  const { container } = render(
    <GrdrThemeProvider>
      <TraceWaterfall
        attempts={[normAttempt({ id: "no-receipt" })]}
        receipts={[]}
        turns={[]}
        activeTurn={null}
        selectedAttemptId={null}
        onSelectTurn={() => {}}
        onSelectAttempt={() => {}}
      />
    </GrdrThemeProvider>,
  );
  const fill = container.querySelector(".trace-bar-fill") as HTMLElement;
  expect(fill.style.backgroundColor).toBe("var(--tone-neutral)");
  expect(screen.getAllByText("No receipt").length).toBeGreaterThanOrEqual(2);
  expect(container.querySelector(".trace-span-card")?.textContent).not.toContain("Allow");
});
