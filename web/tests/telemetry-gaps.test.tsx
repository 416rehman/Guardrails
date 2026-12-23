// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { GrdrThemeProvider } from "@grdr/ui";
import { DeviceTelemetryCell } from "../apps/console/src/pages/DeviceTelemetryCell";
import { normDevice } from "../packages/api/src/normalize";

function renderCell(raw: Record<string, unknown>) {
  render(
    <GrdrThemeProvider>
      <DeviceTelemetryCell device={normDevice({ id: "dev-1", hostname: "devbox", ...raw })} />
    </GrdrThemeProvider>,
  );
}

describe("device activity record", () => {
  it("says what is missing and how far the record is complete", () => {
    renderCell({
      telemetryCompleteThrough: 2,
      openGapCount: 1,
      telemetryGaps: [
        {
          epoch: 1,
          lane: "LANE_DECISION",
          startSeq: 3,
          endSeq: 3,
          status: "TELEMETRY_GAP_STATUS_OPEN",
          detectedAt: "2026-12-01T10:00:00Z",
        },
      ],
    });
    expect(screen.getByText("1 open gap")).toBeTruthy();
    expect(screen.getByText("Complete through record 2")).toBeTruthy();
    expect(screen.getByText("decision lane, record 3 missing")).toBeTruthy();
  });

  it("shows the reason a machine gave for lost records", () => {
    renderCell({
      telemetryCompleteThrough: 9,
      openGapCount: 0,
      telemetryGaps: [
        {
          epoch: 1,
          lane: "LANE_SPINE",
          startSeq: 3,
          endSeq: 5,
          status: "TELEMETRY_GAP_STATUS_EXPLAINED",
          reason: "GAP_REASON_SPOOL_FULL",
          detectedAt: "2026-12-01T10:00:00Z",
        },
      ],
    });
    expect(screen.getByText("Complete, with explained gaps")).toBeTruthy();
    expect(
      screen.getByText("spine lane, records 3 to 5 lost: Local storage was full"),
    ).toBeTruthy();
  });

  it("does not call a machine that never reported complete", () => {
    renderCell({});
    expect(screen.getByText("Nothing received yet")).toBeTruthy();
    expect(screen.queryByText("Complete")).toBeNull();
  });

  it("shows custom GAP_REASON_OTHER text as plain text", () => {
    renderCell({
      telemetryCompleteThrough: 4,
      openGapCount: 0,
      telemetryGaps: [
        {
          epoch: 1,
          lane: "LANE_DECISION",
          startSeq: 2,
          endSeq: 2,
          status: "TELEMETRY_GAP_STATUS_EXPLAINED",
          reason: "GAP_REASON_OTHER",
          reasonOther: "<img src=x> disk reset",
          detectedAt: "2026-12-01T10:00:00Z",
        },
      ],
    });
    expect(
      screen.getByText("decision lane, record 2 lost: <img src=x> disk reset"),
    ).toBeTruthy();
  });
});
