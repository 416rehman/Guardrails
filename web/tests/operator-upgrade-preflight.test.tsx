// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { CompatCheckEntry } from "@grdr/api";
import { OperatorUpgradePreflight } from "../apps/operator/src/OperatorUpgradePreflight";

const BLOCKED_ROW: CompatCheckEntry = {
  component: "upgrade-path",
  current_version: "0.1.0",
  target_version: "0.4.0",
  supported_range: "max +2 / -1 minors (line 0.1)",
  status: "incompatible",
  agreed_capabilities: [],
  warnings: [],
  remediation: "Follow approved stepped hops: 0.1.0 -> 0.3.0 -> 0.4.0",
};

function renderPreflight(props: { target: string; compatible: boolean; rows: CompatCheckEntry[] }) {
  return render(
    <OperatorUpgradePreflight
      targetVersion={props.target}
      onChangeTargetVersion={() => undefined}
      overallCompatible={props.compatible}
      opTargetVersion={props.target}
      preflightMatrix={props.rows}
      busy={false}
      onRunPreflight={() => undefined}
    />,
  );
}

describe("operator upgrade preflight", () => {
  afterEach(cleanup);

  it("claims nothing before an operator chooses a target", () => {
    renderPreflight({ target: "", compatible: false, rows: [] });
    expect(screen.getByText("No target chosen")).toBeTruthy();
    expect(screen.queryByText(/is supported from this server/)).toBeNull();
    expect(screen.queryByText(/is blocked/)).toBeNull();
  });

  it("shows a blocked target with the fix beside the failed check", () => {
    renderPreflight({ target: "0.4.0", compatible: false, rows: [BLOCKED_ROW] });
    expect(screen.getByText("v0.4.0 is blocked: see the failed checks")).toBeTruthy();
    expect(screen.getByText(BLOCKED_ROW.remediation)).toBeTruthy();
  });

  it("shows a supported target", () => {
    renderPreflight({
      target: "0.3.0",
      compatible: true,
      rows: [{ ...BLOCKED_ROW, status: "compatible", target_version: "0.3.0", remediation: "Transition allowed" }],
    });
    expect(screen.getByText("v0.3.0 is supported from this server")).toBeTruthy();
  });
});
