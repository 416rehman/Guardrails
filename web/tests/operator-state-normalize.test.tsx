// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { describe, expect, it } from "vitest";
import { normOperatorState } from "../packages/api/src/normalize-surfaces";

describe("operator state from a server that measured nothing", () => {
  const empty = normOperatorState({
    targets: [
      {
        id: "target-relational",
        name: "Relational store",
        status: "TARGET_HEALTH_STATUS_UNSPECIFIED",
        circuitState: "closed",
        detail: "Not checked yet. Run a probe to check this target.",
      },
    ],
  });

  it("invents no target version and no compatibility verdict", () => {
    expect(empty.target_version).toBe("");
    expect(empty.overall_compatible).toBe(false);
    expect(empty.preflight_matrix).toEqual([]);
    expect(empty.drills).toEqual([]);
  });

  it("shows an unprobed target as unchecked, never healthy", () => {
    expect(empty.targets[0]?.status).toBe("unchecked");
    expect(empty.targets[0]?.latency_ms).toBe(0);
  });

  it("keeps a measured status and treats an unknown compatibility status as a blocker", () => {
    const state = normOperatorState({
      targets: [{ id: "t", status: "TARGET_HEALTH_STATUS_DEGRADED" }],
      preflightMatrix: [{ component: "c", status: "COMPAT_OUTCOME_KIND_UNSPECIFIED" }],
    });
    expect(state.targets[0]?.status).toBe("degraded");
    expect(state.preflight_matrix[0]?.status).toBe("incompatible");
  });
});
