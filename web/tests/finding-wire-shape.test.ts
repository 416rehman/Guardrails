// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { describe, expect, it } from "vitest";

import { normFinding } from "../packages/api/src/normalize-ops";

describe("normFinding reads grdr.finding.v1alpha1.Finding JSON", () => {
  it("takes the id from findingId and the target text from target.value", () => {
    const finding = normFinding({
      findingId: "fnd_sensor_linux_ebpf_e2e",
      deviceId: "dev-e2e-sensor",
      findingClass: "FINDING_CLASS_COVERAGE_GAP",
      severity: "FINDING_SEVERITY_HIGH",
      lifecycle: "FINDING_LIFECYCLE_OPEN",
      target: { classification: "sensor", value: "linux-ebpf" },
    });
    expect(finding.id).toBe("fnd_sensor_linux_ebpf_e2e");
    expect(finding.target).toBe("linux-ebpf");
  });

  it("does not read the retired id and string target shape", () => {
    const finding = normFinding({ id: "find-legacy", target: "linux-ebpf" });
    expect(finding.id).toBe("");
    expect(finding.target).toBe("");
  });
});
