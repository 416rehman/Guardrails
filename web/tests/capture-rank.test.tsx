// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { describe, expect, it } from "vitest";
import { captureRank, isCaptureLevelWidening, type OperatorRuntimeConfig } from "@grdr/api";
import { isRuntimeConfigWidening } from "../apps/operator/src/operatorFormat";

const LEVELS = [
  { value: "metadata", label: "Metadata only" },
  { value: "redacted_arguments", label: "Redacted arguments" },
  { value: "full_content", label: "Full content" },
];

const BASE_CONFIG: OperatorRuntimeConfig = {
  revision_id: "rev-1",
  version: 1,
  capture_level: "metadata",
  privacy_profile: "standard",
  retention_preset: "default",
  hot_days: 30,
  activity_days: 30,
  decision_days: 90,
  audit_days: 365,
  otlp_enabled: false,
  release_channel: "stable",
  summary: "",
};

describe("shared capture rank and widening helpers", () => {
  it("returns null rank for unknown values or empty option lists", () => {
    expect(captureRank([], "metadata")).toBeNull();
    expect(captureRank(LEVELS, "future_level")).toBeNull();
    expect(captureRank(LEVELS, "metadata")).toBe(0);
    expect(captureRank(LEVELS, "full_content")).toBe(2);
  });

  it("fails closed when options are empty or either level is unknown", () => {
    expect(isCaptureLevelWidening([], "metadata", "metadata")).toBe(true);
    expect(isCaptureLevelWidening(LEVELS, "unknown", "metadata")).toBe(true);
    expect(isCaptureLevelWidening(LEVELS, "metadata", "unknown")).toBe(true);
    expect(isCaptureLevelWidening(LEVELS, "unknown", "unknown")).toBe(true);
  });

  it("compares known levels strictly from private to permissive", () => {
    expect(isCaptureLevelWidening(LEVELS, "metadata", "metadata")).toBe(false);
    expect(isCaptureLevelWidening(LEVELS, "full_content", "metadata")).toBe(false);
    expect(isCaptureLevelWidening(LEVELS, "metadata", "redacted_arguments")).toBe(true);
    expect(isCaptureLevelWidening(LEVELS, "redacted_arguments", "full_content")).toBe(true);
  });

  it("fails closed in isRuntimeConfigWidening on empty options or unknown levels", () => {
    expect(
      isRuntimeConfigWidening(
        BASE_CONFIG,
        { capture_level: "metadata", privacy_profile: "standard", otlp_enabled: false },
        [],
      ),
    ).toBe(true);
    expect(
      isRuntimeConfigWidening(
        BASE_CONFIG,
        { capture_level: "unknown", privacy_profile: "standard", otlp_enabled: false },
        LEVELS,
      ),
    ).toBe(true);
    expect(
      isRuntimeConfigWidening(
        { ...BASE_CONFIG, capture_level: "full_content" },
        undefined,
        [],
      ),
    ).toBe(true);
    expect(
      isRuntimeConfigWidening(
        { ...BASE_CONFIG, capture_level: "full_content" },
        undefined,
        LEVELS,
      ),
    ).toBe(false);
    expect(
      isRuntimeConfigWidening(
        { ...BASE_CONFIG, capture_level: "metadata" },
        undefined,
        LEVELS,
      ),
    ).toBe(true);
  });
});
