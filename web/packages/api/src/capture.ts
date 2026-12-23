// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ConfigOption } from "./types-surfaces";

/** Zero-based privacy rank of `value` in `options`, or `null` when unknown. */
export function captureRank(options: readonly ConfigOption[], value: string): number | null {
  const position = options.findIndex((opt) => opt.value === value);
  return position < 0 ? null : position;
}

/**
 * True when moving from `currentValue` to `candidateValue` widens capture depth.
 * Fails closed (`true`) when `options` is empty or either level is unknown.
 */
export function isCaptureLevelWidening(
  options: readonly ConfigOption[],
  currentValue: string,
  candidateValue: string,
): boolean {
  if (options.length === 0) {
    return true;
  }
  const currentRank = captureRank(options, currentValue);
  const candidateRank = captureRank(options, candidateValue);
  if (currentRank === null || candidateRank === null) {
    return true;
  }
  return candidateRank > currentRank;
}
