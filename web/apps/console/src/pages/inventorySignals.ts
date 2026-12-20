// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { ARTIFACT_RISK_FLAG_VALUES, enumProtoValue } from "@grdr/api";

export const SIGNAL_ALL = "all";
export const SIGNAL_FLAGGED = "flagged";
export const SIGNAL_CLEAN = "clean";

/** The AIP-160 clause for a risk signal choice; one flag by its wire name, or any/no flag. */
export function signalClause(signal: string): string | null {
  switch (signal) {
    case SIGNAL_ALL:
      return null;
    case SIGNAL_FLAGGED:
      return "risk_flags:*";
    case SIGNAL_CLEAN:
      return "NOT risk_flags:*";
    default: {
      const entry = ARTIFACT_RISK_FLAG_VALUES.entries.find((e) => e.wireName === signal);
      return entry ? `risk_flags:${enumProtoValue(ARTIFACT_RISK_FLAG_VALUES, signal)}` : null;
    }
  }
}
