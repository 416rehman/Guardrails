// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

export const SIGNAL_ALL = "all";
export const SIGNAL_FLAGGED = "flagged";
export const SIGNAL_CLEAN = "clean";

const RULE_ID_PATTERN = /^[a-z0-9][a-z0-9-]*$/;

/** The AIP-160 clause for a risk signal choice: any signal, no signal, or one pack rule id. */
export function signalClause(signal: string): string | null {
  switch (signal) {
    case SIGNAL_ALL:
      return null;
    case SIGNAL_FLAGGED:
      return "risk_signals:*";
    case SIGNAL_CLEAN:
      return "NOT risk_signals:*";
    default:
      return RULE_ID_PATTERN.test(signal) ? `risk_signals:${signal}` : null;
  }
}
