// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactNode } from "react";

/** A responsive grid of equal tiles that keeps each tile readable from 390 px up. */
export function TileGrid({ children }: { children: ReactNode }) {
  return <div className="grdr-tile-grid">{children}</div>;
}
