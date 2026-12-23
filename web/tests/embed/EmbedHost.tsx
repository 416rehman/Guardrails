// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { type TraceSource, TraceViewer } from "@grdr/kit";
import { type BrandTokens, GrdrThemeProvider } from "@grdr/ui";

/** The page a host product writes: a theme provider with its brand, and the viewer. */
export function EmbedHost({ source, brand }: { source: TraceSource; brand: BrandTokens }) {
  return (
    <GrdrThemeProvider brand={brand}>
      <TraceViewer source={source} />
    </GrdrThemeProvider>
  );
}
