// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { Plugin } from "vite";

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/** Substitutes `%BRAND_NAME%` in HTML titles from the generated brand manifest artifact. */
export function brandTitlePlugin(webRoot: string): Plugin {
  const docPath = resolve(webRoot, "../contracts/interface/generated/brand-literals.json");
  const doc = JSON.parse(readFileSync(docPath, "utf8")) as { product_name?: string };
  if (typeof doc.product_name !== "string" || doc.product_name.trim().length === 0) {
    throw new Error(`Missing product_name in ${docPath}; run grdr-interface-gen`);
  }
  const escaped = escapeHtml(doc.product_name);
  return {
    name: "grdr-brand-title",
    transformIndexHtml: {
      order: "pre",
      handler(html) {
        return html.replaceAll("%BRAND_NAME%", () => escaped);
      },
    },
  };
}
