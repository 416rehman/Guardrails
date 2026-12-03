// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import aiDestinations from "../data/ai-destinations.json" with { type: "json" };
import type { AiDestinationsCatalog } from "./types.js";

const destinations = (aiDestinations as AiDestinationsCatalog).destinations;

function matchesUrl(url: URL, pattern: string): boolean {
  if (url.protocol !== "https:" && url.protocol !== "wss:") return false;
  const pathStart = pattern.indexOf("/", "https://".length);
  const host = pattern.slice("https://".length, pathStart);
  const path = pattern.slice(pathStart);
  const domain = host.replace(/^\*\./, "");
  return (url.hostname === domain || (host !== domain && url.hostname.endsWith(`.${domain}`))) &&
    (path.endsWith("*") ? url.pathname.startsWith(path.slice(0, -1)) : url.pathname === path);
}

export function isWatchedPage(rawUrl: string | undefined): boolean {
  const url = rawUrl && parseSiteUrl(rawUrl);
  return Boolean(url && url.protocol === "https:" &&
    destinations.some((dest) => dest.contentScriptMatches.some((pattern) => matchesUrl(url, pattern))));
}

export function isWatchedRequest(pageUrl: string, target: URL): boolean {
  const page = parseSiteUrl(pageUrl);
  if (!page || page.protocol !== "https:") return false;
  return destinations.some((dest) =>
    dest.contentScriptMatches.some((pattern) => matchesUrl(page, pattern)) &&
    (dest.requestMatches ?? dest.contentScriptMatches).some((pattern) => matchesUrl(target, pattern))
  );
}

export function parseSiteUrl(rawUrl: string, base?: string): URL | null {
  try {
    return new URL(rawUrl, base);
  } catch {
    return null;
  }
}
