// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

export const NEXT_VERSION_ID = "next";
export const DOCS_DEFAULT_LOCALE = "en-US";
const DOCS_URL_PREFIX = "/docs";
const SAFE_VERSION_RE = /^[A-Za-z0-9._-]+$/;

/** Validates that a version selector uses only URL-safe path characters. */
export function assertSafeVersionId(version) {
  const trimmed = String(version ?? "").trim();
  if (!trimmed || !SAFE_VERSION_RE.test(trimmed) || trimmed.includes("..")) {
    throw new Error(`Invalid documentation version identifier: "${version}"`);
  }
  return trimmed;
}

/** Parses `contracts/interface/strings/locales.toml` into normalized locale descriptors. */
export function selectDocsLocales(parsedLocalesToml, options = {}) {
  const includePseudo = options.includePseudo ?? false;
  const shippedAllow = options.shippedTags ? new Set(options.shippedTags) : null;
  const rawEntries = parsedLocalesToml?.locale;
  if (!Array.isArray(rawEntries)) {
    throw new Error("locales.toml is missing [[locale]] entries");
  }

  const out = [];
  for (const item of rawEntries) {
    if (!item || typeof item !== "object") continue;
    const tag = reqStr(item.tag, "locale.tag");
    const nativeName = reqStr(item.native_name, "locale.native_name");
    const tier = item.tier === "pseudo" ? "pseudo" : "shipped";
    const script = reqStr(item.script, "locale.script");
    const direction = item.direction === "rtl" ? "rtl" : "ltr";

    if (tier === "pseudo") {
      if (includePseudo && direction === "rtl") {
        out.push({ tag, nativeName, tier, script, direction });
      }
      continue;
    }

    if (shippedAllow && !shippedAllow.has(tag)) {
      continue;
    }
    out.push({ tag, nativeName, tier, script, direction });
  }

  return out;
}

/** Derives supported versions from `lifecycle.toml` and `contracts/limits.toml`, newest first. */
export function deriveVersionsFromParsed(
  lifecycleToml,
  limitsToml,
  nowDateIso = new Date().toISOString().slice(0, 10),
) {
  const docsLimits = asRecord(limitsToml?.docs, "contracts/limits.toml [docs]");
  const rawCap = docsLimits.max_site_versions;
  if (typeof rawCap !== "number" || !Number.isInteger(rawCap) || rawCap < 1) {
    throw new Error("contracts/limits.toml [docs].max_site_versions must be a positive integer");
  }

  const currentTbl = asRecord(lifecycleToml?.current, "lifecycle.toml [current]");
  const currentLine = typeof currentTbl.release_line === "string" ? currentTbl.release_line : "";
  const rawLines = Array.isArray(lifecycleToml?.lines) ? lifecycleToml.lines : [];

  const supportedLines = [];
  for (const raw of rawLines) {
    if (!raw || typeof raw !== "object") continue;
    const line = reqStr(raw.line, "lines.line");
    const safeLine = assertSafeVersionId(line);
    const eolAt = typeof raw.eol_at === "string" ? raw.eol_at : null;
    const status = typeof raw.status === "string" ? raw.status : "supported";
    if (status.toLowerCase() === "eol") continue;
    if (eolAt !== null && eolAt < nowDateIso) continue;

    supportedLines.push({
      id: safeLine,
      label: safeLine,
      url: versionBaseUrl(safeLine),
      latestPatch: typeof raw.latest_patch === "string" ? raw.latest_patch : null,
      channel: typeof raw.channel === "string" ? raw.channel : "edge",
      current: safeLine === currentLine,
      releasedAt: typeof raw.released_at === "string" ? raw.released_at : null,
      eolAt,
    });
  }

  supportedLines.sort(compareReleaseLinesDesc);

  const nextEntry = {
    id: NEXT_VERSION_ID,
    label: NEXT_VERSION_ID,
    url: versionBaseUrl(NEXT_VERSION_ID),
    latestPatch: null,
    channel: "next",
    current: false,
    releasedAt: null,
    eolAt: null,
  };

  const versions = [nextEntry, ...supportedLines].slice(0, rawCap);
  const defaultVersion = currentLine || versions[0]?.id || NEXT_VERSION_ID;
  return {
    defaultVersion,
    maxSiteVersions: rawCap,
    versions,
  };
}

/** Builds `/docs/<version>/` base path with trailing slash. */
export function versionBaseUrl(version) {
  const safe = assertSafeVersionId(version);
  return `${DOCS_URL_PREFIX}/${safe}/`;
}

/** Verifies an internal docs navigation target is a root-relative same-origin path. */
export function isSafeSameOriginPath(href) {
  if (typeof href !== "string") return false;
  return href.startsWith("/") && !href.startsWith("//") && !/[\r\n\\]/.test(href);
}

function compareReleaseLinesDesc(a, b) {
  const partsA = a.id.split(".").map((n) => Number.parseInt(n, 10));
  const partsB = b.id.split(".").map((n) => Number.parseInt(n, 10));
  const len = Math.max(partsA.length, partsB.length);
  for (let i = 0; i < len; i++) {
    const va = Number.isFinite(partsA[i]) ? partsA[i] : 0;
    const vb = Number.isFinite(partsB[i]) ? partsB[i] : 0;
    if (va !== vb) return vb - va;
  }
  const relA = a.releasedAt ?? "";
  const relB = b.releasedAt ?? "";
  return relB.localeCompare(relA);
}

function reqStr(val, field) {
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new Error(`Expected non-empty string for "${field}"`);
  }
  return val.trim();
}

function asRecord(val, label) {
  if (!val || typeof val !== "object" || Array.isArray(val)) {
    throw new Error(`Missing table ${label}`);
  }
  return val;
}
