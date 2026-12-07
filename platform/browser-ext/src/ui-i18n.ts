// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import modeIconNodes from "virtual:grdr-lucide-modes";
import type {
  AiDestinationSpec,
  BrowserMode,
  BrowserVerdict,
  ExtensionSnapshot,
} from "./types.js";

const SVG_NS = "http://www.w3.org/2000/svg";

interface RuntimeApi {
  runtime?: {
    sendMessage: (msg: unknown) => Promise<ExtensionSnapshot | { ok: boolean; snapshot: ExtensionSnapshot }>;
    openOptionsPage?: () => Promise<void>;
    getURL?: (path: string) => string;
  };
  tabs?: {
    query: (q: { active: boolean; currentWindow: boolean }) => Promise<Array<{ url?: string }>>;
  };
  i18n?: {
    getMessage: (key: string) => string;
  };
}

export function getExtRuntime(): RuntimeApi | null {
  const g = globalThis as unknown as { chrome?: RuntimeApi; browser?: RuntimeApi };
  return g.chrome ?? g.browser ?? null;
}

export function localize(key: string, fallback: string): string {
  const msg = getExtRuntime()?.i18n?.getMessage(key);
  return msg && msg.length > 0 ? msg : fallback;
}

export function stripBidiControls(value: string): string {
  return value.replace(/[\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, "");
}

export function createBidiEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className: string,
  untrustedText: string,
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (className) el.className = className;
  const bdi = document.createElement("bdi");
  bdi.textContent = stripBidiControls(untrustedText);
  el.appendChild(bdi);
  return el;
}

export function applyBidiRoot(): void {
  const rawDir = localize("@@bidi_dir", "ltr");
  const params =
    typeof window !== "undefined" ? new URLSearchParams(window.location.search) : null;
  const urlDir = params?.get("dir");
  const resolvedDir = urlDir === "rtl" ? "rtl" : rawDir === "rtl" ? "rtl" : "ltr";
  document.documentElement.setAttribute("dir", resolvedDir);

  const urlTheme = params?.get("theme");
  const prefersDark =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches;
  const dark = urlTheme === "dark" || (urlTheme !== "light" && prefersDark);
  document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
}

export function modeLabel(mode: BrowserMode): string {
  switch (mode) {
    case "off":
      return localize("modeOff", "Off");
    case "watch":
      return localize("modeWatch", "Watch");
    case "ask":
      return localize("modeAsk", "Ask");
    case "block":
      return localize("modeBlock", "Block");
  }
}

export function modeBadgeToneClass(mode: BrowserMode): string {
  switch (mode) {
    case "off":
      return "tone-neutral";
    case "watch":
      return "tone-watch";
    case "ask":
      return "tone-warn";
    case "block":
      return "tone-danger";
  }
}

export function verdictLabel(verdict: BrowserVerdict): string {
  switch (verdict) {
    case "allow":
      return localize("verdictAllow", "Allow");
    case "step_up":
      return localize("verdictStepUp", "Ask");
    case "deny":
      return localize("verdictDeny", "Deny");
  }
}

export function verdictBadgeToneClass(verdict: BrowserVerdict): string {
  switch (verdict) {
    case "allow":
      return "tone-ok";
    case "step_up":
      return "tone-warn";
    case "deny":
      return "tone-danger";
  }
}

export function matchesDestinationHost(hostname: string, dest: AiDestinationSpec): boolean {
  const norm = hostname.toLowerCase();
  if (dest.hosts.some((h) => norm === h || norm.endsWith(`.${h}`))) {
    return true;
  }
  return Boolean(
    dest.wildcardHosts?.some((pattern) => {
      const suffix = pattern.startsWith("*.") ? pattern.slice(2) : pattern;
      return norm === suffix || norm.endsWith(`.${suffix}`);
    }),
  );
}

export function createModeIcon(mode: BrowserMode): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "12");
  svg.setAttribute("height", "12");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  const nodes = modeIconNodes[mode] ?? [];
  for (const [tag, attrs] of nodes) {
    const child = document.createElementNS(SVG_NS, tag);
    for (const [attr, value] of Object.entries(attrs)) {
      if (attr === "key") continue;
      child.setAttribute(attr, String(value));
    }
    svg.appendChild(child);
  }
  return svg;
}

export function renderModeRadiogroup(
  groupLabel: string,
  currentMode: BrowserMode,
  locked: boolean,
  onSelect: (mode: BrowserMode) => void,
): HTMLDivElement {
  const modes: BrowserMode[] = ["off", "watch", "ask", "block"];
  const group = document.createElement("div");
  group.className = "ext-segmented";
  group.setAttribute("role", "radiogroup");
  group.setAttribute("aria-label", groupLabel);

  for (const mode of modes) {
    const active = currentMode === mode;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `ext-seg-btn${active ? ` is-active ${modeBadgeToneClass(mode)}` : ""}`;
    btn.setAttribute("role", "radio");
    btn.setAttribute("aria-checked", active ? "true" : "false");
    btn.disabled = locked;
    btn.appendChild(createModeIcon(mode));
    const span = document.createElement("span");
    span.textContent = modeLabel(mode);
    btn.appendChild(span);
    btn.addEventListener("click", () => onSelect(mode));
    group.appendChild(btn);
  }
  return group;
}

export function unwrapSnapshotResponse(
  res: ExtensionSnapshot | { ok: boolean; snapshot: ExtensionSnapshot } | undefined,
): ExtensionSnapshot {
  const snapshot = res && "snapshot" in res ? res.snapshot : res;
  if (!snapshot || !["active", "excluded", "pending"].includes(snapshot.coverage)) {
    throw new Error("GRDR-EXT-0304 Policy state unavailable");
  }
  return snapshot;
}
