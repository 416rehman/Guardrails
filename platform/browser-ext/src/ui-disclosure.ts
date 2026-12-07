// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import disclosure from "virtual:grdr-disclosure";
import type { ProfileCoverage } from "./types.js";
import { createBidiEl, localize } from "./ui-i18n.js";

export function renderUnconfiguredNotice(): HTMLElement {
  const section = document.createElement("section");
  section.className = "ext-card ext-unconfigured";
  const heading = document.createElement("h2");
  heading.className = "ext-h2";
  heading.textContent = localize("unconfiguredHeading", "Not managed by an organisation");
  const guidance = document.createElement("p");
  guidance.className = "ext-muted";
  guidance.textContent = localize(
    "unconfiguredGuidance",
    "For a managed installation, ask your administrator to set the organisation ID and server origin in browser policy.",
  );
  section.append(heading, guidance);
  return section;
}

export function renderDisclosure(coverage?: ProfileCoverage): HTMLElement {
  const section = document.createElement("section");
  section.className = "ext-card ext-disclosure";
  const heading = document.createElement("h2");
  heading.className = "ext-h2";
  heading.textContent = localize("privacyHeading", "");
  section.appendChild(heading);

  if (coverage === "excluded" || coverage === "pending") {
    const status = document.createElement("p");
    status.textContent = localize(coverage === "excluded" ? "privacyProfileExcluded" : "privacyProfilePending", "");
    section.appendChild(status);
  }

  const summary = document.createElement("dl");
  const groups = [
    ["privacyInspected", disclosure.inspected],
    ["privacySent", disclosure.sent],
    ["privacyNeverCollected", disclosure.neverCollected],
  ] as const;
  for (const [label, entries] of groups) {
    const term = document.createElement("dt");
    term.textContent = localize(label, "");
    summary.appendChild(term);
    for (const entry of entries) {
      const definition = document.createElement("dd");
      definition.dataset.dataClass = entry.dataClass;
      definition.textContent = localize(entry.message, "");
      summary.appendChild(definition);
    }
  }
  section.appendChild(summary);

  const origins = document.createElement("details");
  const title = document.createElement("summary");
  title.textContent = localize("privacyWatchedPages", "");
  origins.appendChild(title);
  const list = document.createElement("ul");
  list.className = "ext-list";
  for (const match of disclosure.watchedMatches) {
    list.appendChild(createBidiEl("li", "ext-muted", match));
  }
  origins.appendChild(list);
  section.appendChild(origins);
  return section;
}
