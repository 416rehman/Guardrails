// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import {
  BRAND_NAME,
  getLocaleMeta,
  lookupMessage,
  type LocaleCode,
} from "@grdr/i18n";
import { defineI18n } from "fumadocs-core/i18n";
import type { Translations } from "fumadocs-ui/i18n";
import docsConfig from "virtual:grdr-docs-config";
import type { LocaleDescriptor } from "./contracts.mjs";

type MessageKey = Parameters<typeof lookupMessage>[1];
type MsgArgs = Parameters<typeof lookupMessage>[2];

export const docsI18n = defineI18n({
  languages: docsConfig.locales.map((item) => item.tag),
  defaultLanguage: docsConfig.defaultLocale,
  fallbackLanguage: docsConfig.defaultLocale,
  hideLocale: "default-locale",
});

/** Translates a contract message key cleanly for a specific locale without shared global mutation. */
export function docsT(locale: string, key: MessageKey, args?: MsgArgs): string {
  return lookupMessage(locale as LocaleCode, key, args);
}

/** Returns the active locale metadata from `locales.toml`, defaulting safely to the site default locale. */
export function getDocsLocaleMeta(locale?: string): LocaleDescriptor {
  const found = docsConfig.locales.find((entry) => entry.tag === locale);
  if (found) return found;
  const fallback = docsConfig.locales.find((entry) => entry.tag === docsConfig.defaultLocale);
  if (fallback) return fallback;
  const i18nMeta = getLocaleMeta(docsConfig.defaultLocale as LocaleCode);
  return {
    tag: i18nMeta.tag,
    nativeName: i18nMeta.nativeName,
    tier: i18nMeta.tier,
    script: i18nMeta.script,
    direction: i18nMeta.direction,
  };
}

/** Maps all Fumadocs UI translation keys to language tokens in `@grdr/i18n`. */
export function getFumadocsTranslations(locale: string): Partial<Translations> & {
  displayName?: string;
} {
  const meta = getDocsLocaleMeta(locale);
  const tr = (key: MessageKey, args?: MsgArgs) => lookupMessage(locale as LocaleCode, key, args);
  return {
    displayName: meta.nativeName,
    "Search(search dialog)": tr("docs.search.placeholder"),
    "Search(search trigger)": tr("docs.search.trigger"),
    "No results found(search dialog)": tr("docs.search.empty"),
    "Open Search(search trigger)(aria-label)": tr("docs.search.trigger"),
    "Close Search(search dialog)(aria-label)": tr("kit.drawer.close"),
    "Choose a language(language switcher)": tr("docs.locale.label"),
    "On this page(table of contents)": tr("docs.nav.toc"),
    "Table of Contents(inline table of contents)": tr("docs.nav.toc"),
    "Previous Page(pagination)": tr("docs.nav.prev_page"),
    "Next Page(pagination)": tr("docs.nav.next_page"),
    "Open Sidebar(sidebar)(aria-label)": tr("docs.nav.menu"),
    "Close Sidebar(sidebar)(aria-label)": tr("kit.drawer.close"),
    "Close Sidebar(aria-label)": tr("kit.drawer.close"),
    "Show Sidebar(sidebar)": tr("docs.nav.menu"),
    "Hide Sidebar(sidebar)": tr("kit.drawer.close"),
    "Toggle Theme(theme switcher)(aria-label)": tr("docs.theme.toggle"),
    "Light(theme switcher)(aria-label)": tr("docs.theme.light"),
    "Dark(theme switcher)(aria-label)": tr("docs.theme.dark"),
    "Copy Text(code block)(aria-label)": tr("docs.page.copy_code"),
    "Copied Text(code block)(aria-label)": tr("docs.page.copied"),
    "View as Markdown(page actions)": tr("docs.page.view_markdown"),
    "Edit on GitHub(edit page)": tr("docs.page.report_problem"),
    "Back to Home(404 not found page)": tr("docs.nav.home"),
    "Toggle Menu(home layout header)(aria-label)": tr("docs.nav.menu"),
  };
}

/** Formats the site header title using the product brand token. */
export function getSiteTitle(locale: string): string {
  return docsT(locale, "docs.site.title", { brand: BRAND_NAME });
}
