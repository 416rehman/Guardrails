// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import {
  BRAND_DOCS_HOST,
  BRAND_DOCS_URL,
  BRAND_NAME,
  BRAND_SHORT_NAME,
  BRAND_SOURCE_URL,
  HARNESS_CATALOG_ICONS,
  ICON_REGISTRY,
  INTERFACE_LIMITS,
  MESSAGES,
  OS_CATALOG_ICONS,
  PRESENTATION_REGISTRY,
  SUPPORTED_LOCALES,
  TRANSLATIONS,
  VOCABULARY_TERMS,
  getLocale,
  getLocaleMeta,
  initLocale,
  lookupMessage,
  resolveLocaleTag,
  setLocale,
  subscribeLocale,
  syncDocumentLocale,
  t,
  type LocaleCode,
  type LocaleDirection,
  type LocaleScript,
  type MessageArgs,
  type MessageKey,
} from "./generated";
import { capitalizeLabel, resolveOsCatalogEntry } from "./present";

export {
  BRAND_DOCS_HOST,
  BRAND_DOCS_URL,
  BRAND_NAME,
  BRAND_SHORT_NAME,
  BRAND_SOURCE_URL,
  HARNESS_CATALOG_ICONS,
  ICON_REGISTRY,
  INTERFACE_LIMITS,
  MESSAGES,
  OS_CATALOG_ICONS,
  PRESENTATION_REGISTRY,
  SUPPORTED_LOCALES,
  TRANSLATIONS,
  VOCABULARY_TERMS,
  getLocale,
  getLocaleMeta,
  initLocale,
  lookupMessage,
  resolveLocaleTag,
  setLocale,
  subscribeLocale,
  syncDocumentLocale,
  t,
  type LocaleCode,
  type LocaleDirection,
  type LocaleScript,
  type MessageArgs,
  type MessageKey,
};

export * from "./present";
export * from "./registry.generated";
export * from "./routes.generated";
export * from "./routing";

function toIntlLocaleTag(locale: LocaleCode): string {
  switch (locale) {
    case "en-XA":
      return "en-US";
    case "ar-XB":
      return "ar";
    case "ja-XC":
      return "ja-JP";
    default:
      return locale;
  }
}

export function pluralize(
  count: number,
  singular: string,
  plural?: string,
  locale?: LocaleCode,
): string {
  const active = locale ?? getLocale();
  const intlTag = toIntlLocaleTag(active);
  let form: string;
  try {
    const category = new Intl.PluralRules(intlTag).select(count);
    form = category === "one" ? singular : (plural ?? `${singular}s`);
  } catch {
    form = count === 1 ? singular : (plural ?? `${singular}s`);
  }
  const numText = new Intl.NumberFormat(intlTag).format(count);
  return `${numText} ${form}`;
}

export function formatOsName(os: string, locale?: LocaleCode): string {
  const entry = resolveOsCatalogEntry(os);
  if (!entry) return os;
  const active = locale ?? getLocale();
  if (entry.id === "macos") return t("os.macos", undefined, active);
  if (entry.id === "windows") return t("os.windows", undefined, active);
  if (entry.id === "linux") return t("os.linux", undefined, active);
  return entry.displayName;
}

function findPresentationEntry(enumName: string, value: string) {
  return PRESENTATION_REGISTRY.find(
    (item) => item.enumName === enumName && item.value === value,
  );
}

export function presentMode(
  mode: "off" | "watch" | "ask" | "block",
  locale?: LocaleCode,
): {
  label: string;
  iconKey: string;
  tone: "neutral" | "info" | "warning" | "danger";
} {
  const entry = findPresentationEntry("Mode", mode);
  const active = locale ?? getLocale();
  if (entry) {
    return {
      label: t(entry.labelKey as MessageKey, undefined, active),
      iconKey: entry.iconKey,
      tone: entry.tone as "neutral" | "info" | "warning" | "danger",
    };
  }
  return { label: capitalizeLabel(mode), iconKey: "mode.off", tone: "neutral" };
}

export function presentVerdict(
  verdict: "allow" | "modify" | "step_up" | "defer" | "deny",
  locale?: LocaleCode,
): {
  label: string;
  iconKey: string;
  tone: "success" | "info" | "warning" | "neutral" | "danger";
} {
  const entry = findPresentationEntry("Verdict", verdict);
  const active = locale ?? getLocale();
  if (entry) {
    return {
      label: t(entry.labelKey as MessageKey, undefined, active),
      iconKey: entry.iconKey,
      tone: entry.tone as "success" | "info" | "warning" | "neutral" | "danger",
    };
  }
  return { label: capitalizeLabel(verdict), iconKey: "verdict.allow", tone: "neutral" };
}

export function presentProvenance(value: string | undefined, locale?: LocaleCode) {
  const entry = findPresentationEntry("ProvenanceSource", value ?? "unverified");
  return {
    label: t((entry?.labelKey ?? "common.provenance.unverified") as MessageKey, undefined, locale),
    iconKey: entry?.iconKey ?? "provenance.unverified",
    tone: entry?.tone ?? "neutral",
  };
}

export function presentAssurance(
  level: "AL0" | "AL1" | "AL2" | "AL3" | "AL4",
  control: string,
  locale?: LocaleCode,
): {
  level: string;
  label: string;
  description: string;
  controlLabel: string;
  iconKey: string;
  tone: "success" | "warning" | "neutral";
} {
  const active = locale ?? getLocale();
  const normLevel = level.trim().toUpperCase();
  const entry = findPresentationEntry("AssuranceLevel", normLevel);
  const labelKey = (entry?.labelKey ?? `assurance.${normLevel.toLowerCase()}`) as MessageKey;
  const descKey = (entry?.descriptionKey ?? `assurance.${normLevel.toLowerCase()}.desc`) as MessageKey;
  const normCtrl = control.trim().toLowerCase();
  const isBoundary = normCtrl.includes("boundary");
  const isRequest =
    !isBoundary &&
    (normCtrl === "request" ||
      /\brequest\b/.test(normCtrl) ||
      normCtrl.includes("proxy") ||
      normCtrl.includes("broker"));
  const controlKey: MessageKey = isBoundary
    ? "assurance.control.boundary"
    : isRequest
      ? "assurance.control.request"
      : "assurance.control.observe";
  const registryTone = entry?.tone;
  const tone: "success" | "warning" | "neutral" =
    registryTone === "success" || registryTone === "warning" ? registryTone : "neutral";
  return {
    level: normLevel,
    label: t(labelKey, undefined, active),
    description: descKey in MESSAGES ? t(descKey, undefined, active) : "",
    controlLabel: t(controlKey, undefined, active),
    iconKey: entry?.iconKey ?? `assurance.${normLevel.toLowerCase()}`,
    tone,
  };
}

export function presentMdmFormat(format: string, locale?: LocaleCode): string {
  const entry = findPresentationEntry("MdmFormat", format);
  return entry
    ? t(entry.labelKey as MessageKey, undefined, locale ?? getLocale())
    : capitalizeLabel(format);
}

export function presentIntegrationCategory(category: string, locale?: LocaleCode): string {
  const entry = findPresentationEntry("IntegrationCategory", category);
  return entry
    ? t(entry.labelKey as MessageKey, undefined, locale ?? getLocale())
    : capitalizeLabel(category);
}

export function presentIntegrationHealth(
  state: string,
  locale?: LocaleCode,
): {
  label: string;
  tone: "allow" | "ask" | "block" | "neutral";
} {
  const entry =
    findPresentationEntry("IntegrationHealth", state) ??
    findPresentationEntry("IntegrationHealth", "not_configured");
  const label = entry
    ? t(entry.labelKey as MessageKey, undefined, locale ?? getLocale())
    : capitalizeLabel(state);
  const tone = (entry?.tone ?? "neutral") as "allow" | "ask" | "block" | "neutral";
  return { label, tone };
}

export function presentDeploymentKeyStatus(
  status: string,
  locale?: LocaleCode,
): {
  label: string;
  tone: "allow" | "ask" | "block" | "neutral";
} {
  const entry =
    findPresentationEntry("DeploymentKeyStatus", status) ??
    findPresentationEntry("DeploymentKeyStatus", "revoked");
  const label = entry
    ? t(entry.labelKey as MessageKey, undefined, locale ?? getLocale())
    : capitalizeLabel(status);
  const tone = (entry?.tone ?? "block") as "allow" | "ask" | "block" | "neutral";
  return { label, tone };
}

export function presentInstallProfile(profile: string, locale?: LocaleCode): string {
  const entry = findPresentationEntry("InstallProfile", profile);
  return entry
    ? t(entry.labelKey as MessageKey, undefined, locale ?? getLocale())
    : capitalizeLabel(profile);
}

export function presentBrowserDlpClass(cls: string, locale?: LocaleCode): string {
  const entry = findPresentationEntry("BrowserDlpClass", cls);
  return entry
    ? t(entry.labelKey as MessageKey, undefined, locale ?? getLocale())
    : capitalizeLabel(cls);
}

export function presentSessionLabel(
  label: "credential_accessed" | "untrusted_web_fetched" | "repeated_denials" | "tainted_exfil_risk",
  locale?: LocaleCode,
): {
  text: string;
  iconKey: string;
  tone: "warning" | "info" | "danger" | "neutral" | "success";
} {
  const entry = findPresentationEntry("SessionLabel", label);
  const key = (entry?.labelKey ?? `session_label.${label}`) as MessageKey;
  const tone = (entry?.tone ?? "warning") as "warning" | "info" | "danger" | "neutral" | "success";
  return {
    text: t(key, undefined, locale ?? getLocale()),
    iconKey: entry?.iconKey ?? "security.alert",
    tone,
  };
}

export function formatTimestamp(
  iso: string | null | undefined,
  locale?: LocaleCode,
  timeZone?: string,
): string {
  if (!iso) return "";
  const parsed = new Date(iso);
  if (!Number.isFinite(parsed.getTime())) return iso;
  const active = locale ?? getLocale();
  const intlTag = toIntlLocaleTag(active);
  return parsed.toLocaleString(intlTag, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
    ...(timeZone ? { timeZone } : {}),
  });
}

export function formatTime(
  epochMs: number,
  locale?: LocaleCode,
  timeZone?: string,
): string {
  const active = locale ?? getLocale();
  return new Date(epochMs).toLocaleTimeString(toIntlLocaleTag(active), {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
    ...(timeZone ? { timeZone } : {}),
  });
}
