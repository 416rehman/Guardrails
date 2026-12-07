// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import type { ConfigOption, OperatorRuntimeConfig } from "@grdr/api";

export type EnumSelectOption = ConfigOption;

export const RELEASE_CHANNEL_OPTIONS: readonly EnumSelectOption[] = [
  { value: "nightly", label: "Nightly" },
  { value: "canary", label: "Canary" },
  { value: "beta", label: "Beta" },
  { value: "stable", label: "Stable" },
  { value: "lts", label: "LTS" },
  { value: "airgap", label: "Air-gapped" },
];

const CAPTURE_RANK: Record<string, number> = {
  "metadata-only": 0,
  "metadata-and-signals": 1,
};

function labelFrom(options: readonly ConfigOption[] | undefined, value: string): string {
  return options?.find((opt) => opt.value === value)?.label ?? value.replace(/-/g, " ");
}

export function selectOptionsWithFallback(
  options: readonly ConfigOption[] | undefined,
  currentValue: string,
): readonly ConfigOption[] {
  if (options && options.length > 0) {
    return options;
  }
  return currentValue ? [{ value: currentValue, label: labelFrom(undefined, currentValue) }] : [];
}

export function formatCaptureLevel(value: string, options?: readonly ConfigOption[]): string {
  return labelFrom(options, value);
}

export function formatPrivacyProfile(value: string, options?: readonly ConfigOption[]): string {
  return labelFrom(options, value);
}

export function formatRetentionPreset(value: string, options?: readonly ConfigOption[]): string {
  return labelFrom(options, value);
}

export function formatReleaseChannel(value: string, options?: readonly ConfigOption[]): string {
  return labelFrom(options, value);
}

export function isRuntimeConfigWidening(
  current: OperatorRuntimeConfig,
  candidate: Pick<
    OperatorRuntimeConfig,
    "capture_level" | "privacy_profile" | "otlp_enabled"
  > | undefined,
): boolean {
  if (!candidate) {
    return current.privacy_profile === "works-council" || current.capture_level === "metadata-only";
  }
  const lowersPrivacy =
    current.privacy_profile === "works-council" && candidate.privacy_profile !== "works-council";
  const currentRank = CAPTURE_RANK[current.capture_level] ?? 0;
  const candidateRank = CAPTURE_RANK[candidate.capture_level] ?? 0;
  const enablesOtlp = !current.otlp_enabled && candidate.otlp_enabled;
  return lowersPrivacy || candidateRank > currentRank || enablesOtlp;
}

export function detectPlatformPasskeyLabel(): string {
  if (typeof navigator === "undefined") {
    return "Operator passkey";
  }
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes("mac")) return "macOS Touch ID passkey";
  if (ua.includes("win")) return "Windows Hello passkey";
  if (ua.includes("linux")) return "Linux security key";
  return "Browser platform passkey";
}
