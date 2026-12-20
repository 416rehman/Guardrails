// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import {
  captureRank,
  isCaptureLevelWidening,
  type ConfigOption,
  type OperatorRuntimeConfig,
} from "@grdr/api";

export type EnumSelectOption = ConfigOption;

export const RELEASE_CHANNEL_OPTIONS: readonly EnumSelectOption[] = [
  { value: "nightly", label: "Nightly" },
  { value: "canary", label: "Canary" },
  { value: "beta", label: "Beta" },
  { value: "stable", label: "Stable" },
  { value: "lts", label: "LTS" },
  { value: "airgap", label: "Air-gapped" },
];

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
  captureLevels: readonly ConfigOption[] = [],
): boolean {
  if (!candidate) {
    const currentRank = captureRank(captureLevels, current.capture_level);
    return (
      current.privacy_profile === "works-council" ||
      currentRank === null ||
      currentRank === 0
    );
  }
  const lowersPrivacy =
    current.privacy_profile === "works-council" && candidate.privacy_profile !== "works-council";
  const widensCapture = isCaptureLevelWidening(
    captureLevels,
    current.capture_level,
    candidate.capture_level,
  );
  const enablesOtlp = !current.otlp_enabled && candidate.otlp_enabled;
  return lowersPrivacy || widensCapture || enablesOtlp;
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
