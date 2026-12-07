// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import type { OperatorRuntimeConfig } from "@grdr/api";

export interface EnumSelectOption {
  value: string;
  label: string;
}

export const CAPTURE_LEVEL_OPTIONS: readonly EnumSelectOption[] = [
  { value: "metadata-only", label: "Metadata only" },
  { value: "metadata-and-signals", label: "Metadata and signals" },
];

export const PRIVACY_PROFILE_OPTIONS: readonly EnumSelectOption[] = [
  { value: "standard", label: "Standard" },
  { value: "works-council", label: "Works council" },
];

export const RETENTION_PRESET_OPTIONS: readonly EnumSelectOption[] = [
  { value: "default", label: "Default" },
  { value: "eu-ai-act-deployer", label: "EU AI Act deployer" },
  { value: "pci-dss-4", label: "PCI DSS 4.0" },
  { value: "hipaa", label: "HIPAA" },
  { value: "nydfs-500", label: "NYDFS 23 NYCRR 500" },
  { value: "colorado-adm", label: "Colorado AI Act" },
  { value: "sox-itgc", label: "SOX ITGC" },
];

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

function labelFrom(options: readonly EnumSelectOption[], value: string): string {
  return options.find((opt) => opt.value === value)?.label ?? value.replace(/-/g, " ");
}

export function formatCaptureLevel(value: string): string {
  return labelFrom(CAPTURE_LEVEL_OPTIONS, value);
}

export function formatPrivacyProfile(value: string): string {
  return labelFrom(PRIVACY_PROFILE_OPTIONS, value);
}

export function formatRetentionPreset(value: string): string {
  return labelFrom(RETENTION_PRESET_OPTIONS, value);
}

export function formatReleaseChannel(value: string): string {
  return labelFrom(RELEASE_CHANNEL_OPTIONS, value);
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
