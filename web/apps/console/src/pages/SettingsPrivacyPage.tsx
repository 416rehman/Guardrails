// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  api,
  canUseBrowserPasskey,
  CONNECT_PATHS,
  previewAction,
  type ComplianceWorkspaceResponse,
  type ConfigOption,
  type RetentionStateSummary,
  type SettingValueSource,
} from "@grdr/api";
import { t, type MessageKey } from "@grdr/i18n";
import {
  Badge,
  Banner,
  Button,
  Card,
  GrdrIcon,
  GrdrSelect,
  Heading,
  HStack,
  Text,
  TextInput,
  UiSdkSegmentedControl,
  VStack,
} from "@grdr/ui";
import { consoleQueryKeys } from "../queries";
import { ConsolePasskeysCard, useConsolePasskeys } from "./ConsolePasskeysCard";
import {
  PrivacyDisclosureSection,
  type PrivacyFeedbackPhase,
} from "./PrivacyDisclosureSection";
import { StepUpConfirmDialog, type StepUpConfirmPhase } from "./StepUpConfirmDialog";
import { SupportAccessSection } from "./SupportAccessSection";
import { WorkloadTrustSection } from "./WorkloadTrustSection";

const SOURCE_LABEL = new Map<string, MessageKey>([
  ["organisation", "console.settings.source_organisation"],
  ["install", "console.settings.source_install"],
  ["distribution", "console.settings.source_distribution"],
]);

interface PolicyDraft {
  privacyProfile?: "standard" | "works-council";
  preset?: string;
  captureLevel?: string;
  overrideBasis: string;
  latestSources?: SettingValueSource[];
}

type PolicyDialogState =
  | { kind: "closed" }
  | {
      kind: "confirming";
      previewSummary?: string;
      previewNonce?: string;
      step: Exclude<StepUpConfirmPhase, { kind: "closed" }>;
    };

function readServerCaptureLevel(retention: RetentionStateSummary | undefined): string | null {
  if (!retention) return null;
  if ("capture_level" in retention && typeof retention.capture_level === "string") {
    return retention.capture_level;
  }
  return null;
}

// Capture levels arrive ordered from the most private to the most permissive.
function captureRank(options: readonly ConfigOption[], value: string): number {
  const position = options.findIndex((option) => option.value === value);
  return position < 0 ? options.length : position;
}

function optionListWithCurrent(
  options: readonly ConfigOption[] | undefined,
  currentValue: string,
): ConfigOption[] {
  if (options && options.length > 0) {
    return [...options];
  }
  return currentValue ? [{ value: currentValue, label: currentValue.replace(/-/g, " ") }] : [];
}

function sourceLabel(source: string): string {
  const key = SOURCE_LABEL.get(source);
  return key ? t(key) : t("console.settings.source_other", { source });
}

function settingSourceMeta(
  sources: readonly SettingValueSource[] | undefined,
  key: string,
): { label: string; variant: "neutral" | "info" | "warning" | "success" } | null {
  const entry = sources?.find((item) => item.key === key);
  if (!entry) return null;
  const variant =
    entry.source === "organisation"
      ? "success"
      : entry.source === "install"
        ? "warning"
        : entry.source === "distribution"
          ? "info"
          : "neutral";
  return { label: sourceLabel(entry.source), variant };
}

export function SettingsPrivacyPage({
  onChanged,
  streamVersion,
}: {
  onChanged?: () => Promise<void>;
  streamVersion: number;
}) {
  const wsQuery = useQuery<ComplianceWorkspaceResponse>({
    queryKey: consoleQueryKeys.complianceWorkspace(),
    queryFn: () => api.getComplianceWorkspace(),
  });

  const ws = wsQuery.data;
  const retention = ws?.retention;

  const [policyDraft, setPolicyDraft] = useState<PolicyDraft>({ overrideBasis: "" });
  const [policyDialog, setPolicyDialog] = useState<PolicyDialogState>({ kind: "closed" });
  const [phase, setPhase] = useState<PrivacyFeedbackPhase>({ kind: "idle" });

  const privacyProfile = policyDraft.privacyProfile ?? retention?.privacy_profile ?? "standard";
  const preset = policyDraft.preset ?? retention?.presets[0] ?? "default";
  const serverCaptureLevel =
    readServerCaptureLevel(retention) ?? ws?.config_options?.capture_levels[0]?.value ?? "";
  const captureLevel = policyDraft.captureLevel ?? serverCaptureLevel;
  const settingSources = policyDraft.latestSources ?? ws?.setting_sources ?? [];
  const privacySource = settingSourceMeta(settingSources, "privacy.profile");
  const presetSource = settingSourceMeta(settingSources, "retention.preset");
  const captureSource = settingSourceMeta(settingSources, "capture.level");
  const privacyOptions = optionListWithCurrent(ws?.config_options?.privacy_profiles, privacyProfile);
  const presetOptions = optionListWithCurrent(ws?.config_options?.retention_presets, preset);
  const captureOptions = optionListWithCurrent(ws?.config_options?.capture_levels, captureLevel);

  const isDowngradingWorksCouncil =
    retention?.privacy_profile === "works-council" && privacyProfile === "standard";
  const isWideningCapture =
    Boolean(retention) &&
    captureRank(captureOptions, captureLevel) > captureRank(captureOptions, serverCaptureLevel);
  const requiresEthicalStepUp = isDowngradingWorksCouncil || isWideningCapture;
  const passkeys = useConsolePasskeys();
  const noPasskeyRegistered = passkeys.kind === "ready" && passkeys.passkeys.length === 0;
  const usesPasskey = canUseBrowserPasskey() && !noPasskeyRegistered;

  async function refreshWorkspace() {
    await wsQuery.refetch();
    await onChanged?.();
  }

  function handleSavePolicyClick() {
    if (requiresEthicalStepUp) {
      if (policyDraft.overrideBasis.trim() === "") {
        setPhase({
          kind: "error",
          message:
            "Enter an explicit legal basis override before lowering works-council privacy or widening capture depth.",
        });
        return;
      }
      const previewPayload = {
        privacyProfile: privacyProfile,
        presets: [preset],
        overrideLegalBasis: policyDraft.overrideBasis.trim() || undefined,
        captureLevel: captureLevel,
      };
      setPolicyDialog({ kind: "confirming", step: { kind: "ready" } });
      void previewAction(CONNECT_PATHS.updateCompliancePolicy, previewPayload)
        .then((prev) => {
          setPolicyDialog((curr) =>
            curr.kind === "confirming" && curr.step.kind === "ready"
              ? { ...curr, previewSummary: prev.summary, previewNonce: prev.nonce }
              : curr,
          );
        })
        .catch(() => {
          // Non-fatal: commitPolicySave refreshes preview if needed.
        });
      return;
    }
    void commitPolicySave(false);
  }

  async function commitPolicySave(withPasskey: boolean, previewNonce?: string, fromDialog = false) {
    if (fromDialog) {
      setPolicyDialog((curr) =>
        curr.kind === "confirming" ? { ...curr, step: { kind: "submitting" } } : curr,
      );
    } else {
      setPolicyDialog({ kind: "closed" });
      setPhase({ kind: "busy" });
    }
    try {
      const updated = await api.updateCompliancePolicy({
        privacy_profile: privacyProfile,
        presets: [preset],
        override_legal_basis: policyDraft.overrideBasis.trim() || undefined,
        capture_level: captureLevel,
        passkey: withPasskey,
        previewNonce,
      });
      setPolicyDraft({ overrideBasis: "", latestSources: updated.setting_sources });
      setPolicyDialog({ kind: "closed" });
      setPhase({
        kind: "ok",
        message: `Applied ${updated.privacy_profile} privacy regime (${updated.activity_days}d activity / ${updated.audit_days}d audit).`,
      });
      await refreshWorkspace();
    } catch (e) {
      const message = e instanceof Error ? e.message : "Failed updating compliance privacy settings";
      if (fromDialog) {
        setPolicyDialog((curr) =>
          curr.kind === "confirming"
            ? { ...curr, previewNonce: undefined, step: { kind: "error", message } }
            : curr,
        );
      } else {
        setPhase({ kind: "error", message });
      }
    }
  }

  return (
    <VStack gap={4}>
      {wsQuery.isError && (
        <Banner
          status="error"
          title={
            wsQuery.error instanceof Error
              ? wsQuery.error.message
              : "Failed loading privacy configuration."
          }
          collapsible={false}
          endContent={
            <Button variant="secondary" size="sm" label="Retry" onClick={() => void wsQuery.refetch()} />
          }
        />
      )}

      <Card padding={3}>
        <VStack gap={3}>
          <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
            <VStack gap={0}>
              <Heading level={1}>Settings, privacy & disclosure</Heading>
              <Text size="sm" color="secondary">
                Configure standard vs works-council privacy ceilings, capture depth, two-approver re-identification quorum, and quarterly disclosures.
              </Text>
            </VStack>
            <Badge
              variant={privacyProfile === "works-council" ? "info" : "neutral"}
              icon={<GrdrIcon name="lock" size={12} />}
              label={privacyProfile === "works-council" ? "Works-council pseudonymous" : "Standard named"}
            />
          </HStack>

          {phase.kind === "ok" && <Banner status="success" title={phase.message} collapsible={false} />}
          {phase.kind === "error" && <Banner status="error" title={phase.message} collapsible={false} />}

          <div className="grid-2">
            <VStack gap={2}>
              <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 6 }}>
                <Text size="sm" weight="semibold">Privacy profile</Text>
                {privacySource && <Badge variant={privacySource.variant} label={privacySource.label} />}
              </HStack>
              <UiSdkSegmentedControl
                ariaLabel="Privacy regime profile"
                value={privacyProfile}
                onChange={(next) =>
                  setPolicyDraft((prev) => ({ ...prev, privacyProfile: next as "standard" | "works-council" }))
                }
                options={privacyOptions}
              />
              <GrdrSelect
                label="Retention preset"
                value={preset}
                onChange={(next) => setPolicyDraft((prev) => ({ ...prev, preset: next }))}
                options={presetOptions}
              />
              {presetSource && (
                <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 6 }}>
                  <Text size="sm" color="secondary">Retention regime source</Text>
                  <Badge variant={presetSource.variant} label={presetSource.label} />
                </HStack>
              )}
            </VStack>

            <VStack gap={2}>
              <GrdrSelect
                label="Endpoint capture ceiling"
                value={captureLevel}
                onChange={(next) => setPolicyDraft((prev) => ({ ...prev, captureLevel: next }))}
                options={captureOptions}
              />
              {captureSource && (
                <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 6 }}>
                  <Text size="sm" color="secondary">Capture ceiling source</Text>
                  <Badge variant={captureSource.variant} label={captureSource.label} />
                </HStack>
              )}
              <TextInput
                label={
                  requiresEthicalStepUp
                    ? "Explicit legal basis override (required)"
                    : "Explicit legal basis override (optional)"
                }
                placeholder="Required when leaving works-council or widening capture"
                value={policyDraft.overrideBasis}
                onChange={(val) => setPolicyDraft((prev) => ({ ...prev, overrideBasis: val }))}
              />
              {requiresEthicalStepUp && (
                <Banner
                  status="warning"
                  title="Step-up confirmation and legal basis required"
                  description="Weakening works-council privacy or widening capture depth requires explicit legal basis justification and a fresh step-up credential confirmation."
                  collapsible={false}
                />
              )}
            </VStack>
          </div>

          {retention ? (
            <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
              <HStack gap={2} style={{ flexWrap: "wrap" }}>
                <Badge variant="neutral" label={`Content ${retention.content_days}d`} />
                <Badge variant="neutral" label={`Activity ${retention.activity_days}d`} />
                <Badge variant="neutral" label={`Decision ${retention.decision_days}d`} />
                <Badge variant="neutral" label={`Audit ${retention.audit_days}d`} />
              </HStack>
              <Button
                variant="primary"
                size="sm"
                label="Save privacy & retention regime"
                isDisabled={phase.kind === "busy" || (requiresEthicalStepUp && policyDraft.overrideBasis.trim() === "")}
                onClick={handleSavePolicyClick}
              />
            </HStack>
          ) : (
            <Text size="sm" color="secondary">
              {wsQuery.isLoading ? "Loading retention policy..." : "Retention summary unavailable."}
            </Text>
          )}
        </VStack>
      </Card>

      <PrivacyDisclosureSection
        ws={ws}
        busy={phase.kind === "busy"}
        usesPasskey={usesPasskey}
        onPhase={setPhase}
        onCompleted={refreshWorkspace}
      />

      <ConsolePasskeysCard />

      <SupportAccessSection />

      <WorkloadTrustSection streamVersion={streamVersion} />

      <StepUpConfirmDialog
        phase={policyDialog.kind === "confirming" ? policyDialog.step : { kind: "closed" }}
        ariaLabel="Confirm privacy regime change"
        title="Confirm privacy ceiling change"
        description={
          policyDialog.kind === "confirming"
            ? (policyDialog.previewSummary ??
              `Applying profile "${privacyProfile}" with capture ceiling "${captureLevel}" under legal basis "${policyDraft.overrideBasis.trim()}" increases data visibility and logs a 14-day endpoint notice.`)
            : ""
        }
        usesPasskey={usesPasskey}
        passkeyPrompt="Verify this privacy regime change with your browser passkey."
        cliFallbackDescription="Register an approval passkey under Approval passkeys on this page, or apply this privacy ceiling change via grdrctl --step-up with an Ed25519 approval key."
        confirmPasskeyLabel="Verify with passkey and apply"
        confirmFallbackLabel="Confirm and apply"
        onClose={() => setPolicyDialog({ kind: "closed" })}
        onConfirm={() => {
          if (policyDialog.kind === "confirming") {
            void commitPolicySave(usesPasskey, policyDialog.previewNonce, true);
          }
        }}
      />
    </VStack>
  );
}
