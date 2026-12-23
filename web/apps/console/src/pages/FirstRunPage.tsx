// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type ComplianceWorkspaceResponse, type ConfigOption, type Device } from "@grdr/api";
import { pluralize, t, type ConsoleRouteId, type MessageKey } from "@grdr/i18n";
import { AssuranceBadge, EntityLink, type EntityTarget } from "@grdr/kit";
import {
  Badge,
  Banner,
  Button,
  Card,
  EmptyState,
  GrdrIcon,
  Heading,
  HStack,
  ProgressBar,
  Text,
  UiSdkSegmentedControl,
  VStack,
} from "@grdr/ui";
import { consoleQueryKeys } from "../queries";
import { SetupChecklist, setupProgress } from "./SetupChecklist";

type FirstRunPhase =
  | { kind: "idle" }
  | { kind: "saving" }
  | { kind: "ok"; message: string }
  | { kind: "error"; message: string };

const INSTALL_PROFILE_LABEL = new Map<string, MessageKey>([
  ["protected", "console.first-run.install_profile_protected"],
  ["user", "console.first-run.install_profile_user"],
]);

const INSTALL_PROFILE_FALLBACK: ConfigOption[] = [
  { value: "protected", label: "protected" },
  { value: "user", label: "user" },
];

function installProfileLabel(option: ConfigOption): string {
  const key = INSTALL_PROFILE_LABEL.get(option.value);
  return key ? t(key) : option.label;
}
export function FirstRunPage({
  devices,
  onOpenEntity,
  onNavigateCompliance,
  onNavigate,
  onChanged,
}: {
  devices: Device[];
  onOpenEntity?: (target: EntityTarget) => void;
  onNavigateCompliance?: () => void;
  onNavigate?: (route: ConsoleRouteId) => void;
  onChanged?: () => Promise<void>;
}) {
  const workspaceQuery = useQuery<ComplianceWorkspaceResponse>({
    queryKey: consoleQueryKeys.complianceWorkspace(),
    queryFn: () => api.getComplianceWorkspace(),
  });

  const fr = workspaceQuery.data?.first_run;
  const [profile, setProfile] = useState<"protected" | "user">("protected");
  const [phase, setPhase] = useState<FirstRunPhase>({ kind: "idle" });

  useEffect(() => {
    if (fr) {
      setProfile(fr.selected_profile);
    }
  }, [fr]);

  const steps = fr?.steps ?? [];
  const { done: doneCount, total: totalCount, pct: progressPct } = setupProgress(steps);
  const allAgents = devices.flatMap((d) => d.agents.map((ag) => ({ dev: d, ag })));
  const readinessLabel = workspaceQuery.isLoading
    ? "Checking setup..."
    : workspaceQuery.isError
      ? "Status unavailable"
      : `${doneCount} of ${totalCount} done`;

  async function applyFirstRun(confirmProtection: boolean) {
    setPhase({ kind: "saving" });
    try {
      const updated = await api.completeFirstRun({
        profile,
        confirm_protection: confirmProtection,
        step_up_enabled: fr?.step_up_enabled ?? false,
      });
      setPhase({
        kind: "ok",
        message: updated.confirmed
          ? `Target install mode set to ${updated.selected_profile}. ${
              devices.length === 0
                ? "Machines you connect will be asked to run it."
                : `${pluralize(devices.length, "machine")} will show as ready once they report running it.`
            }`
          : "Saved your install mode choice without confirming it.",
      });
      await workspaceQuery.refetch();
      await onChanged?.();
    } catch (e) {
      setPhase({
        kind: "error",
        message: e instanceof Error ? e.message : "Could not save the install mode",
      });
    }
  }

  return (
    <VStack gap={4}>
      {workspaceQuery.isError && (
        <Banner
          status="error"
          title={
            workspaceQuery.error instanceof Error
              ? workspaceQuery.error.message
              : "Could not load onboarding workspace state."
          }
          collapsible={false}
          endContent={
            <Button
              variant="secondary"
              size="sm"
              label="Retry"
              onClick={() => void workspaceQuery.refetch()}
            />
          }
        />
      )}

      <Card padding={3}>
        <VStack gap={3}>
          <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
            <VStack gap={0}>
              <Heading level={1}>First run setup</Heading>
              <Text size="sm" color="secondary">
                Protected stops agents bypassing hooks or changing rules. Each step below turns done
                only when a machine or a person has made it true.
              </Text>
            </VStack>
            <Badge
              variant={
                workspaceQuery.isError
                  ? "error"
                  : totalCount > 0 && doneCount === totalCount
                    ? "success"
                    : "info"
              }
              label={readinessLabel}
            />
          </HStack>

          <ProgressBar
            label="Setup progress"
            value={progressPct}
            max={100}
            hasValueLabel
            formatValueLabel={() => `${doneCount} of ${totalCount} steps done`}
            variant={totalCount > 0 && doneCount === totalCount ? "success" : "accent"}
          />

          <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 12 }}>
            <VStack gap={1}>
              <Text size="sm" weight="semibold">
                {t("console.first-run.install_profile")}
              </Text>
              <UiSdkSegmentedControl
                ariaLabel={t("console.first-run.install_profile")}
                value={profile}
                onChange={(next) => setProfile(next === "user" ? "user" : "protected")}
                options={(
                  workspaceQuery.data?.config_options?.install_profiles.length
                    ? workspaceQuery.data.config_options.install_profiles
                    : INSTALL_PROFILE_FALLBACK
                ).map((opt) => ({
                  value: opt.value,
                  label: installProfileLabel(opt),
                  icon: (
                    <GrdrIcon
                      name={opt.value === "protected" ? "shield-check" : "shield"}
                      size={14}
                    />
                  ),
                }))}
              />
            </VStack>

          </HStack>

          {phase.kind === "ok" && (
            <Banner status="success" title={phase.message} collapsible={false} />
          )}
          {phase.kind === "error" && (
            <Banner status="error" title={phase.message} collapsible={false} />
          )}

          <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
            <Button
              variant="ghost"
              size="sm"
              label="Inspect privacy and compliance"
              endContent={<GrdrIcon name="arrow-right" size={13} />}
              onClick={() => onNavigateCompliance?.()}
            />
            <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
              <Button
                variant="secondary"
                size="sm"
                isDisabled={phase.kind === "saving"}
                label="Save choice"
                onClick={() => void applyFirstRun(false)}
              />
              <Button
                variant="primary"
                size="md"
                isDisabled={phase.kind === "saving"}
                icon={<GrdrIcon name="shield-check" size={15} />}
                label={phase.kind === "saving" ? "Saving..." : "Set target install mode"}
                onClick={() => void applyFirstRun(true)}
              />
            </HStack>
          </HStack>
        </VStack>
      </Card>

      <div className="grid-2">
        <Card padding={3}>
          <VStack gap={2}>
            <Heading level={2}>Setup checklist</Heading>
            {workspaceQuery.isLoading ? (
              <Text size="sm" color="secondary">
                Loading the checklist...
              </Text>
            ) : steps.length === 0 ? (
              <Text size="sm" color="secondary">
                The checklist is not available. Retry once the server is reachable.
              </Text>
            ) : (
              <SetupChecklist steps={steps} onNavigate={onNavigate} currentRoute="setup" />
            )}
          </VStack>
        </Card>

        <Card padding={3}>
          <VStack gap={2}>
            <HStack justify="between" align="center">
              <Heading level={2}>Discovered local harnesses</Heading>
              <Badge variant="neutral" label={pluralize(allAgents.length, "agent")} />
            </HStack>
            {allAgents.length === 0 ? (
              <EmptyState
                title="No harnesses discovered yet"
                description="Enroll an endpoint via Connect & MDM or run local agent discovery to map installed coding agents."
                icon={<GrdrIcon name="cpu" size={20} />}
              />
            ) : (
              <div className="checklist">
                {allAgents.map(({ dev, ag }) => (
                  <div key={`${dev.id}-${ag.id}`} className="check-row" style={{ flexWrap: "wrap", gap: 8 }}>
                    <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
                      <EntityLink
                        kind="agent"
                        id={ag.id}
                        label={ag.name}
                        compact
                        onSelect={onOpenEntity}
                      />
                      <EntityLink
                        kind="device"
                        id={dev.id}
                        label={dev.hostname}
                        os={dev.os}
                        compact
                        onSelect={onOpenEntity}
                      />
                    </HStack>
                    <AssuranceBadge level={ag.assurance_level} control={ag.assurance.control} />
                  </div>
                ))}
              </div>
            )}
          </VStack>
        </Card>
      </div>
    </VStack>
  );
}
