// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useContext, useMemo, useState } from "react";
import type {
  Device,
  KillScope,
  KillSwitchState,
  SessionSummary,
} from "@grdr/api";
import { capitalizeLabel, pluralize, presentAgentName } from "@grdr/i18n";
import {
  Badge,
  Banner,
  Button,
  Card,
  GrdrIcon,
  GrdrSelect,
  Heading,
  HStack,
  SelectableTile,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";
import { ConsoleWorkspaceContext } from "../ConsoleContext";
import {
  deriveKillSwitchCatalog,
  EMPTY_KILL_SELECTION,
  resolveKillSwitchBlastRadius,
  type KillSwitchSelection,
} from "../consoleState";
import {
  isTriggerConfirmed,
  KillSwitchReleaseDialog,
  ScopedKillSwitchDialog,
  type KillSwitchTriggerResult,
} from "./KillSwitchDialogs";

export type { KillSwitchSelection, KillSwitchTriggerResult };

export type KillSwitchFlow =
  | { kind: "closed"; inlineArmed: boolean }
  | {
      kind: "modalOpen";
      blockedAgents: string[];
      blockedModels: string[];
      blockedGateways: string[];
      query: string;
    }
  | {
      kind: "armedConfirming";
      blockedAgents: string[];
      blockedModels: string[];
      blockedGateways: string[];
      query: string;
      confirmPhrase: string;
    };

export function KillSwitchSection({
  killSwitch,
  devices,
  sessions,
  savedSelection = EMPTY_KILL_SELECTION,
  scope,
  targetId,
  killReason,
  flow,
  onScopeChange,
  onTargetIdChange,
  onKillReasonChange,
  onFlowChange,
  onTrigger,
}: {
  killSwitch: KillSwitchState;
  devices?: Device[];
  sessions?: SessionSummary[];
  savedSelection?: KillSwitchSelection;
  scope: KillScope;
  targetId: string;
  killReason: string;
  flow: KillSwitchFlow;
  onScopeChange: (scope: KillScope) => void;
  onTargetIdChange: (targetId: string) => void;
  onKillReasonChange: (reason: string) => void;
  onFlowChange: (next: KillSwitchFlow) => void;
  onTrigger: (
    action: "freeze" | "kill" | "release",
    selection?: KillSwitchSelection,
    typedText?: string,
  ) => Promise<KillSwitchTriggerResult>;
}) {
  const workspace = useContext(ConsoleWorkspaceContext);
  const resolvedDevices = devices ?? workspace?.snapshot.devices ?? [];
  const resolvedSessions = sessions ?? workspace?.snapshot.sessions ?? [];
  const [inlinePhrase, setInlinePhrase] = useState("");
  const [releaseDialog, setReleaseDialog] = useState<
    { kind: "closed" } | { kind: "open"; phrase: string }
  >({ kind: "closed" });
  const catalog = useMemo(
    () => deriveKillSwitchCatalog(resolvedDevices, resolvedSessions),
    [resolvedDevices, resolvedSessions],
  );
  const inlineArmed = flow.kind === "closed" && flow.inlineArmed;
  const isModalOpen = flow.kind === "modalOpen" || flow.kind === "armedConfirming";
  const blockedAgents = isModalOpen ? flow.blockedAgents : [];
  const blockedModels = isModalOpen ? flow.blockedModels : [];
  const blockedGateways = isModalOpen ? flow.blockedGateways : [];
  const matrixQuery = isModalOpen ? flow.query : "";
  const confirmPhrase = flow.kind === "armedConfirming" ? flow.confirmPhrase : "";
  const totalSelected = blockedAgents.length + blockedModels.length + blockedGateways.length;
  const blastRadius = useMemo(
    () =>
      resolveKillSwitchBlastRadius(resolvedDevices, {
        blockedAgents,
        blockedModels,
        blockedGateways,
      }),
    [resolvedDevices, blockedAgents, blockedModels, blockedGateways],
  );

  const targetOptions = useMemo(() => {
    if (scope === "session") {
      const opts = resolvedSessions.map((s) => ({
        value: s.id,
        label: `${s.id} (${presentAgentName(s.agent_name)} on ${s.device_name})`,
      }));
      if (targetId && !opts.some((o) => o.value === targetId)) {
        opts.unshift({ value: targetId, label: targetId });
      }
      return opts;
    }
    if (scope === "device") {
      const opts = resolvedDevices.map((d) => ({
        value: d.id,
        label: `${d.hostname} (${d.id})`,
      }));
      if (targetId && !opts.some((o) => o.value === targetId)) {
        opts.unshift({ value: targetId, label: targetId });
      }
      return opts;
    }
    return [];
  }, [scope, resolvedSessions, resolvedDevices, targetId]);

  const activeBannerTitle =
    killSwitch.state === "inactive"
      ? ""
      : killSwitch.scope === "organisation"
        ? `Active fleet-wide organisation containment (${pluralize(resolvedDevices.length, "enrolled endpoint")}): ${killSwitch.reason}`
        : `Active ${killSwitch.scope} containment (target ${killSwitch.target_id}): ${killSwitch.reason}`;

  function openModal() {
    const savedCount =
      savedSelection.blockedAgents.length +
      savedSelection.blockedModels.length +
      savedSelection.blockedGateways.length;
    if (savedCount > 0) {
      onFlowChange({
        kind: "armedConfirming",
        blockedAgents: savedSelection.blockedAgents,
        blockedModels: savedSelection.blockedModels,
        blockedGateways: savedSelection.blockedGateways,
        query: "",
        confirmPhrase: "",
      });
    } else {
      onFlowChange({
        kind: "modalOpen",
        blockedAgents: [],
        blockedModels: [],
        blockedGateways: [],
        query: "",
      });
    }
  }

  function updateSelections(
    nextAgents: string[],
    nextModels: string[],
    nextGateways: string[],
  ) {
    const count = nextAgents.length + nextModels.length + nextGateways.length;
    if (count === 0) {
      onFlowChange({
        kind: "modalOpen",
        blockedAgents: nextAgents,
        blockedModels: nextModels,
        blockedGateways: nextGateways,
        query: matrixQuery,
      });
    } else {
      onFlowChange({
        kind: "armedConfirming",
        blockedAgents: nextAgents,
        blockedModels: nextModels,
        blockedGateways: nextGateways,
        query: matrixQuery,
        confirmPhrase,
      });
    }
  }

  return (
    <>
      <Card padding={3}>
        <VStack gap={3}>
          <HStack justify="between" align="center">
            <HStack gap={2} align="center">
              <GrdrIcon name="shield-off" size={16} />
              <Heading level={2}>Scoped kill switch</Heading>
            </HStack>
            <Badge
              variant={killSwitch.state === "inactive" ? "success" : "error"}
              label={capitalizeLabel(killSwitch.state)}
            />
          </HStack>

          {killSwitch.state !== "inactive" && (
            <Banner
              status="error"
              title={activeBannerTitle}
              collapsible={false}
            />
          )}

          <div className="form-grid">
            <GrdrSelect
              label="Scope"
              value={scope}
              options={[
                { value: "session", label: "Session" },
                { value: "device", label: "Device" },
                { value: "organisation", label: "Organisation" },
              ]}
              onChange={(val) => onScopeChange(val as KillScope)}
              width="100%"
            />
            {scope === "organisation" || targetOptions.length === 0 ? (
              <TextInput
                label="Target ID"
                value={scope === "organisation" ? "*" : targetId}
                isDisabled={scope === "organisation"}
                onChange={onTargetIdChange}
              />
            ) : (
              <GrdrSelect
                label="Target ID"
                value={targetId}
                options={targetOptions}
                onChange={onTargetIdChange}
                width="100%"
              />
            )}
            <div className="field full">
              <TextInput
                label="Audit reason"
                value={killReason}
                onChange={onKillReasonChange}
                width="100%"
              />
            </div>
            <div className="field full">
              <SelectableTile
                label="Stop all matching agent actions immediately"
                checked={inlineArmed}
                onChange={(checked) => {
                  if (!checked) setInlinePhrase("");
                  onFlowChange({ kind: "closed", inlineArmed: checked });
                }}
                icon={<GrdrIcon name="shield-alert" size={15} color="var(--tone-block)" />}
              />
            </div>
            {inlineArmed && (
              <div className="field full">
                <TextInput
                  label="Confirmation phrase"
                  placeholder="Enter fleet-kill to confirm"
                  value={inlinePhrase}
                  onChange={setInlinePhrase}
                  width="100%"
                />
              </div>
            )}
            <div className="field full" style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
              <Button
                label="Freeze (60 min)"
                isDisabled={!inlineArmed || inlinePhrase.trim() === ""}
                onClick={async () => {
                  const res = await onTrigger("freeze", undefined, inlinePhrase.trim());
                  if (isTriggerConfirmed(res)) setInlinePhrase("");
                }}
              />
              <Button
                variant="destructive"
                label="Engage kill switch"
                icon={<GrdrIcon name="alert-octagon" size={14} />}
                isDisabled={!inlineArmed || inlinePhrase.trim() === ""}
                data-agent-confirm="Confirm stopping all matching agent sessions immediately"
                onClick={async () => {
                  const res = await onTrigger("kill", undefined, inlinePhrase.trim());
                  if (isTriggerConfirmed(res)) setInlinePhrase("");
                }}
              />
              <Button
                variant="secondary"
                label="Lock down controls"
                onClick={openModal}
              />
              {killSwitch.state !== "inactive" && (
                <Button
                  variant="primary"
                  label="Release"
                  onClick={() => setReleaseDialog({ kind: "open", phrase: "" })}
                />
              )}
            </div>
          </div>
        </VStack>
      </Card>

      <ScopedKillSwitchDialog
        isOpen={isModalOpen}
        flow={flow}
        catalog={catalog}
        blockedAgents={blockedAgents}
        blockedModels={blockedModels}
        blockedGateways={blockedGateways}
        matrixQuery={matrixQuery}
        confirmPhrase={confirmPhrase}
        totalSelected={totalSelected}
        blastScope={blastRadius.scope}
        blastSummaryText={blastRadius.summaryText}
        onFlowChange={onFlowChange}
        onUpdateSelections={updateSelections}
        onTriggerKill={(selection, typedText) => onTrigger("kill", selection, typedText)}
      />

      <KillSwitchReleaseDialog
        isOpen={releaseDialog.kind === "open"}
        killSwitch={killSwitch}
        phrase={releaseDialog.kind === "open" ? releaseDialog.phrase : ""}
        onChangePhrase={(phrase) => setReleaseDialog({ kind: "open", phrase })}
        onClose={() => setReleaseDialog({ kind: "closed" })}
        onConfirmRelease={(typedText) => onTrigger("release", undefined, typedText)}
      />
    </>
  );
}
