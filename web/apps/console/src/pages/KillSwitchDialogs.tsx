// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useState } from "react";
import type { ContainmentRecord } from "@grdr/api";
import { pluralize } from "@grdr/i18n";
import {
  Banner,
  Button,
  Dialog,
  GrdrIcon,
  HarnessIcon,
  Heading,
  HStack,
  IconButton,
  SelectableTile,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";
import type { KillSwitchSelection } from "../consoleState";
import type { KillSwitchFlow } from "./KillSwitchControls";

export type KillSwitchTriggerResult = boolean | { ok: true } | { ok: false; error?: string };

interface KillSwitchCatalog {
  agents: string[];
  models: string[];
  gateways: string[];
}

type DialogActionState =
  | { kind: "idle" }
  | { kind: "submitting" }
  | { kind: "error"; message: string };

export function isTriggerConfirmed(result: KillSwitchTriggerResult): boolean {
  return result === true || (typeof result === "object" && result !== null && result.ok);
}

async function runDialogTrigger(
  fn: () => Promise<KillSwitchTriggerResult>,
  fallbackMessage: string,
): Promise<{ ok: true } | { ok: false; error: string }> {
  try {
    const result = await fn();
    if (isTriggerConfirmed(result)) {
      return { ok: true };
    }
    const error =
      typeof result === "object" && result !== null && !result.ok && result.error
        ? result.error
        : fallbackMessage;
    return { ok: false, error };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : fallbackMessage,
    };
  }
}

function useDialogActionState(isOpen: boolean, onClose: () => void) {
  const [actionState, setActionState] = useState<DialogActionState>({ kind: "idle" });

  useEffect(() => {
    if (!isOpen) {
      setActionState({ kind: "idle" });
    }
  }, [isOpen]);

  const submitting = actionState.kind === "submitting";
  const localError = actionState.kind === "error" ? actionState.message : undefined;

  function clearError() {
    setActionState({ kind: "idle" });
  }

  function handleClose() {
    if (submitting) return;
    setActionState({ kind: "idle" });
    onClose();
  }

  async function submit(
    fn: () => Promise<KillSwitchTriggerResult>,
    fallbackMessage: string,
  ): Promise<void> {
    if (submitting) return;
    setActionState({ kind: "submitting" });
    const outcome = await runDialogTrigger(fn, fallbackMessage);
    if (outcome.ok) {
      setActionState({ kind: "idle" });
      onClose();
    } else {
      setActionState({ kind: "error", message: outcome.error });
    }
  }

  return { submitting, localError, clearError, handleClose, submit };
}

export function ScopedKillSwitchDialog({
  isOpen,
  flow,
  catalog,
  blockedAgents,
  blockedModels,
  blockedGateways,
  matrixQuery,
  confirmPhrase,
  totalSelected,
  blastScope,
  blastSummaryText,
  onFlowChange,
  onUpdateSelections,
  onTriggerKill,
}: {
  isOpen: boolean;
  flow: KillSwitchFlow;
  catalog: KillSwitchCatalog;
  blockedAgents: string[];
  blockedModels: string[];
  blockedGateways: string[];
  matrixQuery: string;
  confirmPhrase: string;
  totalSelected: number;
  blastScope: "device" | "organisation";
  blastSummaryText: string;
  onFlowChange: (next: KillSwitchFlow) => void;
  onUpdateSelections: (agents: string[], models: string[], gateways: string[]) => void;
  onTriggerKill: (selection: KillSwitchSelection, typedText: string) => Promise<KillSwitchTriggerResult>;
}) {
  const { submitting, localError, clearError, handleClose, submit } = useDialogActionState(
    isOpen,
    () => onFlowChange({ kind: "closed", inlineArmed: false }),
  );

  return (
    <Dialog
      isOpen={isOpen}
      onOpenChange={(open) => {
        if (!open) handleClose();
      }}
      purpose="form"
      width={900}
      padding={4}
      aria-label="Scoped Kill Switch Matrix"
    >
      <VStack gap={3}>
        <HStack justify="between" align="start">
          <HStack gap={2} align="start">
            <div style={{ paddingTop: 2 }}>
              <GrdrIcon name="shield-off" size={20} color="var(--tone-block)" />
            </div>
            <VStack gap={0}>
              <Heading level={2}>Scoped Kill Switch</Heading>
              <Text size="sm" color="secondary">
                Select which agents, model providers, or gateways to contain.
              </Text>
            </VStack>
          </HStack>
          <IconButton
            label="Close"
            icon={<GrdrIcon name="x" size={15} />}
            variant="secondary"
            size="sm"
            isDisabled={submitting}
            onClick={handleClose}
          />
        </HStack>

        <Banner
          status="error"
          title={
            totalSelected === 0
              ? "Select target agent types, model providers, or gateways to contain."
              : `Preview: will isolate ${pluralize(blockedAgents.length, "agent type")}, ${pluralize(blockedModels.length, "provider")}, and ${pluralize(blockedGateways.length, "gateway")}. ${blastSummaryText}`
          }
          collapsible={false}
        />

        <div className="killswitch-search-bar">
          <div style={{ flex: 1, minWidth: 220 }}>
            <TextInput
              label="Search agents, providers, or gateways"
              isLabelHidden
              placeholder="Search agents, providers, or gateways..."
              startIcon={<GrdrIcon name="search" size={14} color="var(--ink-muted)" />}
              value={matrixQuery}
              onChange={(nextQuery) => {
                if (flow.kind === "modalOpen" || flow.kind === "armedConfirming") {
                  onFlowChange({ ...flow, query: nextQuery });
                }
              }}
              width="100%"
            />
          </div>
          <HStack gap={2} align="center">
            <Text size="sm" color="secondary" className="tabular">
              {`${totalSelected} selected`}
            </Text>
            {totalSelected > 0 && (
              <Button
                size="sm"
                variant="secondary"
                label="Clear"
                onClick={() => onUpdateSelections([], [], [])}
              />
            )}
          </HStack>
        </div>

        <div className="killswitch-cols">
          {(
            [
              {
                key: "agents",
                title: "Agent types",
                icon: "layers" as const,
                items: catalog.agents,
                selected: blockedAgents,
                apply: (next: string[]) => onUpdateSelections(next, blockedModels, blockedGateways),
              },
              {
                key: "models",
                title: "Model providers",
                icon: "cpu" as const,
                items: catalog.models,
                selected: blockedModels,
                apply: (next: string[]) => onUpdateSelections(blockedAgents, next, blockedGateways),
              },
              {
                key: "gateways",
                title: "Gateways",
                icon: "plug" as const,
                items: catalog.gateways,
                selected: blockedGateways,
                apply: (next: string[]) => onUpdateSelections(blockedAgents, blockedModels, next),
              },
            ] as const
          ).map((col) => {
            const queryLower = matrixQuery.toLowerCase();
            const filteredItems = col.items.filter((entry) =>
              entry.toLowerCase().includes(queryLower),
            );
            return (
              <div key={col.key} className="killswitch-col">
                <div className="killswitch-col-head">
                  <HStack gap={2} align="center">
                    <GrdrIcon name={col.icon} size={14} color="var(--ink-secondary)" />
                    <span>{col.title}</span>
                  </HStack>
                  <span className="killswitch-col-count tabular">
                    {`${col.selected.length}/${col.items.length}`}
                  </span>
                </div>
                {col.items.length === 0 ? (
                  <Text size="sm" color="secondary">
                    {col.key === "models"
                      ? "No model endpoints discovered in telemetry yet."
                      : "No targets discovered in fleet telemetry yet."}
                  </Text>
                ) : filteredItems.length === 0 ? (
                  <Text size="sm" color="secondary">
                    No matches for current filter.
                  </Text>
                ) : (
                  filteredItems.map((entry) => {
                    const isSelected = col.selected.includes(entry);
                    return (
                      <SelectableTile
                        key={entry}
                        label={entry}
                        checked={isSelected}
                        icon={<HarnessIcon name={entry} size={15} />}
                        onChange={(checked) =>
                          col.apply(
                            checked
                              ? [...col.selected, entry]
                              : col.selected.filter((x) => x !== entry),
                          )
                        }
                      />
                    );
                  })
                )}
              </div>
            );
          })}
        </div>

        {localError && (
          <Banner status="error" title={localError} collapsible={false} role="alert" />
        )}

        <HStack justify="between" align="end" style={{ gap: 20, marginTop: 8, flexWrap: "wrap" }}>
          <div style={{ flex: 1, minWidth: 240 }}>
            <TextInput
              label="Type fleet-kill to confirm"
              placeholder="Enter confirmation phrase"
              value={confirmPhrase}
              onChange={(phrase) => {
                clearError();
                if (flow.kind === "armedConfirming") {
                  onFlowChange({ ...flow, confirmPhrase: phrase });
                }
              }}
              width="100%"
            />
          </div>
          <HStack gap={2}>
            <Button
              label="Cancel"
              isDisabled={submitting}
              onClick={handleClose}
            />
            <Button
              variant="destructive"
              icon={<GrdrIcon name="alert-octagon" size={14} />}
              label={submitting ? "Activating..." : `Activate kill switch (${totalSelected})`}
              isDisabled={submitting || flow.kind !== "armedConfirming" || flow.confirmPhrase.trim() === ""}
              data-agent-confirm={
                blastScope === "device"
                  ? "Confirm device kill switch"
                  : "Confirm fleet-wide kill switch"
              }
              onClick={() =>
                void submit(
                  () => onTriggerKill({ blockedAgents, blockedModels, blockedGateways }, confirmPhrase.trim()),
                  "Typed confirmation failed. Check the confirmation phrase and retry.",
                )
              }
            />
          </HStack>
        </HStack>
      </VStack>
    </Dialog>
  );
}

export function KillSwitchReleaseDialog({
  isOpen,
  record,
  phrase,
  onChangePhrase,
  onClose,
  onConfirmRelease,
}: {
  isOpen: boolean;
  record: ContainmentRecord | null;
  phrase: string;
  onChangePhrase: (next: string) => void;
  onClose: () => void;
  onConfirmRelease: (typedText: string) => Promise<KillSwitchTriggerResult>;
}) {
  const { submitting, localError, clearError, handleClose, submit } = useDialogActionState(
    isOpen,
    onClose,
  );

  return (
    <Dialog
      isOpen={isOpen}
      onOpenChange={(open) => {
        if (!open) handleClose();
      }}
      purpose="required"
      width={480}
      padding={4}
      aria-label="Confirm containment release"
    >
      <VStack gap={3}>
        <HStack justify="between" align="start">
          <HStack gap={2} align="center">
            <GrdrIcon name="shield-check" size={18} color="var(--tone-allow)" />
            <Heading level={2}>Release containment</Heading>
          </HStack>
          <IconButton
            label="Close"
            icon={<GrdrIcon name="x" size={14} />}
            variant="ghost"
            size="sm"
            isDisabled={submitting}
            onClick={handleClose}
          />
        </HStack>
        <Text size="sm" color="secondary">
          {record === null
            ? "Releasing a containment record restores normal execution for its target."
            : record.scope === "organisation"
              ? "Releasing organisation containment restores normal agent execution across the fleet."
              : `Releasing the ${record.scope} containment on ${record.target_id} restores normal execution. Other targets stay contained.`}
        </Text>
        {localError && (
          <Banner status="error" title={localError} collapsible={false} role="alert" />
        )}
        <TextInput
          label="Type release to confirm"
          placeholder="Enter confirmation phrase"
          value={phrase}
          onChange={(next) => {
            clearError();
            onChangePhrase(next);
          }}
          width="100%"
        />
        <HStack justify="end" gap={2}>
          <Button
            variant="secondary"
            size="sm"
            label="Cancel"
            isDisabled={submitting}
            onClick={handleClose}
          />
          <Button
            variant="primary"
            size="sm"
            label={submitting ? "Releasing..." : "Confirm release"}
            isDisabled={submitting || phrase.trim() === ""}
            onClick={() =>
              void submit(
                () => onConfirmRelease(phrase.trim()),
                "Typed confirmation failed. Check the confirmation phrase and retry.",
              )
            }
          />
        </HStack>
      </VStack>
    </Dialog>
  );
}
