// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import type { KillSwitchState } from "@grdr/api";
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

interface KillSwitchCatalog {
  agents: string[];
  models: string[];
  gateways: string[];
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
  errorMessage,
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
  errorMessage?: string;
  onFlowChange: (next: KillSwitchFlow) => void;
  onUpdateSelections: (agents: string[], models: string[], gateways: string[]) => void;
  onTriggerKill: (selection: KillSwitchSelection, typedText: string) => Promise<boolean>;
}) {
  return (
    <Dialog
      isOpen={isOpen}
      onOpenChange={(open) => {
        if (!open) onFlowChange({ kind: "closed", inlineArmed: false });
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
            onClick={() => onFlowChange({ kind: "closed", inlineArmed: false })}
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

        {errorMessage && (
          <Banner status="error" title={errorMessage} collapsible={false} />
        )}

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

        <HStack justify="between" align="end" style={{ gap: 20, marginTop: 8, flexWrap: "wrap" }}>
          <div style={{ flex: 1, minWidth: 240 }}>
            <TextInput
              label="Type fleet-kill to confirm"
              placeholder="Enter confirmation phrase"
              value={confirmPhrase}
              onChange={(phrase) => {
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
              onClick={() => onFlowChange({ kind: "closed", inlineArmed: false })}
            />
            <Button
              variant="destructive"
              icon={<GrdrIcon name="alert-octagon" size={14} />}
              label={`Activate kill switch (${totalSelected})`}
              isDisabled={flow.kind !== "armedConfirming" || flow.confirmPhrase.trim() === ""}
              data-agent-confirm={
                blastScope === "device"
                  ? "Confirm device kill switch"
                  : "Confirm fleet-wide kill switch"
              }
              onClick={async () => {
                const ok = await onTriggerKill(
                  { blockedAgents, blockedModels, blockedGateways },
                  confirmPhrase.trim(),
                );
                if (ok) {
                  onFlowChange({ kind: "closed", inlineArmed: false });
                }
              }}
            />
          </HStack>
        </HStack>
      </VStack>
    </Dialog>
  );
}

export function KillSwitchReleaseDialog({
  isOpen,
  killSwitch,
  phrase,
  errorMessage,
  onChangePhrase,
  onClose,
  onConfirmRelease,
}: {
  isOpen: boolean;
  killSwitch: KillSwitchState;
  phrase: string;
  errorMessage?: string;
  onChangePhrase: (next: string) => void;
  onClose: () => void;
  onConfirmRelease: (typedText: string) => Promise<boolean>;
}) {
  return (
    <Dialog
      isOpen={isOpen}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      purpose="required"
      width={480}
      padding={4}
      aria-label="Confirm kill switch release"
    >
      <VStack gap={3}>
        <HStack justify="between" align="start">
          <HStack gap={2} align="center">
            <GrdrIcon name="shield-check" size={18} color="var(--tone-allow)" />
            <Heading level={2}>Release kill switch</Heading>
          </HStack>
          <IconButton
            label="Close"
            icon={<GrdrIcon name="x" size={14} />}
            variant="ghost"
            size="sm"
            onClick={onClose}
          />
        </HStack>
        <Text size="sm" color="secondary">
          {killSwitch.state !== "inactive" && killSwitch.scope !== "organisation"
            ? `Releasing ${killSwitch.scope} containment (${killSwitch.target_id}) restores normal execution.`
            : "Releasing organisation containment restores normal agent execution across the fleet."}
        </Text>
        {errorMessage && (
          <Banner status="error" title={errorMessage} collapsible={false} role="alert" />
        )}
        <TextInput
          label="Type release to confirm"
          placeholder="Enter confirmation phrase"
          value={phrase}
          onChange={onChangePhrase}
          width="100%"
        />
        <HStack justify="end" gap={2}>
          <Button variant="secondary" size="sm" label="Cancel" onClick={onClose} />
          <Button
            variant="primary"
            size="sm"
            label="Confirm release"
            isDisabled={phrase.trim() === ""}
            onClick={async () => {
              const ok = await onConfirmRelease(phrase.trim());
              if (ok) onClose();
            }}
          />
        </HStack>
      </VStack>
    </Dialog>
  );
}
