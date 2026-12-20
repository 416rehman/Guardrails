// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useMemo, useState } from "react";
import { api, type Finding, type SuppressionScope } from "@grdr/api";
import { Quoted } from "@grdr/kit";
import {
  Banner,
  Button,
  Dialog,
  GrdrIcon,
  GrdrSelect,
  Heading,
  HStack,
  IconButton,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";

const EXPIRY_DAY_OPTIONS = [7, 30, 90];
const DEFAULT_EXPIRY_DAYS = 30;
const SECONDS_PER_DAY = 86_400;
const CLOCK_SKEW_BUFFER_SECS = 60;

type ScopeChoice = "target-on-device" | "target-anywhere" | "agent-on-device" | "device";

type DialogState =
  | { kind: "editing" }
  | { kind: "submitting" }
  | { kind: "failed"; message: string };

const SCOPE_LABELS: Record<ScopeChoice, string> = {
  "target-on-device": "This target, on this device only",
  "target-anywhere": "This target, on every device",
  "agent-on-device": "This agent, on this device only",
  device: "Everything this rule finds on this device",
};

function scopeFor(choice: ScopeChoice, finding: Finding): Partial<SuppressionScope> {
  switch (choice) {
    case "target-on-device":
      return { observable: finding.target, device_id: finding.device_id };
    case "target-anywhere":
      return { observable: finding.target };
    case "agent-on-device":
      return { agent_type: finding.agent_name, device_id: finding.device_id };
    case "device":
      return { device_id: finding.device_id };
  }
}

export function SuppressFindingDialog({
  finding,
  onClose,
  onCreated,
}: {
  finding: Finding | null;
  onClose: () => void;
  onCreated: () => void;
}) {
  const [choice, setChoice] = useState<ScopeChoice>("target-on-device");
  const [days, setDays] = useState(String(DEFAULT_EXPIRY_DAYS));
  const [justification, setJustification] = useState("");
  const [state, setState] = useState<DialogState>({ kind: "editing" });

  useEffect(() => {
    setChoice(finding?.target?.trim() ? "target-on-device" : "device");
    setDays(String(DEFAULT_EXPIRY_DAYS));
    setJustification("");
    setState({ kind: "editing" });
  }, [finding?.id, finding?.target]);

  const scopeOptions = useMemo(
    () =>
      (Object.keys(SCOPE_LABELS) as ScopeChoice[])
        .filter((key) => key !== "target-on-device" && key !== "target-anywhere" ? true : finding?.target)
        .map((key) => ({ value: key, label: SCOPE_LABELS[key] })),
    [finding?.target],
  );

  const submitting = state.kind === "submitting";
  const canSubmit = !submitting && justification.trim() !== "" && finding?.rule_id;

  async function submit() {
    if (!finding?.rule_id || !canSubmit) return;
    setState({ kind: "submitting" });
    try {
      const durationSecs = Math.max(
        CLOCK_SKEW_BUFFER_SECS,
        Number(days) * SECONDS_PER_DAY - CLOCK_SKEW_BUFFER_SECS,
      );
      const expires = new Date(Date.now() + durationSecs * 1000);
      await api.createSuppression({
        rule_id: finding.rule_id,
        scope: scopeFor(choice, finding),
        justification: justification.trim(),
        expires_at: expires.toISOString(),
      });
      onCreated();
      onClose();
    } catch (err) {
      setState({
        kind: "failed",
        message: err instanceof Error ? err.message : "Could not create the suppression.",
      });
    }
  }

  return (
    <Dialog
      isOpen={finding !== null}
      onOpenChange={(open) => {
        if (!open && !submitting) onClose();
      }}
      purpose="required"
      width={520}
      padding={4}
      aria-label="Suppress rule for this finding"
    >
      {finding && (
        <VStack gap={3}>
          <HStack justify="between" align="start">
            <Heading level={2}>Suppress this rule for one finding</Heading>
            <IconButton
              label="Close"
              icon={<GrdrIcon name="x" size={14} />}
              variant="ghost"
              size="sm"
              isDisabled={submitting}
              onClick={onClose}
            />
          </HStack>
          <Text size="sm" color="secondary">
            Matching activity is still recorded and counted, but it will not raise a finding or
            page anyone until the suppression expires. The rule stays on everywhere else.
          </Text>
          <Quoted text={finding.target} />
          {state.kind === "failed" && (
            <Banner status="error" title={state.message} collapsible={false} role="alert" />
          )}
          <GrdrSelect
            label="Applies to"
            value={choice}
            options={scopeOptions}
            onChange={(next) => setChoice(next as ScopeChoice)}
            width="100%"
          />
          <GrdrSelect
            label="Expires after"
            value={days}
            options={EXPIRY_DAY_OPTIONS.map((d) => ({ value: String(d), label: `${d} days` }))}
            onChange={setDays}
            width="100%"
          />
          <TextInput
            label="Why is this safe?"
            placeholder="For example: expected nightly backup job"
            value={justification}
            onChange={setJustification}
            width="100%"
          />
          <HStack justify="end" gap={2}>
            <Button variant="secondary" size="sm" label="Cancel" isDisabled={submitting} onClick={onClose} />
            <Button
              size="sm"
              label={submitting ? "Suppressing..." : "Suppress"}
              isDisabled={!canSubmit}
              onClick={() => void submit()}
            />
          </HStack>
        </VStack>
      )}
    </Dialog>
  );
}
