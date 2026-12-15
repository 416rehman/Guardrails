// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useState } from "react";
import { Quoted } from "@grdr/kit";
import {
  Banner,
  Button,
  Dialog,
  GrdrIcon,
  Heading,
  HStack,
  IconButton,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";

export type DeleteRuleResult = void | { ok: true } | { ok: false; error?: string };

type DeleteDialogState =
  | { kind: "idle" }
  | { kind: "submitting" }
  | { kind: "error"; message: string };

export function ProtectDeleteDialog({
  ruleId,
  phrase,
  onChangePhrase,
  onClose,
  onConfirm,
}: {
  ruleId: string | null;
  phrase: string;
  onChangePhrase: (next: string) => void;
  onClose: () => void;
  onConfirm: (targetRuleId: string, typedText: string) => DeleteRuleResult | Promise<DeleteRuleResult>;
}) {
  const [modalState, setModalState] = useState<DeleteDialogState>({ kind: "idle" });

  useEffect(() => {
    setModalState({ kind: "idle" });
  }, [ruleId]);

  const submitting = modalState.kind === "submitting";
  const localError = modalState.kind === "error" ? modalState.message : undefined;

  function handleClose() {
    if (submitting) return;
    setModalState({ kind: "idle" });
    onClose();
  }

  async function handleConfirm() {
    if (!ruleId || submitting) return;
    setModalState({ kind: "submitting" });
    try {
      const result = await onConfirm(ruleId, phrase.trim());
      if (result && typeof result === "object" && "ok" in result && !result.ok) {
        setModalState({
          kind: "error",
          message: result.error ?? "Typed confirmation did not match this rule ID. Check the ID and retry.",
        });
        return;
      }
      setModalState({ kind: "idle" });
    } catch (err) {
      setModalState({
        kind: "error",
        message: err instanceof Error ? err.message : "Failed deleting policy rule.",
      });
    }
  }

  return (
    <Dialog
      isOpen={ruleId !== null}
      onOpenChange={(open) => {
        if (!open) handleClose();
      }}
      purpose="required"
      width={480}
      padding={4}
      aria-label="Confirm rule deletion"
    >
      {ruleId && (
        <VStack gap={3}>
          <HStack justify="between" align="start">
            <HStack gap={2} align="center">
              <GrdrIcon name="alert-triangle" size={18} color="var(--tone-block)" />
              <Heading level={2}>Delete policy rule</Heading>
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
            Type the target rule ID to confirm deletion:
          </Text>
          <Quoted text={ruleId} />
          {localError && (
            <Banner status="error" title={localError} collapsible={false} role="alert" />
          )}
          <TextInput
            label="Type rule ID to confirm"
            placeholder="Enter rule ID"
            value={phrase}
            onChange={(next) => {
              setModalState({ kind: "idle" });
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
              variant="destructive"
              size="sm"
              label={submitting ? "Deleting..." : "Confirm delete"}
              isDisabled={submitting || phrase.trim() === ""}
              onClick={() => void handleConfirm()}
            />
          </HStack>
        </VStack>
      )}
    </Dialog>
  );
}
