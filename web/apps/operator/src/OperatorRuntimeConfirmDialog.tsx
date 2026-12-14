// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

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

export type ConfirmDialogState =
  | { kind: "closed" }
  | {
      kind: "confirming";
      action: "apply" | "rollback";
      revisionId?: string;
      summary: string;
      previewSummary?: string;
      previewNonce?: string;
      rollbackReason: string;
      requiresStepUp: boolean;
      submitting: boolean;
      error?: string;
    };

export function OperatorRuntimeConfirmDialog({
  dialog,
  usesPasskey,
  onChange,
  onConfirm,
}: {
  dialog: ConfirmDialogState;
  usesPasskey: boolean;
  onChange: (next: ConfirmDialogState) => void;
  onConfirm: () => void;
}) {
  return (
    <Dialog
      isOpen={dialog.kind === "confirming"}
      onOpenChange={(open) => {
        if (!open && !(dialog.kind === "confirming" && dialog.submitting)) {
          onChange({ kind: "closed" });
        }
      }}
      purpose="required"
      width={520}
      padding={4}
      aria-label="Confirm runtime configuration transition"
    >
      {dialog.kind === "confirming" && (
        <VStack gap={3}>
          <HStack justify="between" align="start">
            <HStack gap={2} align="center">
              <GrdrIcon name="shield-alert" size={18} color="var(--tone-ask)" />
              <Heading level={2}>
                {dialog.action === "apply" ? "Confirm apply revision" : "Confirm configuration restore"}
              </Heading>
            </HStack>
            <IconButton
              label="Close"
              icon={<GrdrIcon name="x" size={14} />}
              variant="ghost"
              size="sm"
              onClick={() => {
                if (!dialog.submitting) onChange({ kind: "closed" });
              }}
            />
          </HStack>
          <Text size="sm" color="secondary">{dialog.previewSummary ?? dialog.summary}</Text>
          {dialog.error && (
            <Banner status="error" title={dialog.error} collapsible={false} role="alert" />
          )}
          {dialog.action === "rollback" && (
            <TextInput
              label="Rollback reason"
              value={dialog.rollbackReason}
              onChange={(val) =>
                onChange({
                  ...dialog,
                  rollbackReason: val,
                  previewNonce: undefined,
                  previewSummary: undefined,
                  error: undefined,
                })
              }
              width="100%"
            />
          )}
          {usesPasskey && <Text size="sm">Verify this change with your Operator passkey.</Text>}
          {!usesPasskey && dialog.requiresStepUp && (
            <Banner
              status="warning"
              title="Fresh step-up verification required"
              description="This transition relaxes privacy or capture safeguards. Confirm in a passkey browser session or run grdrctl --step-up with your registered Ed25519 key."
              collapsible={false}
            />
          )}
          <HStack justify="end" gap={2}>
            <Button
              variant="secondary"
              size="sm"
              label="Cancel"
              isDisabled={dialog.submitting}
              onClick={() => onChange({ kind: "closed" })}
            />
            <Button
              variant="primary"
              size="sm"
              label={
                dialog.error && usesPasskey
                  ? "Retry passkey verification"
                  : usesPasskey
                    ? "Verify with passkey"
                    : dialog.action === "apply"
                      ? "Confirm apply"
                      : "Confirm restore"
              }
              isDisabled={
                dialog.submitting ||
                (dialog.action === "rollback" && dialog.rollbackReason.trim() === "") ||
                (!usesPasskey && dialog.requiresStepUp)
              }
              onClick={onConfirm}
            />
          </HStack>
        </VStack>
      )}
    </Dialog>
  );
}
