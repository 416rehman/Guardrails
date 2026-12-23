// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactNode } from "react";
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
  VStack,
} from "@grdr/ui";

export type StepUpConfirmPhase =
  | { kind: "closed" }
  | { kind: "ready" }
  | { kind: "submitting" }
  | { kind: "error"; message: string; description?: string };

export interface StepUpConfirmDialogProps {
  phase: StepUpConfirmPhase;
  ariaLabel: string;
  title: string;
  description: string;
  targetRef?: string;
  usesPasskey: boolean;
  passkeyPrompt?: string;
  cliFallbackDescription: string;
  confirmPasskeyLabel: string;
  confirmFallbackLabel: string;
  bearerPanel?: ReactNode;
  confirmDisabled?: boolean;
  onClose: () => void;
  onConfirm: () => void;
}

export function StepUpConfirmDialog({
  phase,
  ariaLabel,
  title,
  description,
  targetRef,
  usesPasskey,
  passkeyPrompt = "Verify this action with your browser passkey.",
  cliFallbackDescription,
  confirmPasskeyLabel,
  confirmFallbackLabel,
  bearerPanel,
  confirmDisabled = false,
  onClose,
  onConfirm,
}: StepUpConfirmDialogProps) {
  const isOpen = phase.kind !== "closed";
  const submitting = phase.kind === "submitting";
  const errorMessage = phase.kind === "error" ? phase.message : undefined;
  const errorDescription = phase.kind === "error" ? phase.description : undefined;

  function handleClose() {
    if (!submitting) {
      onClose();
    }
  }

  const submitLabel = submitting
    ? "Verifying..."
    : errorMessage && usesPasskey
      ? "Retry passkey verification"
      : usesPasskey
        ? confirmPasskeyLabel
        : confirmFallbackLabel;

  return (
    <Dialog
      isOpen={isOpen}
      onOpenChange={(open) => {
        if (!open) handleClose();
      }}
      purpose="required"
      width={520}
      padding={4}
      aria-label={ariaLabel}
    >
      {isOpen && (
        <VStack gap={3}>
          <HStack justify="between" align="start">
            <HStack gap={2} align="center">
              <GrdrIcon name="shield-alert" size={18} color="var(--tone-ask)" />
              <Heading level={2}>{title}</Heading>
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
            {description}
          </Text>

          {targetRef && <Quoted text={targetRef} />}

          {errorMessage && (
            <Banner
              status="error"
              title={errorMessage}
              description={errorDescription}
              collapsible={false}
              role="alert"
            />
          )}

          {usesPasskey && <Text size="sm">{passkeyPrompt}</Text>}

          {!usesPasskey &&
            (bearerPanel ?? (
              <Banner
                status="warning"
                title="Browser passkey unavailable"
                description={cliFallbackDescription}
                collapsible={false}
              />
            ))}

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
              label={submitLabel}
              isDisabled={
                submitting || (usesPasskey ? false : !bearerPanel || confirmDisabled)
              }
              onClick={onConfirm}
            />
          </HStack>
        </VStack>
      )}
    </Dialog>
  );
}
