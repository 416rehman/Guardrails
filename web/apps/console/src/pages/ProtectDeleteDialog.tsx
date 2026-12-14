// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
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

export function ProtectDeleteDialog({
  ruleId,
  phrase,
  errorMessage,
  onChangePhrase,
  onClose,
  onConfirm,
}: {
  ruleId: string | null;
  phrase: string;
  errorMessage?: string;
  onChangePhrase: (next: string) => void;
  onClose: () => void;
  onConfirm: (targetRuleId: string, typedText: string) => void;
}) {
  return (
    <Dialog
      isOpen={ruleId !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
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
              onClick={onClose}
            />
          </HStack>
          <Text size="sm" color="secondary">
            Type the target rule ID to confirm deletion:
          </Text>
          <Quoted text={ruleId} />
          {errorMessage && (
            <Banner status="error" title={errorMessage} collapsible={false} role="alert" />
          )}
          <TextInput
            label="Type rule ID to confirm"
            placeholder="Enter rule ID"
            value={phrase}
            onChange={onChangePhrase}
            width="100%"
          />
          <HStack justify="end" gap={2}>
            <Button variant="secondary" size="sm" label="Cancel" onClick={onClose} />
            <Button
              variant="destructive"
              size="sm"
              label="Confirm delete"
              isDisabled={phrase.trim() === ""}
              onClick={() => onConfirm(ruleId, phrase.trim())}
            />
          </HStack>
        </VStack>
      )}
    </Dialog>
  );
}
