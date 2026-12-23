// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useState } from "react";
import type { IdentityProviderEntry, IssuedCredential } from "@grdr/api";
import { t } from "@grdr/i18n";
import { Banner, Button, Dialog, GrdrIcon, Heading, HStack, Text, TextInput, VStack } from "@grdr/ui";

export type ConfirmAction = "rotate" | "revoke" | "delete";

export const DEFAULT_LIFETIME_DAYS = "90";

const CONFIRM_TEXT = {
  rotate: {
    title: "console.identity_providers.rotate_title",
    body: "console.identity_providers.rotate_body",
    confirm: "console.identity_providers.action_rotate_confirm",
  },
  revoke: {
    title: "console.identity_providers.revoke_title",
    body: "console.identity_providers.revoke_body",
    confirm: "console.identity_providers.action_revoke",
  },
  delete: {
    title: "console.identity_providers.delete_title",
    body: "console.identity_providers.delete_body",
    confirm: "console.identity_providers.action_delete",
  },
} as const;

export function ConfirmDialog({
  action,
  provider,
  busy,
  error,
  onConfirm,
  onCancel,
}: {
  action: ConfirmAction;
  provider: IdentityProviderEntry;
  busy: boolean;
  error: string | null;
  onConfirm: (lifetimeDays: number) => void;
  onCancel: () => void;
}) {
  const text = CONFIRM_TEXT[action];
  const [days, setDays] = useState(DEFAULT_LIFETIME_DAYS);
  const lifetime = /^\d+$/.test(days) ? Number(days) : null;
  const ready = !busy && (action !== "rotate" || lifetime !== null);
  return (
    <Dialog
      isOpen
      onOpenChange={(open) => {
        if (!open && !busy) onCancel();
      }}
      purpose="required"
      width={480}
      padding={4}
      aria-label={t(text.title, { name: provider.name })}
    >
      <VStack gap={3}>
        <HStack gap={2} align="center">
          <GrdrIcon name={action === "rotate" ? "refresh" : "alert-triangle"} size={18} />
          <Heading level={2}>{t(text.title, { name: provider.name })}</Heading>
        </HStack>
        <Text size="sm" color="secondary">
          {t(text.body)}
        </Text>
        {action === "rotate" ? (
          <TextInput
            label={t("console.identity_providers.lifetime_label")}
            description={t("console.identity_providers.lifetime_hint")}
            value={days}
            onChange={setDays}
            inputMode="numeric"
            width="100%"
          />
        ) : null}
        {error ? <Banner status="error" title={error} collapsible={false} /> : null}
        <HStack justify="end" gap={2}>
          <Button
            variant="secondary"
            size="sm"
            label={t("console.identity_providers.action_cancel")}
            isDisabled={busy}
            onClick={onCancel}
          />
          <Button
            variant={action === "rotate" ? "primary" : "destructive"}
            size="sm"
            label={t(text.confirm)}
            isDisabled={!ready}
            onClick={() => onConfirm(lifetime ?? 0)}
          />
        </HStack>
      </VStack>
    </Dialog>
  );
}

function CopyField({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <VStack gap={1}>
      <Text size="sm" weight="semibold">
        {label}
      </Text>
      <HStack gap={2} align="center" wrap="wrap">
        <Text size="sm" className="mono">
          {value}
        </Text>
        <Button
          variant="secondary"
          size="sm"
          label={copied ? t("console.identity_providers.copied") : t("console.identity_providers.copy")}
          onClick={() => {
            void navigator.clipboard.writeText(value).then(() => setCopied(true));
          }}
        />
      </HStack>
    </VStack>
  );
}

export function RevealDialog({
  reason,
  issued,
  address,
  onDone,
}: {
  reason: "created" | "rotated";
  issued: IssuedCredential;
  address: string;
  onDone: () => void;
}) {
  const title =
    reason === "created"
      ? t("console.identity_providers.reveal_created_title")
      : t("console.identity_providers.reveal_rotated_title");
  return (
    <Dialog isOpen onOpenChange={() => undefined} purpose="required" width={520} padding={4} aria-label={title}>
      <VStack gap={3}>
        <HStack gap={2} align="center">
          <GrdrIcon name="key-round" size={18} />
          <Heading level={2}>{title}</Heading>
        </HStack>
        <Text size="sm" color="secondary">
          {t("console.identity_providers.reveal_body")}
        </Text>
        <CopyField label={t("console.identity_providers.reveal_address")} value={address} />
        <CopyField
          label={t("console.identity_providers.reveal_credential")}
          value={issued.credential}
        />
        <HStack justify="end">
          <Button
            variant="primary"
            size="sm"
            label={t("console.identity_providers.reveal_done")}
            onClick={onDone}
          />
        </HStack>
      </VStack>
    </Dialog>
  );
}
