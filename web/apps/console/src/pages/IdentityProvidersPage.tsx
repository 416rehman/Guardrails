// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type IdentityProviderEntry, type IssuedCredential } from "@grdr/api";
import { formatTimestamp, t } from "@grdr/i18n";
import {
  Banner,
  Button,
  Card,
  EmptyState,
  GrdrIcon,
  Heading,
  HStack,
  StatusInline,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";
import { consoleQueryKeys } from "../queries";
import {
  ConfirmDialog,
  DEFAULT_LIFETIME_DAYS,
  RevealDialog,
  type ConfirmAction,
} from "./IdentityProviderDialogs";

type Step =
  | { kind: "idle" }
  | { kind: "confirm"; action: ConfirmAction; provider: IdentityProviderEntry }
  | { kind: "reveal"; reason: "created" | "rotated"; issued: IssuedCredential };

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : "";
}

function ProviderRow({
  provider,
  onAct,
}: {
  provider: IdentityProviderEntry;
  onAct: (action: ConfirmAction) => void;
}) {
  const active = provider.state === "active";
  return (
    <div className="check-row">
      <VStack gap={1}>
        <HStack gap={2} align="center">
          <Text size="sm" weight="semibold">
            {provider.name}
          </Text>
          <StatusInline
            tone={active ? "allow" : "neutral"}
            icon={<GrdrIcon name={active ? "check-circle" : "ban"} size={12} />}
            label={t(
              active
                ? "console.identity_providers.state_active"
                : "console.identity_providers.state_revoked",
            )}
          />
        </HStack>
        <Text size="sm" color="secondary">
          {t("console.identity_providers.kind_scim")}
          {" / "}
          {provider.last_used_at
            ? t("console.identity_providers.last_used", {
                when: formatTimestamp(provider.last_used_at),
              })
            : t("console.identity_providers.never_used")}
        </Text>
        {active ? (
          <Text size="sm" color="secondary">
            <span className="mono">
              {t("console.identity_providers.credential_preview", {
                preview: provider.credential_preview,
              })}
            </span>
            {" / "}
            {provider.credential_expires_at
              ? t("console.identity_providers.expires", {
                  when: formatTimestamp(provider.credential_expires_at),
                })
              : t("console.identity_providers.no_expiry")}
          </Text>
        ) : null}
        {provider.previous_credential_expires_at ? (
          <Text size="sm" color="secondary">
            {t("console.identity_providers.overlap", {
              when: formatTimestamp(provider.previous_credential_expires_at),
            })}
          </Text>
        ) : null}
      </VStack>
      <HStack gap={2}>
        {active ? (
          <>
            <Button
              variant="secondary"
              size="sm"
              label={t("console.identity_providers.action_rotate")}
              onClick={() => onAct("rotate")}
            />
            <Button
              variant="secondary"
              size="sm"
              label={t("console.identity_providers.action_revoke")}
              onClick={() => onAct("revoke")}
            />
          </>
        ) : (
          <Button
            variant="secondary"
            size="sm"
            label={t("console.identity_providers.action_delete")}
            onClick={() => onAct("delete")}
          />
        )}
      </HStack>
    </div>
  );
}

export function IdentityProvidersPage() {
  const queryClient = useQueryClient();
  const list = useQuery({
    queryKey: consoleQueryKeys.identityProviders(),
    queryFn: api.listIdentityProviders,
  });
  const [step, setStep] = useState<Step>({ kind: "idle" });
  const [name, setName] = useState(() => t("console.identity_providers.name_default"));
  const [days, setDays] = useState(DEFAULT_LIFETIME_DAYS);
  const lifetime = /^\d+$/.test(days) ? Number(days) : null;
  const refresh = () =>
    queryClient.invalidateQueries({ queryKey: consoleQueryKeys.identityProviders() });

  const create = useMutation({
    mutationFn: () =>
      api.createIdentityProvider({ name: name.trim(), credential_ttl_days: lifetime ?? 0 }),
    onSuccess: async (issued) => {
      setStep({ kind: "reveal", reason: "created", issued });
      await refresh();
    },
  });
  const change = useMutation({
    mutationFn: async (target: {
      action: ConfirmAction;
      provider: IdentityProviderEntry;
      lifetimeDays: number;
    }) => {
      const { action, provider } = target;
      if (action === "rotate") {
        return api.rotateIdentityProviderCredential(provider.id, target.lifetimeDays);
      }
      if (action === "revoke") {
        await api.revokeIdentityProvider(provider.id);
      } else {
        await api.deleteIdentityProvider(provider.id);
      }
      return null;
    },
    onSuccess: async (issued) => {
      setStep(issued ? { kind: "reveal", reason: "rotated", issued } : { kind: "idle" });
      await refresh();
    },
  });

  if (list.isPending) {
    return <StatusInline tone="neutral" label={t("console.identity_providers.loading")} />;
  }
  if (list.isError) {
    return (
      <Banner
        status="error"
        title={t("console.identity_providers.load_failed")}
        collapsible={false}
        endContent={
          <Button
            variant="secondary"
            size="sm"
            label={t("kit.view-state.retry")}
            onClick={() => void list.refetch()}
          />
        }
      />
    );
  }

  const providers = list.data.providers;
  const address = `${window.location.origin}${list.data.scim_base_path}`;
  const canCreate = name.trim().length > 0 && lifetime !== null && !create.isPending;

  return (
    <VStack gap={4}>
      <VStack gap={1}>
        <Heading level={2}>{t("console.identity_providers.heading")}</Heading>
        <Text size="sm" color="secondary">
          {t("console.identity_providers.purpose")}
        </Text>
      </VStack>

      {providers.length === 0 ? (
        <EmptyState
          icon={<GrdrIcon name="key-round" size={20} />}
          title={t("console.identity_providers.empty_title")}
          description={t("console.identity_providers.empty_body")}
        />
      ) : (
        <div className="checklist">
          {providers.map((provider) => (
            <ProviderRow
              key={provider.id}
              provider={provider}
              onAct={(action) => {
                change.reset();
                setStep({ kind: "confirm", action, provider });
              }}
            />
          ))}
        </div>
      )}

      <Card padding={3}>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            if (canCreate) create.mutate();
          }}
        >
          <VStack gap={2}>
            <Heading level={3}>{t("console.identity_providers.form_heading")}</Heading>
            <TextInput
              label={t("console.identity_providers.name_label")}
              value={name}
              onChange={setName}
              width="100%"
            />
            <TextInput
              label={t("console.identity_providers.lifetime_label")}
              description={t("console.identity_providers.lifetime_hint")}
              value={days}
              onChange={setDays}
              inputMode="numeric"
              width="100%"
            />
            {create.isError ? (
              <Banner status="error" title={errorText(create.error)} collapsible={false} />
            ) : null}
            <HStack justify="end">
              <Button
                variant="primary"
                size="sm"
                type="submit"
                label={t("console.identity_providers.create")}
                isDisabled={!canCreate}
              />
            </HStack>
          </VStack>
        </form>
      </Card>

      {step.kind === "confirm" ? (
        <ConfirmDialog
          action={step.action}
          provider={step.provider}
          busy={change.isPending}
          error={change.isError ? errorText(change.error) : null}
          onConfirm={(lifetimeDays) =>
            change.mutate({ action: step.action, provider: step.provider, lifetimeDays })
          }
          onCancel={() => setStep({ kind: "idle" })}
        />
      ) : null}
      {step.kind === "reveal" ? (
        <RevealDialog
          reason={step.reason}
          issued={step.issued}
          address={address}
          onDone={() => setStep({ kind: "idle" })}
        />
      ) : null}
    </VStack>
  );
}
