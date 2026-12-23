// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  deletePasskey,
  fetchBffSession,
  getApiToken,
  listPasskeys,
  registerPasskey,
  type WebAuthnCredentialInfo,
} from "@grdr/api";
import { formatTimestamp } from "@grdr/i18n";
import {
  Badge,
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

const DEFAULT_PASSKEY_LABEL = "Browser passkey";

export type ConsolePasskeys =
  | { kind: "unavailable" }
  | { kind: "loading" }
  | { kind: "ready"; passkeys: WebAuthnCredentialInfo[] };

type PasskeyAction =
  | { kind: "idle" }
  | { kind: "busy" }
  | { kind: "ok"; message: string }
  | { kind: "error"; message: string };

export function useConsolePasskeys(): ConsolePasskeys {
  const usesBearerToken = Boolean(getApiToken());
  const session = useQuery({
    queryKey: [...consoleQueryKeys.passkeys(), "session"],
    queryFn: ({ signal }) => fetchBffSession(signal),
    enabled: !usesBearerToken,
  });
  const authenticated = session.data?.status === "authenticated";
  const passkeys = useQuery({
    queryKey: consoleQueryKeys.passkeys(),
    queryFn: listPasskeys,
    enabled: authenticated,
  });
  if (usesBearerToken || session.data?.status === "unauthenticated" || session.data?.status === "unavailable") {
    return { kind: "unavailable" };
  }
  if (!authenticated || passkeys.data === undefined) {
    return { kind: "loading" };
  }
  return { kind: "ready", passkeys: passkeys.data };
}

function errorMessage(err: unknown, fallback: string): string {
  return err instanceof Error ? err.message : fallback;
}

export function ConsolePasskeysCard() {
  const queryClient = useQueryClient();
  const state = useConsolePasskeys();
  const [label, setLabel] = useState(DEFAULT_PASSKEY_LABEL);
  const [action, setAction] = useState<PasskeyAction>({ kind: "idle" });

  if (state.kind !== "ready") {
    return null;
  }
  const { passkeys } = state;
  const busy = action.kind === "busy";

  async function run(work: () => Promise<void>, done: string, failed: string) {
    setAction({ kind: "busy" });
    try {
      await work();
      await queryClient.invalidateQueries({ queryKey: consoleQueryKeys.passkeys() });
      setAction({ kind: "ok", message: done });
    } catch (err) {
      setAction({ kind: "error", message: errorMessage(err, failed) });
    }
  }

  return (
    <Card padding={3}>
      <VStack gap={3}>
        <HStack justify="between" align="center">
          <VStack gap={0}>
            <Heading level={2}>Approval passkeys</Heading>
            <Text size="sm" color="secondary">
              Passkeys prove you are present when you widen access, weaken a rule or change the privacy mode. No shared secret is involved.
            </Text>
          </VStack>
          <Badge variant="info" label={`${passkeys.length} registered`} />
        </HStack>

        {action.kind === "ok" && <Banner status="success" title={action.message} collapsible={false} />}
        {action.kind === "error" && <Banner status="error" title={action.message} collapsible={false} />}

        {passkeys.length === 0 ? (
          <EmptyState
            title="No approval passkey registered yet"
            description="Register a platform or hardware passkey to approve protected changes from this console."
            icon={<GrdrIcon name="key-round" size={20} />}
          />
        ) : (
          <VStack gap={2}>
            {passkeys.map((cred) => (
              <HStack key={cred.id} justify="between" align="center">
                <VStack gap={0}>
                  <Text size="sm" weight="semibold">{cred.label}</Text>
                  <Text size="sm" color="secondary">
                    {cred.created_at > 0
                      ? `Added ${formatTimestamp(new Date(cred.created_at * 1000).toISOString())}`
                      : "Enrolled at startup"}
                  </Text>
                </VStack>
                <HStack gap={2} align="center">
                  <StatusInline tone="allow" dot label="Active" />
                  {cred.removable && (
                    <Button
                      size="sm"
                      variant="ghost"
                      label="Remove"
                      isDisabled={busy}
                      onClick={() =>
                        void run(
                          () => deletePasskey(cred.id),
                          `Removed passkey "${cred.label}".`,
                          "Could not remove the passkey.",
                        )
                      }
                    />
                  )}
                </HStack>
              </HStack>
            ))}
          </VStack>
        )}

        <HStack gap={2} align="end" wrap="wrap">
          <TextInput label="Passkey label" value={label} onChange={setLabel} width="100%" />
          <Button
            variant="primary"
            size="sm"
            icon={<GrdrIcon name="key-round" size={14} />}
            label="Register passkey"
            isDisabled={busy || label.trim() === ""}
            onClick={() =>
              void run(
                () => registerPasskey(label, passkeys.length > 0),
                `Registered passkey "${label.trim()}".`,
                "Could not register the passkey.",
              )
            }
          />
        </HStack>
      </VStack>
    </Card>
  );
}
