// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useState } from "react";
import { api, type ConfirmPreview } from "@grdr/api";
import { Quoted } from "@grdr/kit";
import {
  Banner,
  Button,
  Dialog,
  GrdrIcon,
  Heading,
  HStack,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";

type RetireDialogState =
  | { kind: "previewing" }
  | { kind: "unavailable"; message: string }
  | { kind: "ready"; preview: ConfirmPreview; phrase: string; error?: string }
  | { kind: "retiring"; preview: ConfirmPreview; phrase: string };

/** Retires machines after the person types what the server asks for. A retired machine's
 * credentials stop working. It comes back only by joining again with a deployment key. */
export function DeviceRetireDialog({
  deviceIds,
  onClose,
  onRetired,
}: {
  deviceIds: string[];
  onClose: () => void;
  onRetired: (retiredIds: string[]) => void;
}) {
  const [state, setState] = useState<RetireDialogState>({ kind: "previewing" });
  const open = deviceIds.length > 0;
  const idsKey = deviceIds.join("\n");

  useEffect(() => {
    if (!idsKey) return;
    let cancelled = false;
    setState({ kind: "previewing" });
    api
      .previewRetireDevices(idsKey.split("\n"))
      .then((preview) => {
        if (!cancelled) setState({ kind: "ready", preview, phrase: "" });
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setState({
            kind: "unavailable",
            message: err instanceof Error ? err.message : "Could not prepare the retirement.",
          });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [idsKey]);

  async function confirm(preview: ConfirmPreview, phrase: string) {
    setState({ kind: "retiring", preview, phrase });
    try {
      const retired = await api.retireDevices(deviceIds, phrase.trim(), preview.nonce);
      onRetired(retired);
    } catch (err) {
      setState({
        kind: "ready",
        preview,
        phrase,
        error: err instanceof Error ? err.message : "The machines were not retired.",
      });
    }
  }

  const retiring = state.kind === "retiring";
  const typed = state.kind === "ready" || state.kind === "retiring" ? state : null;
  const expected = typed?.preview.expected_typed_name ?? "";
  const matches = typed !== null && typed.phrase.trim() === expected;

  return (
    <Dialog
      isOpen={open}
      onOpenChange={(next) => {
        if (!next && !retiring) onClose();
      }}
      purpose="required"
      width={480}
      padding={4}
      aria-label="Confirm retiring machines"
    >
      {open && (
        <VStack gap={3}>
          <HStack gap={2} align="center">
            <GrdrIcon name="alert-triangle" size={18} color="var(--tone-block)" />
            <Heading level={2}>
              {deviceIds.length === 1 ? "Retire machine" : `Retire ${deviceIds.length} machines`}
            </Heading>
          </HStack>
          <Text size="sm" color="secondary">
            Retired machines stop reporting at once and no longer count as active. Their history is
            kept. A machine returns only by joining again with a deployment key.
          </Text>
          {state.kind === "unavailable" && (
            <Banner status="error" title={state.message} collapsible={false} role="alert" />
          )}
          {state.kind === "ready" && state.error && (
            <Banner status="error" title={state.error} collapsible={false} role="alert" />
          )}
          {typed && expected && (
            <>
              <Text size="sm" color="secondary">
                Type this to confirm:
              </Text>
              <Quoted text={expected} />
              <TextInput
                label="Type to confirm"
                value={typed.phrase}
                isDisabled={retiring}
                onChange={(next) => setState({ kind: "ready", preview: typed.preview, phrase: next })}
                width="100%"
              />
            </>
          )}
          <HStack justify="end" gap={2}>
            <Button variant="secondary" size="sm" label="Cancel" isDisabled={retiring} onClick={onClose} />
            <Button
              variant="destructive"
              size="sm"
              label={retiring ? "Retiring..." : "Retire"}
              isDisabled={!typed || retiring || !matches}
              onClick={() => typed && void confirm(typed.preview, typed.phrase)}
            />
          </HStack>
        </VStack>
      )}
    </Dialog>
  );
}
