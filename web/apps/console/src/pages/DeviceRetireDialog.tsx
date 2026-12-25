// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useRef, useState } from "react";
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
  | {
      kind: "ready";
      deviceIds: string[];
      idempotencyKey: string;
      preview: ConfirmPreview;
      phrase: string;
      error?: string;
    }
  | {
      kind: "retiring";
      deviceIds: string[];
      idempotencyKey: string;
      preview: ConfirmPreview;
      phrase: string;
    };

function sameDeviceIds(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((id, index) => id === b[index]);
}

function newIdempotencyKey(): string {
  if (typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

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
  const snapshotRef = useRef<string[]>([]);
  if (!sameDeviceIds(snapshotRef.current, deviceIds)) {
    snapshotRef.current = [...deviceIds];
  }
  const snapshot = snapshotRef.current;

  useEffect(() => {
    if (snapshot.length === 0) return;
    let cancelled = false;
    const requestedIds = [...snapshot];
    const idempotencyKey = newIdempotencyKey();
    setState({ kind: "previewing" });
    api
      .previewRetireDevices(requestedIds)
      .then((preview) => {
        if (!cancelled) {
          setState({ kind: "ready", deviceIds: requestedIds, idempotencyKey, preview, phrase: "" });
        }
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
  }, [snapshot]);

  async function retire(
    targetIds: string[],
    idempotencyKey: string,
    preview: ConfirmPreview,
    phrase: string,
  ) {
    setState({ kind: "retiring", deviceIds: targetIds, idempotencyKey, preview, phrase });
    try {
      const retired = await api.retireDevices(
        targetIds,
        phrase.trim(),
        preview.nonce,
        idempotencyKey,
      );
      onRetired(retired);
    } catch (err) {
      setState({
        kind: "ready",
        deviceIds: targetIds,
        idempotencyKey,
        preview,
        phrase,
        error: err instanceof Error ? err.message : "The machines were not retired.",
      });
    }
  }

  const retiring = state.kind === "retiring";
  const typed = state.kind === "ready" || state.kind === "retiring" ? state : null;
  const displayCount = typed?.deviceIds.length ?? snapshot.length;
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
              {displayCount === 1 ? "Retire machine" : `Retire ${displayCount} machines`}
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
                onChange={(next) =>
                  setState({
                    kind: "ready",
                    deviceIds: typed.deviceIds,
                    idempotencyKey: typed.idempotencyKey,
                    preview: typed.preview,
                    phrase: next,
                  })
                }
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
              onClick={() =>
                typed &&
                void retire(typed.deviceIds, typed.idempotencyKey, typed.preview, typed.phrase)
              }
            />
          </HStack>
        </VStack>
      )}
    </Dialog>
  );
}
