// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useCallback, useEffect, useState } from "react";
import { api, type Suppression } from "@grdr/api";
import { EntityLink, type EntityTarget, Quoted } from "@grdr/kit";
import {
  Banner,
  Button,
  Card,
  Dialog,
  GrdrIcon,
  GrdrSelect,
  Heading,
  HStack,
  Text,
  TextInput,
  VStack,
} from "@grdr/ui";

const RENEW_DAY_OPTIONS = [7, 30, 90];
const DEFAULT_RENEW_DAYS = 30;
const MS_PER_DAY = 86_400_000;
const CLOCK_SKEW_BUFFER_MS = 60_000;

type ListState =
  | { kind: "loading" }
  | { kind: "ready"; items: Suppression[]; etag: string }
  | { kind: "failed"; message: string };

type RenewState =
  | { kind: "closed" }
  | { kind: "editing"; target: Suppression; days: string; justification: string }
  | { kind: "saving"; target: Suppression }
  | { kind: "failed"; target: Suppression; days: string; justification: string; message: string };

function describeScopeQualifiers(scope: Suppression["scope"]): string {
  const parts: string[] = [];
  if (scope.agent_type) parts.push(`agent ${scope.agent_type}`);
  if (scope.group_id) parts.push(`group ${scope.group_id}`);
  if (scope.device_id) parts.push(`device ${scope.device_id}`);
  return parts.join(" on ");
}

function formatDate(iso: string | null): string {
  if (!iso) return "never";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleDateString();
}

export function SuppressionsCard({
  refreshKey,
  onOpenEntity,
}: {
  refreshKey: number;
  onOpenEntity?: (target: EntityTarget) => void;
}) {
  const [list, setList] = useState<ListState>({ kind: "loading" });
  const [actionError, setActionError] = useState<string | null>(null);
  const [confirmRemove, setConfirmRemove] = useState<Suppression | null>(null);
  const [renew, setRenew] = useState<RenewState>({ kind: "closed" });

  const load = useCallback(async () => {
    try {
      const res = await api.listSuppressionsWithRevision();
      setList({ kind: "ready", items: res.items, etag: res.etag });
      setActionError(null);
    } catch {
      setList({ kind: "failed", message: "Could not load suppressions. Reload to try again." });
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  const currentEtag = list.kind === "ready" ? list.etag || undefined : undefined;

  async function remove(item: Suppression) {
    setConfirmRemove(null);
    try {
      await api.deleteSuppression(
        item.suppression_id,
        "Removed from the suppressions list",
        currentEtag,
      );
      setActionError(null);
      await load();
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : "Could not remove the suppression.",
      );
    }
  }

  async function submitRenew(state: Extract<RenewState, { kind: "editing" | "failed" }>) {
    setRenew({ kind: "saving", target: state.target });
    try {
      await api.renewSuppression({
        suppression_id: state.target.suppression_id,
        justification: state.justification.trim(),
        expires_at: new Date(
          Date.now() + Number(state.days) * MS_PER_DAY - CLOCK_SKEW_BUFFER_MS,
        ).toISOString(),
        etag: currentEtag,
      });
      setRenew({ kind: "closed" });
      await load();
    } catch (err) {
      setRenew({
        kind: "failed",
        target: state.target,
        days: state.days,
        justification: state.justification,
        message: err instanceof Error ? err.message : "Could not renew the suppression.",
      });
    }
  }

  const form = renew.kind === "editing" || renew.kind === "failed" ? renew : null;

  return (
    <Card padding={3}>
      <VStack gap={3}>
        <Heading level={2}>Suppressions</Heading>
        <Text size="sm" color="secondary">
          Each suppression silences one rule for one finding until it expires. Matches are still
          counted.
        </Text>
        {actionError && <Banner status="error" title={actionError} collapsible={false} role="alert" />}
        {list.kind === "failed" && <Banner status="error" title={list.message} collapsible={false} />}
        {list.kind === "loading" && <Text color="secondary">Loading suppressions...</Text>}
        {list.kind === "ready" && list.items.length === 0 && (
          <Text color="secondary">No active suppressions.</Text>
        )}
        {list.kind === "ready" && list.items.length > 0 && (
          <div className="table-wrap">
            <table className="responsive-table">
              <thead>
                <tr>
                  <th>Rule and scope</th>
                  <th>Expires</th>
                  <th>Matches silenced</th>
                  <th>Owner</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {list.items.map((item) => (
                  <tr key={item.suppression_id}>
                    <td data-label="Rule and scope">
                      <VStack gap={1}>
                        <EntityLink kind="rule" id={item.rule_id} label={item.rule_id} compact onSelect={onOpenEntity} />
                        {item.scope.observable && <Quoted text={item.scope.observable} />}
                        {describeScopeQualifiers(item.scope) && (
                          <Text size="sm" color="secondary">{describeScopeQualifiers(item.scope)}</Text>
                        )}
                        <Text size="sm" color="secondary">{item.justification}</Text>
                      </VStack>
                    </td>
                    <td data-label="Expires">{formatDate(item.expires_at)}</td>
                    <td data-label="Matches silenced">{item.suppressed_count}</td>
                    <td data-label="Owner">{item.owner}</td>
                    <td data-label="Actions">
                      <HStack gap={1} style={{ flexWrap: "wrap" }}>
                        <Button
                          size="sm"
                          variant="ghost"
                          icon={<GrdrIcon name="refresh" size={12} />}
                          label="Renew"
                          onClick={() =>
                            setRenew({
                              kind: "editing",
                              target: item,
                              days: String(DEFAULT_RENEW_DAYS),
                              justification: "",
                            })
                          }
                        />
                        <Button
                          size="sm"
                          variant="ghost"
                          icon={<GrdrIcon name="x" size={12} />}
                          label="Remove"
                          onClick={() => setConfirmRemove(item)}
                        />
                      </HStack>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </VStack>
      <Dialog
        isOpen={confirmRemove !== null}
        onOpenChange={(open) => {
          if (!open) setConfirmRemove(null);
        }}
        purpose="required"
        width={420}
        padding={4}
        aria-label="Remove suppression"
      >
        {confirmRemove && (
          <VStack gap={3}>
            <Heading level={2}>Remove suppression</Heading>
            <Text size="sm" color="secondary">
              {`Matching findings for ${confirmRemove.rule_id} will fire again immediately.`}
            </Text>
            <HStack justify="end" gap={2}>
              <Button variant="secondary" size="sm" label="Cancel" onClick={() => setConfirmRemove(null)} />
              <Button variant="primary" size="sm" label="Remove" onClick={() => void remove(confirmRemove)} />
            </HStack>
          </VStack>
        )}
      </Dialog>
      <Dialog
        isOpen={renew.kind !== "closed"}
        onOpenChange={(open) => {
          if (!open && renew.kind !== "saving") setRenew({ kind: "closed" });
        }}
        purpose="required"
        width={480}
        padding={4}
        aria-label="Renew suppression"
      >
        {renew.kind !== "closed" && (
          <VStack gap={3}>
            <Heading level={2}>Renew suppression</Heading>
            {renew.kind === "failed" && (
              <Banner status="error" title={renew.message} collapsible={false} role="alert" />
            )}
            {form && (
              <>
                <GrdrSelect
                  label="New expiry"
                  value={form.days}
                  options={RENEW_DAY_OPTIONS.map((d) => ({ value: String(d), label: `${d} days from now` }))}
                  onChange={(days) => setRenew({ ...form, kind: "editing", days })}
                  width="100%"
                />
                <TextInput
                  label="Why does this still apply?"
                  value={form.justification}
                  onChange={(justification) => setRenew({ ...form, kind: "editing", justification })}
                  width="100%"
                />
              </>
            )}
            <HStack justify="end" gap={2}>
              <Button
                variant="secondary"
                size="sm"
                label="Cancel"
                isDisabled={renew.kind === "saving"}
                onClick={() => setRenew({ kind: "closed" })}
              />
              <Button
                size="sm"
                label={renew.kind === "saving" ? "Renewing..." : "Renew"}
                isDisabled={!form || form.justification.trim() === ""}
                onClick={() => form && void submitRenew(form)}
              />
            </HStack>
          </VStack>
        )}
      </Dialog>
    </Card>
  );
}
