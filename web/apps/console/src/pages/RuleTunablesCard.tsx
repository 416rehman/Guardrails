// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useCallback, useEffect, useState } from "react";
import { api, type RuleTunable, type TunableLayer, type TunableValue } from "@grdr/api";
import { EntityLink, type EntityTarget } from "@grdr/kit";
import { Badge, Banner, Button, Card, CheckboxInput, Dialog, GrdrIcon, GrdrSelect, Heading, HStack, Text, TextInput, VStack } from "@grdr/ui";

const EDITABLE_LAYERS: { value: TunableLayer; label: string }[] = [
  { value: "org", label: "Whole organisation" },
  { value: "group", label: "One device group" },
  { value: "device", label: "One device" },
];

type ListState =
  | { kind: "loading" }
  | { kind: "ready"; items: RuleTunable[]; etag: string }
  | { kind: "failed"; message: string };

type EditState =
  | { kind: "closed" }
  | { kind: "editing"; tunable: RuleTunable; layer: TunableLayer; scopeId: string; raw: string; locked: boolean; reason: string }
  | { kind: "saving"; tunable: RuleTunable }
  | { kind: "failed"; tunable: RuleTunable; layer: TunableLayer; scopeId: string; raw: string; locked: boolean; reason: string; message: string };

export function formatTunableValue(value: TunableValue): string {
  switch (value.kind) {
    case "integer":
      return String(value.value);
    case "duration_secs":
      return `${value.value} s`;
    case "list":
      return value.value.length === 0 ? "empty" : value.value.join(", ");
  }
}

export function parseTunableInput(template: TunableValue, raw: string): TunableValue | null {
  const text = raw.trim();
  if (template.kind === "list") {
    return { kind: "list", value: text.split(",").map((s) => s.trim()).filter(Boolean) };
  }
  const parsed = Number(text);
  if (text === "" || !Number.isInteger(parsed) || parsed < 0) return null;
  return { kind: template.kind, value: parsed };
}

function sourceLabel(item: RuleTunable): string {
  if (!item.overridden) return "Pack default";
  const scope = item.scope_id ? ` ${item.scope_id}` : "";
  return `Set at ${item.source_layer}${scope}`;
}

function rawFor(value: TunableValue): string {
  return value.kind === "list" ? value.value.join(", ") : String(value.value);
}

export function RuleTunablesCard({
  onOpenEntity,
}: {
  onOpenEntity?: (target: EntityTarget) => void;
} = {}) {
  const [list, setList] = useState<ListState>({ kind: "loading" });
  const [edit, setEdit] = useState<EditState>({ kind: "closed" });

  const load = useCallback(async () => {
    try {
      const res = await api.listRuleTunablesWithRevision();
      setList({ kind: "ready", items: res.items, etag: res.etag });
    } catch {
      setList({ kind: "failed", message: "Could not load rule thresholds. Reload to try again." });
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const currentEtag = list.kind === "ready" ? list.etag || undefined : undefined;

  async function save(state: Extract<EditState, { kind: "editing" | "failed" }>, reset: boolean) {
    if (state.layer !== "org" && state.scopeId.trim() === "") {
      setEdit({ ...state, kind: "failed", message: "Enter a group or device ID." });
      return;
    }
    const value = reset ? null : parseTunableInput(state.tunable.default_value, state.raw);
    if (!reset && !value) {
      setEdit({ ...state, kind: "failed", message: "Enter a whole number, or a comma-separated list." });
      return;
    }
    if (!reset && value && value.kind !== "list") {
      const min = state.tunable.min_bound;
      const max = state.tunable.max_bound;
      if ((min !== null && value.value < min) || (max !== null && value.value > max)) {
        setEdit({
          ...state,
          kind: "failed",
          message: `Enter a value between ${min ?? 0} and ${max ?? "the limit"}.`,
        });
        return;
      }
    }
    setEdit({ kind: "saving", tunable: state.tunable });
    try {
      await api.setRuleTunable({
        rule_id: state.tunable.rule_id,
        name: state.tunable.name,
        layer: state.layer,
        scope_id: state.layer === "org" ? undefined : state.scopeId.trim(),
        value: value ?? undefined,
        locked: reset ? false : state.locked,
        reset,
        reason: state.reason.trim() || undefined,
        etag: currentEtag,
      });
      setEdit({ kind: "closed" });
      await load();
    } catch (err) {
      setEdit({ ...state, kind: "failed", message: err instanceof Error ? err.message : "Could not save the tunable." });
    }
  }

  const form = edit.kind === "editing" || edit.kind === "failed" ? edit : null;
  const needsScope = form !== null && form.layer !== "org";

  return (
    <Card padding={3}>
      <VStack gap={3}>
        <Heading level={2}>Rule thresholds</Heading>
        <Text size="sm" color="secondary">
          Tune how many matches a rule needs, and over what window, for your organisation, a group
          or one device. A locked value cannot be loosened further down.
        </Text>
        {list.kind === "failed" && <Banner status="error" title={list.message} collapsible={false} />}
        {list.kind === "loading" && <Text color="secondary">Loading rule thresholds...</Text>}
        {list.kind === "ready" && list.items.length === 0 && (
          <Text color="secondary">No rule declares a tunable threshold.</Text>
        )}
        {list.kind === "ready" && list.items.length > 0 && (
          <div className="table-wrap">
            <table className="responsive-table">
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Threshold</th>
                  <th>Value</th>
                  <th>Source</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {list.items.map((item) => (
                  <tr key={`${item.rule_id}:${item.name}`}>
                    <td data-label="Rule">
                      <VStack gap={1}>
                        <EntityLink kind="rule" id={item.rule_id} label={item.rule_id} compact onSelect={onOpenEntity} />
                        <Text size="sm" color="secondary">{item.rule_title}</Text>
                      </VStack>
                    </td>
                    <td data-label="Threshold">
                      <VStack gap={1}>
                        <strong>{item.name}</strong>
                        <Text size="sm" color="secondary">{item.description}</Text>
                      </VStack>
                    </td>
                    <td data-label="Value">
                      <HStack gap={1} align="center" style={{ flexWrap: "wrap" }}>
                        <span className="tabular">{formatTunableValue(item.effective_value)}</span>
                        {item.overridden && (
                          <Text size="sm" color="secondary">{`was ${formatTunableValue(item.default_value)}`}</Text>
                        )}
                        {item.overridden && <Badge variant={item.polarity === "looser" ? "warning" : "info"} label={item.polarity} />}
                        {item.locked && <Badge variant="error" icon={<GrdrIcon name="lock" size={11} />} label="Locked" />}
                      </HStack>
                    </td>
                    <td data-label="Source">{sourceLabel(item)}</td>
                    <td data-label="Actions">
                      <Button
                        size="sm"
                        variant="ghost"
                        icon={<GrdrIcon name="pencil" size={12} />}
                        label="Change"
                        onClick={() =>
                          setEdit({
                            kind: "editing",
                            tunable: item,
                            layer: item.source_layer === "group" || item.source_layer === "device" ? item.source_layer : "org",
                            scopeId: item.scope_id ?? "",
                            raw: rawFor(item.effective_value),
                            locked: item.locked,
                            reason: "",
                          })
                        }
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </VStack>
      <Dialog
        isOpen={edit.kind !== "closed"}
        onOpenChange={(open) => {
          if (!open && edit.kind !== "saving") setEdit({ kind: "closed" });
        }}
        purpose="required"
        width={480}
        padding={4}
        aria-label="Change rule threshold"
      >
        {edit.kind !== "closed" && (
          <VStack gap={3}>
            <Heading level={2}>{`Change ${edit.tunable.name}`}</Heading>
            <Text size="sm" color="secondary">{`${edit.tunable.rule_id}. Pack default: ${formatTunableValue(edit.tunable.default_value)}.`}</Text>
            {edit.kind === "failed" && <Banner status="error" title={edit.message} collapsible={false} role="alert" />}
            {form && (
              <>
                <GrdrSelect
                  label="Applies to"
                  value={form.layer}
                  options={EDITABLE_LAYERS}
                  onChange={(layer) => setEdit({ ...form, kind: "editing", layer: layer as TunableLayer })}
                  width="100%"
                />
                {needsScope && (
                  <TextInput
                    label={form.layer === "group" ? "Group ID" : "Device ID"}
                    value={form.scopeId}
                    onChange={(scopeId) => setEdit({ ...form, kind: "editing", scopeId })}
                    width="100%"
                  />
                )}
                <TextInput
                  label="New value"
                  value={form.raw}
                  onChange={(raw) => setEdit({ ...form, kind: "editing", raw })}
                  width="100%"
                />
                <TextInput
                  label="Reason"
                  value={form.reason}
                  onChange={(reason) => setEdit({ ...form, kind: "editing", reason })}
                  width="100%"
                />
                <CheckboxInput
                  label="Lock against loosening at lower layers"
                  value={form.locked}
                  onChange={(locked) => setEdit({ ...form, kind: "editing", locked })}
                />
              </>
            )}
            <HStack justify="between" gap={2}>
              <Button
                variant="ghost"
                size="sm"
                label="Reset to inherited"
                isDisabled={!form || edit.kind === "saving"}
                onClick={() => form && void save(form, true)}
              />
              <HStack gap={2}>
                <Button variant="secondary" size="sm" label="Cancel" isDisabled={edit.kind === "saving"} onClick={() => setEdit({ kind: "closed" })} />
                <Button
                  size="sm"
                  label={edit.kind === "saving" ? "Saving..." : "Save"}
                  isDisabled={!form || (needsScope && form.scopeId.trim() === "")}
                  onClick={() => form && void save(form, false)}
                />
              </HStack>
            </HStack>
          </VStack>
        )}
      </Dialog>
    </Card>
  );
}
