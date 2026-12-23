// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useMemo, useState } from "react";
import { formatActionLabel, presentMode, t, type MessageKey } from "@grdr/i18n";
import {
  Badge,
  Button,
  Card,
  GrdrIcon,
  HStack,
  ProgressBar,
  Text,
  useGrdrLocale,
  VStack,
} from "@grdr/ui";
import { EntityLink, type EntityTarget } from "./EntityLink";
import { ProvenanceBadge } from "./ProvenanceBadge";
import { Quoted } from "./Quoted";
import { VerdictBadge } from "./VerdictBadge";
import type { TraceReceipt, TraceSpan, TraceSpanKind, TraceTurn } from "./traceTypes";

const DEFAULT_DURATION_MS = 120;
const MIN_SCALE_MS = 100;
const MIN_BAR_PERCENT = 8;
const WRAP = { flexWrap: "wrap" } as const;

const SPAN_KIND_KEYS: Record<TraceSpanKind, MessageKey> = {
  invoke_agent: "kit.trace.span.agent_turn",
  chat: "kit.trace.span.model_call",
  execute_tool: "kit.trace.span.tool_call",
  mcp_call: "kit.trace.span.mcp_call",
  os_effect: "kit.trace.span.os_effect",
  subagent_spawn: "kit.trace.span.subagent",
  compaction: "kit.trace.span.compaction",
};

type BarVariant = "accent" | "success" | "warning" | "error" | "neutral";

export interface TraceWaterfallProps {
  attempts: TraceSpan[];
  receipts: TraceReceipt[];
  turns: TraceTurn[];
  activeTurn: number | null;
  selectedAttemptId: string | null;
  onSelectTurn: (turn: number | null) => void;
  onSelectAttempt: (id: string) => void;
  onOpenEntity?: (target: EntityTarget) => void;
}

function barVariant(receipt: TraceReceipt | undefined, isWatchHit: boolean): BarVariant {
  if (!receipt) return "neutral";
  if (receipt.verdict === "deny") return "error";
  if (receipt.verdict === "step_up") return "warning";
  return isWatchHit ? "accent" : "success";
}

export function TraceWaterfall({
  attempts,
  receipts,
  turns,
  activeTurn,
  selectedAttemptId,
  onSelectTurn,
  onSelectAttempt,
  onOpenEntity,
}: TraceWaterfallProps) {
  const { locale } = useGrdrLocale();
  const [collapsed, setCollapsed] = useState<ReadonlySet<string>>(new Set());

  const visible = useMemo(
    () => attempts.filter((a) => activeTurn === null || (a.turn_index ?? 1) === activeTurn),
    [attempts, activeTurn],
  );
  const scaleMs = useMemo(
    () => Math.max(MIN_SCALE_MS, ...visible.map((a) => a.duration_ms ?? DEFAULT_DURATION_MS)),
    [visible],
  );
  const receiptByAttempt = useMemo(
    () => new Map(receipts.map((r) => [r.attempt_id, r])),
    [receipts],
  );

  function toggleSteps(id: string, open: boolean) {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (open) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  return (
    <VStack gap={3}>
      <HStack gap={1} align="center" style={WRAP} role="group" aria-label={t("kit.trace.turns_label", undefined, locale)}>
        <Button
          size="sm"
          variant={activeTurn === null ? "primary" : "secondary"}
          label={t("kit.trace.turn_all", { count: turns.length || 1 }, locale)}
          onClick={() => onSelectTurn(null)}
        />
        {turns.map((turn) => (
          <Button
            key={turn.turn_index}
            size="sm"
            variant={activeTurn === turn.turn_index ? "primary" : "secondary"}
            icon={
              turn.has_compaction ? (
                <GrdrIcon name="layers" size={12} />
              ) : turn.has_subagent_handoff ? (
                <GrdrIcon name="git-fork" size={12} />
              ) : undefined
            }
            label={t("kit.trace.turn_one", { index: turn.turn_index }, locale)}
            onClick={() => onSelectTurn(turn.turn_index)}
          />
        ))}
      </HStack>
      <Text size="sm" color="secondary" hasTabularNumbers>
        {t("kit.trace.scale", { max: scaleMs }, locale)}
      </Text>

      <VStack gap={2}>
        {visible.map((attempt) => {
          const receipt = receiptByAttempt.get(attempt.id);
          const isWatchHit = Boolean(receipt?.verdict === "allow" && receipt.rule_id);
          const duration = attempt.duration_ms ?? DEFAULT_DURATION_MS;
          const percent = Math.max(MIN_BAR_PERCENT, Math.min(100, Math.round((duration / scaleMs) * 100)));
          const steps = attempt.secondary_actions ?? [];
          const stepsOpen = steps.length > 0 && !collapsed.has(attempt.id);
          const isSelected = selectedAttemptId === attempt.id;
          const kind = attempt.span_kind;
          const kindLabel = t(SPAN_KIND_KEYS[kind ?? "execute_tool"], undefined, locale);
          return (
            <Card key={attempt.id} padding={2}>
              <VStack gap={1}>
                <HStack gap={2} align="center" justify="between" style={WRAP}>
                  <HStack gap={2} align="center" style={WRAP}>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-pressed={isSelected}
                      label={formatActionLabel(attempt.action_class)}
                      onClick={() => onSelectAttempt(attempt.id)}
                    />
                    <Badge variant="neutral" label={kindLabel} />
                    {isWatchHit ? (
                      <Badge variant="info" icon={<GrdrIcon name="eye" size={11} />} label={presentMode("watch", locale).label} />
                    ) : receipt ? (
                      <VerdictBadge verdict={receipt.verdict} />
                    ) : (
                      <Badge variant="neutral" label={t("kit.trace.no_receipt", undefined, locale)} />
                    )}
                    {attempt.compaction && kind !== "compaction" && (
                      <Badge
                        variant="info"
                        icon={<GrdrIcon name="layers" size={11} />}
                        label={t("kit.trace.span.compaction", undefined, locale)}
                      />
                    )}
                    {attempt.skill_used && (
                      <EntityLink
                        kind="artifact"
                        id={attempt.skill_used}
                        label={attempt.skill_used}
                        compact
                        onSelect={onOpenEntity}
                      />
                    )}
                  </HStack>
                  <HStack gap={2} align="center">
                    <ProvenanceBadge source={attempt.provenance} />
                    <Text size="sm" color="secondary" hasTabularNumbers>
                      {t("kit.trace.duration", { ms: duration }, locale)}
                    </Text>
                  </HStack>
                </HStack>
                <Quoted text={attempt.target} />
                <Text size="sm" color="secondary">
                  {attempt.summary}
                </Text>
                <ProgressBar
                  label={kindLabel}
                  isLabelHidden
                  value={percent}
                  max={100}
                  variant={barVariant(receipt, isWatchHit)}
                />
                {steps.length > 0 && (
                  <VStack gap={1}>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-expanded={stepsOpen}
                      icon={<GrdrIcon name={stepsOpen ? "chevron-down" : "chevron-right"} size={12} />}
                      label={t("kit.trace.shell_steps", { count: steps.length }, locale)}
                      onClick={() => toggleSteps(attempt.id, stepsOpen)}
                    />
                    {stepsOpen &&
                      steps.map((step, index) => (
                        <HStack key={`${attempt.id}-${index}`} gap={2} align="center">
                          <Badge variant="neutral" label={formatActionLabel(step.action_class)} />
                          <Quoted text={step.command} />
                        </HStack>
                      ))}
                  </VStack>
                )}
                {receipt?.rule_id && (
                  <HStack gap={2} align="center">
                    <Text size="sm" color="secondary">
                      {t("kit.trace.rule", undefined, locale)}
                    </Text>
                    <EntityLink
                      kind="rule"
                      id={receipt.rule_id}
                      label={receipt.rule_id}
                      compact
                      onSelect={onOpenEntity}
                    />
                  </HStack>
                )}
              </VStack>
            </Card>
          );
        })}
      </VStack>
    </VStack>
  );
}
