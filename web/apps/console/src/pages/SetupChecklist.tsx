// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import type { SetupStep } from "@grdr/api";
import { CONSOLE_ROUTES, routeTitle, type ConsoleRouteId } from "@grdr/i18n";
import { Button, GrdrIcon, HStack, StatusInline, Text, VStack } from "@grdr/ui";

export interface SetupProgress {
  done: number;
  total: number;
  pct: number;
}

export function setupProgress(steps: SetupStep[]): SetupProgress {
  const done = steps.filter((s) => s.done).length;
  const total = steps.length;
  return { done, total, pct: total === 0 ? 0 : Math.round((done / total) * 100) };
}

function actionRoute(step: SetupStep): ConsoleRouteId | null {
  return step.action in CONSOLE_ROUTES ? (step.action as ConsoleRouteId) : null;
}

/** The one setup checklist: every tick is a fact the server read, every button opens its step. */
export function SetupChecklist({
  steps,
  onNavigate,
  currentRoute,
}: {
  steps: SetupStep[];
  onNavigate?: (route: ConsoleRouteId) => void;
  /** The page showing the list, so a step never links to where the person already is. */
  currentRoute?: ConsoleRouteId;
}) {
  return (
    <div className="checklist">
      {steps.map((step) => {
        const route = actionRoute(step);
        return (
          <div key={step.id} className="check-row" style={{ flexWrap: "wrap", gap: 12 }}>
            <HStack gap={2} align="center">
              <GrdrIcon
                name={step.done ? "check-circle" : "circle"}
                size={15}
                color={step.done ? "var(--tone-allow)" : "var(--ink-muted)"}
              />
              <VStack gap={0}>
                <Text size="sm" weight="semibold">
                  {step.label}
                </Text>
                <Text size="sm" color="secondary">
                  {step.detail}
                </Text>
              </VStack>
            </HStack>
            {step.done ? (
              <StatusInline tone="allow" label="Done" />
            ) : (
              route &&
              route !== currentRoute &&
              onNavigate && (
                <Button
                  size="sm"
                  variant="ghost"
                  label={routeTitle(CONSOLE_ROUTES[route])}
                  endContent={<GrdrIcon name="arrow-right" size={13} />}
                  onClick={() => onNavigate(route)}
                />
              )
            )}
          </div>
        );
      })}
    </div>
  );
}
