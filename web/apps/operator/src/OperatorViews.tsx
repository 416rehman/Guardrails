// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { capitalizeLabel, formatTimestamp, type OperatorRouteId } from "@grdr/i18n";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  GrdrIcon,
  Heading,
  HStack,
  ProgressBar,
  StatusInline,
  Text,
  VStack,
} from "@grdr/ui";
import { formatCaptureLevel, formatReleaseChannel } from "./operatorFormat";
import type { OperatorSnapshot } from "./queries";

interface ChecklistItem {
  id: string;
  label: string;
  done: boolean;
  actionLabel?: string;
  route?: OperatorRouteId;
}

export function OperatorOverviewView({
  snapshot,
  onNavigate,
}: {
  snapshot: OperatorSnapshot;
  onNavigate: (route: OperatorRouteId) => void;
}) {
  const cfg = snapshot.operatorState.runtime_config;
  const checklist: ChecklistItem[] = [
    {
      id: "daemon-health",
      label: "Deployment service reachable",
      done: snapshot.health.status === "ok" || snapshot.health.status === "healthy",
      actionLabel: "View health",
      route: "op.health",
    },
    {
      id: "receipt-keys",
      label: "Ed25519 receipt signing keys registered",
      done: snapshot.keys.length > 0,
      actionLabel: "Trust keys",
      route: "op.keys",
    },
    {
      id: "backup-drill",
      label: "Backup or restore verification drill completed",
      done: snapshot.operatorState.drills.some((d) => d.status === "passed"),
      actionLabel: "Run drill",
      route: "op.backups",
    },
  ];
  const visibleChecklist = checklist.filter((item) => snapshot.signIn === "bearer" || item.id !== "backup-drill");

  const completedSteps = visibleChecklist.filter((step) => step.done).length;
  const readinessPct = Math.round((completedSteps / visibleChecklist.length) * 100);

  return (
    <VStack gap={4}>
      <div
        className="metric-strip"
        style={{
          borderBlockEnd: "1px solid var(--border-subtle)",
          paddingBlockEnd: 24,
          marginBlockStart: 0,
        }}
      >
        <div className="metric-cell">
          <div className="metric-value tabular">
            {snapshot.health.status === "ok" || snapshot.health.status === "healthy"
              ? "Healthy"
              : capitalizeLabel(snapshot.health.status)}
          </div>
          <div className="metric-label">Service health</div>
          <div className="metric-note">{`Version ${snapshot.health.version}`}</div>
        </div>
        {snapshot.signIn === "bearer" && (
          <div className="metric-cell">
            <div className="metric-value tabular">{snapshot.operatorState.targets.length}</div>
            <div className="metric-label">Delivery targets</div>
            <div className="metric-note">Configured for this deployment</div>
          </div>
        )}
        <div className="metric-cell">
          <div className="metric-value tabular">{snapshot.keys.length}</div>
          <div className="metric-label">Trusted signers</div>
          <div className="metric-note">Ed25519 receipt keys</div>
        </div>
        {snapshot.signIn === "browser" ? (
          <>
            <div className="metric-cell">
              <div className="metric-value tabular">{`v${cfg.version}`}</div>
              <div className="metric-label">Active config</div>
              <div className="metric-note">
                {formatCaptureLevel(
                  cfg.capture_level,
                  snapshot.operatorState.config_options?.operator_capture_levels,
                )}
              </div>
            </div>
            <div className="metric-cell">
              <div className="metric-value tabular">{snapshot.operatorState.revisions.length}</div>
              <div className="metric-label">Config revisions</div>
              <div className="metric-note">
                {`${formatReleaseChannel(
                  cfg.release_channel,
                  snapshot.operatorState.config_options?.release_channels,
                )} channel`}
              </div>
            </div>
          </>
        ) : (
          <div className="metric-cell">
            <div className="metric-value tabular">{snapshot.operatorState.drills.length}</div>
            <div className="metric-label">Backup and restore drills</div>
          </div>
        )}
      </div>

      <Card padding={3}>
        <VStack gap={2}>
          <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
            <VStack gap={0}>
              <Heading level={2}>Deployment readiness checklist</Heading>
            </VStack>
            <Badge
              variant={completedSteps === visibleChecklist.length ? "success" : "info"}
              label={`${completedSteps}/${visibleChecklist.length} ready`}
            />
          </HStack>
          <ProgressBar
            label="Operator readiness"
            isLabelHidden
            value={readinessPct}
            max={100}
            variant={completedSteps === visibleChecklist.length ? "success" : "accent"}
          />
          <div>
            {visibleChecklist.map((item) => {
              const targetRoute = item.route;
              return (
                <div key={item.id} className="op-check-item">
                  <div className="op-check-label">
                    <StatusInline tone={item.done ? "allow" : "ask"} dot label={item.label} />
                  </div>
                  {targetRoute && item.actionLabel && (
                    <Button
                      size="sm"
                      variant="ghost"
                      label={item.actionLabel}
                      endContent={<GrdrIcon name="arrow-right" size={12} />}
                      onClick={() => onNavigate(targetRoute)}
                    />
                  )}
                </div>
              );
            })}
          </div>
        </VStack>
      </Card>

    </VStack>
  );
}

export function OperatorHealthView({
  snapshot,
  onNavigate,
}: {
  snapshot: OperatorSnapshot;
  onNavigate?: (route: OperatorRouteId) => void;
}) {
  return (
    <VStack gap={4}>
      <section className="ledger-section">
        <div className="ledger-header">
          <Heading level={2}>Daemon health</Heading>
          <Badge
            variant={snapshot.health.status === "ok" || snapshot.health.status === "healthy" ? "success" : "warning"}
            label={
              snapshot.health.status === "ok" || snapshot.health.status === "healthy"
                ? "Healthy"
                : capitalizeLabel(snapshot.health.status)
            }
          />
        </div>
        <div className="kv-row">
          <Text color="secondary">Status</Text>
          <Text>{capitalizeLabel(snapshot.health.status)}</Text>
        </div>
        <div className="kv-row">
          <Text color="secondary">Version</Text>
          <Text className="mono">{snapshot.health.version}</Text>
        </div>
        <div className="kv-row">
          <Text color="secondary">Timestamp</Text>
          <Text className="mono">{formatTimestamp(snapshot.health.timestamp)}</Text>
        </div>
      </section>

      {snapshot.signIn === "bearer" && <section className="ledger-section">
        <div className="ledger-header" style={{ flexWrap: "wrap", gap: 8 }}>
          <VStack gap={0}>
            <Heading level={2}>Delivery target probes</Heading>
            <Text size="sm" color="secondary">
              Circuit-breaker state and round-trip latency across audit and export sinks.
            </Text>
          </VStack>
          {onNavigate && (
            <Button
              size="sm"
              variant="secondary"
              label="Open Backups & breakers"
              endContent={<GrdrIcon name="arrow-right" size={13} />}
              onClick={() => onNavigate("op.backups")}
            />
          )}
        </div>

        {snapshot.operatorState.targets.length === 0 ? (
          <EmptyState
            title="No delivery targets configured"
            description="Configure an OTLP collector or GRC export sink to monitor delivery latency."
            icon={<GrdrIcon name="activity" size={20} />}
          />
        ) : (
          <div className="table-wrap">
            <table className="table responsive-table">
              <thead>
                <tr>
                  <th>Target</th>
                  <th>State</th>
                  <th>Circuit</th>
                  <th>Latency</th>
                </tr>
              </thead>
              <tbody>
                {snapshot.operatorState.targets.map((tgt) => (
                  <tr key={tgt.id}>
                    <td data-label="Target">{tgt.name}</td>
                    <td data-label="State">
                      <StatusInline
                        tone={
                          tgt.status === "healthy"
                            ? "allow"
                            : tgt.status === "degraded"
                              ? "ask"
                              : "block"
                        }
                        dot
                        label={capitalizeLabel(tgt.status.replace(/_/g, " "))}
                      />
                    </td>
                    <td data-label="Circuit" className="mono">
                      {tgt.circuit_state}
                    </td>
                    <td data-label="Latency" className="mono tabular">
                      {`${tgt.latency_ms}ms`}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>}
    </VStack>
  );
}
