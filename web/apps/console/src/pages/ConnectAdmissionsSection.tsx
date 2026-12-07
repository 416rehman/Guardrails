// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useState } from "react";
import { api, type DeviceAdmission } from "@grdr/api";
import { EntityLink, OsLabel } from "@grdr/kit";
import {
  Banner,
  Button,
  Card,
  Dialog,
  EmptyState,
  GrdrIcon,
  Heading,
  HStack,
  StatusInline,
  Text,
  VStack,
} from "@grdr/ui";

type QueueState =
  | { kind: "loading" }
  | { kind: "ready"; waiting: DeviceAdmission[]; busyId?: string; error?: string }
  | { kind: "error"; message: string };

type Decision = { device: DeviceAdmission; kind: "approve" | "decline" };

/** Machines that joined with a key that requires approval. Approving lets organisation packs and
 * grants reach the machine. Declining releases it back to standalone at its next check-in. */
export function ConnectAdmissionsSection() {
  const [state, setState] = useState<QueueState>({ kind: "loading" });
  const [decision, setDecision] = useState<Decision | null>(null);

  async function load() {
    try {
      const waiting = await api.listDeviceAdmissions();
      setState({ kind: "ready", waiting });
    } catch (err) {
      setState({
        kind: "error",
        message: err instanceof Error ? err.message : "Could not load the machines waiting for approval.",
      });
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function decide({ device, kind }: Decision) {
    setState((prev) => (prev.kind === "ready" ? { ...prev, busyId: device.device_id, error: undefined } : prev));
    try {
      if (kind === "approve") {
        await api.approveDeviceAdmission(device.device_id);
      } else {
        await api.releaseDevice(device.device_id);
      }
      await load();
    } catch (err) {
      const message = err instanceof Error ? err.message : "The decision was not recorded.";
      setState((prev) => (prev.kind === "ready" ? { ...prev, busyId: undefined, error: message } : prev));
    }
  }

  const waiting = state.kind === "ready" ? state.waiting : [];

  return (
    <Card padding={3}>
      <VStack gap={3}>
        <VStack gap={0}>
          <Heading level={2}>{`Waiting for approval (${waiting.length})`}</Heading>
          <Text size="sm" color="secondary">
            Machines that joined with a key that requires approval keep their local protection and
            receive organisation rules once approved.
          </Text>
        </VStack>

        {state.kind === "ready" && state.error && (
          <Banner status="error" title={state.error} collapsible={false} />
        )}

        {state.kind === "loading" && (
          <Text size="sm" color="secondary">
            Loading machines waiting for approval...
          </Text>
        )}

        {state.kind === "error" && (
          <Banner
            status="error"
            title={state.message}
            collapsible={false}
            endContent={<Button variant="secondary" size="sm" label="Retry" onClick={() => void load()} />}
          />
        )}

        {state.kind === "ready" && waiting.length === 0 && (
          <EmptyState
            title="No machines waiting"
            description="Machines that join with a key that requires approval appear here."
            icon={<GrdrIcon name="check-circle" size={20} />}
          />
        )}

        {waiting.length > 0 && (
          <div className="table-wrap">
            <table className="table responsive-table">
              <thead>
                <tr>
                  <th>Machine</th>
                  <th>Platform</th>
                  <th>Joined with</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {waiting.map((device) => {
                  const busy = state.kind === "ready" && state.busyId === device.device_id;
                  return (
                    <tr key={device.device_id}>
                      <td data-label="Machine">
                        <VStack gap={1}>
                          <EntityLink
                            kind="device"
                            id={device.device_id}
                            label={device.hostname || device.device_id}
                            os={device.os}
                          />
                          <Text size="sm" color="secondary" className="mono">
                            {device.device_id}
                          </Text>
                        </VStack>
                      </td>
                      <td data-label="Platform">
                        <OsLabel os={device.os} size={14} />
                      </td>
                      <td data-label="Joined with">
                        <Text size="sm">{device.deployment_key_label || device.deployment_key_id}</Text>
                      </td>
                      <td data-label="Status">
                        <StatusInline tone="ask" dot label="Waiting" />
                      </td>
                      <td data-label="Action">
                        <HStack gap={2}>
                          <Button
                            size="sm"
                            variant="primary"
                            label="Approve"
                            isDisabled={busy}
                            onClick={() => setDecision({ device, kind: "approve" })}
                          />
                          <Button
                            size="sm"
                            variant="secondary"
                            label="Decline"
                            isDisabled={busy}
                            onClick={() => setDecision({ device, kind: "decline" })}
                          />
                        </HStack>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </VStack>

      <Dialog
        isOpen={decision !== null}
        onOpenChange={(open) => {
          if (!open) setDecision(null);
        }}
        purpose="required"
        width={480}
        padding={4}
        aria-label="Confirm the admission decision"
      >
        {decision && (
          <VStack gap={3}>
            <Heading level={2}>
              {decision.kind === "approve" ? "Approve this machine" : "Decline this machine"}
            </Heading>
            <Text size="sm" color="secondary">
              {decision.kind === "approve"
                ? `${decision.device.hostname || decision.device.device_id} starts receiving organisation rules and grants at its next check-in.`
                : `${decision.device.hostname || decision.device.device_id} returns to standalone at its next check-in. It can join again with a valid key.`}
            </Text>
            <HStack justify="end" gap={2}>
              <Button variant="secondary" size="sm" label="Cancel" onClick={() => setDecision(null)} />
              <Button
                variant={decision.kind === "approve" ? "primary" : "destructive"}
                size="sm"
                label={decision.kind === "approve" ? "Approve" : "Decline"}
                onClick={() => {
                  const chosen = decision;
                  setDecision(null);
                  void decide(chosen);
                }}
              />
            </HStack>
          </VStack>
        )}
      </Dialog>
    </Card>
  );
}
