// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useMemo, useState } from "react";
import { isContainmentActive, type ContainmentRecord, type Device } from "@grdr/api";
import { capitalizeLabel, formatTimestamp, pluralize } from "@grdr/i18n";
import { EntityLink, type EntityTarget } from "@grdr/kit";
import {
  Button,
  Card,
  EmptyState,
  GrdrIcon,
  Heading,
  HStack,
  StatusInline,
  Text,
  VStack,
} from "@grdr/ui";

type ContainmentFilter = "active" | "history" | "all";

const FILTERS: ContainmentFilter[] = ["active", "history", "all"];
const SECONDS_PER_MINUTE = 60;
const TICK_MS = 1000;

/** How long a record has waited for an endpoint to confirm it, as "12s" or "3m 05s". */
export function pendingDuration(issuedAt: string, nowMs: number): string {
  const issuedMs = Date.parse(issuedAt);
  if (!Number.isFinite(issuedMs)) return "";
  const seconds = Math.max(0, Math.floor((nowMs - issuedMs) / TICK_MS));
  if (seconds < SECONDS_PER_MINUTE) return `${seconds}s`;
  const rest = String(seconds % SECONDS_PER_MINUTE).padStart(2, "0");
  return `${Math.floor(seconds / SECONDS_PER_MINUTE)}m ${rest}s`;
}

function RecordState({ record, nowMs }: { record: ContainmentRecord; nowMs: number }) {
  switch (record.status) {
    case "pending":
      return (
        <VStack gap={0}>
          <StatusInline
            tone="ask"
            icon={<GrdrIcon name="clock" size={13} />}
            label={`Pending ${pendingDuration(record.issued_at, nowMs)}`}
          />
          <Text size="sm" color="secondary" className="tabular">
            {`Issued ${formatTimestamp(record.issued_at)}`}
          </Text>
        </VStack>
      );
    case "in_force": {
      const confirmedAt = record.enforced_at ?? record.issued_at;
      const endpoints = record.device_acks.length;
      return (
        <VStack gap={0}>
          <StatusInline
            tone="block"
            icon={<GrdrIcon name="shield-off" size={13} />}
            label="In force"
          />
          <Text size="sm" color="secondary" className="tabular">
            {endpoints > 1
              ? `Confirmed ${formatTimestamp(confirmedAt)} by ${pluralize(endpoints, "endpoint")}`
              : `Confirmed ${formatTimestamp(confirmedAt)}`}
          </Text>
        </VStack>
      );
    }
    case "released":
      return (
        <VStack gap={0}>
          <StatusInline tone="neutral" icon={<GrdrIcon name="check" size={13} />} label="Released" />
          {record.released_at && (
            <Text size="sm" color="secondary" className="tabular">
              {`Released ${formatTimestamp(record.released_at)}`}
            </Text>
          )}
        </VStack>
      );
    case "expired":
      return (
        <VStack gap={0}>
          <StatusInline tone="neutral" icon={<GrdrIcon name="clock" size={13} />} label="Expired" />
          {record.expired_at && (
            <Text size="sm" color="secondary" className="tabular">
              {`Expired ${formatTimestamp(record.expired_at)}`}
            </Text>
          )}
        </VStack>
      );
  }
}

function RecordTarget({
  record,
  devices,
  onOpenEntity,
}: {
  record: ContainmentRecord;
  devices: Device[];
  onOpenEntity?: (target: EntityTarget) => void;
}) {
  if (record.scope === "organisation") {
    return (
      <VStack gap={0}>
        <Text>All endpoints</Text>
        <Text size="sm" color="secondary">Organisation</Text>
      </VStack>
    );
  }
  const device = record.scope === "device" ? devices.find((d) => d.id === record.target_id) : undefined;
  const label = device?.hostname ?? record.target_id;
  return (
    <VStack gap={0}>
      {onOpenEntity ? (
        <EntityLink
          kind={record.scope}
          id={record.target_id}
          label={label}
          os={device?.os}
          onSelect={onOpenEntity}
        />
      ) : (
        <Text className="mono">{label}</Text>
      )}
      <Text size="sm" color="secondary">{capitalizeLabel(record.scope)}</Text>
    </VStack>
  );
}

export function ContainmentRecordsList({
  containments,
  devices,
  onOpenEntity,
  onRelease,
}: {
  containments: ContainmentRecord[];
  devices: Device[];
  onOpenEntity?: (target: EntityTarget) => void;
  onRelease: (record: ContainmentRecord) => void;
}) {
  const [filter, setFilter] = useState<ContainmentFilter>("active");
  const [nowMs, setNowMs] = useState(() => Date.now());
  const hasPending = containments.some((record) => record.status === "pending");

  useEffect(() => {
    if (!hasPending) return undefined;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), TICK_MS);
    return () => window.clearInterval(timer);
  }, [hasPending]);

  const active = useMemo(() => containments.filter(isContainmentActive), [containments]);
  const pending = active.filter((record) => record.status === "pending").length;
  const visible = useMemo(
    () =>
      containments
        .filter((record) =>
          filter === "all" ? true : (filter === "active") === isContainmentActive(record),
        )
        .sort((a, b) => Date.parse(b.issued_at) - Date.parse(a.issued_at)),
    [containments, filter],
  );

  return (
    <Card padding={3}>
      <VStack gap={3}>
        <HStack justify="between" align="center" style={{ flexWrap: "wrap", gap: 8 }}>
          <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
            <GrdrIcon name="shield-alert" size={16} />
            <Heading level={2}>Containment</Heading>
            <StatusInline
              tone={active.length === 0 ? "allow" : pending > 0 ? "ask" : "block"}
              dot
              label={
                active.length === 0
                  ? "Nothing contained"
                  : pending > 0
                    ? `${pluralize(active.length, "target")} contained, ${pending} waiting for confirmation`
                    : `${pluralize(active.length, "target")} contained`
              }
            />
          </HStack>
          <HStack gap={1}>
            {FILTERS.map((tab) => (
              <Button
                key={tab}
                size="sm"
                variant={filter === tab ? "primary" : "secondary"}
                label={capitalizeLabel(tab)}
                onClick={() => setFilter(tab)}
              />
            ))}
          </HStack>
        </HStack>

        {visible.length === 0 ? (
          <EmptyState
            title={filter === "active" ? "Nothing is contained" : "No containment records"}
            description="Each freeze or kill appears here with its target, whether the endpoint has confirmed it, and its own release."
            icon={<GrdrIcon name="shield-check" size={20} />}
          />
        ) : (
          <div className="table-wrap">
            <table className="table responsive-table" aria-label="Containment records">
              <thead>
                <tr>
                  <th>Target</th>
                  <th>Action</th>
                  <th>State</th>
                  <th>Reason and expiry</th>
                  <th>Issued by</th>
                  <th>Control</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((record) => (
                  <tr key={record.id}>
                    <td data-label="Target">
                      <RecordTarget record={record} devices={devices} onOpenEntity={onOpenEntity} />
                    </td>
                    <td data-label="Action">{capitalizeLabel(record.action)}</td>
                    <td data-label="State">
                      <RecordState record={record} nowMs={nowMs} />
                    </td>
                    <td data-label="Reason and expiry">
                      <VStack gap={0}>
                        <Text>{record.reason}</Text>
                        <Text size="sm" color="secondary" className="tabular">
                          {record.expires_at
                            ? `Until ${formatTimestamp(record.expires_at)}`
                            : "Until released"}
                        </Text>
                      </VStack>
                    </td>
                    <td data-label="Issued by">
                      <Text size="sm" color="secondary">{record.actor}</Text>
                    </td>
                    <td data-label="Control">
                      {isContainmentActive(record) && (
                        <Button
                          size="sm"
                          variant="secondary"
                          label="Release"
                          onClick={() => onRelease(record)}
                        />
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </VStack>
    </Card>
  );
}
