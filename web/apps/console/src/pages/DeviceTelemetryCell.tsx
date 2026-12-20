// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import type { Device, TelemetryGap } from "@grdr/api";
import { pluralize } from "@grdr/i18n";
import { GrdrIcon, StatusInline, Text, VStack } from "@grdr/ui";

const GAP_REASON_LABELS: Record<string, string> = {
  "spool-full": "Local storage was full",
  reinstall: "Agent was reinstalled",
  clock_jump: "Clock jumped",
  spool_shedding: "Local queue shed records",
  recorder_expired: "Local recording expired",
  collector_loss: "Collector dropped events",
  other: "Reason given by the machine",
};

function rangeLabel(gap: TelemetryGap): string {
  return gap.start_seq === gap.end_seq
    ? `record ${gap.start_seq}`
    : `records ${gap.start_seq} to ${gap.end_seq}`;
}

function gapLine(gap: TelemetryGap): string {
  const where = `${gap.lane} lane, ${rangeLabel(gap)}`;
  if (gap.status === "open") return `${where} missing`;
  const custom = gap.reason === "other" ? gap.reason_other?.trim() : undefined;
  const reason = custom || GAP_REASON_LABELS[gap.reason ?? "other"] || GAP_REASON_LABELS.other;
  return `${where} lost: ${reason}`;
}

/** How complete a machine's activity record is, and which ranges are missing. */
export function DeviceTelemetryCell({ device }: { device: Device }) {
  const open = device.open_gap_count;
  const explained = device.telemetry_gaps.filter((gap) => gap.status === "explained").length;
  const through = device.telemetry_complete_through;
  if (through == null && device.telemetry_gaps.length === 0) {
    return <StatusInline tone="neutral" dot label="Nothing received yet" />;
  }
  return (
    <VStack gap={1}>
      {open > 0 ? (
        <StatusInline
          tone="ask"
          icon={<GrdrIcon name="alert-triangle" size={13} />}
          label={pluralize(open, "open gap")}
        />
      ) : (
        <StatusInline
          tone="allow"
          icon={<GrdrIcon name="check-circle" size={13} />}
          label={explained > 0 ? "Complete, with explained gaps" : "Complete"}
        />
      )}
      {through != null ? (
        <Text size="sm" color="secondary" className="tabular">
          {`Complete through record ${through}`}
        </Text>
      ) : null}
      {device.telemetry_gaps.slice(0, 3).map((gap) => (
        <Text
          key={`${gap.epoch}-${gap.lane}-${gap.start_seq}`}
          size="sm"
          color="secondary"
          className="tabular"
        >
          {gapLine(gap)}
        </Text>
      ))}
    </VStack>
  );
}
