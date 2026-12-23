// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ProtoEnumValueTable } from "./enum_tables";

function findEnumEntry<TProto extends string, TWire extends string>(
  table: ProtoEnumValueTable<TProto, TWire>,
  raw: string,
) {
  const normalized = raw.trim().toLowerCase();
  if (!normalized) return undefined;
  return table.entries.find(
    (entry) =>
      entry.protoName.toLowerCase() === normalized ||
      entry.wireName.toLowerCase() === normalized ||
      entry.wireName.replace(/\./g, "_").toLowerCase() === normalized ||
      entry.wireName.replace(/_/g, "-").toLowerCase() === normalized,
  );
}

/** Resolves a proto name or wire name using a generated protobuf enum value table. */
export function enumWireValue<TProto extends string, TWire extends string>(
  table: ProtoEnumValueTable<TProto, TWire>,
  raw: unknown,
  fallback: TWire,
): TWire {
  if (typeof raw !== "string") return fallback;
  return findEnumEntry(table, raw)?.wireName ?? fallback;
}

/** Resolves a required enum field or throws instead of silently substituting a default. */
export function requireEnumWireValue<TProto extends string, TWire extends string>(
  table: ProtoEnumValueTable<TProto, TWire>,
  raw: unknown,
  field: string,
): TWire {
  if (typeof raw !== "string") {
    throw new Error(`Missing enum value for ${field}`);
  }
  const entry = findEnumEntry(table, raw);
  if (!entry) {
    throw new Error(`Unknown enum value "${raw}" for ${field}`);
  }
  return entry.wireName;
}

/** Resolves a proto name or wire name, or `undefined` when the table has no such value. */
export function parseEnumWireValue<TProto extends string, TWire extends string>(
  table: ProtoEnumValueTable<TProto, TWire>,
  raw: string,
): TWire | undefined {
  return findEnumEntry(table, raw)?.wireName;
}

/** Like `enumWireValue`, for a fallback that is not a member of the enum, such as "unchecked". */
export function enumWireValueOr<TProto extends string, TWire extends string, TFallback>(
  table: ProtoEnumValueTable<TProto, TWire>,
  raw: unknown,
  fallback: TFallback,
): TWire | TFallback {
  if (typeof raw !== "string") return fallback;
  return findEnumEntry(table, raw)?.wireName ?? fallback;
}

/** Maps a short wire value or proto name to the proto name returned by list endpoints. */
export function enumProtoValue<TProto extends string, TWire extends string>(
  table: ProtoEnumValueTable<TProto, TWire>,
  raw: string,
): TProto | string {
  return findEnumEntry(table, raw)?.protoName ?? raw;
}
