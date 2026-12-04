// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { describe, expect, it } from "vitest";
import { formatStorageMode, isPersistentStorage } from "@grdr/api";
import { normHealth } from "../packages/api/src/normalize-ops";

describe("storage mode", () => {
  it("reads the PostgreSQL kind and schema version from GetHealth", () => {
    const health = normHealth({
      status: "SERVER_HEALTH_HEALTHY",
      version: "0.3.0",
      storageMode: { kind: "STORAGE_KIND_POSTGRES", schemaVersion: 4 },
    });
    expect(health.storage_mode).toEqual({ kind: "postgres", schema_version: 4 });
    expect(formatStorageMode(health.storage_mode)).toBe("PostgreSQL, schema 4");
    expect(isPersistentStorage(health.storage_mode)).toBe(true);
  });

  it("keeps the SQLite path next to its schema version", () => {
    const health = normHealth({
      storage_mode: { kind: "STORAGE_KIND_SQLITE", path: "/var/lib/grdr/relational.sqlite3", schema_version: 3 },
    });
    expect(formatStorageMode(health.storage_mode)).toBe("embedded:sqlite:/var/lib/grdr/relational.sqlite3, schema 3");
    expect(isPersistentStorage(health.storage_mode)).toBe(true);
  });

  it("treats memory mode as not persistent", () => {
    const health = normHealth({ storageMode: { kind: "STORAGE_KIND_MEMORY" } });
    expect(health.storage_mode).toEqual({ kind: "memory" });
    expect(formatStorageMode(health.storage_mode)).toBe("embedded:memory");
    expect(isPersistentStorage(health.storage_mode)).toBe(false);
  });
});
