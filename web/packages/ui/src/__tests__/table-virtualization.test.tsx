// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { cleanup, render } from "@testing-library/react";
import { Table, useTableRowsVirtualization } from "@astryxdesign/core/Table";
import { afterEach, describe, expect, it } from "vitest";
import { GrdrThemeProvider } from "../index";

if (typeof globalThis.ResizeObserver === "undefined") {
  globalThis.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

afterEach(cleanup);

const ROW_COUNT = 100_000;
const MOUNTED_ROW_BUDGET = 500;

const rows = Array.from({ length: ROW_COUNT }, (_, index) => ({ id: `evt_${index}`, name: `Event ${index}` }));
const columns = [{ key: "name", header: "Event" }];

function EventGrid() {
  const virtualization = useTableRowsVirtualization({ rowHeight: 48, initialViewportHeight: 480 });
  return <Table data={rows} columns={columns} idKey="id" virtualization={virtualization} />;
}

describe("WEB-04: Astryx Table virtualisation", () => {
  it("mounts a bounded window of 100,000 rows", () => {
    const { container } = render(
      <GrdrThemeProvider mode="light">
        <EventGrid />
      </GrdrThemeProvider>,
    );
    const mounted = container.querySelectorAll("tbody tr, [role='row']").length;
    expect(mounted).toBeGreaterThan(0);
    expect(mounted).toBeLessThanOrEqual(MOUNTED_ROW_BUDGET);
  });
});
