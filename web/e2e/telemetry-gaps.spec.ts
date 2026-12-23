// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import {
  assertNoHorizontalOverflow,
  captureVerifiedScreenshot,
  expect,
  getBaseUrl,
  test,
} from "./helpers";
import { enrolTestDevice } from "./device-fixture";

test("the Endpoints page shows how complete a machine's record is and what is missing", async ({
  page,
  request,
}, testInfo) => {
  const project = testInfo.project.name;
  const hostname = `gap-host-${project}`;
  const device = await enrolTestDevice(request, { hostname });
  const attempt = (seq: number) => ({
    id: `${hostname}-att-${seq}`,
    sessionId: `sess-gap-${project}`,
    deviceId: device.id,
    deviceName: hostname,
    agentName: "Claude Code",
    actionClass: "ACTION_CLASS_EXEC",
    controlPoint: "CONTROL_POINT_HOOK",
    target: `echo ${seq}`,
    timestamp: new Date().toISOString(),
    turnIndex: 1,
    spanKind: "SPAN_KIND_EXECUTE_TOOL",
  });
  const push = (firstSeq: number, lastSeq: number, extra: Record<string, unknown> = {}) =>
    device.post("/grdr.ingest.v1alpha1.IngestService/PushBatch", {
      deviceId: device.id,
      epoch: 1,
      lane: "LANE_DECISION",
      firstSeq,
      lastSeq,
      attempts: Array.from({ length: lastSeq - firstSeq + 1 }, (_, i) => attempt(firstSeq + i)),
      ...extra,
    });
  await push(1, 2);
  await push(4, 4);

  const widths = project === "mobile" ? [390] : [1280, 768];
  for (const width of widths) {
    await page.setViewportSize({ width, height: project === "mobile" ? 844 : 900 });
    await page.goto(`${getBaseUrl()}/inventory/devices?view=table`);
    const row = page.locator("tr", { hasText: hostname });
    await expect(row.getByText("1 open gap", { exact: true })).toBeVisible();
    await expect(row.getByText("Complete through record 2", { exact: true })).toBeVisible();
    await expect(row.getByText("decision lane, record 3 missing", { exact: true })).toBeVisible();
    await assertNoHorizontalOverflow(page, `Endpoints at ${width}px`);
    await captureVerifiedScreenshot(page, project, `409-endpoint-gap-${width}`);
  }

  await push(3, 3);
  await page.goto(`${getBaseUrl()}/inventory/devices?view=table`);
  const healed = page.locator("tr", { hasText: hostname });
  await expect(healed.getByText("Complete", { exact: true })).toBeVisible();
  await expect(healed.getByText("Complete through record 4", { exact: true })).toBeVisible();
});
