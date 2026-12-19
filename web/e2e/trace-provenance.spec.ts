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

test("shows steps with missing origin as unverified", async ({ page, request }, testInfo) => {
  const project = testInfo.project.name;
  const sessionId = `sess-trace-origin-${project}`;
  const device = await enrolTestDevice(request);
  const attempt = {
    sessionId,
    deviceId: device.id,
    deviceName: device.hostname,
    agentName: "Claude Code",
    actionClass: "ACTION_CLASS_EXEC",
    controlPoint: "CONTROL_POINT_HOOK",
    timestamp: new Date().toISOString(),
    turnIndex: 1,
    spanKind: "SPAN_KIND_EXECUTE_TOOL",
  };
  await device.post("/grdr.ingest.v1alpha1.IngestService/PushBatch", {
    deviceId: attempt.deviceId,
    epoch: 1,
    lane: "LANE_SPINE",
    firstSeq: 1,
    lastSeq: 2,
    attempts: [
      { ...attempt, id: `${sessionId}-missing`, target: "Read release notes" },
      {
        ...attempt,
        id: `${sessionId}-claimed`,
        target: "Summarize changes",
        provenance: "PROVENANCE_SOURCE_CLAIMED",
      },
    ],
  });

  const widths = project === "mobile" ? [390] : [1280, 768];
  for (const width of widths) {
    await page.setViewportSize({ width, height: project === "mobile" ? 844 : 900 });
    await page.goto(`${getBaseUrl()}/activity/sessions?view=trace&sessionId=${sessionId}`);
    const steps = page.locator(".trace-span-card");
    await expect(
      steps.filter({ hasText: "Read release notes" }).getByText("Unverified", { exact: true }),
    ).toBeVisible();
    await expect(
      steps.filter({ hasText: "Summarize changes" }).getByText("Claimed only", { exact: true }),
    ).toBeVisible();
    await expect(page.getByText("Observed OS", { exact: true })).toHaveCount(0);
    await expect(
      steps.filter({ hasText: "Read release notes" }).getByText("No receipt", { exact: true }),
    ).toBeVisible();
    await expect(steps.filter({ hasText: "Read release notes" }).getByText("Allow")).toHaveCount(0);
    await assertNoHorizontalOverflow(page, `Trace at ${width}px`);
    await captureVerifiedScreenshot(page, project, `285-trace-${width}`);
  }
});
