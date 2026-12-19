// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { assertNoHorizontalOverflow, captureVerifiedScreenshot, expect, test } from "./helpers";
import { enrolTestDevice } from "./device-fixture";

test("a machine that joins with an approval key waits until an administrator approves it", async ({
  page,
  request,
}, testInfo) => {
  const hostname = `approval-${testInfo.project.name}-${Date.now()}`;
  await enrolTestDevice(request, { hostname, requiresApproval: true });

  await page.goto("/inventory/devices/add");
  const row = page.getByRole("row").filter({ hasText: hostname });
  await expect(row).toBeVisible();
  await expect(row.getByText("Waiting")).toBeVisible();
  await assertNoHorizontalOverflow(page, "Connect admission queue");
  await captureVerifiedScreenshot(page, testInfo.project.name, "06-connect-admission-queue");

  await row.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByText("Approve this machine")).toBeVisible();
  await page.getByRole("button", { name: "Approve" }).last().click();
  await expect(page.getByRole("row").filter({ hasText: hostname })).toHaveCount(0);
});
