// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import {
  assertNoHorizontalOverflow,
  attachDiagnostics,
  captureVerifiedScreenshot,
  expect,
  test,
  trackRpcSettling,
} from "./helpers";

test.describe("Overview, Navigation, Breadcrumbs, and Deep-Link Routing", () => {
  test("renders 360 telemetry ring, 3-group collapsible sidebar, interactive breadcrumbs, and TanStack Router history", async ({
    page,
  }, testInfo) => {
    const diagnostics = attachDiagnostics(page);
    const waitRpcsSettled = trackRpcSettling(page);
    const isMobile = testInfo.project.name === "mobile";

    await page.goto("/");
    await expect(page.getByRole("region", { name: "Protection overview" })).toBeVisible();
    await expect(page.locator('[aria-label*="percent Boundary"] canvas')).toBeVisible();
    await expect(page.getByText("Enrolled hosts", { exact: true })).toBeVisible();
    await expect(page.getByText("Waiting approvals", { exact: true })).toBeVisible();
    await expect(page.getByText("Open findings", { exact: true })).toBeVisible();
    await expect(page.getByText("Active rules", { exact: true })).toBeVisible();
    await expect(page.getByRole("region", { name: "Weekly decision velocity" })).toBeVisible();

    await assertNoHorizontalOverflow(page, "Home overview");
    await captureVerifiedScreenshot(page, testInfo.project.name, "01-overview-home");

    const sidebar = page.getByRole("navigation", { name: "Console sections" });

    if (!isMobile) {
      await expect(sidebar.getByText("Monitor")).toBeVisible();
      await expect(sidebar.getByText("Control")).toBeVisible();
      await expect(sidebar.getByText("Administer")).toBeVisible();

      await page.getByRole("button", { name: "Collapse navigation" }).click();
      await expect(page.locator("aside.rail.collapsed")).toBeVisible();
      await assertNoHorizontalOverflow(page, "Home collapsed rail");

      await page.getByRole("button", { name: "Expand navigation" }).click();
      await expect(page.locator("aside.rail.collapsed")).toHaveCount(0);

      await sidebar.getByRole("button", { name: "Inventory" }).click();
    } else {
      await page.getByRole("button", { name: "Toggle navigation menu" }).click();
      await sidebar.getByRole("button", { name: "Inventory" }).click();
    }
    await expect(page).toHaveURL(/\/inventory\/devices/);
    await assertNoHorizontalOverflow(page, "Inventory devices");
    await page
      .getByRole("navigation", { name: "Inventory" })
      .getByRole("button", { name: "Agents" })
      .click();

    await expect(page).toHaveURL(/\/inventory\/agents/);
    await expect(page.getByText(/Discovered AI agents \(\d+\)/)).toBeVisible();
    await assertNoHorizontalOverflow(page, "Inventory agents");

    const breadcrumbs = page.getByRole("navigation", { name: "Breadcrumb" });
    await expect(breadcrumbs.getByRole("button", { name: "Inventory" })).toBeVisible();
    await expect(breadcrumbs.getByText("Agents")).toBeVisible();

    await breadcrumbs.getByRole("button", { name: "Inventory" }).click();
    await expect(page).toHaveURL(/\/inventory\/devices/);
    await expect(page.getByText(/Enrolled devices \(\d+\)/)).toBeVisible();

    await page.getByRole("button", { name: "dev-macbook-pro" }).first().click();
    await expect(page).toHaveURL(/device=dev-demo-01/);
    await expect(page.getByText("Device assurance matrix")).toBeVisible();
    await expect(breadcrumbs.getByText("dev-macbook-pro")).toBeVisible();
    await assertNoHorizontalOverflow(page, "Inventory device drawer");

    await page.getByRole("button", { name: "Close Device assurance matrix" }).click();
    await expect(page).not.toHaveURL(/device=/);
    await expect(page.getByText("Device assurance matrix")).toBeHidden();

    if (isMobile) {
      await page.getByRole("button", { name: "Toggle navigation menu" }).click();
    }
    await sidebar.getByRole("button", { name: "Home", exact: true }).click();
    await expect(page).toHaveURL(/\/home$/);

    if (isMobile) {
      await page.getByRole("button", { name: "Toggle navigation menu" }).click();
    }
    await sidebar.getByRole("button", { name: "Protect", exact: true }).click();
    await expect(page).toHaveURL(/\/protect\/rules/);
    await assertNoHorizontalOverflow(page, "Protect rules");

    await page
      .getByRole("navigation", { name: "Protect" })
      .getByRole("button", { name: "Test a rule" })
      .click();
    await expect(page).toHaveURL(/\/protect\/test/);
    await assertNoHorizontalOverflow(page, "Live Tester");

    await page.goBack();
    await expect(page).toHaveURL(/\/protect\/rules/);

    await page.goForward();
    await expect(page).toHaveURL(/\/protect\/test/);
    await waitRpcsSettled();

    await page.goto("/activity/sessions?view=trace&sessionId=sess-demo-refactor&turn=2");
    await expect(page.getByRole("heading", { name: "Sessions", exact: true })).toBeVisible();
    await expect(breadcrumbs.getByRole("button", { name: "Sessions" })).toBeVisible();
    await expect(breadcrumbs.getByText("sess-demo-refactor")).toBeVisible();
    await assertNoHorizontalOverflow(page, "Deep link sessions trace");
    await waitRpcsSettled();

    await page.reload();
    await expect(page).toHaveURL(/\/activity\/sessions\?.*view=trace/);
    await expect(page).toHaveURL(/sessionId=sess-demo-refactor/);
    await expect(breadcrumbs.getByRole("button", { name: "Sessions" })).toBeVisible();
    await expect(breadcrumbs.getByText("sess-demo-refactor")).toBeVisible();
    await assertNoHorizontalOverflow(page, "Reloaded deep link sessions trace");

    await waitRpcsSettled();
    diagnostics.assertClean();
  });
});
