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

test.describe("Protect Policy Authoring, Replay Promotion, and Live Tester", () => {
  test("publishes and evaluates a Cedar rule, and requires approval to delete it after promotion", async ({
    page,
  }, testInfo) => {
    const diagnostics = attachDiagnostics(page);
    const waitRpcsSettled = trackRpcSettling(page);
    const uniqueSuffix = `${testInfo.project.name}-${Date.now()}`;
    const initialTitle = `E2E Secret Vault Guard ${uniqueSuffix}`;
    const updatedTitle = `E2E Secret Vault Guard Updated ${uniqueSuffix}`;
    const targetToken = `e2e-vault-${uniqueSuffix}`;

    await page.goto("/protect/rules");
    await expect(page.getByRole("heading", { name: "Rules", exact: true })).toBeVisible();
    await assertNoHorizontalOverflow(page, "Protect rules initial");

    await page.getByRole("radio", { name: "Code" }).click();
    await expect(page.getByText("Read-only Cedar projection")).toBeVisible();
    await expect(page.locator("pre.cedar-code")).toContainText("forbid(");
    await assertNoHorizontalOverflow(page, "Protect rules code view");

    await page.getByRole("radio", { name: "Simple" }).click();
    await page.getByRole("button", { name: "New rule" }).click();
    await expect(page.getByRole("heading", { name: "Create policy rule" })).toBeVisible();

    await page.getByLabel("Rule title").fill(initialTitle);
    await page.getByLabel("Target contains pattern").fill(targetToken);
    await page
      .locator(".field")
      .filter({ hasText: "Initial mode" })
      .getByRole("radio", { name: "Watch" })
      .click();
    await page
      .getByLabel("Reason shown on block or approval")
      .fill("Blocked by Playwright E2E persistence test.");

    await page.getByRole("button", { name: "Save rule" }).click();
    await expect(page.getByText(initialTitle)).toBeVisible();
    await assertNoHorizontalOverflow(page, "Protect rules after create");
    await waitRpcsSettled();

    await page.reload();
    await expect(page.getByText(initialTitle)).toBeVisible();

    await page.getByRole("button", { name: `Edit rule ${initialTitle}` }).click();
    await expect(page.getByRole("heading", { name: /Edit rule/ })).toBeVisible();
    await page.getByLabel("Rule title").fill(updatedTitle);
    await page.getByRole("button", { name: "Update rule" }).click();
    await expect(page.getByText(updatedTitle)).toBeVisible();
    await waitRpcsSettled();

    await page.reload();
    await expect(page.getByText(updatedTitle)).toBeVisible();

    const ruleRow = page.locator(".ledger-row").filter({ hasText: updatedTitle });
    await ruleRow.getByRole("radio", { name: "Block" }).click();
    await expect(page.getByRole("heading", { name: /Replay impact before promoting/ })).toBeVisible();
    await expect(page.getByText(/Window chosen:/)).toBeVisible();
    await assertNoHorizontalOverflow(page, "Protect rules replay impact");

    await page.getByRole("button", { name: "Confirm promotion to block" }).click();
    await expect(page.getByRole("heading", { name: /Replay impact before promoting/ })).toHaveCount(0);
    await waitRpcsSettled();

    await captureVerifiedScreenshot(page, testInfo.project.name, "02-protect-rules");

    const historyButton = ruleRow.getByRole("button", { name: `Rule history for ${updatedTitle}` });
    await expect(historyButton).toBeVisible();
    await historyButton.click();
    const history = page.getByRole("dialog", { name: "Rule history" });
    await expect(history).toContainText("console-admin");
    const historyRegion = history.getByRole("region", { name: "History entries" });
    await expect(historyRegion).toBeVisible();

    const detailButtons = historyRegion.getByRole("button", { name: /^View details for / });
    const detailCount = await detailButtons.count();
    expect(detailCount).toBeGreaterThanOrEqual(3);
    const ariaLabels = await detailButtons.evaluateAll((nodes) =>
      nodes.map((node) => node.getAttribute("aria-label") ?? ""),
    );
    expect(new Set(ariaLabels).size).toBe(ariaLabels.length);

    await historyRegion.getByRole("button", { name: ariaLabels[0], exact: true }).click();
    await expect(
      historyRegion.getByRole("button", { name: ariaLabels[0].replace(/^View details/, "Hide details"), exact: true }),
    ).toHaveAttribute("aria-expanded", "true");
    await historyRegion.getByRole("button", { name: ariaLabels[1], exact: true }).click();
    await expect(
      historyRegion.getByRole("button", { name: ariaLabels[1].replace(/^View details/, "Hide details"), exact: true }),
    ).toHaveAttribute("aria-expanded", "true");
    await expect(history.getByRole("heading", { name: "Before", exact: true }).first()).toBeVisible();
    await expect(history.getByRole("heading", { name: "After", exact: true }).first()).toBeVisible();

    const viewport = page.viewportSize();
    const dialogBox = await history.boundingBox();
    expect(dialogBox).not.toBeNull();
    expect(viewport).not.toBeNull();
    expect(dialogBox!.height).toBeLessThanOrEqual(viewport!.height * 0.75 + 2);

    const scrollMetrics = await historyRegion.evaluate((el) => {
      const style = window.getComputedStyle(el);
      const beforeTop = el.scrollTop;
      el.scrollTop = el.scrollHeight;
      const afterTop = el.scrollTop;
      return {
        overflowY: style.overflowY,
        scrollHeight: el.scrollHeight,
        clientHeight: el.clientHeight,
        beforeTop,
        afterTop,
      };
    });
    expect(["auto", "scroll"]).toContain(scrollMetrics.overflowY);
    expect(scrollMetrics.scrollHeight).toBeGreaterThan(scrollMetrics.clientHeight);
    expect(scrollMetrics.afterTop).toBeGreaterThan(scrollMetrics.beforeTop);
    await historyRegion.evaluate((el) => {
      el.scrollTop = 0;
    });

    await assertNoHorizontalOverflow(page, "Rule history with snapshots");
    await captureVerifiedScreenshot(page, testInfo.project.name, "365-rule-history");
    await history.getByRole("button", { name: "Close", exact: true }).click();

    await page.goto("/protect/test");
    await expect(page.getByRole("heading", { name: "Live policy tester" })).toBeVisible();
    await assertNoHorizontalOverflow(page, "Tester initial");

    await page.getByLabel("Agent").fill("claude-code");
    await page.getByLabel("Target path or command").fill(`/tmp/${targetToken}/token.json`);
    await page.getByRole("button", { name: "Evaluate action" }).click();
    const receiptCard = page.locator("div").filter({
      has: page.getByRole("heading", { name: "Decision receipt" }),
      hasText: "SHA-256:",
    }).last();
    await expect(receiptCard).toContainText(`/tmp/${targetToken}/token.json`);
    await expect(receiptCard).toContainText("Blocked by Playwright E2E persistence test.");
    await assertNoHorizontalOverflow(page, "Tester block receipt");

    await page.getByRole("button", { name: "Safe git status (Allow)" }).click();
    await expect(receiptCard).toContainText("git status --short");
    await expect(page.getByText(/SHA-256:/)).toBeVisible();
    await assertNoHorizontalOverflow(page, "Tester allow receipt");
    await waitRpcsSettled();

    await page.goto("/protect/rules");
    await expect(page.getByText(updatedTitle)).toBeVisible();
    await page.getByRole("button", { name: `Delete rule ${updatedTitle}` }).click();
    const deleteDialog = page.getByRole("alertdialog", { name: "Confirm rule deletion" });
    await expect(deleteDialog).toBeVisible();
    const targetRuleId = (await deleteDialog.getByText(/^custom\./).first().innerText()).trim();
    await deleteDialog.getByLabel("Type rule ID to confirm").fill(targetRuleId);
    await waitRpcsSettled();
    diagnostics.assertClean();

    await deleteDialog.getByRole("button", { name: "Confirm delete" }).click();
    await expect(page.getByText(/This policy edit requires approval/)).toBeVisible();
    await expect(ruleRow).toBeVisible();
    await assertNoHorizontalOverflow(page, "Protect rules approval required");
    await captureVerifiedScreenshot(page, testInfo.project.name, "02-protect-rules");
    await waitRpcsSettled();

    await page.reload();
    await expect(ruleRow.getByRole("radio", { name: "Block" })).toBeChecked();
    await waitRpcsSettled();
  });
});
