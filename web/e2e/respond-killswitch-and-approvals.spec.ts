// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import type { Frame } from "@playwright/test";
import {
  assertNoHorizontalOverflow,
  attachDiagnostics,
  captureVerifiedScreenshot,
  expect,
  rpcConfirmedPost,
  rpcPost,
  signStepUpProof,
  test,
  trackRpcSettling,
} from "./helpers";

const DECIDE_APPROVAL_PATH = "/grdr.api.response.v1alpha1.ResponseService/DecideApproval";

test.describe("Respond Kill Switch, Single-Use Approvals, Findings, and Live SSE", () => {
  test.use({ consoleAuthRole: "approver" });

  test("exercises ethical-friction kill switch modal, mints and consumes single-use Ask grant, denies approval, and receives live SSE updates", async ({
    page,
    request,
  }, testInfo) => {
    const diagnostics = attachDiagnostics(page);
    const waitRpcsSettled = trackRpcSettling(page);
    const suffix = `${testInfo.project.name}-${Date.now()}`;
    const sshTarget = `~/.ssh/id_rsa_e2e_${suffix}`;
    const sessionId = `sess-e2e-ask-${suffix}`;

    try {
      const evalToken = process.env.GRDR_E2E_EVALUATE_TOKEN?.trim() || undefined;
      await rpcPost(
        request,
        "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate",
        {
          sessionId,
          deviceId: "dev-demo-01",
          deviceName: "dev-macbook-pro",
          agentName: "Claude Code",
          actionClass: "ACTION_CLASS_FILE_READ",
          target: sshTarget,
          summary: "Trigger Ask approval for single-use grant test",
        },
        evalToken,
      );

      await page.goto("/respond");
      await expect(page).toHaveURL(/\/respond\/approvals/);
      await expect(page.getByRole("heading", { name: "Approvals", exact: true })).toBeVisible();
      await expect(page.getByRole("heading", { name: /Pending approval queue/ })).toBeVisible();
      await expect(page.getByText("1s hold to confirm")).toBeVisible();
      await assertNoHorizontalOverflow(page, "Respond initial");

      const approvalCard = page
        .locator(".grdr-attention-card")
        .filter({ hasText: sshTarget })
        .first();
      await expect(approvalCard).toBeVisible();

      const allowOnceBtn = approvalCard.getByRole("button", { name: "Allow once" });
      await allowOnceBtn.click();
      await expect(
        approvalCard.getByRole("button", { name: "Arming (1s)..." }),
      ).toBeVisible();
      const confirmBtn = approvalCard.getByRole("button", { name: "Confirm Allow once" });
      await expect(confirmBtn).toBeVisible({ timeout: 5_000 });
      await confirmBtn.click();

      const stepUpDialog = page.getByRole("alertdialog", { name: "Confirm approval" });
      await expect(stepUpDialog).toBeVisible();
      await expect(
        stepUpDialog.getByRole("heading", { name: "Approve one-time access" }),
      ).toBeVisible();
      const dialogConfirmBtn = stepUpDialog.getByRole("button", { name: "Confirm Allow once" });
      await expect(dialogConfirmBtn).toBeDisabled();

      const challengeResponsePromise = page.waitForResponse(
        (res) => res.url().endsWith("/v1/step-up:challenge") && res.status() === 200,
      );
      await stepUpDialog.getByRole("button", { name: "Request step-up challenge" }).click();
      await challengeResponsePromise;

      const challengeInput = stepUpDialog.getByLabel("Step-up challenge (X-Grdr-Step-Up-Challenge)");
      await expect(challengeInput).not.toHaveValue("");
      const challenge = await challengeInput.inputValue();

      const bodyHashText = (
        await stepUpDialog
          .locator(".grdr-ui-quoted")
          .filter({ hasText: /^[0-9a-f]{64}$/ })
          .first()
          .innerText()
      ).trim();
      expect(bodyHashText).toMatch(/^[0-9a-f]{64}$/);
      await assertNoHorizontalOverflow(page, "Approval step-up dialog open");
      await captureVerifiedScreenshot(page, testInfo.project.name, "1391-approval-step-up");

      const privateKeyDerB64 = process.env.GRDR_E2E_STEP_UP_PRIVATE_KEY?.trim() ?? "";
      const principalId = process.env.GRDR_E2E_APPROVER_ID?.trim() ?? "";
      expect(privateKeyDerB64.length).toBeGreaterThan(0);
      expect(principalId.length).toBeGreaterThan(0);

      const proof = signStepUpProof({
        privateKeyDerB64,
        principalId,
        challenge,
        method: "POST",
        path: DECIDE_APPROVAL_PATH,
        bodySha256: bodyHashText,
      });
      await stepUpDialog.getByLabel("Step-up signature proof (X-Grdr-Step-Up-Proof)").fill(proof);
      await expect(dialogConfirmBtn).toBeEnabled();
      await dialogConfirmBtn.click();
      await expect(stepUpDialog).toHaveCount(0);
      await expect(
        page.locator(".grdr-attention-card").filter({ hasText: sshTarget }),
      ).toHaveCount(0);

      const firstUse = await rpcPost(
        request,
        "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate",
        {
          sessionId,
          deviceId: "dev-demo-01",
          deviceName: "dev-macbook-pro",
          agentName: "Claude Code",
          actionClass: "ACTION_CLASS_FILE_READ",
          target: sshTarget,
          summary: "Consume minted single-use Ask grant",
        },
        evalToken,
      );
      const firstReceipt = firstUse.receipt as Record<string, unknown> | undefined;
      expect(firstReceipt?.verdict).toBe("VERDICT_ALLOW");
      expect(typeof firstReceipt?.grantId).toBe("string");
      expect(String(firstReceipt?.grantId ?? "")).not.toBe("");

      const secondUse = await rpcPost(
        request,
        "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate",
        {
          sessionId,
          deviceId: "dev-demo-01",
          deviceName: "dev-macbook-pro",
          agentName: "Claude Code",
          actionClass: "ACTION_CLASS_FILE_READ",
          target: sshTarget,
          summary: "Verify single-use grant is depleted on second call",
        },
        evalToken,
      );
      const secondReceipt = secondUse.receipt as Record<string, unknown> | undefined;
      expect(secondReceipt?.verdict).toBe("VERDICT_STEP_UP");

      await waitRpcsSettled();
      await page.reload();
      const requeuedCard = page
        .locator(".grdr-attention-card")
        .filter({ hasText: sshTarget })
        .first();
      await expect(requeuedCard).toBeVisible();
      await requeuedCard.getByRole("button", { name: "Deny" }).click();
      await expect(
        page.locator(".grdr-attention-card").filter({ hasText: sshTarget }),
      ).toHaveCount(0);

      await page.getByRole("navigation", { name: "Respond" }).getByRole("button", { name: "Findings" }).click();
      const findingsCard = page
        .locator("div")
        .filter({ has: page.getByRole("heading", { name: /Findings \(\d+\)/ }) })
        .first();
      const acknowledgeBtn = findingsCard.getByRole("button", { name: "Acknowledge" }).first();
      if ((await acknowledgeBtn.count()) > 0) {
        await acknowledgeBtn.click();
        await expect(findingsCard.locator("table").getByText("Acknowledged").first()).toBeVisible();
      }
      await page.getByRole("navigation", { name: "Respond" }).getByRole("button", { name: "Incidents" }).click();
      await expect(page.getByRole("heading", { name: /Correlated incidents/ })).toBeVisible();

      await page.getByRole("navigation", { name: "Respond" }).getByRole("button", { name: "Kill switch" }).click();
      await page.getByRole("button", { name: "Emergency controls" }).click();
      const modal = page.getByRole("dialog", { name: "Scoped Kill Switch Matrix" });
      await expect(modal).toBeVisible();
      await assertNoHorizontalOverflow(page, "Kill switch modal open");

      const activateDisabled = modal.getByRole("button", { name: /Activate kill switch \(0\)/ });
      await expect(activateDisabled).toBeDisabled();

      await modal.getByRole("checkbox", { name: "Claude Code" }).click();
      await expect(
        modal.getByText("Preview: will isolate 1 agent type, 0 providers, and 0 gateways."),
      ).toBeVisible();
      const activateOne = modal.getByRole("button", { name: /Activate kill switch \(1\)/ });
      await expect(activateOne).toBeDisabled();

      await modal.getByLabel("Type fleet-kill to confirm").fill("fleet-kill");
      await expect(activateOne).toBeEnabled();
      await activateOne.click();
      await expect(modal).toHaveCount(0);

      const releaseBtn = page.getByRole("button", { name: "Release" });
      await expect(releaseBtn).toBeVisible();
      await assertNoHorizontalOverflow(page, "Respond kill switch active");
      await captureVerifiedScreenshot(page, testInfo.project.name, "03-respond-killswitch");

      await releaseBtn.click();
      const releaseDialog = page.getByRole("alertdialog", { name: "Confirm kill switch release" });
      await expect(releaseDialog).toBeVisible();
      await releaseDialog.getByLabel("Type release to confirm").fill("release");
      await releaseDialog.getByRole("button", { name: "Confirm release" }).click();
      await expect(releaseDialog).toHaveCount(0);
      await expect(releaseBtn).toHaveCount(0);
      await waitRpcsSettled();

      const suppressOrphanRejection = () => undefined;
      let homeNavCommitted = false;
      const onMainFrameNavigated = (frame: Frame) => {
        if (frame === page.mainFrame() && new URL(frame.url()).pathname === "/") {
          homeNavCommitted = true;
        }
      };
      page.on("framenavigated", onMainFrameNavigated);
      const initialOverview = page.waitForResponse(
        (res) =>
          homeNavCommitted &&
          res.url().includes("OverviewService/GetOverview") &&
          res.status() === 200,
      );
      const liveStreamOpen = page.waitForResponse(
        (res) =>
          homeNavCommitted &&
          res.url().includes("OverviewService/LiveEvents") &&
          res.status() === 200,
      );
      initialOverview.catch(suppressOrphanRejection);
      liveStreamOpen.catch(suppressOrphanRejection);
      try {
        await Promise.all([page.goto("/"), initialOverview, liveStreamOpen]);
      } finally {
        page.off("framenavigated", onMainFrameNavigated);
      }
      await expect(page.getByRole("region", { name: "Protection overview" })).toBeVisible();

      const liveTarget = `~/.ssh/id_rsa_sse_${suffix}`;
      const [sseResponse] = await Promise.all([
        page.waitForResponse(
          (res) =>
            res.url().includes("OverviewService/GetOverview") && res.status() === 200,
        ),
        rpcPost(
          request,
          "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate",
          {
            sessionId: `sess-sse-${suffix}`,
            deviceId: "dev-demo-01",
            deviceName: "dev-macbook-pro",
            agentName: "Claude Code",
            actionClass: "ACTION_CLASS_FILE_READ",
            target: liveTarget,
            summary: "Verify SSE invalidation triggers live overview refresh",
          },
          evalToken,
        ),
      ]);
      expect(sseResponse.ok()).toBeTruthy();

      const pendingAfter = await rpcPost(
        request,
        "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
        { pageSize: 25, filter: 'status = "pending"' },
      );
      const approvalsList = Array.isArray(pendingAfter.approvals) ? pendingAfter.approvals : [];
      for (const item of approvalsList) {
        const rec = item as Record<string, unknown>;
        if (rec.target === liveTarget && typeof rec.id === "string") {
          await rpcConfirmedPost(request, "/grdr.api.response.v1alpha1.ResponseService/DecideApproval", {
            id: rec.id,
            approve: false,
            note: "Cleanup SSE test approval",
          });
        }
      }
    } finally {
      await rpcConfirmedPost(request, "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch", {
        action: "KILL_ACTION_RELEASE",
        scope: "KILL_SCOPE_SESSION",
        targetId: "sess-demo-refactor",
        reason: "E2E cleanup",
      }, "release").catch(() => {});
    }

    await waitRpcsSettled();
    diagnostics.assertClean();
  });
});
