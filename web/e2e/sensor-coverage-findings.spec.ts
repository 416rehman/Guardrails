// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { type Page } from "@playwright/test";
import {
  assertNoHorizontalOverflow,
  attachDiagnostics,
  captureVerifiedScreenshot,
  expect,
  test,
} from "./helpers";

const LIST_FINDINGS_ROUTE = "**/grdr.api.response.v1alpha1.ResponseService/ListFindings*";
const PRIVATE_DETAIL = "bpf attach denied for /sys/fs/bpf/private-detail";

// A coverage_finding from programs/grdr-daemon/src/sensor_health.rs as ListFindings returns it
// (grdr.finding.v1alpha1.Finding JSON).
const daemonCoverageGap = {
  findingId: "fnd_sensor_linux_ebpf_e2e",
  sessionId: "",
  deviceId: "dev-e2e-sensor",
  deviceName: "build-runner-7",
  agentName: "",
  findingClass: "FINDING_CLASS_COVERAGE_GAP",
  severity: "FINDING_SEVERITY_HIGH",
  lifecycle: "FINDING_LIFECYCLE_OPEN",
  title: "sensor-unavailable",
  summary: `ring_buffer_not_attached:${PRIVATE_DETAIL}`,
  target: { classification: "sensor", value: "linux-ebpf" },
  detectedAt: new Date().toISOString(),
};

async function serveDaemonCoverageGap(page: Page, locale: string): Promise<void> {
  await page.addInitScript((tag) => {
    window.localStorage.setItem("grdr_locale", tag);
  }, locale);
  await page.route(LIST_FINDINGS_ROUTE, async (route) => {
    const token = process.env.GRDR_E2E_CONSOLE_TOKEN?.trim() ?? "";
    const real = await route.fetch({
      headers: { ...route.request().headers(), ...(token ? { authorization: `Bearer ${token}` } : {}) },
    });
    const body = (await real.json()) as Record<string, unknown>;
    const findings = Array.isArray(body.findings) ? body.findings : [];
    await route.fulfill({
      response: real,
      contentType: "application/json",
      body: JSON.stringify({ ...body, findings: [daemonCoverageGap, ...findings] }),
    });
  });
}

const LOCALES = [
  {
    tag: "de-DE",
    dir: "ltr",
    title: "Sensor nicht verfügbar",
    reason: "Der Linux-Sensor erhält keine Live-Aktivität vom Betriebssystem.",
    fix: "Prüfen Sie, ob der Linux-eBPF-Kollektor installiert ist und sich an den Kernel-Ringpuffer anbinden darf.",
    shot: "302-sensor-coverage-de",
  },
  {
    tag: "ar",
    dir: "rtl",
    title: "المستشعر غير متاح",
    reason: "لا يتلقى مستشعر Linux النشاط المباشر من نظام التشغيل.",
    fix: "تحقق من تثبيت مُجمِّع eBPF في Linux ومن أنه مسموح له بالاتصال بالمخزن الحلقي للنواة.",
    shot: "302-sensor-coverage-ar",
  },
] as const;

test.describe("Sensor coverage Findings recorded by the daemon", () => {
  test.describe.configure({ timeout: 90_000 });

  for (const locale of LOCALES) {
    test(`Home shows a daemon coverage gap without receipt actions in ${locale.tag}`, async ({
      page,
    }, testInfo) => {
      const diagnostics = attachDiagnostics(page);
      await serveDaemonCoverageGap(page, locale.tag);

      await page.goto("/");
      await expect(page.locator("html")).toHaveAttribute("dir", locale.dir);
      const homeRow = page.locator(".ledger-row").filter({ hasText: locale.title });
      await expect(homeRow).toBeVisible();
      await expect(homeRow.getByText(locale.reason, { exact: true })).toBeVisible();
      await expect(homeRow.getByText(locale.fix, { exact: true })).toBeVisible();
      await expect(homeRow.locator("svg.lucide-radar")).toHaveCount(1);
      await expect(homeRow.locator("svg.lucide-ban")).toHaveCount(0);
      await expect(homeRow.getByRole("button", { name: "Why?" })).toHaveCount(0);
      await expect(page.getByText(PRIVATE_DETAIL)).toHaveCount(0);
      await assertNoHorizontalOverflow(page, `Home coverage gap (${locale.tag})`);
      await captureVerifiedScreenshot(page, testInfo.project.name, `${locale.shot}-home`);

      diagnostics.assertClean();
    });

    test(`Findings offer the device instead of a trace for a coverage gap in ${locale.tag}`, async ({
      page,
    }, testInfo) => {
      const diagnostics = attachDiagnostics(page);
      await serveDaemonCoverageGap(page, locale.tag);

      await page.goto("/respond/findings");
      const findingRow = page.locator("tr").filter({ hasText: locale.title });
      await expect(findingRow).toBeVisible();
      await expect(findingRow.getByText(locale.reason, { exact: true })).toBeVisible();
      await expect(findingRow.getByText(locale.fix, { exact: true })).toBeVisible();
      await expect(findingRow.getByText("linux-ebpf", { exact: true })).toBeVisible();
      await expect(findingRow.getByRole("button", { name: "Why?" })).toHaveCount(0);
      await expect(findingRow.getByRole("button", { name: "Inspect trace" })).toHaveCount(0);
      const openDevice = findingRow.getByRole("button", { name: daemonCoverageGap.deviceName });
      await expect(openDevice).toBeVisible();
      await expect(page.getByText(PRIVATE_DETAIL)).toHaveCount(0);
      await assertNoHorizontalOverflow(page, `Findings coverage gap (${locale.tag})`);
      await captureVerifiedScreenshot(page, testInfo.project.name, `${locale.shot}-findings`);
      diagnostics.assertClean();

      await openDevice.click();
      await expect(page).toHaveURL(/\/inventory\/devices\?.*device=dev-e2e-sensor/);
    });
  }
});
