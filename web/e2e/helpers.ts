// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { createPrivateKey, sign } from "node:crypto";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { test as baseTest, expect, type APIRequestContext, type Page, type Request } from "@playwright/test";

export { expect };

export const test = baseTest.extend<{ consoleAuthRole: "admin" | "approver" }>({
  consoleAuthRole: ["admin", { option: true }],
  page: async ({ page, consoleAuthRole }, use) => {
    const consoleUrl = process.env.GRDR_E2E_BASE_URL?.trim() ?? "";
    const consoleTok =
      consoleAuthRole === "approver"
        ? (process.env.GRDR_E2E_APPROVER_TOKEN?.trim() ?? "")
        : (process.env.GRDR_E2E_CONSOLE_TOKEN?.trim() ?? "");
    const operatorUrl = process.env.GRDR_E2E_OPERATOR_BASE_URL?.trim() ?? "";
    const operatorTok = process.env.GRDR_E2E_OPERATOR_TOKEN?.trim() ?? "";
    const consoleOrigin = consoleUrl ? new URL(consoleUrl).origin : "";
    const operatorOrigin = operatorUrl ? new URL(operatorUrl).origin : "";

    await page.route(
      (url) => {
        if (consoleOrigin && consoleTok && url.origin === consoleOrigin) {
          return (
            (url.pathname.startsWith("/grdr.api.") && !url.pathname.endsWith("/LiveEvents")) ||
            url.pathname === "/v1/step-up:challenge"
          );
        }
        if (operatorOrigin && operatorTok && url.origin === operatorOrigin) {
          return url.pathname.startsWith("/grdr.operator.");
        }
        return false;
      },
      async (route) => {
        const req = route.request();
        const url = new URL(req.url());
        const headers = { ...req.headers() };
        const token = url.origin === operatorOrigin ? operatorTok : consoleTok;
        if (token && !headers.authorization) {
          headers.authorization = `Bearer ${token}`;
        }
        await route.continue({ headers });
      },
    );

    await use(page);
  },
});

export interface PageDiagnostics {
  pageErrors: string[];
  consoleErrors: string[];
  failedResponses: string[];
  failedRequests: string[];
  assertClean: () => void;
}

export function getBaseUrl(): string {
  const url = process.env.GRDR_E2E_BASE_URL?.trim();
  if (!url) {
    throw new Error("GRDR_E2E_BASE_URL is not configured");
  }
  return url.replace(/\/+$/, "");
}

export function attachDiagnostics(page: Page): PageDiagnostics {
  const pageErrors: string[] = [];
  const consoleErrors: string[] = [];
  const failedResponses: string[] = [];
  const failedRequests: string[] = [];

  page.on("pageerror", (err) => {
    pageErrors.push(err.message);
  });

  page.on("console", (msg) => {
    if (msg.type() === "error") {
      consoleErrors.push(msg.text());
    }
  });

  page.on("response", (res) => {
    if (res.status() >= 400) {
      failedResponses.push(`${res.status()} ${res.url()}`);
    }
  });

  page.on("requestfailed", (req) => {
    const failureText = req.failure()?.errorText ?? "failed";
    const isNavAbortedSse =
      req.url().includes("OverviewService/LiveEvents") &&
      failureText === "net::ERR_ABORTED";
    if (!isNavAbortedSse) {
      failedRequests.push(`${req.method()} ${req.url()} (${failureText})`);
    }
  });

  return {
    pageErrors,
    consoleErrors,
    failedResponses,
    failedRequests,
    assertClean: () => {
      expect(pageErrors, `Uncaught pageerrors: ${pageErrors.join("; ")}`).toEqual([]);
      expect(consoleErrors, `Console errors: ${consoleErrors.join("; ")}`).toEqual([]);
      expect(
        failedResponses,
        `Unexpected HTTP >= 400 responses: ${failedResponses.join("; ")}`,
      ).toEqual([]);
      expect(
        failedRequests,
        `Unexpected failed requests: ${failedRequests.join("; ")}`,
      ).toEqual([]);
    },
  };
}

export function trackRpcSettling(page: Page): () => Promise<void> {
  const pending = new Set<Request>();
  let activitySeq = 0;
  const isTracked = (req: Request) => {
    const url = req.url();
    if (url.includes("OverviewService/LiveEvents") || url.includes("/bff/live")) {
      return false;
    }
    return (
      url.includes("/grdr.api.") ||
      url.includes("/grdr.operator.") ||
      url.includes("/bff/") ||
      url.includes("/assets/")
    );
  };

  page.on("request", (req) => {
    if (isTracked(req)) {
      activitySeq += 1;
      pending.add(req);
    }
  });
  const settleRequest = (req: Request) => {
    if (pending.delete(req)) {
      activitySeq += 1;
    }
  };
  page.on("requestfinished", settleRequest);
  page.on("requestfailed", settleRequest);

  return async () => {
    await expect
      .poll(
        async () => {
          if (pending.size > 0) return false;
          const seqBefore = activitySeq;
          await page.evaluate(() => document.fonts.ready).catch(() => {});
          await new Promise((resolve) => setTimeout(resolve, 80));
          return pending.size === 0 && activitySeq === seqBefore;
        },
        { timeout: 10_000, intervals: [50, 100, 150] },
      )
      .toBe(true);
  };
}

export async function assertNoHorizontalOverflow(page: Page, contextLabel: string): Promise<void> {
  const metrics = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  expect(
    metrics.scrollWidth,
    `Horizontal overflow on ${contextLabel}: scrollWidth=${metrics.scrollWidth} > innerWidth=${metrics.innerWidth}`,
  ).toBeLessThanOrEqual(metrics.innerWidth);
}

export function signStepUpProof(args: {
  privateKeyDerB64: string;
  principalId: string;
  challenge: string;
  method: string;
  path: string;
  ifMatch?: string;
  bodySha256: string;
}): string {
  const privateKey = createPrivateKey({
    key: Buffer.from(args.privateKeyDerB64, "base64"),
    format: "der",
    type: "pkcs8",
  });
  const payload = `${args.principalId}|${args.challenge}|${args.method}|${args.path}|${args.ifMatch ?? ""}|${args.bodySha256}`;
  const message = Buffer.from(`grdr.sig.v1\0grdr.step-up.v1\0${payload}`, "utf8");
  return sign(null, message, privateKey).toString("base64");
}

export async function captureVerifiedScreenshot(
  page: Page,
  projectName: string,
  name: string,
): Promise<void> {
  const dir = process.env.GRDR_E2E_SCREENSHOT_DIR?.trim();
  if (!dir) return;
  mkdirSync(dir, { recursive: true });
  const suffix = projectName === "mobile" ? "-mobile" : "";
  await page.screenshot({
    path: join(dir, `${name}${suffix}.png`),
    fullPage: true,
    animations: "disabled",
  });
}

export async function rpcPost(
  request: APIRequestContext,
  methodPath: string,
  body: Record<string, unknown> = {},
): Promise<Record<string, unknown>> {
  const token = process.env.GRDR_E2E_CONSOLE_TOKEN?.trim() ?? "";
  const resp = await request.post(`${getBaseUrl()}${methodPath}`, {
    headers: {
      "Content-Type": "application/json",
      "Connect-Protocol-Version": "1",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    data: body,
  });
  expect(resp.ok(), `${methodPath} returned ${resp.status()}`).toBeTruthy();
  const parsed: unknown = await resp.json();
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${methodPath} returned non-object JSON`);
  }
  return Object.fromEntries(Object.entries(parsed));
}

export async function rpcConfirmedPost(
  request: APIRequestContext,
  methodPath: string,
  body: Record<string, unknown> = {},
  typedText?: string,
): Promise<Record<string, unknown>> {
  const token = process.env.GRDR_E2E_CONSOLE_TOKEN?.trim() ?? "";
  const previewResp = await request.post(`${getBaseUrl()}${methodPath}`, {
    headers: {
      "Content-Type": "application/json",
      "Connect-Protocol-Version": "1",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      "X-Grdr-Confirm-Preview": "true",
    },
    data: body,
  });
  expect(previewResp.ok(), `preview ${methodPath} returned ${previewResp.status()}`).toBeTruthy();
  const preview = (await previewResp.json()) as { nonce?: unknown };
  const nonce = typeof preview.nonce === "string" ? preview.nonce : "";
  expect(nonce.length, `missing confirmation nonce for ${methodPath}`).toBeGreaterThan(0);

  const resp = await request.post(`${getBaseUrl()}${methodPath}`, {
    headers: {
      "Content-Type": "application/json",
      "Connect-Protocol-Version": "1",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      "X-Grdr-Confirm-Nonce": nonce,
      ...(typedText ? { "X-Grdr-Confirm-Typed": typedText } : {}),
    },
    data: body,
  });
  expect(resp.ok(), `${methodPath} returned ${resp.status()}`).toBeTruthy();
  const parsed: unknown = await resp.json();
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${methodPath} returned non-object JSON`);
  }
  return Object.fromEntries(Object.entries(parsed));
}

/** Releases every pending or in-force containment record of the console's organisation. */
export async function releaseAllContainments(
  request: APIRequestContext,
  reason: string,
): Promise<void> {
  const listed = await rpcPost(
    request,
    "/grdr.api.response.v1alpha1.ResponseService/ListContainments",
    { pageSize: 200 },
  );
  const records = Array.isArray(listed.containments) ? listed.containments : [];
  for (const item of records) {
    const record = item as Record<string, unknown>;
    const status = String(record.status ?? "");
    if (typeof record.id === "string" && /pending|in_force/i.test(status)) {
      await rpcConfirmedPost(
        request,
        "/grdr.api.response.v1alpha1.ResponseService/ReleaseContainment",
        { id: record.id, reason },
        "release",
      );
    }
  }
}
