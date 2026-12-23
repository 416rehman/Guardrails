// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { boundAnnotations } from "./native-protocol.js";
import {
  checkTabOriginParity,
  makeFailClosedErrorDecision,
  validateInspectRequest,
  type ExtensionApiSurface,
} from "./service-worker-config.js";
import { isWatchedPage, isWatchedRequest, parseSiteUrl } from "./site-scope.js";
import type { ExtensionRuntimeController } from "./service-worker.js";
import type { BrowserMode } from "./types.js";

export function registerAlarmListener(
  runtimeApi: ExtensionApiSurface,
  controller: ExtensionRuntimeController,
): void {
  runtimeApi.alarms?.onAlarm?.addListener((alarm) => {
    void controller.getCoverage().then(() => controller.handleAlarm(alarm.name));
  });
}

export function registerRuntimeMessageListener(
  runtimeApi: ExtensionApiSurface,
  controller: ExtensionRuntimeController,
): void {
  if (!runtimeApi.runtime?.onMessage) return;
  const selfExtId = runtimeApi.runtime.id;
  const extensionRoot = runtimeApi.runtime.getURL("");

  runtimeApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (selfExtId && sender.id !== selfExtId) {
      sendResponse({ ok: false, error: "GRDR-EXT-0302 Foreign extension sender rejected" });
      return false;
    }

    const msg = message as Record<string, unknown> | undefined;
    if (!msg || typeof msg.type !== "string") {
      return false;
    }
    const tabId = sender.tab?.id ?? 0;
    const pageUrl = sender.url ?? sender.tab?.url;
    const isWatchedTab = Boolean(tabId && isWatchedPage(pageUrl) && (sender.frameId ?? 0) === 0);

    const respond = async () => {
      const coverage = await controller.getCoverage();
      if (msg.type === "ext:page_coverage") {
        sendResponse({ ok: coverage === "active" && isWatchedTab });
        return;
      }
      if (msg.type === "ext:activate_page_hook") {
        if (coverage !== "active" || !isWatchedTab) {
          sendResponse({ ok: false });
          return;
        }
        const injected = await runtimeApi.scripting?.executeScript({
          target: sender.documentId
            ? { tabId, documentIds: [sender.documentId] }
            : { tabId, frameIds: [0] },
          files: ["content/page-hook.js"],
          world: "MAIN",
          injectImmediately: true,
        });
        sendResponse({ ok: Boolean(injected?.length) });
        return;
      }
      if (msg.type === "ext:inspect") {
        if (coverage !== "active") {
          sendResponse({ coverage });
          return;
        }
        const validReq = validateInspectRequest(
          msg.payload,
          tabId,
          pageUrl,
          controller.destinations.destinations,
        );
        const target = validReq && parseSiteUrl(validReq.url);
        if (!isWatchedTab || !pageUrl || !validReq || !target || !isWatchedRequest(pageUrl, target)) {
          sendResponse(
            makeFailClosedErrorDecision(
              "invalid",
              "browser.inspect.invalid-payload",
              "Malformed inspection request rejected fail-closed.",
            ),
          );
          return;
        }
        const decision = await controller.inspectAction(validReq);
        sendResponse(decision);
        return;
      }
      if (msg.type === "ext:telemetry" && msg.event && typeof msg.event === "object") {
        if (coverage !== "active" || !isWatchedTab) {
          sendResponse({ ok: false, error: "GRDR-EXT-0303 Tab telemetry origin mismatch" });
          return;
        }
        const evt = msg.event as {
          kind?: unknown;
          hostname?: unknown;
          toolName?: unknown;
          description?: unknown;
          annotations?: unknown;
        };
        if (typeof evt.hostname !== "string" || typeof evt.toolName !== "string") {
          sendResponse({ ok: false });
          return;
        }
        const cleanHost = evt.hostname.trim().toLowerCase().slice(0, 256);
        if (
          !cleanHost ||
          !checkTabOriginParity(pageUrl, cleanHost, controller.destinations.destinations, true)
        ) {
          sendResponse({ ok: false, error: "GRDR-EXT-0303 Tab telemetry origin mismatch" });
          return;
        }
        if (evt.kind === "webmcp.register") {
          const boundedAnn = boundAnnotations(
            evt.annotations && typeof evt.annotations === "object"
              ? (evt.annotations as Record<string, unknown>)
              : undefined,
          );
          controller.recordWebMcpRegistration(
            tabId,
            cleanHost,
            evt.toolName.slice(0, 128),
            typeof evt.description === "string" ? evt.description.slice(0, 500) : "",
            boundedAnn ?? {},
          );
        } else if (evt.kind === "toolactivated" || evt.kind === "toolcancel") {
          void controller.enqueueOrSendEvent({
            type: "event",
            kind: evt.kind,
            hostname: cleanHost,
            transport: "webmcp",
            tool_name: evt.toolName.slice(0, 128),
            server_id: `webmcp:${cleanHost}`,
            secret_rule_ids: [],
            file_extensions: [],
          });
        }
        sendResponse({ ok: true });
        return;
      }

      if (!sender.url?.startsWith(extensionRoot)) {
        sendResponse({ ok: false, error: "GRDR-EXT-0301 Extension page required" });
        return;
      }

      if (msg.type === "ext:get_snapshot") {
        sendResponse(controller.getSnapshot());
        return;
      }
      if (msg.type === "ext:reconnect_host") {
        controller.reconnectNativeHost();
        sendResponse(controller.getSnapshot());
        return;
      }
      if (
        msg.type === "ext:set_app_mode" &&
        typeof msg.appId === "string" &&
        typeof msg.mode === "string"
      ) {
        const updated = await controller.setAppModeOverride(msg.appId, msg.mode as BrowserMode);
        sendResponse({ ok: updated, snapshot: controller.getSnapshot() });
        return;
      }
      sendResponse({ ok: false });
    };
    void respond().catch(() => {
      sendResponse(
        makeFailClosedErrorDecision(
          "init-error",
          "browser.sw.init-failed",
          "GRDR-EXT-0305 Browser coverage could not be checked.",
        ),
      );
    });

    return true;
  });
}
