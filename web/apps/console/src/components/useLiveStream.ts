// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useEffect, useState } from "react";
import { startLiveStream, type LiveStreamOptions, type LiveStreamStatus } from "@grdr/api";

export type LiveStreamHandlers = Pick<
  LiveStreamOptions,
  "openUrl" | "knownTopics" | "onTopic" | "onCatchUp"
>;

/**
 * Keeps a live stream open while the caller is mounted and enabled, and reports where it stands.
 * `restartKey` reopens the stream, for a change of credentials.
 */
export function useLiveStream(
  handlers: LiveStreamHandlers,
  restartKey: number,
  enabled = true,
): LiveStreamStatus {
  const [status, setStatus] = useState<LiveStreamStatus>({ kind: "connecting" });
  const { openUrl, knownTopics, onTopic, onCatchUp } = handlers;

  useEffect(() => {
    if (!enabled) {
      setStatus({ kind: "connecting" });
      return undefined;
    }
    return startLiveStream({
      openUrl,
      knownTopics,
      onTopic,
      onCatchUp,
      onStatus: setStatus,
    });
  }, [enabled, openUrl, knownTopics, onTopic, onCatchUp, restartKey]);

  return status;
}
