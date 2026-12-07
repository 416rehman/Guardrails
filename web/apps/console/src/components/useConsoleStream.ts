// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { fetchLiveEventsUrl } from "@grdr/api";
import { TOPIC_QUERY_KEYS, type LiveTopic } from "@grdr/i18n";
import { consoleQueryKeys, invalidateLiveTopic } from "../queries";

const LIVE_TOPICS = Object.keys(TOPIC_QUERY_KEYS) as LiveTopic[];

export function useConsoleStream(
  streamVersion: number,
  onDisconnectedChange: (disconnected: boolean) => void,
) {
  const queryClient = useQueryClient();

  useEffect(() => {
    if (streamVersion > 0) {
      void queryClient.invalidateQueries({ queryKey: consoleQueryKeys.all });
    }
    const controller = new AbortController();
    let active = true;
    let events: EventSource | null = null;
    const listeners: Array<{ eventName: LiveTopic; handler: () => void }> = [];

    void fetchLiveEventsUrl(controller.signal)
      .then((url) => {
        if (!active || controller.signal.aborted) return;
        events = new EventSource(url);
        events.onopen = () => onDisconnectedChange(false);
        events.onerror = () => onDisconnectedChange(true);
        for (const eventName of LIVE_TOPICS) {
          const handler = () => {
            void invalidateLiveTopic(queryClient, eventName);
          };
          events.addEventListener(eventName, handler);
          listeners.push({ eventName, handler });
        }
      })
      .catch(() => {
        if (active && !controller.signal.aborted) onDisconnectedChange(true);
      });

    return () => {
      active = false;
      controller.abort();
      if (events) {
        for (const { eventName, handler } of listeners) {
          events.removeEventListener?.(eventName, handler);
        }
        events.close();
      }
    };
  }, [queryClient, onDisconnectedChange, streamVersion]);
}
