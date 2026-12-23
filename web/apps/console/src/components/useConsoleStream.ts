// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useCallback, useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { fetchLiveEventsUrl, type LiveStreamStatus } from "@grdr/api";
import { TOPIC_QUERY_KEYS } from "@grdr/i18n";
import { consoleQueryKeys, invalidateLiveTopic } from "../queries";
import { useLiveStream } from "./useLiveStream";

const KNOWN_TOPICS: ReadonlySet<string> = new Set(Object.keys(TOPIC_QUERY_KEYS));

/** Refreshes the console's queries as live updates arrive, and reports the stream's status. */
export function useConsoleStream(streamVersion: number): LiveStreamStatus {
  const queryClient = useQueryClient();

  useEffect(() => {
    if (streamVersion > 0) {
      void queryClient.invalidateQueries({ queryKey: consoleQueryKeys.all });
    }
  }, [queryClient, streamVersion]);

  const onTopic = useCallback(
    (topic: string) => void invalidateLiveTopic(queryClient, topic),
    [queryClient],
  );
  const onCatchUp = useCallback(
    () => void queryClient.invalidateQueries({ queryKey: consoleQueryKeys.all }),
    [queryClient],
  );

  return useLiveStream(
    { openUrl: fetchLiveEventsUrl, knownTopics: KNOWN_TOPICS, onTopic, onCatchUp },
    streamVersion,
  );
}
