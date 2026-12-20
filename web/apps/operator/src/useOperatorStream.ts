// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useCallback } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { fetchOperatorLiveEventsUrl, type LiveStreamStatus } from "@grdr/api";
import { TOPIC_QUERY_KEYS } from "@grdr/i18n";
import { useLiveStream } from "../../console/src/components/useLiveStream";
import { operatorQueryKeys } from "./queries";

const KNOWN_TOPICS: ReadonlySet<string> = new Set(Object.keys(TOPIC_QUERY_KEYS));

/** Refreshes the operator console as live updates arrive; it runs only while signed in. */
export function useOperatorStream(signedIn: boolean): LiveStreamStatus {
  const queryClient = useQueryClient();
  const refresh = useCallback(
    () =>
      void queryClient.invalidateQueries({
        queryKey: operatorQueryKeys.deploymentPrefix(),
      }),
    [queryClient],
  );
  return useLiveStream(
    {
      openUrl: fetchOperatorLiveEventsUrl,
      knownTopics: KNOWN_TOPICS,
      onTopic: refresh,
      onCatchUp: refresh,
    },
    0,
    signedIn,
  );
}
