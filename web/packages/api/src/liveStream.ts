// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { LIVE_RECONNECT } from "./liveLimits.generated";

export type LiveStreamStatus =
  | { kind: "connecting" }
  | { kind: "live"; updatedAt: number }
  | { kind: "reconnecting"; updatedAt: number | null };

export interface LiveStreamSource {
  addEventListener(type: "message", listener: (event: MessageEvent<string>) => void): void;
  onopen: ((event: Event) => void) | null;
  onerror: ((event: Event) => void) | null;
  close(): void;
}

export interface LiveStreamOptions {
  /** Resolves the stream URL, fetching a fresh single-use ticket where the session needs one. */
  openUrl: (signal: AbortSignal) => Promise<string>;
  /** Topics the caller knows; any other topic is reported as unknown. */
  knownTopics: ReadonlySet<string>;
  onTopic: (topic: string) => void;
  /** The stream cannot show nothing was missed, so the caller refetches everything. */
  onCatchUp: () => void;
  onStatus: (status: LiveStreamStatus) => void;
  createSource?: (url: string) => LiveStreamSource;
  now?: () => number;
  random?: () => number;
}

const CURSOR_PARAM = "last_event_id";

/** Reconnect delay for the given failed attempt: doubles to the cap, then adds random spread. */
export function reconnectDelayMs(attempt: number, random: number): number {
  const base = Math.min(LIVE_RECONNECT.maxMs, LIVE_RECONNECT.initialMs * 2 ** attempt);
  return Math.round(base + base * (LIVE_RECONNECT.jitterPct / 100) * random);
}

function withCursor(url: string, cursor: string | null): string {
  if (!cursor) return url;
  const separator = url.includes("?") ? "&" : "?";
  return `${url}${separator}${CURSOR_PARAM}=${encodeURIComponent(cursor)}`;
}

function topicOf(data: string): string | null {
  try {
    const parsed: unknown = JSON.parse(data);
    const topic = (parsed as { topic?: unknown } | null)?.topic;
    return typeof topic === "string" ? topic : null;
  } catch {
    return null;
  }
}

/**
 * Keeps one live stream open until the returned function is called. A failed stream is closed,
 * a fresh URL is fetched, and the stream reopens after a growing delay, presenting the last id it
 * saw so the server replays what the client missed.
 */
export function startLiveStream(options: LiveStreamOptions): () => void {
  const now = options.now ?? Date.now;
  const random = options.random ?? Math.random;
  const createSource =
    options.createSource ?? ((url: string) => new EventSource(url, { withCredentials: true }));
  const abort = new AbortController();
  let source: LiveStreamSource | null = null;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let cursor: string | null = null;
  let updatedAt: number | null = null;
  let attempt = 0;
  let outage = false;

  const fail = () => {
    if (abort.signal.aborted) return;
    source?.close();
    source = null;
    outage = true;
    options.onStatus({ kind: "reconnecting", updatedAt });
    timer = setTimeout(() => void connect(), reconnectDelayMs(attempt, random()));
    attempt += 1;
  };

  const handleMessage = (event: MessageEvent<string>) => {
    if (event.lastEventId) cursor = event.lastEventId;
    const topic = topicOf(event.data);
    if (topic !== null && options.knownTopics.has(topic)) options.onTopic(topic);
    else options.onCatchUp();
    updatedAt = now();
    options.onStatus({ kind: "live", updatedAt });
  };

  const connect = async () => {
    try {
      const url = await options.openUrl(abort.signal);
      if (abort.signal.aborted) return;
      const opened = createSource(withCursor(url, cursor));
      source = opened;
      opened.onopen = () => {
        if (outage && cursor === null) options.onCatchUp();
        outage = false;
        attempt = 0;
        updatedAt = updatedAt ?? now();
        options.onStatus({ kind: "live", updatedAt });
      };
      opened.onerror = fail;
      opened.addEventListener("message", handleMessage);
    } catch {
      if (!abort.signal.aborted) fail();
    }
  };

  options.onStatus({ kind: "connecting" });
  void connect();

  return () => {
    abort.abort();
    if (timer) clearTimeout(timer);
    source?.close();
    source = null;
  };
}
