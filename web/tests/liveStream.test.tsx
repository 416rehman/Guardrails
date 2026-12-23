// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { ReactNode } from "react";
import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { TOPIC_QUERY_KEYS } from "@grdr/i18n";
import {
  reconnectDelayMs,
  startLiveStream,
  type LiveStreamSource,
  type LiveStreamStatus,
} from "../packages/api/src/liveStream";
import {
  QueryClient,
  QueryClientProvider,
  consoleQueryKeys,
  invalidateLiveTopic,
  useQuery,
} from "../apps/console/src/queries";
import { useLiveStream } from "../apps/console/src/components/useLiveStream";
import { operatorQueryKeys, useOperatorSnapshotQueries } from "../apps/operator/src/queries";
import { useOperatorStream } from "../apps/operator/src/useOperatorStream";

const fetchLiveEventsUrl = vi.hoisted(() => vi.fn<() => Promise<string>>());
const fetchOperatorLiveEventsUrl = vi.hoisted(() => vi.fn<() => Promise<string>>());
const fetchBffSession = vi.hoisted(() =>
  vi.fn<(signal?: AbortSignal) => Promise<{ status: "unavailable" }>>(),
);
const fetchBffAuthMethods = vi.hoisted(() => vi.fn(async () => null));
const listPasskeys = vi.hoisted(() => vi.fn(async () => []));
const getApiToken = vi.hoisted(() => vi.fn(() => ""));
const getDeploymentHealth = vi.hoisted(() => vi.fn(async () => ({ version: "1.0.0" })));
const listDeploymentKeys = vi.hoisted(() => vi.fn(async () => []));
const getOperatorState = vi.hoisted(() => vi.fn(async () => ({ target_version: "1.0.0" })));
vi.mock("@grdr/api", async (original) => {
  const actual = await original<typeof import("@grdr/api")>();
  return {
    ...actual,
    fetchLiveEventsUrl,
    fetchOperatorLiveEventsUrl,
    fetchBffSession,
    fetchBffAuthMethods,
    listPasskeys,
    getApiToken,
    api: {
      ...actual.api,
      getDeploymentHealth,
      listDeploymentKeys,
      getOperatorState,
    },
  };
});

class FakeSource implements LiveStreamSource {
  static all: FakeSource[] = [];
  onopen: ((event: Event) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  closed = false;
  private listener: ((event: MessageEvent<string>) => void) | null = null;

  constructor(readonly url: string) {
    FakeSource.all.push(this);
  }

  addEventListener(_type: "message", listener: (event: MessageEvent<string>) => void) {
    this.listener = listener;
  }

  open() {
    this.onopen?.(new Event("open"));
  }

  fail() {
    this.onerror?.(new Event("error"));
  }

  send(topic: string, cursor: string) {
    this.listener?.(
      new MessageEvent("message", { data: JSON.stringify({ topic }), lastEventId: cursor }),
    );
  }

  close() {
    this.closed = true;
  }
}

const KNOWN = new Set(Object.keys(TOPIC_QUERY_KEYS));
const settle = () => act(async () => vi.advanceTimersByTimeAsync(0));

beforeEach(() => {
  FakeSource.all = [];
  fetchLiveEventsUrl.mockReset();
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("reconnect backoff", () => {
  it("doubles from the configured first delay to the configured cap, plus jitter", () => {
    expect(reconnectDelayMs(0, 0)).toBe(1000);
    expect(reconnectDelayMs(3, 0)).toBe(8000);
    expect(reconnectDelayMs(20, 0)).toBe(30000);
    expect(reconnectDelayMs(0, 1)).toBe(1250);
    expect(reconnectDelayMs(20, 1)).toBe(37500);
  });
});

describe("startLiveStream", () => {
  function start(overrides: Partial<Parameters<typeof startLiveStream>[0]> = {}) {
    const statuses: LiveStreamStatus[] = [];
    const onTopic = vi.fn();
    const onCatchUp = vi.fn();
    let tickets = 0;
    const openUrl = vi.fn(async () => `/live?ticket=t${(tickets += 1)}`);
    const stop = startLiveStream({
      openUrl,
      knownTopics: KNOWN,
      onTopic,
      onCatchUp,
      onStatus: (status) => statuses.push(status),
      createSource: (url) => new FakeSource(url),
      now: () => 42,
      random: () => 0,
      ...overrides,
    });
    return { statuses, onTopic, onCatchUp, openUrl, stop };
  }

  it("reports live once open and names the topic of each message", async () => {
    const { statuses, onTopic } = start();
    await settle();
    FakeSource.all[0].open();
    FakeSource.all[0].send("policy.changed", "7-1");
    expect(onTopic).toHaveBeenCalledWith("policy.changed");
    expect(statuses.at(-1)).toEqual({ kind: "live", updatedAt: 42 });
  });

  it("closes the failed stream, fetches a fresh ticket and resumes after the last id", async () => {
    const { statuses, openUrl } = start();
    await settle();
    const first = FakeSource.all[0];
    first.open();
    first.send("policy.changed", "7-5");
    first.fail();
    expect(first.closed).toBe(true);
    expect(statuses.at(-1)).toEqual({ kind: "reconnecting", updatedAt: 42 });

    await act(async () => vi.advanceTimersByTimeAsync(reconnectDelayMs(0, 0)));
    expect(openUrl).toHaveBeenCalledTimes(2);
    const second = FakeSource.all[1];
    expect(second.url).toBe("/live?ticket=t2&last_event_id=7-5");
    second.open();
    expect(statuses.at(-1)).toMatchObject({ kind: "live" });
  });

  it("keeps retrying with a growing delay while the ticket cannot be fetched", async () => {
    const openUrl = vi.fn(async () => {
      throw new Error("server down");
    });
    const { statuses } = start({ openUrl });
    await settle();
    expect(openUrl).toHaveBeenCalledTimes(1);
    await act(async () => vi.advanceTimersByTimeAsync(reconnectDelayMs(0, 0)));
    expect(openUrl).toHaveBeenCalledTimes(2);
    await act(async () => vi.advanceTimersByTimeAsync(reconnectDelayMs(1, 0) - 1));
    expect(openUrl).toHaveBeenCalledTimes(2);
    await act(async () => vi.advanceTimersByTimeAsync(1));
    expect(openUrl).toHaveBeenCalledTimes(3);
    expect(statuses.at(-1)).toEqual({ kind: "reconnecting", updatedAt: null });
  });

  it("asks for a full refresh when it cannot prove nothing was missed", async () => {
    const { onCatchUp } = start();
    await settle();
    const first = FakeSource.all[0];
    first.open();
    first.send("a.topic.nobody.declared", "7-1");
    expect(onCatchUp).toHaveBeenCalledTimes(1);

    const second = start();
    await settle();
    const lone = FakeSource.all[1];
    lone.open();
    lone.fail();
    await act(async () => vi.advanceTimersByTimeAsync(reconnectDelayMs(0, 0)));
    FakeSource.all[2].open();
    expect(second.onCatchUp).toHaveBeenCalledTimes(1);
  });

  it("stops for good when told to", async () => {
    const { stop, openUrl } = start();
    await settle();
    stop();
    FakeSource.all[0].fail();
    await act(async () => vi.advanceTimersByTimeAsync(60_000));
    expect(openUrl).toHaveBeenCalledTimes(1);
    expect(FakeSource.all[0].closed).toBe(true);
  });
});

describe("a change made while the console was disconnected", () => {
  it("is shown after the stream reconnects, without a reload", async () => {
    let approvals = ["apr-1"];
    let tickets = 0;
    fetchLiveEventsUrl.mockImplementation(async () => `/live?ticket=t${(tickets += 1)}`);
    vi.stubGlobal("EventSource", FakeSource);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    );
    const handlers = {
      openUrl: fetchLiveEventsUrl,
      knownTopics: KNOWN,
      onTopic: (topic: string) => void invalidateLiveTopic(client, topic),
      onCatchUp: () => void client.invalidateQueries({ queryKey: consoleQueryKeys.all }),
    };
    const { result } = renderHook(
      () => {
        const status = useLiveStream(handlers, 0);
        const list = useQuery({
          queryKey: consoleQueryKeys.approvals(),
          queryFn: async () => approvals,
        });
        return { status, list };
      },
      { wrapper },
    );
    await settle();
    expect(result.current.list.data).toEqual(["apr-1"]);

    const first = FakeSource.all[0];
    act(() => {
      first.open();
      first.send("policy.changed", "3-1");
    });
    act(() => first.fail());
    expect(result.current.status.kind).toBe("reconnecting");

    approvals = ["apr-1", "apr-2"];
    await act(async () => vi.advanceTimersByTimeAsync(reconnectDelayMs(0, 1)));
    expect(fetchLiveEventsUrl).toHaveBeenCalledTimes(2);
    const second = FakeSource.all[1];
    expect(second.url).toContain("last_event_id=3-1");
    act(() => second.open());
    await act(async () => second.send("approval.decided", "3-2"));
    await settle();
    expect(result.current.status.kind).toBe("live");
    expect(result.current.list.data).toEqual(["apr-1", "apr-2"]);
  });

  it("resets status to connecting when disabled", async () => {
    fetchLiveEventsUrl.mockResolvedValue("/live?ticket=t1");
    vi.stubGlobal("EventSource", FakeSource);
    const handlers = {
      openUrl: fetchLiveEventsUrl,
      knownTopics: KNOWN,
      onTopic: vi.fn(),
      onCatchUp: vi.fn(),
    };
    const { result, rerender } = renderHook(
      ({ enabled }) => useLiveStream(handlers, 0, enabled),
      { initialProps: { enabled: true } },
    );
    await settle();
    act(() => FakeSource.all[0].open());
    expect(result.current.kind).toBe("live");

    rerender({ enabled: false });
    expect(result.current).toEqual({ kind: "connecting" });
  });
});

describe("live topics and the queries they refresh", () => {
  it("refreshes findings, approvals and the review queue on a session verdict", async () => {
    const client = new QueryClient();
    const spy = vi.spyOn(client, "invalidateQueries");
    await invalidateLiveTopic(client, "session.verdict");
    const refreshed = spy.mock.calls.map(([filters]) => (filters?.queryKey as readonly string[])[1]);
    expect(refreshed).toEqual(
      expect.arrayContaining([
        "sessions",
        "findings",
        "approvals",
        "reviewQueue",
        "complianceLiveSessions",
      ]),
    );
  });

  it("refreshes everything for a topic it does not know", async () => {
    const client = new QueryClient();
    const spy = vi.spyOn(client, "invalidateQueries");
    await invalidateLiveTopic(client, "topic.from.a.newer.server");
    expect(spy).toHaveBeenCalledWith({ queryKey: consoleQueryKeys.all });
  });

  it("keeps no topic name in the stream hook or the query module", () => {
    const sources = ["components/useConsoleStream.ts", "queries.ts"].map((file) =>
      readFileSync(join(process.cwd(), "apps/console/src", file), "utf8"),
    );
    for (const topic of Object.keys(TOPIC_QUERY_KEYS)) {
      for (const source of sources) {
        expect(source).not.toContain(`"${topic}"`);
      }
    }
  });
});

describe("operator live updates", () => {
  it("refreshes deployment data without re-probing or aborting /bff/session", async () => {
    vi.useRealTimers();
    fetchBffSession.mockClear();
    fetchBffSession.mockResolvedValue({ status: "unavailable" });
    fetchOperatorLiveEventsUrl.mockReset();
    fetchOperatorLiveEventsUrl.mockResolvedValue("/op-live?ticket=t1");
    getDeploymentHealth.mockClear();
    listDeploymentKeys.mockClear();
    getOperatorState.mockClear();
    getApiToken.mockReturnValue("");
    vi.stubGlobal("EventSource", FakeSource);

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const spy = vi.spyOn(client, "invalidateQueries");
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    );
    const { result } = renderHook(
      () => {
        const snapshot = useOperatorSnapshotQueries();
        const streamStatus = useOperatorStream(snapshot.phase.kind === "ready");
        return { snapshot, streamStatus };
      },
      { wrapper },
    );

    await waitFor(() => {
      expect(result.current.snapshot.phase.kind).toBe("ready");
      expect(FakeSource.all).toHaveLength(1);
    });
    expect(fetchBffSession).toHaveBeenCalledTimes(1);
    expect(getOperatorState).toHaveBeenCalledTimes(1);

    await act(async () => {
      FakeSource.all[0].open();
      FakeSource.all[0].send("operator.state.updated", "1-1");
      await result.current.snapshot.invalidateDeployment();
    });

    await waitFor(() => {
      expect(getOperatorState.mock.calls.length).toBeGreaterThanOrEqual(2);
    });
    expect(fetchBffSession).toHaveBeenCalledTimes(1);
    expect(spy).toHaveBeenCalledWith({ queryKey: operatorQueryKeys.deploymentPrefix() });
    expect(spy).not.toHaveBeenCalledWith({ queryKey: operatorQueryKeys.all });

    await act(async () => {
      await result.current.snapshot.invalidateAll();
    });
    await waitFor(() => {
      expect(fetchBffSession).toHaveBeenCalledTimes(2);
    });
  });
});
