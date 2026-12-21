// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useCallback, useEffect, useMemo, useState } from "react";
import { Outlet, useNavigate, useRouterState } from "@tanstack/react-router";
import { SupportAccessBanner } from "./pages/SupportAccessSection";
import { consoleHomeApprovalNote } from "./pages/ApprovalStepUpDialog";
import {
  api,
  getApiToken,
  setApiToken,
  type ActionAttempt,
  type GrantScope,
  type StepUpMutationOptions,
} from "@grdr/api";
import {
  CONSOLE_HOME,
  CONSOLE_ROUTES,
  CONSOLE_SETTINGS_NAV,
  documentTitle,
  type ConsoleRouteId,
} from "@grdr/i18n";
import { WhyCardDrawer, type EntityTarget } from "@grdr/kit";
import {
  Banner,
  Button,
  GrdrIcon,
  GrdrThemeProvider,
  HeroWaveBackdrop,
  HStack,
  Kbd,
  TextInput,
  UiSdkInlineBar,
  useUiSdkReadOnlyAgentBridge,
  type GrdrThemeMode,
} from "@grdr/ui";
import { Breadcrumbs } from "./components/Breadcrumbs";
import { CommandPaletteDialog } from "./components/CommandPaletteDialog";
import { AreaSubNav } from "./components/AreaSubNav";
import {
  buildCommandActions,
  buildTrailCrumbs,
  type OpenObject,
} from "./components/navigation";
import { SidebarNav } from "./components/SidebarNav";
import { useConsoleStream } from "./components/useConsoleStream";
import {
  type PaletteState,
  type PrefillDraft,
  type SidebarDisplay,
  type StreamState,
  type TokenBarState,
  type WhyDrawerState,
} from "./consoleState";
import { ConsoleWorkspaceContext } from "./ConsoleContext";
import { useConsoleSnapshotQueries } from "./queries";
import { consoleAreaOf, consoleRouteForPath } from "./consoleRoutes";
import {
  validateConsoleSearch,
  type ConsoleSearchParams,
} from "./searchSchema";

export function ConsoleShell() {
  useUiSdkReadOnlyAgentBridge();

  const navigate = useNavigate();
  const matchedPath = useRouterState({
    select: (s): string => s.matches[s.matches.length - 1]?.fullPath ?? "",
  });
  const rawSearch = useRouterState({
    select: (s) => s.location.search as Record<string, unknown>,
  });
  const urlSearch = useMemo(
    () => validateConsoleSearch(rawSearch ?? {}),
    [rawSearch],
  );
  const route = consoleRouteForPath(matchedPath) ?? CONSOLE_HOME;
  const area = consoleAreaOf(route);

  const [theme, setTheme] = useState<GrdrThemeMode>("light");
  const [sidebarDisplay, setSidebarDisplay] = useState<SidebarDisplay>("expanded");
  const [searchQuery, setSearchQuery] = useState("");
  const [palette, setPalette] = useState<PaletteState>("closed");
  const [streamState, setStreamState] = useState<StreamState>({ kind: "connected" });
  const [tokenBar, setTokenBar] = useState<TokenBarState>({ kind: "hidden" });
  const [streamVersion, setStreamVersion] = useState(0);
  const [prefill, setPrefill] = useState<PrefillDraft>({ kind: "none" });
  const [whyState, setWhyState] = useState<WhyDrawerState>({ kind: "closed" });

  const { snapshot, isLoading, errorMessage, invalidateAll } =
    useConsoleSnapshotQueries(streamVersion);
  const { devices, sessions, approvals, users } = snapshot;

  const handleDisconnectedChange = useCallback((disconnected: boolean) => {
    setStreamState(disconnected ? { kind: "reconnecting" } : { kind: "connected" });
  }, []);

  useConsoleStream(streamVersion, handleDisconnectedChange);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((prev) => (prev === "open" ? "closed" : "open"));
      } else if (e.key === "Escape") {
        setPalette("closed");
        setWhyState({ kind: "closed" });
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const navigateRoute = useCallback(
    (next: ConsoleRouteId, search?: Partial<ConsoleSearchParams>) => {
      void navigate({ to: CONSOLE_ROUTES[next].path, search: search ?? {} });
    },
    [navigate],
  );

  const updateSearch = useCallback(
    (patch: Partial<ConsoleSearchParams>) => {
      void navigate({
        to: ".",
        search: (prev: Record<string, unknown>) => {
          const merged: Record<string, unknown> = { ...(prev ?? {}), ...patch };
          for (const key of Object.keys(merged)) {
            if (merged[key] === undefined) {
              delete merged[key];
            }
          }
          return merged;
        },
      });
    },
    [navigate],
  );

  const handleOpenEntity = useCallback(
    (target: EntityTarget) => {
      switch (target.kind) {
        case "user":
          navigateRoute("inventory.users", { userId: target.id });
          break;
        case "device":
          navigateRoute("inventory.devices", { device: target.id });
          break;
        case "agent":
          navigateRoute("inventory.agents", { agent: target.label.toLowerCase() });
          break;
        case "mcp":
          navigateRoute("inventory.mcp_servers", { q: target.label });
          break;
        case "artifact":
          navigateRoute("inventory.skills", { q: target.label });
          break;
        case "session":
          navigateRoute("activity.sessions", { sessionId: target.id });
          break;
        case "rule":
          navigateRoute("protect.rules", { ruleId: target.id });
          break;
      }
    },
    [navigateRoute],
  );

  const handleOpenSessionTurn = useCallback(
    (sessionId: string, turnIndex: number) => {
      navigateRoute("activity.sessions", { view: "trace", sessionId, turn: turnIndex });
    },
    [navigateRoute],
  );

  const handleDecideApproval = useCallback(
    async (
      id: string,
      approve: boolean,
      scope: GrantScope,
      opts?: StepUpMutationOptions,
    ) => {
      await api.decideApproval(
        id,
        approve,
        scope,
        approve ? consoleHomeApprovalNote(scope) : "Denied from Console Home",
        opts,
      );
      await invalidateAll();
    },
    [invalidateAll],
  );

  const handleCreateRuleFromAttempt = useCallback(
    (attempt: ActionAttempt) => {
      setPrefill({ kind: "fromAttempt", attempt });
      navigateRoute("protect.rules");
    },
    [navigateRoute],
  );

  const handleExplainReceipt = useCallback((reference: string) => {
    setWhyState({ kind: "loading", reference });
    void api.explainReceipt(reference).then(
      (explanation) => setWhyState({ kind: "ready", explanation }),
      (err) =>
        setWhyState({
          kind: "error",
          message: err instanceof Error ? err.message : "Failed to load receipt explanation",
        }),
    );
  }, []);

  const selectedDevice = useMemo(
    () => devices.find((d) => d.id === urlSearch.device) ?? null,
    [devices, urlSearch.device],
  );
  const selectedUser = useMemo(
    () =>
      urlSearch.userId
        ? (users.find((u) => u.id === urlSearch.userId) ?? null)
        : null,
    [users, urlSearch.userId],
  );
  const pendingApprovals = approvals.filter((a) => a.state.status === "pending").length;

  const openObject = useMemo<OpenObject | null>(() => {
    if (selectedDevice) return { objectType: "device", label: selectedDevice.hostname };
    if (selectedUser) return { objectType: "user", label: selectedUser.display_name };
    if (urlSearch.sessionId) return { objectType: "session", label: urlSearch.sessionId };
    if (urlSearch.ruleId) return { objectType: "rule", label: urlSearch.ruleId };
    return null;
  }, [selectedDevice, selectedUser, urlSearch.sessionId, urlSearch.ruleId]);

  const breadcrumbs = useMemo(
    () =>
      buildTrailCrumbs({
        route,
        open: openObject,
        onSelectRoute: (next) => navigateRoute(next),
        onCloseObject: () =>
          updateSearch({
            device: undefined,
            userId: undefined,
            sessionId: undefined,
            turn: undefined,
            ruleId: undefined,
          }),
      }),
    [route, openObject, navigateRoute, updateSearch],
  );

  useEffect(() => {
    document.title = documentTitle(CONSOLE_ROUTES, CONSOLE_ROUTES[route], {
      objectLabel: openObject?.label,
    });
  }, [route, openObject]);

  const subNav = (
    <AreaSubNav area={area} active={route} onSelect={(next) => navigateRoute(next)} />
  );

  const commandActions = buildCommandActions({
    devices,
    theme,
    hasToken: Boolean(getApiToken()),
    query: searchQuery,
    onSelectRoute: (next) => {
      navigateRoute(next);
      setPalette("closed");
    },
    onToggleTheme: () => {
      setTheme((prev) => (prev === "dark" ? "light" : "dark"));
      setPalette("closed");
    },
    onShowTokenBar: () => {
      setTokenBar({ kind: "editing", input: getApiToken() });
      setPalette("closed");
    },
    onInspectDevice: (dev) => {
      setSearchQuery(dev.hostname);
      navigateRoute("inventory.devices", { device: dev.id });
      setPalette("closed");
    },
  });

  const loadPhase = errorMessage
    ? ({ kind: "error", message: errorMessage } as const)
    : isLoading
      ? ({ kind: "loading" } as const)
      : ({ kind: "ready" } as const);

  return (
    <ConsoleWorkspaceContext.Provider
      value={{
        snapshot,
        loadPhase,
        streamState,
        streamVersion,
        invalidateAll,
        theme,
        onToggleTheme: () =>
          setTheme((prev) => (prev === "dark" ? "light" : "dark")),
        searchQuery,
        onSearchQueryChange: setSearchQuery,
        prefill,
        onClearPrefill: () => setPrefill({ kind: "none" }),
        onCreateRuleFromAttempt: handleCreateRuleFromAttempt,
        onOpenEntity: handleOpenEntity,
        onOpenSessionTurn: handleOpenSessionTurn,
        onExplainReceipt: handleExplainReceipt,
        onNavigateRoute: navigateRoute,
        onUpdateSearch: updateSearch,
        onDecideApproval: handleDecideApproval,
        onStreamVersionBump: () => setStreamVersion((v) => v + 1),
      }}
    >
      <GrdrThemeProvider mode={theme}>
        <div className={sidebarDisplay === "collapsed" ? "shell collapsed" : "shell"}>
          <SidebarNav
            area={area}
            collapsed={sidebarDisplay === "collapsed"}
            onToggleCollapse={() =>
              setSidebarDisplay((prev) =>
                prev === "collapsed" ? "expanded" : "collapsed",
              )
            }
            onSelectArea={(next) => navigateRoute(next)}
            attention={{ approvals: pendingApprovals }}
            streamDisconnected={streamState.kind === "reconnecting"}
            deviceCount={devices.length}
            sessionCount={sessions.length}
          />

          <div className={route === "home" ? "workspace workspace-home" : "workspace"}>
            {route === "home" && <HeroWaveBackdrop theme={theme} />}
            <header className="topbar">
              <button
                type="button"
                className="search-trigger"
                onClick={() => setPalette("open")}
                aria-label="Open command search"
              >
                <span className="nav-item-label">
                  <GrdrIcon name="search" size={14} color="var(--ink-muted)" />
                  <span>{searchQuery || "Jump to device, rule, or route..."}</span>
                </span>
                <span className="search-kbd">
                  <Kbd keys="mod+k" />
                </span>
              </button>

              <div className="topbar-actions">
                <Button
                  label="Sync"
                  variant="secondary"
                  size="sm"
                  icon={<GrdrIcon name="refresh" size={14} />}
                  onClick={() => void invalidateAll()}
                />
                <Button
                  label={theme === "dark" ? "Light" : "Dark"}
                  variant="secondary"
                  size="sm"
                  icon={<GrdrIcon name={theme === "dark" ? "sun" : "moon"} size={14} />}
                  aria-label="Toggle color theme"
                  onClick={() =>
                    setTheme((prev) => (prev === "dark" ? "light" : "dark"))
                  }
                />
              </div>
            </header>

            {tokenBar.kind === "editing" && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  setApiToken(tokenBar.input);
                  setTokenBar({ kind: "hidden" });
                  setStreamVersion((v) => v + 1);
                }}
              >
                <UiSdkInlineBar>
                  <div style={{ flex: 1, maxWidth: 380 }} data-agent-secret="true">
                    <TextInput
                      label="Console bearer token"
                      isLabelHidden
                      type="password"
                      placeholder="Paste --api-token value"
                      value={tokenBar.input}
                      onChange={(val) =>
                        setTokenBar({ kind: "editing", input: val })
                      }
                      width="100%"
                    />
                  </div>
                  <Button type="submit" variant="primary" size="sm" label="Save token" />
                  <Button
                    size="sm"
                    label="Clear"
                    onClick={() => {
                      setApiToken("");
                      setTokenBar({ kind: "hidden" });
                      setStreamVersion((v) => v + 1);
                    }}
                  />
                </UiSdkInlineBar>
              </form>
            )}

            <main className="main-scroll">
              <Breadcrumbs items={breadcrumbs} />
              <SupportAccessBanner onReview={() => navigateRoute("settings.privacy")} />
              {loadPhase.kind === "error" && (
                <Banner
                  status="error"
                  title={`API unreachable: ${loadPhase.message}`}
                  collapsible={false}
                  role="alert"
                  endContent={
                    <Button
                      size="sm"
                      label="Retry"
                      onClick={() => void invalidateAll()}
                    />
                  }
                />
              )}

              {CONSOLE_SETTINGS_NAV[area] ? (
                <div className="settings-layout">
                  {subNav}
                  <div className="settings-content">
                    <Outlet />
                  </div>
                </div>
              ) : (
                <>
                  {subNav}
                  <Outlet />
                </>
              )}
            </main>
          </div>
        </div>

        <CommandPaletteDialog
          open={palette === "open"}
          searchQuery={searchQuery}
          commands={commandActions}
          onOpenChange={(open) => setPalette(open ? "open" : "closed")}
          onSearchQueryChange={setSearchQuery}
        />

        <WhyCardDrawer
          explanation={whyState.kind === "ready" ? whyState.explanation : null}
          loading={whyState.kind === "loading"}
          errorMessage={whyState.kind === "error" ? whyState.message : null}
          onClose={() => setWhyState({ kind: "closed" })}
          onOpenEntity={handleOpenEntity}
          onNavigateAction={(href) => {
            if (href) void navigate({ href });
          }}
        />
      </GrdrThemeProvider>
    </ConsoleWorkspaceContext.Provider>
  );
}
