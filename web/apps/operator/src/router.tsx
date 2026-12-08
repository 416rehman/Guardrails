// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import {
  Navigate,
  Outlet,
  redirect,
  createBrowserHistory,
  createRootRoute,
  createRoute,
  createRouter,
  useNavigate,
  useRouterState,
  type AnyRoute,
  type RouteComponent,
  type RouterHistory,
} from "@tanstack/react-router";
import { getApiToken, logoutBffSession, setApiToken } from "@grdr/api";
import {
  OPERATOR_HOME,
  OPERATOR_RAIL,
  OPERATOR_ROUTES,
  routePurpose,
  routeTitle,
  t,
  type OperatorRouteId,
  type OperatorWebScreenId,
} from "@grdr/i18n";
import { ViewStateFrame } from "@grdr/kit";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  GrdrIcon,
  GrdrThemeProvider,
  GuardrailsMark,
  HStack,
  IconButton,
  StatusInline,
  Tooltip,
  Text,
  VStack,
  iconKeyToName,
  type GrdrThemeMode,
} from "@grdr/ui";
import { Breadcrumbs } from "../../console/src/components/Breadcrumbs";
import { OperatorAuditView } from "./OperatorAuditView";
import { OperatorBackupsView } from "./OperatorBackupsView";
import { OperatorKeysView } from "./OperatorKeysView";
import { OperatorOrgsView } from "./OperatorOrgsView";
import { OperatorSupportView } from "./OperatorSupportView";
import { OperatorSettingsView } from "./OperatorSettingsView";
import { OperatorSignInGate } from "./OperatorSignInGate";
import { OperatorUpgradesView } from "./OperatorUpgradesView";
import { OperatorHealthView, OperatorOverviewView } from "./OperatorViews";
import { operatorRouteForPath } from "./operatorRoutes";
import { useOperatorSnapshotQueries, type OperatorSessionSnapshot, type OperatorSnapshot } from "./queries";

type SidebarDisplay = "expanded" | "collapsed";

interface OperatorContextValue {
  snapshot: OperatorSessionSnapshot;
  navigateRoute: (route: OperatorRouteId) => void;
  invalidateAll: () => Promise<void>;
}

const OperatorContext = createContext<OperatorContextValue | null>(null);

function useOperatorSnapshot(): OperatorContextValue {
  const ctx = useContext(OperatorContext);
  if (!ctx) {
    throw new Error("GRDR-WEB-0002: OperatorContext missing");
  }
  return ctx;
}

function OperatorTopBar({
  themeMode,
  onToggleTheme,
  onRefresh,
  snapshot,
  onNavigate,
  onSignOut,
  onClearToken,
}: {
  themeMode: GrdrThemeMode;
  onToggleTheme: () => void;
  onRefresh: () => void;
  snapshot: OperatorSessionSnapshot | null;
  onNavigate: (route: OperatorRouteId) => void;
  onSignOut: () => void;
  onClearToken: () => void;
}) {
  return (
    <header className="topbar operator-context">
      <HStack gap={2} align="center" style={{ flexWrap: "wrap", rowGap: 6 }}>
        <span style={{ flexShrink: 0, display: "inline-flex" }}>
          <Badge
            variant="warning"
            className="operator-realm-badge"
            label="Operator realm"
            icon={<GrdrIcon name="lock" size={12} />}
          />
        </span>
        <span style={{ fontSize: 13 }}>{t("operator.context.banner")}</span>
      </HStack>
      <HStack gap={2} align="center" style={{ flexWrap: "wrap" }}>
        {snapshot?.signIn === "browser" && snapshot.deployment && snapshot.passkeys.length === 0 && (
          <Button
            label="Register passkey"
            variant="secondary"
            size="sm"
            icon={<GrdrIcon name="key-round" size={14} />}
            onClick={() => onNavigate("op.keys")}
          />
        )}
        <Button
          label="Refresh"
          variant="secondary"
          size="sm"
          icon={<GrdrIcon name="refresh" size={14} />}
          onClick={onRefresh}
        />
        <Button
          label={themeMode === "dark" ? "Light" : "Dark"}
          variant="secondary"
          size="sm"
          icon={<GrdrIcon name={themeMode === "dark" ? "sun" : "moon"} size={14} />}
          aria-label="Toggle color theme"
          onClick={onToggleTheme}
        />
        {snapshot?.signIn === "browser" && (
          <Button
            label="Sign out"
            variant="secondary"
            size="sm"
            icon={<GrdrIcon name="log-out" size={14} />}
            onClick={onSignOut}
          />
        )}
        {snapshot?.signIn === "bearer" && getApiToken() !== "" && (
          <Button
            label="Clear token"
            variant="secondary"
            size="sm"
            icon={<GrdrIcon name="log-out" size={14} />}
            onClick={onClearToken}
          />
        )}
      </HStack>
    </header>
  );
}

function OperatorShell() {
  const navigate = useNavigate();
  const matchedPath = useRouterState({
    select: (s): string => s.matches[s.matches.length - 1]?.fullPath ?? "",
  });
  const route = operatorRouteForPath(matchedPath);
  const activeDef = OPERATOR_ROUTES[route];
  const activeTitle = routeTitle(activeDef);

  const [themeMode, setThemeMode] = useState<GrdrThemeMode>("light");
  const [sidebarDisplay, setSidebarDisplay] = useState<SidebarDisplay>("expanded");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const { phase, invalidateAll } = useOperatorSnapshotQueries();

  useEffect(() => {
    if (!mobileNavOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMobileNavOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [mobileNavOpen]);

  const navigateRoute = (next: OperatorRouteId) => {
    setMobileNavOpen(false);
    void navigate({ to: OPERATOR_ROUTES[next].path });
  };

  async function handleSignOut() {
    try {
      await logoutBffSession(false);
    } finally {
      await invalidateAll();
    }
  }

  async function handleClearToken() {
    setApiToken("");
    await invalidateAll();
  }

  const snapshot =
    phase.kind === "ready"
      ? phase.data
      : phase.kind === "error"
        ? (phase.staleData ?? null)
        : null;

  const breadcrumbs = useMemo(() => {
    if (route === OPERATOR_HOME) return [];
    const home = OPERATOR_ROUTES[OPERATOR_HOME];
    return [
      { id: OPERATOR_HOME, label: routeTitle(home), onClick: () => navigateRoute(OPERATOR_HOME) },
      { id: route, label: activeTitle },
    ];
  }, [route, activeTitle]);

  useEffect(() => {
    document.title = `${activeTitle} · ${t("grdr.brand.name")}`;
  }, [activeTitle]);

  const toggleTheme = () =>
    setThemeMode((prev: GrdrThemeMode) => (prev === "dark" ? "light" : "dark"));

  if (phase.kind === "unauthenticated") {
    return (
      <GrdrThemeProvider mode={themeMode}>
        <div className="operator-auth-shell">
          <OperatorTopBar
            themeMode={themeMode}
            onToggleTheme={toggleTheme}
            onRefresh={() => void invalidateAll()}
            snapshot={null}
            onNavigate={navigateRoute}
            onSignOut={() => void handleSignOut()}
            onClearToken={() => void handleClearToken()}
          />
          <OperatorSignInGate
            statusSentence={phase.statusSentence}
            authMethods={phase.authMethods}
            onSignedIn={invalidateAll}
          />
        </div>
      </GrdrThemeProvider>
    );
  }

  const sidebarCollapsed = sidebarDisplay === "collapsed";
  const railClassName = [
    "rail",
    sidebarCollapsed ? "collapsed" : "",
    mobileNavOpen ? "mobile-open" : "",
  ]
    .filter(Boolean)
    .join(" ");

  const footerText = snapshot?.session
    ? `${snapshot.session.account.id} (${snapshot.session.sign_in_method})`
    : snapshot
      ? "Dedicated operator token"
      : "Connecting...";

  return (
    <GrdrThemeProvider mode={themeMode}>
      <div className={sidebarCollapsed ? "shell collapsed" : "shell"}>
        <aside className={railClassName} aria-label="Operator navigation">
          <div className="brand-header">
            <div className="brand-mark">
              <div className="brand-glyph">
                <GuardrailsMark size={18} />
              </div>
              {!sidebarCollapsed && (
                <div className="brand-title">
                  <strong>{t("grdr.brand.name")}</strong>
                  <span>{t("grdr.brand.operator_subtitle")}</span>
                </div>
              )}
            </div>
            <button
              type="button"
              className="rail-mobile-toggle"
              aria-label="Toggle navigation menu"
              aria-expanded={mobileNavOpen}
              aria-controls="operator-rail-nav"
              onClick={() => setMobileNavOpen((prev) => !prev)}
            >
              <GrdrIcon name={mobileNavOpen ? "x" : "list"} size={14} />
              <span>{mobileNavOpen ? "Close" : activeTitle}</span>
            </button>
            <span className="rail-collapse-btn">
              <IconButton
                label={sidebarCollapsed ? "Expand navigation" : "Collapse navigation"}
                icon={<GrdrIcon name={sidebarCollapsed ? "panel-left-open" : "panel-left-close"} size={15} />}
                variant="ghost"
                size="sm"
                onClick={() => setSidebarDisplay((prev) => (prev === "collapsed" ? "expanded" : "collapsed"))}
              />
            </span>
          </div>

          <nav id="operator-rail-nav" className="rail-nav" aria-label="Operator sections" data-mobile-collapsible="true">
            {OPERATOR_RAIL.map((group) => (
              <div key={group.id} className="rail-group">
                {!sidebarCollapsed && <div className="rail-group-label">{t(group.title)}</div>}
                <div className="rail-group-items">
                  {group.items
                    .filter((id) => snapshot?.signIn !== "browser" || id !== "op.backups")
                    .map((id) => {
                      const def = OPERATOR_ROUTES[id];
                      const label = routeTitle(def);
                      const btn = (
                        <button
                          key={id}
                          type="button"
                          title={label}
                          aria-label={label}
                          aria-current={id === route ? "page" : undefined}
                          className={id === route ? "nav-item active" : "nav-item"}
                          onClick={() => navigateRoute(id)}
                        >
                          <span className="nav-item-label">
                            <GrdrIcon name={iconKeyToName(def.icon ?? "")} size={16} />
                            {!sidebarCollapsed && <span>{label}</span>}
                          </span>
                        </button>
                      );
                      if (sidebarCollapsed) {
                        return (
                          <Tooltip key={id} content={label} placement="end">
                            {btn}
                          </Tooltip>
                        );
                      }
                      return btn;
                    })}
                </div>
              </div>
            ))}
          </nav>

          {!sidebarCollapsed && (
            <div className="rail-footer">
              <span>{footerText}</span>
            </div>
          )}
        </aside>

        <div className="workspace">
          <OperatorTopBar
            themeMode={themeMode}
            onToggleTheme={toggleTheme}
            onRefresh={() => void invalidateAll()}
            snapshot={snapshot}
            onNavigate={navigateRoute}
            onSignOut={() => void handleSignOut()}
            onClearToken={() => void handleClearToken()}
          />

          <main className="content-area">
            <VStack gap={4}>
              {breadcrumbs.length > 0 && <Breadcrumbs items={breadcrumbs} />}
              <div className="page-header" style={{ flexWrap: "wrap", gap: 12 }}>
                <div>
                  <h1 className="hero-headline">{activeTitle}</h1>
                  <Text color="secondary">{routePurpose(activeDef)}</Text>
                </div>
              </div>

              {phase.kind === "loading" && !snapshot ? (
                <Card padding={4}>
                  <StatusInline
                    tone="neutral"
                    icon={<GrdrIcon name="refresh" size={14} />}
                    label="Connecting to the Guardrails Operator Plane..."
                  />
                </Card>
              ) : (
                <ViewStateFrame
                  state={phase.kind === "error" ? "error" : "ready"}
                  title={phase.kind === "error" ? "Operator endpoint error" : undefined}
                  description={phase.kind === "error" ? phase.message : undefined}
                >
                  {snapshot ? (
                    <OperatorContext.Provider value={{ snapshot, navigateRoute, invalidateAll }}>
                      <VStack gap={4}>
                        <Outlet />
                      </VStack>
                    </OperatorContext.Provider>
                  ) : null}
                </ViewStateFrame>
              )}
            </VStack>
          </main>
        </div>
      </div>
    </GrdrThemeProvider>
  );
}

function DeploymentRoute({ children }: { children: (snapshot: OperatorSnapshot) => ReactNode }) {
  const { snapshot, navigateRoute } = useOperatorSnapshot();
  if (!snapshot.deployment) {
    return (
      <EmptyState
        title="Deployment read access required"
        description="Your operator session can manage support access only. Open Support access to review or approve break-glass grants."
        icon={<GrdrIcon name="shield" size={20} />}
        actions={<Button variant="primary" label="Open Support access" onClick={() => navigateRoute("op.support")} />}
      />
    );
  }
  const fullSnapshot: OperatorSnapshot = {
    signIn: snapshot.signIn,
    session: snapshot.session,
    passkeys: snapshot.passkeys,
    ...snapshot.deployment,
  };
  return <>{children(fullSnapshot)}</>;
}

function OverviewRoute() {
  const { navigateRoute } = useOperatorSnapshot();
  return <DeploymentRoute>{(snapshot) => <OperatorOverviewView snapshot={snapshot} onNavigate={navigateRoute} />}</DeploymentRoute>;
}

function HealthRoute() {
  const { navigateRoute } = useOperatorSnapshot();
  return <DeploymentRoute>{(snapshot) => <OperatorHealthView snapshot={snapshot} onNavigate={navigateRoute} />}</DeploymentRoute>;
}

function OrgsRoute() {
  const { navigateRoute } = useOperatorSnapshot();
  return <DeploymentRoute>{(snapshot) => <OperatorOrgsView snapshot={snapshot} onNavigate={navigateRoute} />}</DeploymentRoute>;
}

function KeysRoute() {
  const { navigateRoute, invalidateAll } = useOperatorSnapshot();
  return (
    <DeploymentRoute>
      {(snapshot) => <OperatorKeysView snapshot={snapshot} onNavigate={navigateRoute} onMutated={invalidateAll} />}
    </DeploymentRoute>
  );
}

function SupportRoute() {
  const { snapshot } = useOperatorSnapshot();
  return <OperatorSupportView snapshot={snapshot} />;
}

function SettingsRoute() {
  const { navigateRoute, invalidateAll } = useOperatorSnapshot();
  return (
    <DeploymentRoute>
      {(snapshot) => <OperatorSettingsView snapshot={snapshot} onNavigate={navigateRoute} onMutated={invalidateAll} />}
    </DeploymentRoute>
  );
}

function AuditRoute() {
  return <DeploymentRoute>{(snapshot) => <OperatorAuditView snapshot={snapshot} />}</DeploymentRoute>;
}

function UpgradesRoute() {
  const { navigateRoute, invalidateAll } = useOperatorSnapshot();
  return (
    <DeploymentRoute>
      {(snapshot) => <OperatorUpgradesView snapshot={snapshot} onNavigate={navigateRoute} onMutated={invalidateAll} />}
    </DeploymentRoute>
  );
}

function BackupsRoute() {
  const { snapshot, invalidateAll } = useOperatorSnapshot();
  if (snapshot.signIn === "browser") {
    return <Navigate to={OPERATOR_ROUTES[OPERATOR_HOME].path} replace />;
  }
  return (
    <DeploymentRoute>
      {(fullSnapshot) => <OperatorBackupsView snapshot={fullSnapshot} onMutated={invalidateAll} />}
    </DeploymentRoute>
  );
}

/** One screen per web-rendered operator row. A row without one fails `tsc`. */
const routeComponents: Record<OperatorWebScreenId, RouteComponent> = {
  "op.overview": OverviewRoute,
  "op.health": HealthRoute,
  "op.activity": AuditRoute,
  "op.organisations": OrgsRoute,
  "op.upgrades": UpgradesRoute,
  "op.keys": KeysRoute,
  "op.support": SupportRoute,
  "op.backups": BackupsRoute,
  "op.settings": SettingsRoute,
};

function isScreen(id: OperatorRouteId): id is OperatorWebScreenId {
  return OPERATOR_ROUTES[id].web === "screen";
}

const rootRoute = createRootRoute({ component: OperatorShell, notFoundComponent: OverviewRoute });
const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  beforeLoad: () => {
    throw redirect({ to: OPERATOR_ROUTES[OPERATOR_HOME].path });
  },
});

const operatorTree = rootRoute.addChildren([
  indexRoute,
  ...(Object.keys(OPERATOR_ROUTES) as OperatorRouteId[])
    .filter(isScreen)
    .map(
      (id): AnyRoute =>
        createRoute({
          getParentRoute: () => rootRoute,
          path: OPERATOR_ROUTES[id].path,
          component: routeComponents[id],
        }),
    ),
]);

export function createOperatorRouter(history?: RouterHistory) {
  return createRouter({
    routeTree: operatorTree,
    history: history ?? createBrowserHistory(),
    defaultNotFoundComponent: OverviewRoute,
  });
}
