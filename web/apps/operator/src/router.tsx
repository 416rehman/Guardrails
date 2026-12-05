// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { createContext, useContext, useEffect, useMemo, useState } from "react";
import {
  Navigate,
  Outlet,
  createBrowserHistory,
  createRootRoute,
  createRoute,
  createRouter,
  useNavigate,
  useRouterState,
  type RouterHistory,
} from "@tanstack/react-router";
import { getApiToken, logoutBffSession, setApiToken } from "@grdr/api";
import { t } from "@grdr/i18n";
import { ViewStateFrame } from "@grdr/kit";
import {
  Badge,
  Button,
  Card,
  GrdrIcon,
  GrdrThemeProvider,
  GuardrailsMark,
  HStack,
  IconButton,
  StatusInline,
  Tooltip,
  Text,
  VStack,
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
import {
  OPERATOR_NAV_ITEMS,
  deriveOperatorRoute,
  findOperatorNavItem,
  type ExtendedOperatorRouteId,
} from "./operatorRoutes";
import { useOperatorSnapshotQueries, type OperatorSnapshot } from "./queries";

type SidebarDisplay = "expanded" | "collapsed";

interface OperatorContextValue {
  snapshot: OperatorSnapshot;
  navigateRoute: (route: ExtendedOperatorRouteId) => void;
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
  snapshot: OperatorSnapshot | null;
  onNavigate: (route: ExtendedOperatorRouteId) => void;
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
        {snapshot?.signIn === "browser" && snapshot.passkeys.length === 0 && (
          <Button
            label="Register passkey"
            variant="secondary"
            size="sm"
            icon={<GrdrIcon name="key-round" size={14} />}
            onClick={() => onNavigate("op-keys")}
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
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const route = deriveOperatorRoute(pathname);

  const [themeMode, setThemeMode] = useState<GrdrThemeMode>("light");
  const [sidebarDisplay, setSidebarDisplay] = useState<SidebarDisplay>("expanded");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const { phase, invalidateAll } = useOperatorSnapshotQueries();
  const activeNav = findOperatorNavItem(route);

  useEffect(() => {
    if (!mobileNavOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMobileNavOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [mobileNavOpen]);

  const navigateRoute = (next: ExtendedOperatorRouteId) => {
    setMobileNavOpen(false);
    void navigate({ to: findOperatorNavItem(next).path });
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
    if (route === "op-overview") return [];
    const overviewNav = findOperatorNavItem("op-overview");
    return [
      { id: "op-overview", label: overviewNav.label, onClick: () => navigateRoute("op-overview") },
      { id: route, label: activeNav.label },
    ];
  }, [route, activeNav.label]);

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
              <span>{mobileNavOpen ? "Close" : activeNav.label}</span>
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
            {OPERATOR_NAV_ITEMS.filter((item) => snapshot?.signIn !== "browser" || item.id !== "op-backups").map((item) => {
              const btn = (
                <button
                  key={item.id}
                  type="button"
                  title={item.label}
                  aria-label={item.label}
                  aria-current={item.id === route ? "page" : undefined}
                  className={item.id === route ? "nav-item active" : "nav-item"}
                  onClick={() => navigateRoute(item.id)}
                >
                  <span className="nav-item-label">
                    <GrdrIcon name={item.icon} size={16} />
                    {!sidebarCollapsed && <span>{item.label}</span>}
                  </span>
                </button>
              );

              if (sidebarCollapsed) {
                return (
                  <Tooltip key={item.id} content={item.label} placement="end">
                    {btn}
                  </Tooltip>
                );
              }
              return btn;
            })}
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
                  <h1 className="hero-headline">{activeNav.label}</h1>
                  <Text color="secondary">{activeNav.subtitle}</Text>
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

function OverviewRoute() {
  const { snapshot, navigateRoute } = useOperatorSnapshot();
  return <OperatorOverviewView snapshot={snapshot} onNavigate={navigateRoute} />;
}

function HealthRoute() {
  const { snapshot, navigateRoute } = useOperatorSnapshot();
  return <OperatorHealthView snapshot={snapshot} onNavigate={navigateRoute} />;
}

function OrgsRoute() {
  const { snapshot, navigateRoute } = useOperatorSnapshot();
  return <OperatorOrgsView snapshot={snapshot} onNavigate={navigateRoute} />;
}

function KeysRoute() {
  const { snapshot, navigateRoute, invalidateAll } = useOperatorSnapshot();
  return <OperatorKeysView snapshot={snapshot} onNavigate={navigateRoute} onMutated={invalidateAll} />;
}

function SupportRoute() {
  const { snapshot } = useOperatorSnapshot();
  return <OperatorSupportView snapshot={snapshot} />;
}

function SettingsRoute() {
  const { snapshot, navigateRoute, invalidateAll } = useOperatorSnapshot();
  return <OperatorSettingsView snapshot={snapshot} onNavigate={navigateRoute} onMutated={invalidateAll} />;
}

function AuditRoute() {
  const { snapshot } = useOperatorSnapshot();
  return <OperatorAuditView snapshot={snapshot} />;
}

function UpgradesRoute() {
  const { snapshot, navigateRoute, invalidateAll } = useOperatorSnapshot();
  return <OperatorUpgradesView snapshot={snapshot} onNavigate={navigateRoute} onMutated={invalidateAll} />;
}

function BackupsRoute() {
  const { snapshot, invalidateAll } = useOperatorSnapshot();
  if (snapshot.signIn === "browser") return <Navigate to="/" replace />;
  return <OperatorBackupsView snapshot={snapshot} onMutated={invalidateAll} />;
}

const rootRoute = createRootRoute({ component: OperatorShell, notFoundComponent: OverviewRoute });
const indexRoute = createRoute({ getParentRoute: () => rootRoute, path: "/", component: OverviewRoute });
const overviewRoute = createRoute({ getParentRoute: () => rootRoute, path: "/overview", component: OverviewRoute });
const healthRoute = createRoute({ getParentRoute: () => rootRoute, path: "/health", component: HealthRoute });
const orgsRoute = createRoute({ getParentRoute: () => rootRoute, path: "/orgs", component: OrgsRoute });
const keysRoute = createRoute({ getParentRoute: () => rootRoute, path: "/keys", component: KeysRoute });
const supportRoute = createRoute({ getParentRoute: () => rootRoute, path: "/support", component: SupportRoute });
const settingsRoute = createRoute({ getParentRoute: () => rootRoute, path: "/settings", component: SettingsRoute });
const upgradesRoute = createRoute({ getParentRoute: () => rootRoute, path: "/upgrades", component: UpgradesRoute });
const backupsRoute = createRoute({ getParentRoute: () => rootRoute, path: "/backups", component: BackupsRoute });
const auditRoute = createRoute({ getParentRoute: () => rootRoute, path: "/audit", component: AuditRoute });

const operatorTree = rootRoute.addChildren([
  indexRoute,
  overviewRoute,
  healthRoute,
  orgsRoute,
  keysRoute,
  supportRoute,
  settingsRoute,
  upgradesRoute,
  backupsRoute,
  auditRoute,
]);

export function createOperatorRouter(history?: RouterHistory) {
  return createRouter({
    routeTree: operatorTree,
    history: history ?? createBrowserHistory(),
    defaultNotFoundComponent: OverviewRoute,
  });
}
