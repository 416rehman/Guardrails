// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useEffect } from "react";
import {
  createBrowserHistory,
  createRootRoute,
  createRoute,
  createRouter,
  redirect,
  useParams,
  useSearch,
  type AnyRoute,
  type RouteComponent,
  type RouterHistory,
} from "@tanstack/react-router";
import {
  CONSOLE_HOME,
  CONSOLE_ROUTES,
  validateRouteSearch,
  type ConsoleRouteId,
  type ConsoleWebScreenId,
} from "@grdr/i18n";
import { retainedSearchMiddleware } from "./activitySearch";
import { ConsoleShell } from "./ConsoleShell";
import { useConsoleWorkspace } from "./ConsoleContext";
import { CompliancePage } from "./pages/CompliancePage";
import { CoveragePage } from "./pages/CoveragePage";
import { FirstRunPage } from "./pages/FirstRunPage";
import { HomePage } from "./pages/HomePage";
import { InventoryPage, type InventoryPageId } from "./pages/InventoryPage";
import { ProtectPage, type ProtectPageId } from "./pages/ProtectPage";
import { ProviderWorkbenchPage } from "./pages/ProviderWorkbenchPage";
import { AuditLogPage } from "./pages/AuditLogPage";
import { RespondPage, type RespondPageId } from "./pages/RespondPage";
import { ReviewQueuePage } from "./pages/ReviewQueuePage";
import { SessionsPage, isSessionViewMode } from "./pages/SessionsPage";
import { SettingsPrivacyPage } from "./pages/SettingsPrivacyPage";
import { TesterPage } from "./pages/TesterPage";
import { UsersPage } from "./pages/UsersPage";
import { validateConsoleSearch, type ConsoleSearchParams } from "./searchSchema";

function HomeRouteView() {
  const {
    snapshot,
    onNavigateRoute,
    onOpenEntity,
    onDecideApproval,
    onExplainReceipt,
  } = useConsoleWorkspace();

  return (
    <HomePage
      overview={snapshot.overview}
      devices={snapshot.devices}
      packs={snapshot.packs}
      approvals={snapshot.approvals}
      findings={snapshot.findings}
      onNavigate={(next) => onNavigateRoute(next)}
      onOpenEntity={onOpenEntity}
      onDecideApproval={onDecideApproval}
      onExplainReceipt={onExplainReceipt}
    />
  );
}

function UsersRouteView() {
  const {
    snapshot,
    searchQuery,
    onOpenEntity,
    onOpenSessionTurn,
    onUpdateSearch,
    invalidateAll,
  } = useConsoleWorkspace();
  const urlSearch = useSearch({ strict: false }) as ConsoleSearchParams;

  return (
    <UsersPage
      users={snapshot.users}
      privacyConfig={snapshot.privacyConfig}
      searchQuery={searchQuery}
      urlSearch={urlSearch}
      onUpdateSearch={onUpdateSearch}
      onOpenEntity={onOpenEntity}
      onOpenSessionTurn={onOpenSessionTurn}
      onPrivacyUpdated={() => void invalidateAll()}
    />
  );
}

function InventoryRouteView({ page }: { page: InventoryPageId }) {
  const urlSearch = useSearch({ strict: false }) as ConsoleSearchParams;
  const {
    snapshot,
    searchQuery,
    onOpenEntity,
    onNavigateRoute,
    onUpdateSearch,
    invalidateAll,
  } = useConsoleWorkspace();

  return (
    <InventoryPage
      devices={snapshot.devices}
      searchQuery={searchQuery}
      urlSearch={urlSearch}
      onUpdateSearch={onUpdateSearch}
      page={page}
      onNavigatePage={(next) => onNavigateRoute(next)}
      selectedDeviceId={urlSearch.device ?? null}
      onSelectDevice={(id) => onUpdateSearch({ device: id ?? undefined })}
      onOpenEntity={onOpenEntity}
      onRefresh={() => void invalidateAll()}
    />
  );
}

function SessionsRouteView() {
  const urlSearch = useSearch({ strict: false }) as ConsoleSearchParams;
  const {
    snapshot,
    searchQuery,
    onOpenEntity,
    onUpdateSearch,
    onCreateRuleFromAttempt,
    onExplainReceipt,
  } = useConsoleWorkspace();
  const defaultView = CONSOLE_ROUTES["activity.sessions"].views[0];

  return (
    <SessionsPage
      sessions={snapshot.sessions}
      devices={snapshot.devices}
      searchQuery={searchQuery}
      urlSearch={urlSearch}
      onUpdateSearch={onUpdateSearch}
      section={isSessionViewMode(urlSearch.view) ? urlSearch.view : defaultView}
      onSectionChange={(next) =>
        onUpdateSearch({ view: next === defaultView ? undefined : next })
      }
      selectedSessionId={urlSearch.sessionId ?? null}
      onSelectSessionId={(id) =>
        onUpdateSearch({
          sessionId: id ?? undefined,
          turn: undefined,
          attemptId: undefined,
        })
      }
      onOpenEntity={onOpenEntity}
      onCreateRuleFromAttempt={onCreateRuleFromAttempt}
      onExplainReceipt={onExplainReceipt}
    />
  );
}

function ProtectRouteView({ page }: { page: ProtectPageId }) {
  const urlSearch = useSearch({ strict: false }) as ConsoleSearchParams;
  const {
    snapshot,
    prefill,
    onClearPrefill,
    onOpenEntity,
    onNavigateRoute,
    onUpdateSearch,
    invalidateAll,
  } = useConsoleWorkspace();

  const prefillAttempt = prefill.kind === "fromAttempt" ? prefill.attempt : null;

  return (
    <ProtectPage
      packs={snapshot.packs}
      devices={snapshot.devices}
      page={page}
      onNavigatePage={(next) => onNavigateRoute(next)}
      urlSearch={urlSearch}
      onUpdateSearch={onUpdateSearch}
      prefillAttempt={prefillAttempt}
      onClearPrefill={onClearPrefill}
      onOpenEntity={onOpenEntity}
      onUpdated={() => void invalidateAll()}
    />
  );
}

function RespondRouteView({ page }: { page: RespondPageId }) {
  const urlSearch = useSearch({ strict: false }) as ConsoleSearchParams;
  const {
    snapshot,
    onOpenEntity,
    onOpenSessionTurn,
    onExplainReceipt,
    onUpdateSearch,
    invalidateAll,
  } = useConsoleWorkspace();

  return (
    <RespondPage
      page={page}
      approvals={snapshot.approvals}
      findings={snapshot.findings}
      incidents={snapshot.incidents}
      devices={snapshot.devices}
      killSwitch={snapshot.killSwitch}
      defaultSessionId={snapshot.sessions[0]?.id ?? ""}
      urlSearch={urlSearch}
      onUpdateSearch={onUpdateSearch}
      onOpenEntity={onOpenEntity}
      onOpenSessionTurn={onOpenSessionTurn}
      onExplainReceipt={onExplainReceipt}
      onUpdated={() => void invalidateAll()}
    />
  );
}

function FirstRunRouteView() {
  const { snapshot, onOpenEntity, onNavigateRoute, invalidateAll } =
    useConsoleWorkspace();
  return (
    <FirstRunPage
      devices={snapshot.devices}
      onOpenEntity={onOpenEntity}
      onNavigateCompliance={() => onNavigateRoute("settings.frameworks")}
      onNavigate={onNavigateRoute}
      onChanged={invalidateAll}
    />
  );
}

function ReviewRouteView() {
  const { snapshot, onOpenEntity, onExplainReceipt, invalidateAll } =
    useConsoleWorkspace();
  return (
    <ReviewQueuePage
      devices={snapshot.devices}
      onOpenEntity={onOpenEntity}
      onExplainReceipt={onExplainReceipt}
      onChanged={invalidateAll}
    />
  );
}

function ComplianceRouteView() {
  const { invalidateAll } = useConsoleWorkspace();
  return <CompliancePage onChanged={invalidateAll} />;
}

function SettingsRouteView() {
  const { invalidateAll, streamVersion } = useConsoleWorkspace();
  return <SettingsPrivacyPage onChanged={invalidateAll} streamVersion={streamVersion} />;
}

function AuditLogRouteView() {
  const { onOpenEntity, onNavigateRoute } = useConsoleWorkspace();
  return <AuditLogPage onOpenEntity={onOpenEntity} onNavigateRoute={onNavigateRoute} />;
}

function ProviderRouteView() {
  const { invalidateAll } = useConsoleWorkspace();
  return <ProviderWorkbenchPage onChanged={invalidateAll} />;
}

function WhyRedirectView() {
  const params = useParams({ strict: false }) as { reference?: string };
  const { onExplainReceipt } = useConsoleWorkspace();

  useEffect(() => {
    if (params.reference) {
      onExplainReceipt(params.reference);
    }
  }, [params.reference, onExplainReceipt]);

  return <HomeRouteView />;
}

function CoverageRouteView() {
  const { snapshot, onOpenEntity } = useConsoleWorkspace();
  return <CoveragePage devices={snapshot.devices} onOpenEntity={onOpenEntity} />;
}

function TesterRouteView() {
  const { onOpenEntity } = useConsoleWorkspace();
  return <TesterPage onOpenEntity={onOpenEntity} />;
}

/** One screen per web-rendered registry row. A row without one fails `tsc`. */
const routeComponents: Record<ConsoleWebScreenId, RouteComponent> = {
  home: HomeRouteView,
  setup: FirstRunRouteView,
  why: WhyRedirectView,
  "activity.sessions": SessionsRouteView,
  "respond.approvals": () => <RespondRouteView page="respond.approvals" />,
  "respond.review_queue": ReviewRouteView,
  "respond.findings": () => <RespondRouteView page="respond.findings" />,
  "respond.incidents": () => <RespondRouteView page="respond.incidents" />,
  "respond.kill_switch": () => <RespondRouteView page="respond.kill_switch" />,
  "protect.rules": () => <ProtectRouteView page="protect.rules" />,
  "protect.browser": () => <ProtectRouteView page="protect.browser" />,
  "protect.test": TesterRouteView,
  "inventory.devices": () => <InventoryRouteView page="inventory.devices" />,
  "inventory.agents": () => <InventoryRouteView page="inventory.agents" />,
  "inventory.mcp_servers": () => <InventoryRouteView page="inventory.mcp_servers" />,
  "inventory.skills": () => <InventoryRouteView page="inventory.skills" />,
  "inventory.users": UsersRouteView,
  "inventory.devices.add": () => <InventoryRouteView page="inventory.devices.add" />,
  "coverage.overview": CoverageRouteView,
  "settings.privacy": SettingsRouteView,
  "settings.frameworks": ComplianceRouteView,
  "settings.audit_log": AuditLogRouteView,
  workbench: ProviderRouteView,
};

function isScreen(id: ConsoleRouteId): id is ConsoleWebScreenId {
  return CONSOLE_ROUTES[id].web === "screen";
}

const rootRoute = createRootRoute({
  validateSearch: validateConsoleSearch,
  component: ConsoleShell,
  notFoundComponent: HomeRouteView,
});

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  beforeLoad: () => {
    throw redirect({ to: CONSOLE_ROUTES[CONSOLE_HOME].path });
  },
});

function registryRoute(id: ConsoleRouteId): AnyRoute | null {
  const def = CONSOLE_ROUTES[id];
  if (isScreen(id)) {
    return createRoute({
      getParentRoute: () => rootRoute,
      path: def.path,
      validateSearch: (raw: Record<string, unknown>) => validateRouteSearch(def, raw),
      search: { middlewares: retainedSearchMiddleware(def.search) },
      component: routeComponents[id],
    });
  }
  const target = def.defaultChild ? CONSOLE_ROUTES[def.defaultChild as ConsoleRouteId] : null;
  if (def.web !== "redirect" || !target) return null;
  return createRoute({
    getParentRoute: () => rootRoute,
    path: def.path,
    beforeLoad: () => {
      throw redirect({ to: target.path });
    },
  });
}

const routeTree = rootRoute.addChildren([
  indexRoute,
  ...(Object.keys(CONSOLE_ROUTES) as ConsoleRouteId[])
    .map(registryRoute)
    .filter((route): route is AnyRoute => route !== null),
]);

export function createConsoleRouter(history?: RouterHistory) {
  return createRouter({
    routeTree,
    history: history ?? createBrowserHistory(),
    defaultNotFoundComponent: HomeRouteView,
  });
}

export type ConsoleRouter = ReturnType<typeof createConsoleRouter>;
