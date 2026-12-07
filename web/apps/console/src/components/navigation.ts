// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import type { Device } from "@grdr/api";
import {
  CONSOLE_PALETTE,
  CONSOLE_ROUTES,
  routePurpose,
  routeTitle,
  type ConsoleRouteId,
} from "@grdr/i18n";
import type { BreadcrumbItem } from "./Breadcrumbs";

export interface PaletteCommand {
  id: string;
  label: string;
  hint: string;
  run: () => void;
}

export function buildCommandActions(params: {
  devices: Device[];
  theme: "light" | "dark";
  hasToken: boolean;
  query: string;
  onSelectRoute: (route: ConsoleRouteId) => void;
  onToggleTheme: () => void;
  onShowTokenBar: () => void;
  onInspectDevice: (device: Device) => void;
}): PaletteCommand[] {
  const {
    devices,
    theme,
    hasToken,
    query,
    onSelectRoute,
    onToggleTheme,
    onShowTokenBar,
    onInspectDevice,
  } = params;
  const queryNorm = query.trim().toLowerCase();

  return [
    ...CONSOLE_PALETTE.map((id) => ({
      id: `route-${id}`,
      label: routeTitle(CONSOLE_ROUTES[id]),
      hint: routePurpose(CONSOLE_ROUTES[id]),
      run: () => onSelectRoute(id),
    })),
    {
      id: "toggle-theme",
      label: theme === "light" ? "Switch to Nocturne Dark theme" : "Switch to Paper Light theme",
      hint: "Appearance",
      run: onToggleTheme,
    },
    {
      id: "connect-api-token",
      label: hasToken ? "Update local API bearer token" : "Connect local API bearer token",
      hint: "Connection",
      run: onShowTokenBar,
    },
    ...devices.map((dev) => ({
      id: `dev-${dev.id}`,
      label: `Inspect device ${dev.hostname}`,
      hint: `${dev.os}/${dev.arch}`,
      run: () => onInspectDevice(dev),
    })),
  ].filter((cmd) => !queryNorm || cmd.label.toLowerCase().includes(queryNorm));
}

/** The object a page has open, named for the breadcrumb and the tab title. */
export interface OpenObject {
  readonly objectType: string;
  readonly label: string;
}

/**
 * Breadcrumbs from the route's trail. Ancestors that render on the web link to their
 * row. An open object adds a last crumb and turns the page crumb into a link that closes it.
 */
export function buildTrailCrumbs(params: {
  route: ConsoleRouteId;
  open: OpenObject | null;
  onSelectRoute: (route: ConsoleRouteId) => void;
  onCloseObject: () => void;
}): BreadcrumbItem[] {
  const { route, open, onSelectRoute, onCloseObject } = params;
  const def = CONSOLE_ROUTES[route];
  const shown = open && pageObjectType(route) === open.objectType ? open : null;
  const items: BreadcrumbItem[] = def.trail
    .filter((id): id is ConsoleRouteId => id in CONSOLE_ROUTES)
    .map((id) => {
      const row = CONSOLE_ROUTES[id];
      const isCurrent = id === route;
      const onClick = isCurrent
        ? shown
          ? onCloseObject
          : undefined
        : row.web !== null
          ? () => onSelectRoute(id)
          : undefined;
      return { id, label: routeTitle(row), onClick };
    });
  if (shown) items.push({ id: `${shown.objectType}-open`, label: shown.label });
  return items.length > 1 ? items : [];
}

/** The object type of the page's object row, when it has one. */
export function pageObjectType(route: ConsoleRouteId): string | null {
  for (const id of Object.keys(CONSOLE_ROUTES) as ConsoleRouteId[]) {
    const row = CONSOLE_ROUTES[id];
    if (row.parent === route && row.kind === "object") return row.objectType;
  }
  return null;
}
