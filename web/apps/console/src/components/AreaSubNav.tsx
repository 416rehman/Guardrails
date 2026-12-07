// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import {
  CONSOLE_ROUTES,
  CONSOLE_SETTINGS_NAV,
  routeTitle,
  t,
  type ConsoleRouteId,
} from "@grdr/i18n";
import { GrdrIcon, iconKeyToName } from "@grdr/ui";

export interface AreaSubNavProps {
  area: ConsoleRouteId;
  active: ConsoleRouteId;
  onSelect: (route: ConsoleRouteId) => void;
}

/**
 * The pages of one area as links (design/27 sections 3.2 and 3.8): a row under the area
 * header, or grouped vertical links for a settings-type area. Both come from the registry.
 */
export function AreaSubNav({ area, active, onSelect }: AreaSubNavProps) {
  const groups = CONSOLE_SETTINGS_NAV[area];
  const label = routeTitle(CONSOLE_ROUTES[area]);

  const link = (id: ConsoleRouteId) => {
    const def = CONSOLE_ROUTES[id];
    const trail: readonly string[] = CONSOLE_ROUTES[active].trail;
    const isActive = trail.includes(id);
    return (
      <button
        key={id}
        type="button"
        className="area-subnav-link"
        aria-current={isActive ? "page" : undefined}
        onClick={() => onSelect(id)}
      >
        {def.icon && <GrdrIcon name={iconKeyToName(def.icon)} size={14} />}
        <span>{routeTitle(def)}</span>
      </button>
    );
  };

  if (groups) {
    return (
      <nav className="settings-subnav" aria-label={label}>
        {groups.map((group) => (
          <div key={group.id} className="settings-subnav-group">
            <div className="settings-subnav-label">{t(group.title)}</div>
            {group.items.map(link)}
          </div>
        ))}
      </nav>
    );
  }

  const pages = CONSOLE_ROUTES[area].subNav as readonly ConsoleRouteId[];
  if (pages.length < 2) return null;
  return (
    <nav className="area-subnav" aria-label={label}>
      {pages.map(link)}
    </nav>
  );
}
