// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useEffect, useState } from "react";
import {
  CONSOLE_RAIL,
  CONSOLE_ROUTES,
  pluralize,
  routeTitle,
  t,
  type AttentionKind,
  type ConsoleRouteId,
} from "@grdr/i18n";
import {
  GrdrIcon,
  GuardrailsMark,
  IconButton,
  Tooltip,
  iconKeyToName,
} from "@grdr/ui";

/** Attention counts shown beside rail items. A missing count shows nothing. */
export type AttentionCounts = Partial<Record<AttentionKind, number>>;

const ATTENTION_CAP = 99;

export interface SidebarNavProps {
  area: ConsoleRouteId | null;
  collapsed: boolean;
  onToggleCollapse: () => void;
  onSelectArea: (area: ConsoleRouteId) => void;
  attention: AttentionCounts;
  streamDisconnected: boolean;
  deviceCount: number;
  sessionCount: number;
}

/** The rail of areas in labelled groups, generated from the route registry. */
export function SidebarNav({
  area,
  collapsed,
  onToggleCollapse,
  onSelectArea,
  attention,
  streamDisconnected,
  deviceCount,
  sessionCount,
}: SidebarNavProps) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  useEffect(() => {
    setMobileNavOpen(false);
  }, [area]);

  const activeTitle = routeTitle(CONSOLE_ROUTES[area ?? "home"]);

  return (
    <aside
      className={`${collapsed ? "rail collapsed" : "rail"}${mobileNavOpen ? " mobile-open" : ""}`}
      aria-label="Primary navigation"
    >
      <div className="brand-header">
        <div className="brand-mark">
          <div className="brand-glyph">
            <GuardrailsMark size={18} />
          </div>
          {!collapsed && (
            <div className="brand-title">
              <strong>{t("grdr.brand.name")}</strong>
              <span>{t("grdr.brand.subtitle")}</span>
            </div>
          )}
        </div>
        <button
          type="button"
          className="rail-mobile-toggle"
          aria-label="Toggle navigation menu"
          aria-expanded={mobileNavOpen}
          onClick={() => setMobileNavOpen((prev) => !prev)}
        >
          <GrdrIcon name={mobileNavOpen ? "x" : "list"} size={14} />
          <span>{mobileNavOpen ? "Close" : activeTitle}</span>
        </button>
        <span className="rail-collapse-btn">
          <IconButton
            label={collapsed ? "Expand navigation" : "Collapse navigation"}
            icon={
              <GrdrIcon
                name={collapsed ? "panel-left-open" : "panel-left-close"}
                size={15}
              />
            }
            variant="ghost"
            size="sm"
            onClick={onToggleCollapse}
          />
        </span>
      </div>

      <nav
        className="rail-nav"
        aria-label="Console sections"
        data-mobile-collapsible="true"
      >
        {CONSOLE_RAIL.map((group) => (
          <div key={group.id} className="rail-group">
            {!collapsed && <div className="rail-group-label">{t(group.title)}</div>}
            <div className="rail-group-items">
              {group.items.map((id) => {
                const def = CONSOLE_ROUTES[id];
                const label = routeTitle(def);
                const isActive = area === id;
                const count = def.attention ? (attention[def.attention] ?? 0) : 0;
                const buttonNode = (
                  <button
                    type="button"
                    title={label}
                    aria-label={label}
                    aria-current={isActive ? "page" : undefined}
                    className={`nav-item ${isActive ? "active" : ""}`}
                    onClick={() => {
                      setMobileNavOpen(false);
                      onSelectArea(id);
                    }}
                  >
                    <span className="nav-item-label">
                      <GrdrIcon name={iconKeyToName(def.icon ?? "")} size={16} />
                      {!collapsed && <span>{label}</span>}
                    </span>
                    {!collapsed && count > 0 && (
                      <span
                        className="nav-attention-count tabular"
                        aria-label={`${count} pending`}
                      >
                        {count > ATTENTION_CAP ? `${ATTENTION_CAP}+` : count}
                      </span>
                    )}
                  </button>
                );

                return (
                  <div key={id} className="nav-node">
                    <div className="nav-parent-row">
                      {collapsed ? (
                        <Tooltip content={label} placement="end">
                          {buttonNode}
                        </Tooltip>
                      ) : (
                        buttonNode
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {!collapsed && (
        <div className="rail-footer">
          {streamDisconnected && (
            <div style={{ color: "var(--tone-ask)" }}>{t("console.stream.reconnecting")}</div>
          )}
          <div className="tabular">
            {`${pluralize(deviceCount, "endpoint")}, ${pluralize(sessionCount, "session")}`}
          </div>
        </div>
      )}
    </aside>
  );
}
