// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { render, screen, within } from "@testing-library/react";
import type { ReactElement } from "react";
import { describe, expect, it } from "vitest";
import type { LocaleCode } from "@grdr/i18n";
import {
  AppFrame,
  AreaNav,
  CollectionTemplate,
  FlowTemplate,
  ObjectTabs,
  ObjectTemplate,
  OverviewTemplate,
  QueueTemplate,
  SettingsNav,
  SettingsTemplate,
  WorkspaceTemplate,
  type NavLink,
  type SectionSpec,
  type ViewState,
} from "@grdr/kit";
import { GrdrThemeProvider, Text } from "@grdr/ui";

const interfaceDir = resolve(dirname(fileURLToPath(import.meta.url)), "../../contracts/interface");

const VIEW_STATES: ViewState[] = [
  { kind: "loading" },
  { kind: "ready" },
  { kind: "empty", reason: "nothing-yet" },
  { kind: "empty", reason: "could-not-look" },
  { kind: "empty", reason: "no-match" },
  { kind: "partial" },
  { kind: "stale" },
  { kind: "lagging" },
  { kind: "unreachable" },
  { kind: "unavailable", reason: "requires-server" },
  { kind: "unavailable", reason: "requires-internet" },
  { kind: "unavailable", reason: "not-configured" },
  { kind: "error" },
  { kind: "read-only" },
];

const PSEUDO_LOCALES: LocaleCode[] = ["en-XA", "ar-XB", "ja-XC"];

const section = (id: string): SectionSpec => ({ id, title: `Group ${id}`, children: <Text>Body {id}</Text> });
const header = { title: "Page title", purpose: "What this page answers", primaryAction: { label: "Do it", onAction: () => {} } };
const link = (id: string): NavLink => ({ id, label: `Link ${id}`, href: `#${id}` });
const crumb = { id: "c", label: "Parent", href: "#c" };
const fact = (id: string) => ({ id, label: `Fact ${id}`, value: id });

function templates(state: ViewState): Record<string, ReactElement> {
  return {
    overview: <OverviewTemplate state={state} header={header} status={<Text>All quiet</Text>} tiles={[<Text key="a">tile</Text>]} sections={[section("a")]} />,
    collection: <CollectionTemplate state={state} header={header} sections={[section("a"), section("b")]} />,
    queue: <QueueTemplate state={state} header={header} listLabel="List" list={<Text>rows</Text>} detailLabel="Detail" detail={<Text>one</Text>} />,
    object: (
      <ObjectTemplate
        state={state}
        header={{ ...header, crumbs: [crumb], facts: [fact("1"), fact("2"), fact("3")] }}
        tabs={<ObjectTabs items={[link("a"), link("b")]} current="a" />}
        sections={[section("a")]}
      />
    ),
    settings: (
      <SettingsTemplate
        state={state}
        header={header}
        nav={<SettingsNav groups={[{ id: "g", label: "Group", items: [link("a")] }]} current="a" />}
        sections={[section("a")]}
      />
    ),
    workspace: (
      <WorkspaceTemplate
        state={state}
        header={header}
        query={<Text>query</Text>}
        facets={<Text>facets</Text>}
        centre={<Text>centre</Text>}
        queryLabel="Query"
        facetsLabel="Facets"
        centreLabel="Centre"
        inspectorLabel="Inspector"
      />
    ),
    flow: <FlowTemplate state={state} header={header} steps={[{ id: "1", title: "One" }, { id: "2", title: "Two" }]} current={0} sections={[section("a")]} />,
  };
}

function inLocale(element: ReactElement, locale: LocaleCode = "en-US") {
  return render(
    <GrdrThemeProvider mode="light" locale={locale}>
      {element}
    </GrdrThemeProvider>,
  );
}

describe("page templates are bounded by their types", () => {
  it("fails tsc on a fourth section, an eighth tab and a fourth rail group", () => {
    const four = [section("a"), section("b"), section("c"), section("d")] as const;
    // @ts-expect-error a template holds at most three sections
    const tooManySections = <CollectionTemplate state={{ kind: "ready" }} header={header} sections={four} />;
    // @ts-expect-error an object has at most seven tabs
    const tooManyTabs = <ObjectTabs items={[link("1"), link("2"), link("3"), link("4"), link("5"), link("6"), link("7"), link("8")]} current="1" />;
    const group = { id: "g", label: "G", items: [link("a")] };
    // @ts-expect-error the rail holds at most three groups
    const tooManyGroups = <AppFrame brand={null} groups={[group, group, group, group]} current="a">x</AppFrame>;
    expect([tooManySections, tooManyTabs, tooManyGroups]).toHaveLength(3);
  });
});

describe("every template draws one H1, one primary action and at most three H2 groups in every state", () => {
  for (const state of VIEW_STATES) {
    for (const [name, element] of Object.entries(templates(state))) {
      it(`${name} in ${state.kind}${"reason" in state ? ` (${state.reason})` : ""}`, () => {
        const { container, unmount } = inLocale(element);
        expect(container.querySelectorAll("h1")).toHaveLength(1);
        expect(within(container).getAllByRole("button", { name: "Do it" })).toHaveLength(1);
        expect(container.querySelectorAll("h2").length).toBeLessThanOrEqual(3);
        unmount();
      });
    }
  }
});

describe("navigation is a list of links, never ARIA tabs", () => {
  it("marks the current page link and uses no tab roles", () => {
    const { container } = inLocale(
      <>
        <AreaNav items={[link("a"), link("b")]} current="b" />
        <ObjectTabs items={[link("x"), { ...link("y"), count: "3" }]} current="x" />
        <SettingsNav groups={[{ id: "g", label: "Group", items: [link("s1"), link("s2")] }]} current="s2" />
      </>,
    );
    expect(container.querySelectorAll("[role='tab'], [role='tablist']")).toHaveLength(0);
    const current = [...container.querySelectorAll("[aria-current='page']")].map((el) => el.textContent);
    expect(current).toEqual(expect.arrayContaining([expect.stringContaining("Link b"), expect.stringContaining("Link x"), expect.stringContaining("Link s2")]));
    expect(screen.getByRole("navigation", { name: "Pages in this area" })).toBeTruthy();
    expect(screen.getByRole("navigation", { name: "Sections of this item" })).toBeTruthy();
    expect(screen.getByRole("navigation", { name: "Settings pages" })).toBeTruthy();
  });
});

describe("pseudo-locales keep every template whole", () => {
  for (const locale of PSEUDO_LOCALES) {
    it(`renders the templates in ${locale}`, () => {
      for (const element of Object.values(templates({ kind: "partial" }))) {
        const { container, unmount } = inLocale(element, locale);
        expect(container.querySelector("[dir]")?.getAttribute("dir")).toBe(locale === "ar-XB" ? "rtl" : "ltr");
        expect(container.querySelectorAll("h1")).toHaveLength(1);
        unmount();
      }
    });
  }
});

describe("the pattern registry and its fixtures", () => {
  const registry = readFileSync(resolve(interfaceDir, "patterns.toml"), "utf8");
  const blocks = registry.split("[[pattern]]").slice(1).map((block) => ({
    id: /^id = "([^"]+)"/m.exec(block)?.[1] ?? "",
    component: /^component = "([^"]+)"/m.exec(block)?.[1] ?? "",
    states: [...(/^states = \[([^\]]*)\]/m.exec(block)?.[1] ?? "").matchAll(/"([^"]+)"/g)].map((m) => m[1] ?? ""),
  }));
  const layoutIds = [
    "app-frame", "area-nav", "page-header", "object-header", "object-tabs", "settings-nav", "side-panel",
    "queue-layout", "flow-layout", "workspace-layout", "time-range-picker", "scope-switcher",
    "overview-template", "collection-template", "queue-template", "object-template", "settings-template",
    "workspace-template", "flow-template",
  ];

  it("registers every navigation pattern and template once", () => {
    const ids = blocks.map((b) => b.id);
    for (const id of layoutIds) expect(ids.filter((x) => x === id), id).toHaveLength(1);
  });

  it("has one valid fixture for each state a pattern lists", () => {
    for (const id of layoutIds) {
      const entry = blocks.find((b) => b.id === id);
      expect(entry, id).toBeDefined();
      for (const state of entry?.states ?? []) {
        const file = resolve(interfaceDir, "patterns", id, "fixtures", `${state}.json`);
        expect(existsSync(file), `${id}/${state}`).toBe(true);
        const fixture = JSON.parse(readFileSync(file, "utf8")) as { pattern: string; state: ViewState };
        expect(fixture.pattern).toBe(id);
        expect(fixture.state.kind).toBe(state);
      }
    }
  });

  it("renders every template fixture", () => {
    for (const id of layoutIds.filter((x) => x.endsWith("-template"))) {
      const name = id.replace("-template", "");
      for (const state of blocks.find((b) => b.id === id)?.states ?? []) {
        const file = resolve(interfaceDir, "patterns", id, "fixtures", `${state}.json`);
        const fixture = JSON.parse(readFileSync(file, "utf8")) as { state: ViewState };
        const { container, unmount } = inLocale(templates(fixture.state)[name] as ReactElement);
        expect(container.querySelectorAll("h1"), `${id}/${state}`).toHaveLength(1);
        unmount();
      }
    }
  });
});
