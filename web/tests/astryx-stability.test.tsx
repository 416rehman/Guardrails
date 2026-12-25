// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = dirname(fileURLToPath(import.meta.url));
const uiDir = resolve(here, "../packages/ui");
const astryxDir = join(uiDir, "node_modules", "@astryxdesign", "core");
const recorded = readFileSync(join(uiDir, "stability.toml"), "utf8");

function recordedValue(key: string): string {
  const prefix = `${key} = "`;
  const line = recorded.split("\n").find((candidate) => candidate.startsWith(prefix));
  return line?.slice(prefix.length).split('"')[0] ?? "";
}

function recordedComponents(): { name: string; experimental: string[] }[] {
  return recorded
    .split("[[component]]")
    .slice(1)
    .map((block) => ({
      name: /name = "([^"]+)"/.exec(block)?.[1] ?? "",
      experimental: [...(/experimental_props = \[([^\]]*)\]/.exec(block)?.[1] ?? "").matchAll(/"([^"]+)"/g)].map((m) => m[1] ?? ""),
    }));
}

function declarationFiles(dir: string): string[] {
  return readdirSync(dir).filter((file) => file.endsWith(".d.ts")).map((file) => join(dir, file));
}

describe("Astryx stability at the pin", () => {
  it("records the version that is installed and pinned", () => {
    const installed = JSON.parse(readFileSync(join(astryxDir, "package.json"), "utf8")).version;
    const pinned = JSON.parse(readFileSync(join(uiDir, "package.json"), "utf8")).dependencies["@astryxdesign/core"];
    expect(recordedValue("pinned_version")).toBe(installed);
    expect(pinned).toBe(installed);
  });

  it("lists every wrapped component, each stable", () => {
    const names = recordedComponents().map((c) => c.name);
    expect(names).toEqual([
      "AppShell", "SideNav", "MobileNav", "TabList", "TopNav", "Breadcrumbs", "Drawer",
      "BottomSheet", "Resizable", "MetadataList", "Selector", "Toolbar", "Layout",
    ]);
    expect(recorded.match(/stable = true/g)?.length).toBe(names.length);
  });

  it("agrees with where Astryx marks experimental surfaces in its typings", () => {
    for (const { name, experimental } of recordedComponents()) {
      const marked = declarationFiles(join(astryxDir, "dist", name)).some((file) =>
        /@experimental/.test(readFileSync(file, "utf8")),
      );
      expect(marked, `${name}: typings experimental marker`).toBe(experimental.length > 0);
    }
  });
});
