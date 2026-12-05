// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Turns a change set into the scoped gate commands build-pool verify runs, so a one-area change
// runs that area's checks instead of every suite.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { posix, resolve } from "node:path";

const AREAS_PATH = new URL("./verify-areas.json", import.meta.url);
const CRATE_NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9_-]*$/;
const PACKAGE_NAME_RE = /^(?:@[a-z0-9-]+\/)?[a-z0-9][a-z0-9._-]*$/;

// Patterns come from the repository's own verify-areas.json, never from user input.
function compile(pattern) {
  return new RegExp(pattern); // nosemgrep
}

export function loadAreas(text = readFileSync(AREAS_PATH, "utf8")) {
  return JSON.parse(text).areas.map((area) => ({
    ...area,
    match: compile(area.match),
    ignore: area.ignore ? compile(area.ignore) : undefined,
    onlyWhen: Object.entries(area.onlyWhen ?? {}).map(([file, re]) => [file, compile(re)]),
  }));
}

export function buildRustVerifyBatches(touchedCrates) {
  if (!Array.isArray(touchedCrates) || touchedCrates.length === 0) {
    throw new Error("GRDR-DEV-0003 touchedCrates must be a non-empty array");
  }
  const pFlags = [];
  for (const crate of touchedCrates) {
    if (typeof crate !== "string" || !CRATE_NAME_RE.test(crate)) {
      throw new Error(`GRDR-DEV-0004 invalid crate name: ${String(crate)}`);
    }
    pFlags.push("-p", crate);
  }
  return [
    ["cargo", "clean", "--locked", "--workspace"],
    ["cargo", "clippy", "--locked", ...pFlags, "--all-targets", "--", "-D", "warnings"],
    ["cargo", "test", "--locked", ...pFlags],
  ];
}

function packageName(root, manifestRel) {
  try {
    const name = JSON.parse(readFileSync(resolve(root, manifestRel), "utf8")).name;
    if (typeof name === "string" && PACKAGE_NAME_RE.test(name)) return name;
  } catch {}
  throw new Error(`GRDR-DEV-0006 ${manifestRel} has no usable package name`);
}

function expandFileGlob(root, arg, changedFiles, onlyWhen) {
  const dir = posix.dirname(arg);
  const [prefix, suffix] = posix.basename(arg).split("*");
  if (!existsSync(resolve(root, dir))) return [];
  const isWanted = (file) => {
    const rule = onlyWhen.find(([optIn]) => optIn === file);
    return !rule || changedFiles.some((f) => rule[1].test(f));
  };
  return readdirSync(resolve(root, dir))
    .filter((name) => name.startsWith(prefix) && name.endsWith(suffix) && name.length >= prefix.length + suffix.length)
    .map((name) => `${dir}/${name}`)
    .filter(isWanted)
    .sort();
}

function areaSteps(root, area, files, changedFiles) {
  const captures = new Set(files.map((f) => area.match.exec(f)?.[1] ?? ""));
  const steps = [];
  for (const capture of captures) {
    const fill = (text) => text.split("{1}").join(capture);
    if (area.requires && !existsSync(resolve(root, fill(area.requires)))) continue;
    const pkg = area.package ? packageName(root, fill(area.package)) : undefined;
    const commands = area.commands.map((args) =>
      args.flatMap((arg) => {
        const filled = fill(arg).split("{pkg}").join(pkg ?? "");
        return posix.basename(filled).includes("*") ? expandFileGlob(root, filled, changedFiles, area.onlyWhen) : [filled];
      }),
    );
    steps.push({ area: capture ? `${area.name} ${capture}` : area.name, kind: area.kind, commands });
  }
  return steps;
}

export function planVerify(root, lane, areas = loadAreas()) {
  const steps = [];
  if (lane.changedRustFiles.length > 0) {
    steps.push({
      area: "rustfmt",
      kind: "light",
      commands: [["rustfmt", "--edition", "2024", "--check", "--config", "skip_children=true", "--", ...lane.changedRustFiles]],
    });
  }
  if (lane.touchedCrates.length > 0) {
    steps.push({ area: "rust-workspace", kind: "rust", commands: buildRustVerifyBatches(lane.touchedCrates) });
  }
  if (lane.needsCargoDeny) {
    steps.push({ area: "cargo-deny", kind: "light", commands: [["cargo", "deny", "--config", "security/deny.toml", "check"]] });
  }
  if (lane.needsArchCheck) {
    steps.push({ area: "architecture", kind: "light", commands: [["node", "scripts/check-architecture.mjs"]] });
  }
  const claimed = new Map(areas.map((area) => [area, []]));
  for (const file of lane.changedFiles) {
    const owner = areas.find((area) => area.match.test(file) && !area.ignore?.test(file));
    if (owner) claimed.get(owner).push(file);
  }
  for (const [area, files] of claimed) {
    if (files.length > 0) steps.push(...areaSteps(root, area, files, lane.changedFiles));
  }
  return withoutRepeats(steps);
}

// Two areas can share a command (the root web suite): run it once, in the first step that has it.
function withoutRepeats(steps) {
  const seen = new Set();
  return steps
    .map((step) => ({
      ...step,
      commands: step.commands.filter((args) => {
        const key = JSON.stringify(args);
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      }),
    }))
    .filter((step) => step.commands.length > 0);
}

export function formatPlan(steps) {
  if (steps.length === 0) return "No gates for these changes.";
  return steps.map((step) => [`# ${step.area}`, ...step.commands.map((args) => args.join(" "))].join("\n")).join("\n");
}
