// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import * as esbuild from "esbuild";

import { STATIC_MDM_OUTPUTS, renderBrowserMdmTemplate } from "../mdm/render-mdm.mjs";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = resolve(SCRIPT_DIR, "..");
const REPO_ROOT = resolve(EXT_ROOT, "../..");
const DIST_ROOT = resolve(EXT_ROOT, "dist");
const PACKAGE_VERSION = JSON.parse(readFileSync(resolve(EXT_ROOT, "package.json"), "utf8")).version;
const disclosure = JSON.parse(readFileSync(resolve(EXT_ROOT, "data/disclosure.json"), "utf8"));
// The logo named by the brand manifest's [assets], written by grdr-interface-gen.
const BRAND_ASSETS = JSON.parse(
  readFileSync(resolve(REPO_ROOT, "contracts/interface/generated/brand-assets.json"), "utf8"),
);
const BRAND_MARK = "assets/brand-mark.png";

async function loadLucideModeIcons() {
  const req = createRequire(import.meta.url);
  const lucideCjs = req.resolve("lucide-react");
  const iconsDir = resolve(dirname(lucideCjs), "../esm/icons");
  const mapping = {
    off: "circle-off.mjs",
    watch: "eye.mjs",
    ask: "hand.mjs",
    block: "ban.mjs",
  };
  const result = {};
  for (const [mode, file] of Object.entries(mapping)) {
    const mod = await import(pathToFileURL(resolve(iconsDir, file)).href);
    result[mode] = mod.__iconData?.node ?? [];
  }
  return result;
}

function createVirtualAssetsPlugin(modules) {
  return {
    name: "grdr-virtual-assets",
    setup(build) {
      build.onResolve({ filter: /^virtual:grdr-/ }, (args) => {
        const name = args.path.slice("virtual:".length);
        return Object.hasOwn(modules, name) ? { path: name, namespace: "grdr-virtual" } : undefined;
      });
      build.onLoad({ filter: /.*/, namespace: "grdr-virtual" }, (args) => ({
        contents: modules[args.path],
        loader: "json",
      }));
    },
  };
}

function uniqueSorted(values) {
  return [...new Set(values)].sort();
}

function matchHost(pattern) {
  const host = /^https:\/\/(\*\.)?([a-z0-9.-]+)\/[\w./-]*\*?$/.exec(pattern);
  if (!host) throw new Error(`GRDR-EXT-0910 Invalid catalogue match ${pattern}`);
  return { wildcard: Boolean(host[1]), domain: host[2] };
}

function getContentMatches(destinations, tenants) {
  const headerOnlyHosts = tenants.providers.flatMap((provider) => provider.headerOnlyHosts ?? []);
  const matches = uniqueSorted(destinations.destinations.flatMap((dest) => dest.contentScriptMatches));
  for (const pattern of matches) {
    const { wildcard, domain } = matchHost(pattern);
    if (headerOnlyHosts.some((host) => host === domain || (wildcard && host.endsWith(`.${domain}`)))) {
      throw new Error(`GRDR-EXT-0911 Header-only host in content-script match ${pattern}`);
    }
  }
  return matches;
}

export function buildTargetManifest(target, destinationsCatalog, tenantCatalog) {
  const aiContentMatches = getContentMatches(destinationsCatalog, tenantCatalog);
  const hostPermissions = uniqueSorted([
    ...aiContentMatches,
    ...tenantCatalog.providers.flatMap((p) => p.headerMatches),
  ].map((pattern) => {
    const { wildcard, domain } = matchHost(pattern);
    return `https://${wildcard ? "*." : ""}${domain}/*`;
  }));

  const base = {
    manifest_version: 3,
    name: "__MSG_extTitle__",
    description: "__MSG_extDescription__",
    version: PACKAGE_VERSION,
    default_locale: "en",
    icons: {
      "16": `ui/${BRAND_MARK}`,
      "48": `ui/${BRAND_MARK}`,
      "128": `ui/${BRAND_MARK}`,
    },
    action: {
      default_title: "Guardrails ADR",
      default_popup: "ui/popup.html",
      default_icon: {
        "16": `ui/${BRAND_MARK}`,
        "48": `ui/${BRAND_MARK}`,
      },
    },
    options_ui: {
      page: "ui/options.html",
      open_in_tab: true,
    },
    permissions: [
      "alarms", "declarativeNetRequest", "nativeMessaging", "scripting", "storage",
      ...(target === "firefox" ? [] : ["identity", "identity.email"]),
    ],
    host_permissions: hostPermissions,
    storage: {
      managed_schema: "managed_schema.json",
    },
    content_scripts: [
      {
        matches: aiContentMatches,
        js: ["content/bridge.js"],
        run_at: "document_start",
        world: "ISOLATED",
      },
    ],
    content_security_policy: {
      extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'none';",
    },
  };

  if (target === "firefox") {
    return {
      ...base,
      background: {
        scripts: ["background/service-worker.js"],
        type: "module",
      },
      browser_specific_settings: {
        gecko: {
          id: "adr@guardrails.dev",
          strict_min_version: "140.0",
          data_collection_permissions: {
            required: uniqueSorted(disclosure.sent.flatMap((entry) => entry.firefox)),
          },
        },
        gecko_android: { strict_min_version: "142.0" },
      },
    };
  }

  return {
    ...base,
    background: {
      service_worker: "background/service-worker.js",
      type: "module",
    },
  };
}

export async function buildAll() {
  const destinations = JSON.parse(
    readFileSync(resolve(EXT_ROOT, "data/ai-destinations.json"), "utf8"),
  );
  const tenantProviders = JSON.parse(
    readFileSync(resolve(EXT_ROOT, "data/tenant-providers.json"), "utf8"),
  );

  const cargoTargetDir = process.env.CARGO_TARGET_DIR
    ? resolve(process.env.CARGO_TARGET_DIR)
    : resolve(EXT_ROOT, "wasm-core/target");
  const wasmBin = resolve(cargoTargetDir, "wasm32-unknown-unknown/release/grdr_browser_wasm.wasm");
  if (!existsSync(wasmBin)) {
    throw new Error(
      `GRDR-EXT-0902 Built Wasm binary missing at ${wasmBin}; run the build:wasm script first`,
    );
  }
  const tokensCss = resolve(REPO_ROOT, "web/packages/tokens/src/tokens.css");
  const markPng = resolve(REPO_ROOT, BRAND_ASSETS.logo_light);

  const virtualPlugin = createVirtualAssetsPlugin({
    "grdr-disclosure": JSON.stringify({
      ...disclosure,
      watchedMatches: getContentMatches(destinations, tenantProviders),
    }),
    "grdr-lucide-modes": JSON.stringify(await loadLucideModeIcons()),
    "grdr-tokens": readFileSync(resolve(REPO_ROOT, "contracts/interface/tokens.json"), "utf8"),
    "grdr-ext-meta": JSON.stringify({ version: PACKAGE_VERSION }),
  });

  rmSync(DIST_ROOT, { recursive: true, force: true });
  mkdirSync(DIST_ROOT, { recursive: true });

  const libOutDir = resolve(DIST_ROOT, "lib");
  mkdirSync(libOutDir, { recursive: true });
  await esbuild.build({
    entryPoints: [
      resolve(EXT_ROOT, "src/wasm-host.ts"),
      resolve(EXT_ROOT, "src/native-protocol.ts"),
      resolve(EXT_ROOT, "src/dnr-compiler.ts"),
      resolve(EXT_ROOT, "src/content-page-hook.ts"),
      resolve(EXT_ROOT, "src/content-bridge.ts"),
      resolve(EXT_ROOT, "src/service-worker.ts"),
      resolve(EXT_ROOT, "src/ui-i18n.ts"),
    ],
    outdir: libOutDir,
    bundle: true,
    format: "esm",
    platform: "neutral",
    target: "es2022",
    outExtension: { ".js": ".mjs" },
    plugins: [virtualPlugin],
  });

  const targets = ["chrome", "edge", "firefox"];
  const tokensBundle = resolve(DIST_ROOT, "tokens");
  await esbuild.build({
    entryPoints: [tokensCss],
    outdir: tokensBundle,
    bundle: true,
    assetNames: "assets/fonts/[name]-[hash]",
    loader: { ".woff": "file", ".woff2": "file" },
  });

  for (const target of targets) {
    const outDir = resolve(DIST_ROOT, target);
    mkdirSync(resolve(outDir, "background"), { recursive: true });
    mkdirSync(resolve(outDir, "content"), { recursive: true });
    mkdirSync(resolve(outDir, "ui/assets"), { recursive: true });
    mkdirSync(resolve(outDir, "wasm"), { recursive: true });

    await esbuild.build({
      entryPoints: [resolve(EXT_ROOT, "src/background.ts")],
      outfile: resolve(outDir, "background/service-worker.js"),
      bundle: true,
      format: "esm",
      platform: "browser",
      target: "es2022",
      plugins: [virtualPlugin],
    });

    await esbuild.build({
      entryPoints: [resolve(EXT_ROOT, "src/content-page-hook.ts")],
      outfile: resolve(outDir, "content/page-hook.js"),
      bundle: true,
      format: "iife",
      platform: "browser",
      target: "es2022",
      plugins: [virtualPlugin],
    });

    await esbuild.build({
      entryPoints: [resolve(EXT_ROOT, "src/content-bridge.ts")],
      outfile: resolve(outDir, "content/bridge.js"),
      bundle: true,
      format: "iife",
      platform: "browser",
      target: "es2022",
      plugins: [virtualPlugin],
    });

    await esbuild.build({
      entryPoints: [resolve(EXT_ROOT, "src/ui-popup.ts")],
      outfile: resolve(outDir, "ui/ui-popup.js"),
      bundle: true,
      format: "esm",
      platform: "browser",
      target: "es2022",
      plugins: [virtualPlugin],
    });

    await esbuild.build({
      entryPoints: [resolve(EXT_ROOT, "src/ui-options.ts")],
      outfile: resolve(outDir, "ui/ui-options.js"),
      bundle: true,
      format: "esm",
      platform: "browser",
      target: "es2022",
      plugins: [virtualPlugin],
    });

    copyFileSync(wasmBin, resolve(outDir, "wasm/grdr_browser_wasm.wasm"));
    copyFileSync(resolve(EXT_ROOT, "ui/popup.html"), resolve(outDir, "ui/popup.html"));
    copyFileSync(resolve(EXT_ROOT, "ui/options.html"), resolve(outDir, "ui/options.html"));
    copyFileSync(resolve(EXT_ROOT, "ui/ui-common.css"), resolve(outDir, "ui/ui-common.css"));
    cpSync(tokensBundle, resolve(outDir, "ui"), { recursive: true });
    copyFileSync(markPng, resolve(outDir, `ui/${BRAND_MARK}`));
    copyFileSync(
      resolve(EXT_ROOT, "manifests/managed_schema.json"),
      resolve(outDir, "managed_schema.json"),
    );
    cpSync(resolve(EXT_ROOT, "_locales"), resolve(outDir, "_locales"), { recursive: true });

    const manifest = buildTargetManifest(target, destinations, tenantProviders);
    writeFileSync(
      resolve(outDir, "manifest.json"),
      `${JSON.stringify(manifest, null, 2)}\n`,
      "utf8",
    );
  }

  const mdmOutDir = resolve(DIST_ROOT, "mdm");
  for (const [format, rel] of STATIC_MDM_OUTPUTS) {
    const outFile = resolve(mdmOutDir, rel);
    mkdirSync(dirname(outFile), { recursive: true });
    writeFileSync(outFile, `${renderBrowserMdmTemplate(format)}\n`, "utf8");
  }

  console.log(`browser-ext build complete: ${targets.join(", ")} -> ${DIST_ROOT}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await buildAll();
}
