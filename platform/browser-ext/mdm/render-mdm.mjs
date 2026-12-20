// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const NATIVE_HOST_DECLARATION = JSON.parse(
  readFileSync(resolve(SCRIPT_DIR, "../../../contracts/browser/native-messaging-host.json"), "utf8"),
);
export const DEFAULT_CHROME_EXTENSION_ID = NATIVE_HOST_DECLARATION.allowed_extensions.chrome[0];
export const DEFAULT_EDGE_EXTENSION_ID = NATIVE_HOST_DECLARATION.allowed_extensions.edge[0];
export const DEFAULT_FIREFOX_EXTENSION_ID = NATIVE_HOST_DECLARATION.allowed_extensions.firefox[0];
export const DEFAULT_NATIVE_HOST_NAME = NATIVE_HOST_DECLARATION.host_name;
const PACKAGE_VERSION = JSON.parse(readFileSync(resolve(SCRIPT_DIR, "../package.json"), "utf8")).version;
const DESTINATIONS_CATALOG = JSON.parse(
  readFileSync(resolve(SCRIPT_DIR, "../data/ai-destinations.json"), "utf8"),
);
const TENANT_PROVIDERS = new Map(
  JSON.parse(readFileSync(resolve(SCRIPT_DIR, "../data/tenant-providers.json"), "utf8"))
    .providers.map((provider) => [provider.id, provider]),
);
const MANAGED_STORAGE_FORMATS = new Set([
  "chrome_enterprise",
  "edge_enterprise",
  "firefox_policies",
  "hexnode_policy",
]);
const CHROMIUM_ID_RE = /^[a-p]{32}$/;

function requireChromiumId(id, browser) {
  if (!CHROMIUM_ID_RE.test(id)) {
    throw new Error(
      `GRDR-EXT-0914 A 32-character Chromium extension ID (a-p) is required for ${browser} (--${browser}-id)`,
    );
  }
  return id;
}

function requireFirefoxId(id) {
  if (!id) {
    throw new Error("GRDR-EXT-0914 A Firefox extension ID is required (--firefox-id)");
  }
  return id;
}

export function xmlEscape(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function validateMirrorOrigin(origin) {
  const raw = typeof origin === "string" ? origin.trim() : "";
  if (!raw) throw new Error("GRDR-EXT-0904 A mirror origin is required (--origin)");
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("GRDR-EXT-0904 Invalid mirror origin");
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new Error(
      `GRDR-EXT-0905 Unsafe mirrorOrigin scheme (${parsed.protocol}); use https or loopback http`,
    );
  }
  if (parsed.username || parsed.password || parsed.pathname !== "/" || parsed.search || parsed.hash) {
    throw new Error("GRDR-EXT-0904 Specify only the mirror scheme, host and optional port");
  }
  return parsed.origin;
}

function getCopilotAllowHosts() {
  const copilot = (DESTINATIONS_CATALOG.destinations || []).find(
    (d) => d.id === "m365-copilot",
  );
  return copilot?.hosts ?? ["copilot.microsoft.com", "m365.cloud.microsoft"];
}

function parseTenantFlags(flags, initial = {}) {
  const merged = {};
  for (const [provider, tokens] of Object.entries(initial)) {
    merged[provider] = Array.isArray(tokens) ? [...tokens] : tokens;
  }
  for (const entry of flags) {
    const eq = entry.indexOf("=");
    if (eq <= 0 || eq === entry.length - 1) {
      throw new Error("GRDR-EXT-0913 Invalid --tenant value; use <provider>=<tenant-id>");
    }
    const provider = entry.slice(0, eq).trim();
    const token = entry.slice(eq + 1);
    if (!provider || !token) {
      throw new Error("GRDR-EXT-0913 Invalid --tenant value; use <provider>=<tenant-id>");
    }
    if (!Array.isArray(merged[provider])) {
      merged[provider] = [];
    }
    merged[provider].push(token);
  }
  return merged;
}

function validateTenantRestrictions(restrictions) {
  if (!restrictions || typeof restrictions !== "object" || Array.isArray(restrictions) ||
      Object.keys(restrictions).length === 0) {
    throw new Error("GRDR-EXT-0913 A non-empty tenant restriction map is required (--tenant or --tenant-file)");
  }
  for (const [id, tokens] of Object.entries(restrictions)) {
    const provider = TENANT_PROVIDERS.get(id);
    if (!provider) throw new Error("GRDR-EXT-0913 Unknown tenant restriction provider");
    if (!Array.isArray(tokens) || tokens.length === 0 || tokens.some((token) =>
      typeof token !== "string" || !/^[!-~]+$/.test(token) ||
      token.includes(provider.multiValueSeparator) ||
      (provider.omitConsumerAccountsHeader && token.toLowerCase() === "consumer_accounts")
    )) {
      throw new Error(`GRDR-EXT-0913 Invalid tenant restriction values for ${id}`);
    }
  }
  return restrictions;
}

function buildManagedStoragePayload(opts, origin) {
  const organizationId = typeof opts.orgId === "string" ? opts.orgId.trim() : "";
  if (!organizationId) throw new Error("GRDR-EXT-0912 An organisation ID is required (--org)");
  return {
    organizationId,
    profileScope: opts.profileScope,
    organizationDomain: opts.organizationDomain,
    serverOrigin: origin,
    ...(typeof opts.failClosedOnDegraded === "boolean"
      ? { failClosedOnDegraded: opts.failClosedOnDegraded }
      : {}),
    blockAnonymousSessions: opts.blockAnonymousSessions !== false,
    tenantRestrictions: validateTenantRestrictions(opts.tenantRestrictions),
    appModes: opts.appModes,
  };
}

export function renderBrowserMdmArtifact(format, options = {}) {
  const mirrorOrigin = validateMirrorOrigin(options.mirrorOrigin);
  const managed = MANAGED_STORAGE_FORMATS.has(format)
    ? buildManagedStoragePayload(options, mirrorOrigin)
    : undefined;
  return formatBrowserMdmArtifact(format, options, mirrorOrigin, managed);
}

export function renderBrowserMdmTemplate(format) {
  return formatBrowserMdmArtifact(
    format,
    { nativeHostPathWin: "<required-host-path>", nativeHostPathUnix: "<required-host-path>" },
    "<required-origin>",
    { organizationId: null, serverOrigin: null, tenantRestrictions: {} },
  );
}

function formatBrowserMdmArtifact(format, options, mirrorOrigin, managed) {
  const chromeId = String(options.chromeExtensionId ?? DEFAULT_CHROME_EXTENSION_ID ?? "").trim();
  const edgeId = String(options.edgeExtensionId ?? DEFAULT_EDGE_EXTENSION_ID ?? "").trim();
  const firefoxId = String(options.firefoxExtensionId ?? DEFAULT_FIREFOX_EXTENSION_ID ?? "").trim();
  const version = String(options.extensionVersion || PACKAGE_VERSION).trim();
  const crxUpdateUrl = `${mirrorOrigin}/extensions/chrome-update.xml`;
  const crxDownloadUrl = `${mirrorOrigin}/extensions/guardrails-chrome-${version}.crx`;
  const firefoxXpiUrl = `${mirrorOrigin}/extensions/guardrails-firefox-${version}.xpi`;
  const hostPathWin = String(
    options.nativeHostPathWin || "C:\\Program Files\\Guardrails\\grdr-hook.exe",
  );
  const hostPathUnix = String(options.nativeHostPathUnix || NATIVE_HOST_DECLARATION.install_targets.linux.binary_path);

  switch (format) {
    case "chrome_enterprise": {
      const id = requireChromiumId(chromeId, "chrome");
      return JSON.stringify(
        {
          schema: "grdr.mdm.chrome_enterprise.v1",
          notes:
            "Merge ExtensionSettings keys additively under HKLM\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionSettings without overwriting unrelated third-party extension entries.",
          policies: {
            ExtensionSettings: {
              [id]: {
                installation_mode: "force_installed",
                update_url: crxUpdateUrl,
                override_update_url: true,
                toolbar_pin: "force_pinned",
                blocked_install_message:
                  "Guardrails browser policy is managed by your security administrator.",
              },
            },
            RemoteDebuggingAllowed: false,
            DeveloperToolsAvailability: 2,
            IncognitoModeAvailability: 1,
            GeminiActOnWebSettings: 1,
            ManagedStorage: {
              [id]: managed,
            },
          },
        },
        null,
        2,
      );
    }

    case "edge_enterprise": {
      const id = requireChromiumId(edgeId, "edge");
      return JSON.stringify(
        {
          schema: "grdr.mdm.edge_enterprise.v1",
          notes:
            "Apply under HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge and preserve existing non-Guardrails ExtensionSettings entries.",
          policies: {
            ExtensionSettings: {
              [id]: {
                installation_mode: "force_installed",
                update_url: crxUpdateUrl,
                override_update_url: true,
                toolbar_pin: "force_pinned",
              },
            },
            RemoteDebuggingAllowed: false,
            InPrivateModeAvailability: 1,
            AgentProfileEnabled: false,
            CopilotBrowserUseAllowList: getCopilotAllowHosts(),
            CopilotBrowserUseBlockList: ["*"],
            ManagedStorage: {
              [id]: managed,
            },
          },
        },
        null,
        2,
      );
    }

    case "chrome_update_xml": {
      const id = requireChromiumId(chromeId, "chrome");
      return [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<gupdate xmlns="http://www.google.com/update2/response" protocol="2.0">',
        '  <app appid="' + xmlEscape(id) + '">',
        '    <updatecheck codebase="' +
          xmlEscape(crxDownloadUrl) +
          '" version="' +
          xmlEscape(version) +
          '" />',
        "  </app>",
        "</gupdate>",
      ].join("\n");
    }

    case "firefox_policies": {
      const id = requireFirefoxId(firefoxId);
      return JSON.stringify(
        {
          policies: {
            ExtensionSettings: {
              [id]: {
                installation_mode: "force_installed",
                install_url: firefoxXpiUrl,
                private_browsing: true,
              },
            },
            DisableDeveloperTools: true,
            "3rdparty": {
              Extensions: {
                [id]: managed,
              },
            },
          },
        },
        null,
        2,
      );
    }

    case "firefox_admx":
      return [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<policyDefinitions xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" revision="1.0" schemaVersion="1.0" xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions">',
        "  <policyNamespaces>",
        '    <target prefix="guardrailsfirefox" namespace="Guardrails.Policies.Firefox" />',
        '    <using prefix="windows" namespace="Microsoft.Policies.Windows" />',
        "  </policyNamespaces>",
        '  <resources minRequiredRevision="1.0" />',
        "  <categories>",
        '    <category name="GuardrailsBrowser" displayName="$(string.GuardrailsBrowser)" />',
        "  </categories>",
        "  <policies>",
        '    <policy name="ForceInstallExtensionSettings" class="Machine" displayName="$(string.ForceInstallExtensionSettings)" explainText="$(string.ForceInstallExtensionSettings_Help)" key="SOFTWARE\\Policies\\Mozilla\\Firefox" valueName="ExtensionSettings">',
        '      <parentCategory ref="GuardrailsBrowser" />',
        '      <supportedOn ref="windows:SUPPORTED_WindowsVista" />',
        "      <elements>",
        '        <multiText id="ExtensionSettingsJson" valueName="ExtensionSettings" />',
        "      </elements>",
        "    </policy>",
        "  </policies>",
        "</policyDefinitions>",
      ].join("\n");

    case "firefox_adml": {
      const id = requireFirefoxId(firefoxId);
      return [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<policyDefinitionResources xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" revision="1.0" schemaVersion="1.0" xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions">',
        "  <displayName>Guardrails ADR Firefox Extension Policy</displayName>",
        "  <description>Configures force-installed Guardrails ADR browser extension and hardened developer settings for Mozilla Firefox.</description>",
        "  <resources>",
        "    <stringTable>",
        '      <string id="GuardrailsBrowser">Guardrails Browser Protection</string>',
        '      <string id="ForceInstallExtensionSettings">Force-install Guardrails ADR Firefox Extension</string>',
        '      <string id="ForceInstallExtensionSettings_Help">Install ' +
          xmlEscape(id) +
          " from " +
          xmlEscape(firefoxXpiUrl) +
          " via Mozilla ExtensionSettings policy.</string>",
        "    </stringTable>",
        "  </resources>",
        "</policyDefinitionResources>",
      ].join("\n");
    }

    case "macos_mobileconfig": {
      const ffId = requireFirefoxId(firefoxId);
      const chromePayload = chromeId
        ? [
            "    <dict>",
            "      <key>PayloadType</key><string>com.google.Chrome</string>",
            "      <key>PayloadIdentifier</key><string>dev.guardrails.browser.chrome</string>",
            "      <key>PayloadUUID</key><string>7f9a8d2c-2b4d-4d8a-9c5e-100000000001</string>",
            "      <key>PayloadVersion</key><integer>1</integer>",
            "      <key>ExtensionInstallForcelist</key>",
            "      <array>",
            "        <string>" +
              xmlEscape(requireChromiumId(chromeId, "chrome")) +
              ";" +
              xmlEscape(crxUpdateUrl) +
              "</string>",
            "      </array>",
            "      <key>RemoteDebuggingAllowed</key><false/>",
            "      <key>DeveloperToolsAvailability</key><integer>2</integer>",
            "      <key>IncognitoModeAvailability</key><integer>1</integer>",
            "    </dict>",
          ]
        : [];
      return [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0">',
        "<dict>",
        "  <key>PayloadContent</key>",
        "  <array>",
        ...chromePayload,
        "    <dict>",
        "      <key>PayloadType</key><string>org.mozilla.firefox</string>",
        "      <key>PayloadIdentifier</key><string>dev.guardrails.browser.firefox</string>",
        "      <key>PayloadUUID</key><string>7f9a8d2c-2b4d-4d8a-9c5e-100000000002</string>",
        "      <key>PayloadVersion</key><integer>1</integer>",
        "      <key>EnterprisePoliciesEnabled</key><true/>",
        "      <key>ExtensionSettings</key>",
        "      <dict>",
        "        <key>" + xmlEscape(ffId) + "</key>",
        "        <dict>",
        "          <key>installation_mode</key><string>force_installed</string>",
        "          <key>install_url</key><string>" + xmlEscape(firefoxXpiUrl) + "</string>",
        "          <key>private_browsing</key><true/>",
        "        </dict>",
        "      </dict>",
        "    </dict>",
        "  </array>",
        "  <key>PayloadDisplayName</key><string>Guardrails Browser Extension Policy</string>",
        "  <key>PayloadIdentifier</key><string>dev.guardrails.browser.profile</string>",
        "  <key>PayloadType</key><string>Configuration</string>",
        "  <key>PayloadUUID</key><string>7f9a8d2c-2b4d-4d8a-9c5e-100000000000</string>",
        "  <key>PayloadVersion</key><integer>1</integer>",
        "</dict>",
        "</plist>",
      ].join("\n");
    }

    case "intune_oma_uri": {
      const settings = [];
      if (chromeId) {
        const chromeSettingsJson = xmlEscape(
          JSON.stringify({
            [requireChromiumId(chromeId, "chrome")]: {
              installation_mode: "force_installed",
              update_url: crxUpdateUrl,
              override_update_url: true,
            },
          }),
        );
        settings.push({
          name: "Chrome Force-Install Guardrails Extension (ExtensionSettings)",
          omaUri:
            "./Device/Vendor/MSFT/Policy/Config/Chrome~Policy~googlechrome~Extensions/ExtensionSettings",
          dataType: "String",
          value: '<enabled/><data id="ExtensionSettings" value=\'' + chromeSettingsJson + "'/>",
        });
      }
      if (edgeId) {
        const edgeSettingsJson = xmlEscape(
          JSON.stringify({
            [requireChromiumId(edgeId, "edge")]: {
              installation_mode: "force_installed",
              update_url: crxUpdateUrl,
              override_update_url: true,
            },
          }),
        );
        settings.push({
          name: "Edge Force-Install Guardrails Extension (ExtensionSettings)",
          omaUri:
            "./Device/Vendor/MSFT/Policy/Config/Edge~Policy~microsoft_edge~Extensions/ExtensionSettings",
          dataType: "String",
          value: '<enabled/><data id="ExtensionSettings" value=\'' + edgeSettingsJson + "'/>",
        });
      }
      if (chromeId) {
        settings.push({
          name: "Disable Chrome Remote Debugging",
          omaUri:
            "./Device/Vendor/MSFT/Policy/Config/Chrome~Policy~googlechrome/RemoteDebuggingAllowed",
          dataType: "String",
          value: "<disabled/>",
        });
      }
      return JSON.stringify(
        {
          schema: "grdr.mdm.intune_oma_uri.v1",
          settings,
          ...(chromeId
            ? {
                nativeMessagingRegistryKeyWin: `HKLM\\SOFTWARE\\Google\\Chrome\\NativeMessagingHosts\\${DEFAULT_NATIVE_HOST_NAME}`,
              }
            : {}),
          nativeHostExecutableWin: hostPathWin,
        },
        null,
        2,
      );
    }

    case "hexnode_policy": {
      const ffId = requireFirefoxId(firefoxId);
      return JSON.stringify(
        {
          schema: "grdr.mdm.hexnode.v1",
          profileName: "Guardrails ADR Browser Protection",
          ...(chromeId
            ? { chromeExtensionForcelist: [`${requireChromiumId(chromeId, "chrome")};${crxUpdateUrl}`] }
            : {}),
          ...(edgeId
            ? { edgeExtensionForcelist: [`${requireChromiumId(edgeId, "edge")};${crxUpdateUrl}`] }
            : {}),
          firefoxExtensionId: ffId,
          firefoxXpiUrl,
          managedConfiguration: managed,
        },
        null,
        2,
      );
    }

    case "native_messaging_chrome": {
      const id = requireChromiumId(chromeId, "chrome");
      return JSON.stringify(
        {
          name: DEFAULT_NATIVE_HOST_NAME,
          description: NATIVE_HOST_DECLARATION.description,
          path: hostPathUnix,
          type: "stdio",
          allowed_origins: [`chrome-extension://${id}/`],
        },
        null,
        2,
      );
    }

    case "native_messaging_edge": {
      const id = requireChromiumId(edgeId, "edge");
      return JSON.stringify(
        {
          name: DEFAULT_NATIVE_HOST_NAME,
          description: NATIVE_HOST_DECLARATION.description,
          path: hostPathUnix,
          type: "stdio",
          allowed_origins: [`chrome-extension://${id}/`],
        },
        null,
        2,
      );
    }

    case "native_messaging_firefox": {
      const id = requireFirefoxId(firefoxId);
      return JSON.stringify(
        {
          name: DEFAULT_NATIVE_HOST_NAME,
          description: NATIVE_HOST_DECLARATION.description,
          path: hostPathUnix,
          type: "stdio",
          allowed_extensions: [id],
        },
        null,
        2,
      );
    }

    default:
      throw new Error(`GRDR-EXT-0903 Unsupported MDM template format: ${format}`);
  }
}

export const STATIC_MDM_OUTPUTS = [
  ...(DEFAULT_CHROME_EXTENSION_ID
    ? [
        ["chrome_enterprise", "chrome-enterprise.json"],
        ["chrome_update_xml", "chrome-update-manifest.xml"],
      ]
    : []),
  ...(DEFAULT_EDGE_EXTENSION_ID ? [["edge_enterprise", "edge-enterprise.json"]] : []),
  ["firefox_policies", "firefox-policies.json"],
  ["firefox_admx", "mozilla-grdr-browser.admx"],
  ["firefox_adml", "en-US/mozilla-grdr-browser.adml"],
  ["macos_mobileconfig", "jamf-macos.mobileconfig"],
  ["intune_oma_uri", "intune-oma-uri.json"],
  ["hexnode_policy", "hexnode-policy.json"],
  ...(DEFAULT_CHROME_EXTENSION_ID
    ? [["native_messaging_chrome", "grdr.browser.native-messaging.chrome.json"]]
    : []),
  ...(DEFAULT_EDGE_EXTENSION_ID
    ? [["native_messaging_edge", "grdr.browser.native-messaging.edge.json"]]
    : []),
  ["native_messaging_firefox", "grdr.browser.native-messaging.firefox.json"],
];

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const { values } = parseArgs({
      options: {
        format: { type: "string", default: "chrome_enterprise" },
        origin: { type: "string" },
        org: { type: "string" },
        "chrome-id": { type: "string" },
        "edge-id": { type: "string" },
        "firefox-id": { type: "string" },
        "profile-scope": { type: "string" },
        "organization-domain": { type: "string" },
        tenant: { type: "string", multiple: true },
        "tenant-file": { type: "string" },
      },
    });
    let tenantRestrictions;
    if (values["tenant-file"] !== undefined) {
      try {
        tenantRestrictions = JSON.parse(readFileSync(values["tenant-file"], "utf8"));
      } catch {
        throw new Error("GRDR-EXT-0913 Could not read a JSON tenant restriction map from --tenant-file");
      }
    }
    if (values.tenant?.length) {
      if (tenantRestrictions !== undefined && (!tenantRestrictions || typeof tenantRestrictions !== "object" || Array.isArray(tenantRestrictions))) {
        throw new Error("GRDR-EXT-0913 A non-empty tenant restriction map is required (--tenant or --tenant-file)");
      }
      tenantRestrictions = parseTenantFlags(values.tenant, tenantRestrictions);
    }
    const output = renderBrowserMdmArtifact(values.format, {
      mirrorOrigin: values.origin,
      orgId: values.org,
      chromeExtensionId: values["chrome-id"],
      edgeExtensionId: values["edge-id"],
      firefoxExtensionId: values["firefox-id"],
      profileScope: values["profile-scope"],
      organizationDomain: values["organization-domain"],
      tenantRestrictions,
    });
    process.stdout.write(`${output}\n`);
  } catch (error) {
    const message = error.message.startsWith("GRDR-EXT-")
      ? error.message
      : "GRDR-EXT-0914 Supply valid renderer flags and values";
    process.stderr.write(`${message}\n`);
    process.exitCode = 1;
  }
}
