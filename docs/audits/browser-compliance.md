---
id: audit-browser-compliance
type: explanation
personas:
  - operator
  - auditor
  - contributor
shapes:
  - self-hosted
  - standalone
  - embedded
  - msp
covers:
  - audit
  - browser
  - tenant-restriction
owner_squad: gateway
stability: beta
title: Browser Extension and AI Account Compliance Audit
---

# Browser extension and AI account compliance audit

Flow 11 of the audit epic #202, tracked in #222. Scope: the browser extension under `platform/browser-ext/`, managed-browser deployment for Chrome, Edge and Firefox, tenant restrictions, personal versus organisation AI accounts, AI account settings (training, memory and data sharing), tamper and removal detection, privacy for personal browsing, and how browser findings reach the console.

The owner's example for this flow: a person signed in to a personal Claude account instead of the organisation's, or Claude account settings in the browser left in an unsafe state. The same applies to ChatGPT, Gemini and Copilot.

## Verdict

The extension has a solid floor: a Wasm policy engine, upload and secret checks on six AI sites, WebMCP wrapping, and tenant-restriction headers compiled to `declarativeNetRequest` `set` rules. It does not yet do the job this audit is about. It cannot tell a personal account from an organisation account, it reads no account settings, it reports nothing anyone outside the browser can see, nobody learns when it is removed or disabled, and the shipped deployment files cannot install it because they name an extension id that cannot exist. The console's Browser AI page edits a list that exists only in demo data and never reaches a browser, and the extension's own options page renders blank.

## Environment and what was run

Host: Windows 11 Pro (x64). Docker Desktop's engine was not running, and WSL Ubuntu-24.04 had no browser or Node, so the browser runs used Playwright's bundled Chromium on Windows. No VM was used; the force-install and managed-policy steps on a domain-joined or MDM-enrolled machine were checked by reading the templates and comparing them with the built extension, not by enrolling a machine.

| Step | Command or method | Ran or read |
|---|---|---|
| Build the Wasm policy core | `cargo build --release --target wasm32-unknown-unknown` in `platform/browser-ext/wasm-core` | Ran: built in 58 s |
| Install web dependencies | `pnpm --dir web install --frozen-lockfile` | Ran |
| Build Chrome, Edge and Firefox packages | `node platform/browser-ext/scripts/build.mjs` | Ran: all three targets built |
| Unit tests | `node --test platform/browser-ext/tests/browser-ext.test.mjs` | Ran: 14 of 14 pass |
| Hand install in a real browser | Playwright Chromium, `--load-extension=dist/chrome`, then the service worker, popup, options page, claude.ai and chatgpt.com | Ran (headless Chromium) |
| Server browser policies | `grdr-server --memory` with and without `--demo-seed`, `ListBrowserPolicies` and `GET /extensions/chrome-update.xml` with a console token | Ran |
| Managed install by policy | `mdm/*.json`, `render-mdm.mjs`, native-messaging manifests compared against the built manifest and extension id | Read and compared |
| Native host | `programs/grdr-hook` source and CLI flags | Read |
| Endpoint inventory of browsers and extensions | `crates/grdr-sensor-*`, `programs/grdr-daemon`, `crates/grdr-core` | Read (searched; none exists) |
| CI coverage | `.github/workflows/` | Read (searched; no extension job) |

### Results of the runs

The Playwright script and the controller probe live outside the repository (audit scratch); their observations:

- **Extension id is not stable.** The same `dist/chrome` build loaded from two folders got two ids, `nfjpbpccianplgecldhdkjcpleilinnp` and `mdimipkcnobjmegkpnjjkkfnnhaghmao`. The manifest has no `key`. Neither matches the 19-character `grdrkjhmpfghijklmno` in every deployment template.
- **Permissions.** The built manifest declares `declarativeNetRequest`, `nativeMessaging`, `storage`, `tabs` and 22 host permissions. `chrome.alarms` is undefined in the service worker; there is no heartbeat or uninstall URL.
- **Managed storage empty on a hand install.** `chrome.storage.managed.get(null)` returned `{}`. Running the built `ExtensionRuntimeController` with empty managed storage reported `organizationId: "org-corp-prod"`, `serverOrigin: "https://guardrails.internal:8443"`.
- **Tenant rules.** After start-up, `getDynamicRules()` held two rules only: block `||chatgpt.com/backend-anon/` and block `||individual.githubcopilot.com/`. No tenant headers, so personal accounts on every provider pass silently.
- **Native host.** Status `degraded`, `host_missing`, `GRDR-EXT-0104`.
- **Local floor works.** An upload of `prod.env` to `claude.ai` returned Verdict `step_up`, rule `browser.dlp.block-env-upload`, source `wasm_floor`. Counters went to `chrome.storage.session` only.
- **Options page and tab-opened popup are blank.** Both pages received `GRDR-EXT-0301 Tab context denied` from the service worker, then threw `TypeError: Cannot read properties of undefined (reading 'kind')` and rendered nothing. The build also omits the 40+ `@fontsource` stylesheets that `tokens.css` imports (`ERR_FILE_NOT_FOUND` each). Finding F16.
- **Page hook present.** On `claude.ai/login` and `chatgpt.com`, `window.fetch` was no longer native, so the main-world wrapper ran. Both sites served a bot challenge to headless Chromium, so no sign-in was attempted; account detection could not have been observed anyway because no code for it exists.
- **Server.** Without `--demo-seed`, `ListBrowserPolicies` returned `{"policies":[]}`. With it, five demo records with fixed counters (`events24h: 142`, `blocked24h: 11` on ChatGPT) and ChatGPT in Block while the extension defaults ChatGPT to Ask. `GET /extensions/chrome-update.xml` returned 404 in both cases.

## Walkthrough by step

### 1. Install by hand and by managed policy

- **By hand.** `dist/chrome` loads as an unpacked extension. With no managed policy it does not say it is unmanaged: `parseManagedConfig` falls back to `organizationId: "org-corp-prod"` and `serverOrigin: "https://guardrails.internal:8443"` (`src/service-worker-config.ts`), so a developer sees a fake organisation. Finding F5.
- **By policy.** The templates in `mdm/` (Chrome, Edge, Firefox, Intune, Jamf, Hexnode, ADMX) force-install `grdrkjhmpfghijklmno`, which is 19 characters. Chromium ids are 32 characters from `a` to `p`, and the build writes no `key`, so the id the browser assigns never matches. `ExtensionSettings`, the `3rdparty` managed-storage policy and the native-messaging `allowed_origins` are all keyed by that id, so all three silently do nothing. Finding F3.
- The update manifest and every template point at `https://guardrails.internal:8443/extensions/...`; the server has no such route (404 in the run), and no release job builds a signed CRX3 or XPI. Air-gapped sites have nothing to mirror. Finding F13.
- Templates fix hardening choices that should be the customer's: Chrome developer tools off (`DeveloperToolsAvailability: 2`), Firefox `DisableDeveloperTools`, Incognito and InPrivate off, Edge Copilot browser use blocked everywhere but three hosts. They also ship plausible sample tenant ids (`ws-corp-enterprise`, `corp.example`) that providers would enforce if deployed unchanged. Findings F5 and F7.
- Two MDM renderers exist: `render-mdm.mjs` for browser policy and `connect_mdm.rs` on the server, whose "include browser extension" option writes one `browser_extension = "enabled"` line and no browser policy. The design's `grdr mdm render --product browser` does not exist in the CLI. Finding F7.

### 2. Which AI account is signed in

Nothing in the extension reads the signed-in identity on any AI site. The only identity control is the provider tenant-restriction header:

| Provider | Header the extension sets | Works only when | What the user sees on refusal |
|---|---|---|---|
| Anthropic (Claude) | `anthropic-allowed-org-ids` | Enterprise plan or Console org, ids configured | Provider's 403 `tenant_restriction_violation` page |
| OpenAI (ChatGPT) | `ChatGPT-Allowed-Workspace-Id`, plus a block on `/backend-anon/` | Enterprise workspace, ids configured | Provider's page |
| Google (Gemini) | `X-GoogApps-Allowed-Domains` on all of `*.google.com` | Workspace domain configured | Google's page |
| Microsoft (Copilot) | `sec-Restrict-Tenant-Access-Policy` on the four sign-in hosts | Entra ID P1/P2 with a v2 policy | Microsoft's page |
| GitHub (Copilot) | `sec-GitHub-allowed-enterprise`, block on `individual.githubcopilot.com` | Enterprise Cloud | GitHub's page |

With no tenant ids configured, which is every hand install and any customer without those plans, a personal account passes with no signal. The Microsoft value is wrong for tenant restrictions v2: the compiler joins several values with a space, but v2 takes exactly one `<tenantId>:<policyGuid>` on all four hosts. Push Security, LayerX and Island classify the signed-in account per app and choose between monitor, warn with acknowledgement, block, and redirect to the corporate instance. Findings F1, F7 and F10.

### 3. Account settings that matter

No code reads any account setting. The settings an organisation would require, at the time of the audit:

| App | Setting | Risky value |
|---|---|---|
| Claude (Free, Pro, Max) | "Help improve Claude" (model training; five-year retention when on) | On |
| ChatGPT (personal plans) | Data controls, "Improve the model for everyone" | On (default) |
| Gemini | "Keep Activity" (formerly Gemini Apps Activity) | On (default) |
| Copilot (personal) | "Training on conversation activity", "Training on voice conversations" | On (default in many regions) |

Organisation plans of each vendor are not trained on by contract, which is why the settings check depends on the account check. Labels move often, so the checks must be data. Finding F2.

### 4. What the user sees when something is blocked

The in-page notice says "Blocked by Guardrails (App)" with the reason and rule id, inside a closed shadow root with RTL support. It gives no next step: no sanctioned alternative, no "switch to your company account", no contact. Ask is a self-confirmation ("Confirm and continue") that is not recorded. A tenant-lock refusal is the provider's page, which the extension does not detect. Finding F10.

### 5. Reporting browser compliance across the organisation

Decisions and counters live in `chrome.storage.session` and vanish on restart. Events go only to the native host, which does not exist (`grdr-hook` has no `--native-messaging` mode; tracked in #136). The `upload` and `prompt` event kinds are declared but never sent. The server's `EvaluateBrowser` RPC is a console simulator with no ingest path. The console's Browser AI page edits server records that exist only with `--demo-seed` (empty list on a real server, made-up `events24h: 142` counters on a demo one) and never reach the extension. The console imports the extension's JSON files by relative path, so the same list of AI sites has three copies that already disagree (ChatGPT is Block on the server, Ask in the extension; Claude has one host on the server, four in the extension). Findings F6 and F9.

### 6. Tamper resistance

Force-install stops a user removing the extension through the browser UI, but only once install works (F3). Nothing detects: the extension disabled by an administrator account or developer mode, a second browser profile without it, another browser, a private window where it is off, or the native host missing. The extension has no heartbeat, no `setUninstallURL` and no `management` or `alarms` permission; no Rust component inventories browsers, profiles or browser policy. Finding F8.

### 7. Privacy for personal browsing

Content scripts and host permissions are built from the same list. The GitHub Copilot entry lists `https://github.com/*`, so the main-world fetch wrapper runs on all of github.com; the Google tenant provider adds `https://*.google.com/*` and the header applies to personal Gmail and Search in any profile. There is no disclosure of what the extension inspects and no way to keep it out of a personal browser profile. Account and settings checks must report classifications, never personal identities. Finding F15.

### 8. Engineering hygiene seen on the way

The extension is not a pnpm workspace package, is built by no CI job, finds esbuild by a literal store path (`esbuild@0.25.12`), and writes its version in four files. The site and tenant lists are compiled in rather than shipped as signed content, and the proxy keeps its own free-form tenant header map. Branding and ids are hard-coded. Findings F11, F12 and F14.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

### Behaviour that should be data on a general mechanism

| Where | What is hard-coded | Should be | Issue |
|---|---|---|---|
| `data/ai-destinations.json`, `data/tenant-providers.json`, `data/dlp-detectors.json` | AI sites, path hints and tenant providers compiled into the build | Signed browser content pack, delivered by the native host | F11 |
| Account identity (not built) | Nothing generic exists; the only identity control is a per-provider header table | Account extractors declared per destination in the catalogue | F1 |
| Account settings (not built) | Nothing exists | Settings read recipes and safe values declared per app in a catalogue | F2 |
| `service-worker-config.ts`, `render-mdm.mjs`, `mdm/*.json` | Sample organisation, server origin and tenant ids | Explicit unconfigured state; required, validated renderer inputs | F5 |
| `programs/grdr-server/src/store/browser.rs` | The only server browser policies are a demo list with fixed counters | Per-tenant records seeded from the catalogue; counters from events | F6, F9 |
| `mdm/*.json` | Hardening (developer tools off, private windows off, Edge Copilot block list) | Baseline choices per tenant | F7 |
| `dnr-compiler.ts` with `tenant-providers.json` | Microsoft value joined by spaces; no per-provider value format | Value schema per provider in the catalogue | F7 |
| `scripts/build.mjs`, `render-mdm.mjs`, native-messaging manifests | Extension ids, name, icons, native host name | Brand manifest and key-derived id | F3, F14 |
| `mdm/chrome-update-manifest.xml` | Fixed host and version | Generated per release and mirror | F13 |
| Native-messaging manifests | Literal `/usr/local/bin/grdr-hook` for every OS | Per-browser, per-OS paths from one declaration | #136 |
| `content-notice.ts` | English notice labels beside `_locales` | `_locales` only | F10 |
| `scripts/build.mjs` | Literal `esbuild@0.25.12` store path; version in four files | Workspace package; one version source | F12 |

### Duplicated sources of truth

- The list of AI web apps: `grdr-model` demo policies, `ai-destinations.json`, and the console importing `ai-destinations.json` and `tenant-providers.json` by relative path (F6).
- Tenant restrictions: extension catalogue, proxy free-form `tenant_headers` map, agent managed settings (F11).
- MDM rendering: `render-mdm.mjs`, `connect_mdm.rs`, and nine hand-kept template files (F7).
- The extension id: eight files carrying the same literal, none derived from the build (F3).
- Notice text: `_locales` and `DEFAULT_NOTICE_LABELS` (F10).

### Coupled designs

- One `hostPermissions` list drives both the content-script matches and the header hosts, so the header need on `*.google.com` and `github.com` widens page scripts to all of those sites (F15).
- One "sender has a tab" check serves both "extension pages may read status" and "web pages may not", so protecting the second breaks the first (F16).
- Usage counters (`events_24h`, `blocked_24h`) live on the policy record, coupling configuration with telemetry (F9).

## Notes by perspective

| Perspective | What works | What blocks them | What they want next |
|---|---|---|---|
| Enterprise | Tenant headers compile correctly for four of five providers once ids are set | Force-install templates cannot install (F3); no org-account enforcement without Enterprise plans (F1); no compliance report for auditors (F9); console edits do nothing (F6) | Org-accounts-only rule per AI app, a required settings baseline (F2), exportable evidence, alerts on removal (F8) |
| Air-gapped | Configuration only from managed storage; no remote fetch in the extension | No signed CRX3/XPI, no server route to host them, static update manifest (F13); site lists only change with a release (F11) | Packages and site data in the offline bundle, served by the internal server |
| Standalone developer | Hand install works; popup and options page render | Fake organisation shown (F5); notices give no next step (F10); developer tools disabled by the template if a company copies it (F7) | Gentle warnings on risky account settings (F2), clear "not managed" state, disclosure of what is watched (F15) |
| Embedded / OEM | One code base for three browsers; brand tokens already used for colours | Name, icons, ids, native host name and notice text hard-coded (F14); ids broken (F3) | Partner brand manifest and partner ids flowing to every template |
| MSP | Tenant ids are per-policy JSON | No per-customer baseline or renderer in the console (F7); no per-tenant compliance view (F9) | Provider template baselines with per-customer overrides and reports |

## Competitor comparison (reference only)

| Capability | Guardrails today | Push Security | LayerX (now Akamai) | Island | Chrome Enterprise | Bitdefender GravityZone |
|---|---|---|---|---|---|---|
| Personal vs corporate account detection | No | Yes, per app login, with MFA and sign-in method | Yes, corporate, SSO or personal per AI tool | Yes, corporate vs personal AI accounts | Google accounts only (Premium) | Not documented |
| Enforcement on personal account | Tenant header only | Monitor, warn with acknowledgement, or block | Block, read-only, or redirect to the sanctioned tenant | Block, redact, warn, or redirect to the enterprise instance | Account condition for Google | Block the AI site or app |
| Account settings checks | No | Not documented | Not documented | Not documented | No | No |
| Upload and secret checks | Yes, local Wasm | File upload and clipboard (2026) | Yes | Yes, with redaction | DLP (Premium) | String matching, Windows |
| Removal or tamper reporting | No | Extension coverage per device | Not documented | Is the browser | Extension telemetry events (Premium) | Agent-based |
| Self-hosted, air-gapped | Intended (F13) | SaaS | SaaS | SaaS | Cloud console | On-premises console available |

Account settings checks (F2) are not offered by any of these products as far as their public material shows, so they are a place to lead rather than catch up. Their common pattern for personal accounts is a three-step ladder (watch, warn and acknowledge, block) with a redirect to the sanctioned tenant, which F1 and F10 adopt.

Sources:
- [Push Security, shadow AI discovery and account controls](https://pushsecurity.com/blog/shadow-ai-how-to-discover-govern-and-secure-ai-apps), [secure shadow SaaS](https://pushsecurity.com/solution/achieve-security-outcomes/secure-shadow-saas)
- [LayerX GenAI security](https://layerxsecurity.com/use-cases/genai-security/), [LayerX GenAI DLP](https://layerxsecurity.com/genai-dlp/), [Akamai on ChatGPT security tools](https://www.akamai.com/resources/white-paper/best-chatgpt-security-tools)
- [Island AI Protect](https://www.island.io/blog/enable-ai-safely-how-island-ai-protect-gives-security-the-visibility-to-say-yes), [Island on GenAI DLP](https://www.island.io/article/enterprise-dlp-generative-ai)
- [Chrome log events](https://knowledge.workspace.google.com/admin/reports/chrome-log-events), [Chrome Enterprise release notes](https://support.google.com/chrome/a/answer/10314655?hl=en-5)
- [Bitdefender GravityZone AI Visibility and Control](https://www.financialcontent.com/article/bizwire-2026-9-23-bitdefender-launches-gravityzone-ai-visibility-and-control-a-powerful-solution-for-securing-ai-use-in-the-enterprise), [third-party review of GravityZone data controls](https://jazz.security/dlp-explained/dlp-basics/does-bitdefender-have-dlp/)
- [Microsoft tenant restrictions v2](https://learn.microsoft.com/en-us/entra/external-id/tenant-restrictions-v2)
- [Anthropic tenant restrictions](https://support.claude.com/en/articles/13198485-enforce-network-level-access-control-with-tenant-restrictions)
- AI account settings: [Claude privacy and training](https://wysor.io/blog/claude-privacy), [opt-out guide covering ChatGPT, Gemini and Copilot](https://carbonraven.com/ai-privacy-cheatsheet/) (third-party guides; labels confirmed against each app before building F2)
- [runtime.setUninstallURL](https://developer.chrome.com/docs/extensions/reference/api/runtime)

## Findings

Severity: High blocks the flow or the owner's example; Medium is a missing control or a duplicated source of truth; Low is hygiene.

| Id | Severity | Perspectives | Finding | Issue |
|---|---|---|---|---|
| F1 | High | Enterprise, MSP, standalone | No personal vs organisation account detection or enforcement on Claude, ChatGPT, Gemini, Copilot | [#270](https://github.com/416rehman/Guardrails/issues/270) |
| F2 | High | Enterprise, MSP, standalone | No check of AI account settings (training, memory, sharing) against a baseline | [#271](https://github.com/416rehman/Guardrails/issues/271) |
| F3 | High | Enterprise, air-gapped, OEM, MSP | Deployment templates name an impossible 19-character extension id; no pinned key | [#272](https://github.com/416rehman/Guardrails/issues/272) |
| F4 | High | All | Native messaging host `grdr.browser` does not exist, so the extension is always degraded | [#136](https://github.com/416rehman/Guardrails/issues/136#issuecomment-7255371010) (existing issue, commented) |
| F5 | High | Standalone, enterprise | Built-in fake organisation and server defaults, and plausible sample tenant ids in templates | [#273](https://github.com/416rehman/Guardrails/issues/273) |
| F6 | High | Enterprise, MSP | Console browser policies are demo-only and never reach the extension; three copies of the AI site list | [#274](https://github.com/416rehman/Guardrails/issues/274) |
| F7 | Medium | Enterprise, MSP | No console baseline editor or validated tenant ids; two MDM renderers; fixed hardening choices; wrong Microsoft v2 value | [#275](https://github.com/416rehman/Guardrails/issues/275) |
| F8 | High | Enterprise, MSP | No detection of a removed, disabled or missing extension, unmanaged profile or private window | [#276](https://github.com/416rehman/Guardrails/issues/276) |
| F9 | High | Enterprise, MSP, air-gapped | Browser decisions never reach the console; Ask choices unrecorded; no compliance report | [#277](https://github.com/416rehman/Guardrails/issues/277) |
| F10 | Medium | All | Block and Ask notices give no fix path; tenant-lock refusals unexplained | [#278](https://github.com/416rehman/Guardrails/issues/278) |
| F11 | Medium | Air-gapped, enterprise | AI site and tenant lists compiled in rather than signed content; proxy keeps a separate tenant header map | [#279](https://github.com/416rehman/Guardrails/issues/279) |
| F12 | Medium | Contributor, all | Extension not built or tested in CI; brittle build; version in four files | [#280](https://github.com/416rehman/Guardrails/issues/280) |
| F13 | Medium | Air-gapped, enterprise | No signed CRX3/XPI release, no server route to host them, static update manifest | [#281](https://github.com/416rehman/Guardrails/issues/281) |
| F14 | Medium | OEM | Name, icons, ids and notice text hard-coded; no partner brand manifest | [#282](https://github.com/416rehman/Guardrails/issues/282) |
| F15 | Medium | Standalone, enterprise | Page scripts run on all of github.com and the Google header on all of google.com; no disclosure; no personal-profile scope | [#283](https://github.com/416rehman/Guardrails/issues/283) |
| F16 | High | All | Options page and tab-opened popup render blank because the service worker refuses any sender with a tab; UI fonts not packaged | [#284](https://github.com/416rehman/Guardrails/issues/284) |

Every filed issue carries an axiomatic design section with its functional requirements, design parameters and design matrix.
