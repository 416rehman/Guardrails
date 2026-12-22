# browser-ext

The Guardrails browser extension. It watches what people send to AI websites and AI agents in the browser, and asks Guardrails to decide.

## Who uses it

IT teams who deploy it to managed browsers (Chrome, Edge and Firefox), and contributors working on it.

## What it does

- Knows which sites are AI services (`data/ai-destinations.json`: for example ChatGPT, with the hosts, permissions and upload paths of each) and which file types are sensitive (such as `.env`, `.pem`, `.key` and database files).
- Looks for sensitive content in what is about to be sent, using the patterns in `data/dlp-detectors.json`.
- Builds browser network rules (declarativeNetRequest) for your organisation's own approved AI providers (`data/tenant-providers.json`).
- Sends a redacted request to the local `grdr-hook` program over native messaging and applies the answer. The decision comes with a time budget; a decision that runs out of time is degraded for that request only, and the next request is asked as normal.
- Queues browser events in `chrome.storage.local` (up to 256) while the local program is unreachable, and delivers them oldest first once it answers. It retries the connection with a growing delay (`chrome.alarms`: 30 seconds, doubling up to 5 minutes) instead of staying degraded until the browser restarts.
- Whether to block when the local program cannot be reached follows the managed setting `failClosedOnDegraded` when an administrator sets it. Otherwise it follows the organisation policy the local program last reported, which the extension keeps across restarts, and is off until it has heard one.
- Runs a small WebAssembly module, built from [`grdr-fastpath`](../../crates/grdr-fastpath/), for quick checks inside the browser.
- Has a popup and an options page, with texts in English and Arabic (`_locales/`).
- Reads its settings from the browser's managed storage: schema in `manifests/managed_schema.json` (organisation id, server origin, fail-closed behaviour and more).

## Keep personal browser profiles private

The popup and options page explain which AI pages Guardrails can inspect, what it shares with local Guardrails software, and what stays private.
The Firefox package declares this data in the browser's permissions screen. The manifest requires Firefox 140 or later on desktop and sets an Android compatibility floor of 142, where Firefox supports that declaration.

Set the managed policy `profileScope` to `work-only` and set `organizationDomain` to the exact email domain of your organisation's browser accounts. The extension checks the browser's signed-in profile account and compares the domain locally. Profiles with no matching account, including browsers that cannot provide account information, show that Guardrails is installed with protection off. They apply no tenant restrictions and collect no browsing activity. Guardrails does not store or send the profile account email or ID.

`all` is the default when no profile scope is configured. The Google Workspace header is restricted to Google sign-in, Gemini and AI Studio in covered profiles. On GitHub, both page inspection and tenant rules are scoped to Copilot. Page inspection starts after the extension verifies coverage on a listed top-level page.

## What is here

| Path | What it holds |
| --- | --- |
| `src/` | The service worker, the content scripts, the DLP (data loss prevention) matcher, the rule compiler and the native messaging client |
| `ui/` | The popup and options pages |
| `wasm-core/` | The Rust source of the WebAssembly module |
| `data/` | The destination, detector and provider catalogues |
| `manifests/` | The managed settings schema |
| `mdm/` | The renderer of the device management templates; see [`mdm/README.md`](mdm/README.md) |
| `package.json` | The `@grdr/browser-ext` package of the web workspace: its scripts, build tools and the extension version |
| `scripts/build.mjs` | Builds the three browser packages and the device management templates into `dist/` |
| `scripts/load-check.mjs` | Loads the built Chrome package in Chromium and checks that it starts |
| `tests/` | Tests |

## Use it

The extension is the `@grdr/browser-ext` package of the web workspace. Run the steps in this order: the build bundles the WebAssembly module, and the tests read `dist/`.

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web --filter @grdr/browser-ext run build:wasm
pnpm --dir web --filter @grdr/browser-ext run build
pnpm --dir web --filter @grdr/browser-ext run test
pnpm --dir web --filter @grdr/browser-ext run test:load
pnpm --dir web --filter @grdr/browser-ext run lint:firefox
```

The build writes one folder per browser (`chrome`, `edge`, `firefox`) and the device management reference templates (`mdm`) under `platform/browser-ext/dist/`. It reads the WebAssembly module from `CARGO_TARGET_DIR` when that is set. `test:load` needs Playwright's Chromium (`pnpm --dir web --filter @grdr/browser-ext exec playwright install chromium`).

The extension version is the `version` of `package.json`; the build writes it into each manifest and the update and install links of the templates.

The `browser-ext` workflow runs all of these on every pull request that changes the extension.

## Limits

It needs the `grdr-hook` program installed with its native messaging manifest to reach a decision. See [MDM deployment](mdm/) to generate that manifest and configure organisation policy. Without an organisation ID and server origin in browser policy, the popup and options show that the installation is unmanaged.

## Related

- [`grdr-hook`](../../programs/grdr-hook/): the native messaging host.
- [`mdm`](mdm/): deployment templates.
