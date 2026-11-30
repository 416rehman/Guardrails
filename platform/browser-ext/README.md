# browser-ext

The Guardrails browser extension. It watches what people send to AI websites and AI agents in the browser, and asks Guardrails to decide.

## Who uses it

IT teams who deploy it to managed browsers (Chrome, Edge and Firefox), and contributors working on it.

## What it does

- Knows which sites are AI services (`data/ai-destinations.json`: for example ChatGPT, with the hosts, permissions and upload paths of each) and which file types are sensitive (such as `.env`, `.pem`, `.key` and database files).
- Looks for sensitive content in what is about to be sent, using the patterns in `data/dlp-detectors.json`.
- Builds browser network rules (declarativeNetRequest) for your organisation's own approved AI providers (`data/tenant-providers.json`).
- Sends a redacted request to the local `grdr-hook` program over native messaging and applies the answer. The decision comes with a time budget; whether to block when the local program cannot be reached is a managed setting (`failClosedOnDegraded`).
- Runs a small WebAssembly module, built from [`grdr-fastpath`](../../crates/grdr-fastpath/), for quick checks inside the browser.
- Has a popup and an options page, with texts in English and Arabic (`_locales/`).
- Reads its settings from the browser's managed storage: schema in `manifests/managed_schema.json` (organisation id, server origin, fail-closed behaviour and more).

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

The build writes one folder per browser (`chrome`, `edge`, `firefox`) and the device management templates (`mdm`) under `platform/browser-ext/dist/`. It reads the WebAssembly module from `CARGO_TARGET_DIR` when that is set. `test:load` needs Playwright's Chromium (`pnpm --dir web --filter @grdr/browser-ext exec playwright install chromium`).

The extension version is the `version` of `package.json`; the build writes it into each manifest and the update and install links of the templates.

The `browser-ext` workflow runs all of these on every pull request that changes the extension.

## Limits

It needs the `grdr-hook` program installed with its native messaging manifest to reach a decision; the manifests are in `mdm/`.

## Related

- [`grdr-hook`](../../programs/grdr-hook/): the native messaging host.
- [`mdm`](mdm/): deployment templates.
