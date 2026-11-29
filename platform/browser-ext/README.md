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
| `mdm/` | Templates for rolling it out with device management; see [`mdm/README.md`](mdm/README.md) |
| `scripts/build.mjs` | Builds the three browser packages into `dist/` |
| `tests/` | Tests |

## Use it

The build needs the web workspace's packages (esbuild) and a Rust target for WebAssembly:

```sh
pnpm --dir web install --frozen-lockfile
cargo build --manifest-path platform/browser-ext/wasm-core/Cargo.toml --release --target wasm32-unknown-unknown
node platform/browser-ext/scripts/build.mjs
node --test platform/browser-ext/tests/browser-ext.test.mjs
```

The build writes one folder per browser (`chrome`, `edge`, `firefox`) under `platform/browser-ext/dist/`.

## Limits

It needs the `grdr-hook` program installed with its native messaging manifest to reach a decision; the manifests are in `mdm/`.

## Related

- [`grdr-hook`](../../programs/grdr-hook/): the native messaging host.
- [`mdm`](mdm/): deployment templates.
