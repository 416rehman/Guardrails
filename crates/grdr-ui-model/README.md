# grdr-ui-model

The data and the state changes behind every screen on the desktop, in the tray and in the approval prompt, with no drawing code.

## Who uses it

The desktop app ([`desktop/grdr-desktop`](../../desktop/grdr-desktop/)), the tray helper (`grdr-tray`) and the approval helper (`grdr-approve`). Because it holds no rendering code, each of them draws the same data in its own way.

## What it holds

- The developer device setup list comes from [`contracts/interface/setup.toml`](../../contracts/interface/setup.toml), the same file the server reads for its organisation list. A step is done only when its fact reads true; when the daemon cannot be read, every step shows as not checked.
- Screens and their view models: first run, home, activity, rules, privacy, settings, tray and notifications (`AppVm`, `HomeVm`, `RulesVm`, `TrayVm`, `PendingApprovalVm`, ...).
- The common display states a screen can be in: loading, ready, empty, partial, stale, unreachable, error and others (`ViewState`).
- User choices: theme, install profile, Mode level and rule presets (`Preferences`).
- `reduce`: takes the current state and an `Intent` (a user action) and returns the new state plus the effects to run.
- Paging for long lists (`PagingStore`).
- `LiveSyncInput`: what a client takes from the daemon. Each figure is shown only when the daemon reported it (version, stale bundle, kill switch, active packs); an unreported figure reads `unavailable` or `Not reported`, never a guess.
- `action_registry`: `ActionId`, `EntityKind` and the static `ACTIONS`, `ENTITIES` and `SHORTCUTS` tables of the action and entity registries ([`actions.toml`](../../contracts/interface/actions.toml), [`entities.toml`](../../contracts/interface/entities.toml), [`shortcuts.toml`](../../contracts/interface/shortcuts.toml)), generated so the desktop app, the tray and the web console offer the same actions with the same safeguards. `EntityKind::from_id_prefix` recognises a pasted id.
- `RouteId`: every device-scope console route, generated from [`contracts/interface/routes.toml`](../../contracts/interface/routes.toml). `Screen::for_route` picks the desktop screen that shows a route, so `grdr-desktop --route`, `grdr console open --route` and `grdr://open/<id>` links all take a registry id (for example `settings.privacy` or `activity.sessions`).
- The Activity Lens: `Lens`, `Focus`, `LensPatch` and `ActivityLocation`, the one definition of "what am I looking at" (time range, filter, grouping, and the selected session, turn or event). It reads and writes the Activity search keys of a link with defaults left out, rewrites a filter to one canonical spelling (terms sorted and deduplicated, relative ranges in their largest whole unit) and checks a filter as it is typed, naming the field a mistyped one probably meant. The AIP-160 parser is the server's, so the server, the desktop app and the browser accept and refuse the same filters. The browser runs it as WebAssembly ([`web/wasm/ui-model`](../../web/wasm/ui-model/)). The range grammar is [`contracts/interface/lens.toml`](../../contracts/interface/lens.toml) and the JSON Schema is [`ui-activity-location.schema.json`](../../contracts/interface/generated/ui-activity-location.schema.json).

`health_text` gives the meaning, cause or fix of a registered health condition or sensor reason code in a language, for `grdr status`, `grdr doctor` and the console's counterparts.

Strings come from [`grdr-strings`](../grdr-strings/) by key: view-state labels and banners, hook-health lines and the read-only refusals are tokens too. Only the fixture text of `AppVm::demo()` (behind the `demo` feature, for tests and previews) is written here.

## Use it

```sh
cargo test -p grdr-ui-model --locked
```

## Status

`AppVm::demo()` builds a fixed sample state. Today the tray, the approval helper and the desktop app start from that sample; they are not yet connected to the daemon's live data.

## Related

- [`desktop/grdr-desktop`](../../desktop/grdr-desktop/), [`grdr-tray`](../../programs/grdr-tray/), [`grdr-approve`](../../programs/grdr-approve/): the users.
- [`grdr-messages`](../grdr-messages/): builds the block cards shown in these views.
