# grdr-tray

The helper that will sit in the system tray and show each user whether Guardrails is protecting their agents.

## Who uses it

Developers working on the desktop experience. It is not a working tray icon yet.

## Use it

```sh
cargo run -p grdr-tray                        # one-line status
cargo run -p grdr-tray -- --status --json     # status as JSON
cargo run -p grdr-tray -- --open-uri 'grdr://open/settings'
```

## What works today

- Builds the tray status (state, pending approvals, rendering tier) from the shared view data.
- Chooses how the desktop should render: the full app, a lighter one, or the web view. It falls back to the web view when there is no hardware graphics, in a remote desktop session or for right-to-left pseudo-locales.
- Parses and checks `grdr://` links. It accepts links that open a screen (`grdr://open/settings`, with an optional `server`) or an approval (`grdr://approval/<id>`), and rejects links that carry credentials such as a token.

## Not built yet

- It shows no tray icon or menu.
- The status comes from a built-in sample, not from the running daemon.
- `--open-uri` prints what the link means; it does not open anything.

## Related

- [`grdr-ui-model`](../../crates/grdr-ui-model/): the view data.
- [`desktop/grdr-desktop`](../../desktop/grdr-desktop/): the desktop app a link would open.
- [`grdr-approve`](../grdr-approve/): the approval prompt.
