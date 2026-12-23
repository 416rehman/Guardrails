# interface

The single source for how Guardrails looks and reads on every surface: the web Console and Operator apps, the desktop app, the tray, the command line and notifications. Changing a word, icon, colour or route here changes it everywhere.

## Who uses it

Contributors who change wording, add a screen or add a language. Customers can read the vocabulary and the command-line contract.

## What is here

| File or folder | What it defines |
| --- | --- |
| `vocabulary.toml` | The product's terms and what each means: Mode, Verdict, Assurance level, Grant, Receipt, Finding, Incident and Sponsor |
| `brand/` | The product name, short name, namespace, domain and the logo mark |
| `strings/src/` | The English text of every sentence: `common`, `console`, `desktop`, `operator`, `route` (route titles and purposes) and `health` (what each health code in [`schema/health.toml`](../../schema/health.toml) means, why it happens and what to check). Each message has a description, a maximum length and a risk level |
| `strings/tr/` | Translations: German, Spanish, French, Japanese and Arabic |
| `strings/locales.toml` | The supported locales, including three pseudo-locales used to test layout |
| `tokens.json`, `tokens/` | Design tokens: the spacing scale, radii, icon sizes, control heights, fonts and colours |
| `icons.toml`, `presentation.toml` | The icon set, and which label, description, icon and tone show for each Mode, Verdict and other value |
| `routes.toml` | The route tree of the console and operator apps (schema 2): every area, page, object, tab, flow and settings page with its parent, path segment, template, title and purpose tokens, icon, scopes, requirement, permission, search keys, live topics and the surfaces that render it, plus the rail and settings groups |
| `lens.toml` | The Activity Lens grammar: the relative ranges that keep their own spelling, the range a link leaves out for each scope, the typed id prefixes of a Focus and how close a mistyped filter field must be to be suggested |
| `setup.toml` | The setup checklist of each persona (organisation, developer device): each step's id, title and detail tokens, the stored fact that completes it and the route its button opens. The server and the desktop view-model read it, so both show the same step ids |
| `permissions.toml` | The permissions a route can require, by realm (console or operator) |
| `actions.toml` | The action registry (`grdr.actions.v1alpha1`): one row per action with its title and keywords tokens, icon, subject, `when` matchers, parameters, effect (`navigate`, `filter`, `rpc`, `flow` or `client`), inverse, placements and disclosure, and the `[[flow]]` rows high-stakes actions open. Permission, confirmation, audit class and requirement are never written: they come from the method or the target route. Every palette route and every entity also gets a generated `nav.<id>` or `open.<kind>` action |
| `entities.toml` | The entity registry: one row per kind of object (id prefix, resource pattern, icon, kind name and summary tokens, detail route, page the shell opens it on) |
| `shortcuts.toml` | Keyboard shortcuts: keys per OS and scope, each bound to an action id, with a language token as the description |
| `notifications.toml` | Notification templates |
| `cli.toml` | The command-line grammar and exit codes |
| `patterns.toml` | The reusable interface parts (mode control, approval card, view-state frame and others) with their states |
| `patterns/<id>/fixtures/<state>.json` | One fixture per state of each navigation part and page template; `web/tests/page-templates.test.tsx` checks that each state a pattern lists has one |
| `generated/` | Output written by [`grdr-interface-gen`](../../crates/grdr-interface-gen/). Do not edit by hand |

## Use it

After you change a source file, regenerate the outputs and check nothing is stale:

```sh
cargo run -p grdr-interface-gen
cargo run -p grdr-interface-gen -- --check
```

## Status

English is the source language, with translations in five other languages. The command-line exit codes in `cli.toml` (for example `1` for a verdict other than Allow) describe the intended contract; not every command follows them yet.

## Related

- [`grdr-strings`](../../crates/grdr-strings/), [`web/packages/i18n`](../../web/packages/i18n/), [`web/packages/tokens`](../../web/packages/tokens/): receive the generated output.
