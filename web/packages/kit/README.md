# kit

`@grdr/kit`: the Guardrails-specific interface parts. Each is built only from [`@grdr/ui`](../ui/), [`@grdr/tokens`](../tokens/) and [`@grdr/i18n`](../i18n/), so every screen shows the same thing the same way.

## What it holds

| Part | What it shows |
| --- | --- |
| `ModeControl` | Choose a Mode: Off, Watch, Ask or Block |
| `VerdictBadge` | A Verdict, with its label, icon and tone |
| `ApprovalCard` | A request that waits for approval |
| `Quoted` | Text written by an agent, shown inert in its own direction, cut to a safe length with a "Show full" option, with hidden or direction-changing characters flagged as visible code points |
| `EntityLink` | A link to a device, session, rule or other entity |
| `InsightTile` | One summary figure with its context |
| `DeviceAssuranceDrawer` | How well a device is observed and contained (its Assurance level) |
| `ViewStateFrame` | The loading, empty, partial, stale, unreachable and error states of a screen, with an optional retry action on error |
| `WhyCardDrawer` | Why a Verdict was given |
| `AppFrame`, `AreaNav`, `ObjectTabs`, `SettingsNav` | The shell with its rail of areas, the pages of an area, the tabs of an object and the grouped settings menu. Each destination is a link with `aria-current="page"`, never an ARIA tab |
| `PageHeader`, `ObjectHeader` | The one H1 of a page, its purpose, its one primary action and, for an object, breadcrumbs, a status sentence and three to five facts |
| `SidePanel`, `QueueLayout`, `FlowLayout`, `WorkspaceLayout` | A glance beside a list (a drawer on a narrow screen), list and detail side by side, a step-by-step column, and the full-width Activity panes |
| `TimeRangePicker`, `ScopeSwitcher` | The window and the scope a page is looking at |
| `OverviewTemplate`, `CollectionTemplate`, `QueueTemplate`, `ObjectTemplate`, `SettingsTemplate`, `WorkspaceTemplate`, `FlowTemplate` | The seven page layouts. Each draws one `ViewState` frame, one H1 and one primary action, and takes at most three `Section`s: a fourth fails `tsc` |

The parts are registered in [`contracts/interface/patterns.toml`](../../../contracts/interface/patterns.toml), which also names the states each part must handle. Every navigation part and template has one fixture per state under [`contracts/interface/patterns/`](../../../contracts/interface/patterns/), checked by `web/tests/page-templates.test.tsx`. The registry also lists `scale-cohort-grid` and `causal-taint-edge`, which the kit does not provide yet, and `VerdictBadge` and `WhyCardDrawer` are not in the registry.

## Use it

```sh
pnpm --dir web run typecheck
pnpm --dir web run test
```

## Related

- [`apps/console`](../../apps/console/) and [`apps/operator`](../../apps/operator/): the users.
