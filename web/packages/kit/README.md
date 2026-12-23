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
| `TraceViewer` | Sessions and the trace of the selected one, from a `TraceSource`; no router and no console code, so a host product can mount it ([guide](../../../docs/product/embed/host-trace-api.md)) |
| `TraceSessionList` | One page of sessions with a filter and a pager, the list inside `TraceViewer` and the console Sessions page |
| `TraceWaterfall` | A session's calls as spans on a time scale, with a turn selector and the Verdict of each |

The parts are registered in [`contracts/interface/patterns.toml`](../../../contracts/interface/patterns.toml), which also names the states each part must handle. The registry also lists `scale-cohort-grid` and `causal-taint-edge`, which the kit does not provide yet, and `VerdictBadge` and `WhyCardDrawer` are not in the registry.

## Use it

```sh
pnpm --dir web run typecheck
pnpm --dir web run test
```

## Related

- [`apps/console`](../../apps/console/) and [`apps/operator`](../../apps/operator/): the users.
