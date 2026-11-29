# ui

`@grdr/ui`: the component layer. It wraps the Astryx design system and the few other libraries the apps need, so apps and the kit never import them directly.

## What it holds

- `theme.tsx`, `ui.css`: the theme and styles, using [`@grdr/tokens`](../tokens/).
- `components.tsx`, `primitives.tsx`: the basic components and the headless parts for segmented controls, drawers and tabs.
- `charts.tsx`: charts on ECharts, including the coverage rings and fleet density views; `fleet-hex-map.tsx` and `flow-graph.tsx`: the fleet map and the node graphs.
- `brand-icons.tsx`: icons for agents and operating systems, looked up from the catalogue entries, with a Lucide fallback.
- `exceptions.toml`: the register of libraries allowed besides Astryx. Each entry says what is needed, what Astryx lacks at the pinned version, and when the exception ends. Adding one needs review.

## Use it

```sh
pnpm --dir web run test
pnpm --dir web run typecheck
```

## Related

- [`packages/kit`](../kit/): builds on this package.
- [`contracts/interface`](../../../contracts/interface/): the icons and presentation it renders.
