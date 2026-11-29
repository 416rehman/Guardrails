# tokens

`@grdr/tokens`: the design tokens, such as the spacing scale, fonts and colours, in two forms: a CSS file (`tokens.css`) and TypeScript constants (`index.ts`).

The spacing steps run from `space-0-5` (2 px) through `space-1` (4 px), `space-2` (8 px), `space-3` (16 px), `space-4` (32 px) and `space-5` (64 px) to `space-6` (128 px). The fonts are DM Sans and IBM Plex Mono.

Both files are generated from [`contracts/interface/tokens.json`](../../../contracts/interface/) by [`grdr-interface-gen`](../../../crates/grdr-interface-gen/). Do not edit them; change the source and run `cargo run -p grdr-interface-gen`.

## Related

- [`packages/ui`](../ui/): applies the tokens to components.
