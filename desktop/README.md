# desktop

The native desktop app and the settings for the toolkit it is built on.

| Path | What it is |
| --- | --- |
| [`grdr-desktop`](grdr-desktop/) | The desktop app, built with the Rune GPU toolkit |
| [`rune-patches`](rune-patches/) | The rules for the small patch set applied to the pinned Rune toolkit source |
| `rune.lock.toml` | The pinned Rune commit, the Rust version used to build it and the limits on the patch set (at most 10 patches and 1,500 changed lines) |

`grdr-desktop` is its own Cargo workspace and is not built by `cargo build --workspace` at the repository root. See its README for how to run it.
