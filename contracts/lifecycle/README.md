# contracts/lifecycle

Machine-read lifecycle registers covering supported release lines, deprecations, and known issues.

## What is here

- [`deprecations.toml`](deprecations.toml): deprecated surfaces, announcement versions, earliest removal versions, and replacements.
- [`known-issues.toml`](known-issues.toml): active known issues per component with affected versions and workarounds.

## Related

- [`../../lifecycle.toml`](../../lifecycle.toml): release lines, support windows, and links to these manifests.
- [`../upgrade-path.json`](../upgrade-path.json): allowed upgrade hops derived from the lifecycle manifest.
