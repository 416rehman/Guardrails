# Browser native messaging

`native-messaging-host.json` is the one declaration of the `grdr.browser` host. It names the extension identities the host accepts for Chrome, Edge and Firefox, where each operating system looks for a host manifest, the policy rule that makes a degraded extension fail closed, and the path of the host program.

Three things read it:

- `node scripts/generate-browser-native-manifests.mjs --write` writes the host manifests under [`deploy/packaging/browser-native-hosts`](../../deploy/packaging/browser-native-hosts/) that the Windows, macOS and Linux installers ship. Without `--write` it fails when a manifest has drifted from the declaration.
- The daemon signs the extension list from it at start, and the host checks every browser against that signed list.
- [`platform/browser-ext/mdm`](../../platform/browser-ext/mdm/) uses its identities and path as defaults for the manifests it renders.

To allow another extension build, add its ID here and regenerate the manifests.
