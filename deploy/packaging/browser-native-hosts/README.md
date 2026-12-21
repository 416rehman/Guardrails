# Browser native host manifests

The installers use these manifests to let Chrome, Edge and Firefox find the local Guardrails host. Each manifest names the host program and the extension allowed to start it. They are generated from [`contracts/browser/native-messaging-host.json`](../../../contracts/browser/native-messaging-host.json); never edit them by hand.

```sh
node scripts/generate-browser-native-manifests.mjs --write
```

Where each installer puts them:

- Windows: next to `grdr-hook.exe`, with the registry keys that point Chrome, Edge and Firefox at them. The manifest names the program relative to itself, so the install folder can be anything.
- Linux (deb and rpm): the system-wide native messaging folder of each browser.
- macOS: the package payload carries them in `/Library/Application Support/grdr/browser-native-hosts`, and its post-install script copies each one into the browser's folder.
