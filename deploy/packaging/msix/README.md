# msix

The inputs for the per-user Windows package: one `.msixbundle` that installs for the current person with no administrator prompt, puts `grdr` and `grdr-hook` on the path, starts protection at every sign-in and is kept up to date by Windows.

## Who uses it

Release engineers, and IT teams who want to see exactly what the package declares. The Protected profile keeps the per-machine MSI in [`../wix`](../wix/).

## What is here

| File | What it holds |
| --- | --- |
| `contents.toml` | The shape of the package: the programs it carries, its four applications (tray, daemon, `grdr`, `grdr-hook`), which ones get a console alias, startup task or the `grdr://` link, the file names of the release assets, the test certificate and the latency check |
| `AppxManifest.xml.in`, `Application.xml.in`, `AliasExtension.xml.in`, `StartupTaskExtension.xml.in`, `ProtocolExtension.xml.in` | Templates for the package manifest |
| `AppInstaller.xml.in` | Template for the `.appinstaller` file that makes Windows check for updates at launch and in the background |

Names are never written here. The package name comes from `windows_package_name` in `contracts/interface/brand/brand.toml`, the display name and publisher from its `[display]` and `[identity]`, the link scheme from `identity.namespace`, the signing subject from `dist.toml`, the update addresses from the `targets` source of `[[updates.sources]]` in `dist.toml` and the version from `deploy/release/VERSION`.

## Use it

```sh
python3 -I -B deploy/release/release_tools.py render-msix-manifest --check
python3 -I -B deploy/release/release_tools.py render-msix-manifest --arch x86_64 \
  --programs-dir <built programs> --out-dir <layout> --publisher "<test certificate subject>"
python3 -I -B deploy/release/release_tools.py render-msix-manifest --app-installer-out grdr.appinstaller \
  --publisher "<test certificate subject>"
python3 -I -B deploy/release/test_release_tools.py -v
```

The release workflow does all of this in its `msix-bundle` job: it packs one `.msix` for each architecture with `MakeAppx pack`, joins them with `MakeAppx bundle`, signs the bundle, installs it on the runner and holds `grdr-hook` started through its alias to the Windows hook latency budget in `contracts/limits.toml` (`python3 -I -B deploy/qa/msix_hook_latency.py`).

## Limits

- Until Windows Authenticode signing is in place (`pre-win-authenticode`), the bundle is signed with a test certificate made in that run and is labelled `not-installable-without-developer-mode` in the release manifest and the release notes. Windows installs it only after you trust the published test certificate. Production signing is a separate change.
- The package carries `install-descriptor.toml` beside the programs: `install_method = "msix"` and `updates.authority = "managed"`. Windows updates the files, so the updater writes no binaries and keeps no A/B slots.
- A startup task takes effect the first time any application of the package is started: open the tray from the Start menu once, or run `grdr` from a terminal.
- On a host that serves several people at once (Terminal Server, RDSH, AVD) the daemon refuses to start enforcement and says why in the tray and in `grdr doctor`.

## Related

- [`../../release`](../../release/): how releases are built, signed and published.
- [`../wix`](../wix/): the Protected MSI.
