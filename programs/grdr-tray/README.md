# Guardrails tray

The tray shows the protection state reported by Guardrails on this device. Open its menu to review waiting requests, open Guardrails, check service health, or snooze approval notices. A waiting request opens a separate approval prompt.

- **Windows** shows the icon in the notification area.
- **macOS** shows the icon in the menu bar.
- **Linux** shows the icon on panels that support StatusNotifierItem or AppIndicator. On desktops without a compatible panel, such as stock GNOME, Guardrails explains the fallback at startup and sends waiting approval alerts through the desktop notification service. Open **Guardrails ADR** from the app launcher to view the device status and select a waiting request for review. The Debian and RPM packages install the launcher and start the tray at desktop login.

On Windows, the per-user package starts the tray at sign-in through its startup task, and a person turns that off under Settings, Apps, Startup. Run with that package identity, the tray does not add its own `Run` registry entry: `grdr-tray --run-mode autostart-spec` names the package as the owner instead. When the daemon declined to run on a host (for example one that serves several people at once), the tray shows the refusal and its code in place of a connection error.

To start the tray yourself, run `grdr-tray --run-mode watch` from your graphical session. Run `grdr-tray --json` for a one-time status report or `grdr-tray --handle-link grdr://open/settings` to open settings. On Linux, the watch output reports whether the icon is available, notifications are used, or the desktop session bus is unavailable.
