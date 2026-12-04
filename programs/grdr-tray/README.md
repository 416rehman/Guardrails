# grdr-tray

The system tray shows whether Guardrails is protecting your agents and lists action approvals waiting on this device. Select a request to open the native approval prompt. The tray refreshes from the local service, so answered and expired requests leave the menu on the next refresh.

Run `grdr-tray --status --json` to read the tray status, or use a `grdr://approval/<id>` link to open a request. If hardware graphics are unavailable, the tray can open the Web console for the screens it supports.
