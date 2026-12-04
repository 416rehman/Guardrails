# grdr-approve

Displays the action Guardrails is holding and sends the person's decision to the local daemon.

## Approve on Windows

1. Run `grdr-approve --enrol-authenticator` as the device owner to create a Windows Hello key and export its public credential.
2. Give the public credential to the administrator who registers approvers for the device. [Daemon enrolment instructions](../grdr-daemon/README.md#enrol-a-windows-hello-approver)
3. Open the approval prompt for the action from Guardrails and confirm with Windows Hello when prompted.

The daemon checks the proof against the enrolled credential and the exact approval request. Windows Hello supplies G1 approval on Protected devices. User-profile devices record the approval as G0.

Use `--kind confirm-revoke-grant --target-pattern <grant-id>` to revoke a specific grant. Use `--kind confirm-reload` from a privileged terminal to reload local policy.

## Related

- [`grdr-ui-model`](../../crates/grdr-ui-model/): the view data it shares with the tray and desktop app.
- [`grdr-tray`](../grdr-tray/): the status helper.

Open a waiting action with `grdr approvals approve <request-id>`. Use `grdr approvals list` to see the current queue.
