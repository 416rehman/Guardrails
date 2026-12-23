# Policy commands

Run `grdr policy list` to see active rules and `grdr policy status` to see local revision history. Use `grdr policy set-mode <rule> <mode>` to change a rule and `grdr policy undo` to restore the previous revision. A change that loosens local protection requires approval.

Use `grdr policy init <dir>` to start a pack. Run `grdr policy fmt <dir>`, `grdr policy check <dir>`, and `grdr policy test <dir>` while editing it. Use `grdr policy diff --draft <dir>` to inspect a draft and `grdr policy replay --draft <dir> --window 7d` to compare it with local history. `grdr policy apply --draft <dir>` applies an approved local draft or files a proposal when run from an agent session.

Pass `--context server` on an enrolled device to work with server policy. Server changes go through the server's policy review workflow. `grdr policy undo --context server` cancels the latest pending or rolling-out server change only; it does not revert an already-applied server policy change. Pass `--json` for structured command output.
