# Detections on the server

The server checks every action a device reports against the detection rules that ship with it, and raises a Finding when a rule matches. It does this whatever the policy decided, so an allowed action, or an action in a rule's Watch Mode, still shows up when it looks risky. Watch Findings are the signal to tune a rule against before you move it to Ask or Block.

## Who uses it

Security teams read the Findings in the Console. Operators check at start-up that the whole pack loaded.

## What you see

- A Finding names the rule (`rule_id`), the rule version, the pack and the event that completed the match, for example `pack=grdr.det.core@1.0.0 event=att-42`.
- Rules run in the Mode your organisation set for the pack. Until you set one, that is Watch. A pack set to Off raises nothing.
- A rule that reads command or file content runs on the device only. The server lists those rules as device-only at start-up and never reads that content.
- A rule that cannot load is logged with the reason and counted as a gap in coverage. The other rules keep running.

## How it works

1. The server embeds the signed detection pack at build time and checks its signature, and every rule file against it, before any rule runs. A build that does not match its signature does not start.
2. `contracts/detect-facts.toml` says how an action becomes the fields the rules read: its log source, its target, and the classes the analysers found. Add a row there to feed a rule a new field.
3. Each batch is judged in session order. A session's labels, such as a credential read, carry over to later events, so a read followed by an upload in the same session matches.
4. The open correlation windows, the session labels and the set of events already judged are kept in the store per organisation. A restart between two events of one session does not lose the match.

## Limits

- Findings come from the events the server received. An event the device did not send cannot match.
- The target of a Finding has secrets redacted before it is stored.
- The pack digest is logged at start-up. Showing it in the health response, next to the device's, needs a change to the health messages and is tracked separately.
