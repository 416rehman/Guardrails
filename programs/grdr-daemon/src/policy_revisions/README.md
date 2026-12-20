# Local policy revisions

The daemon keeps revision history when you change a rule's Mode or apply a local policy draft. `grdr policy status` shows that history. `grdr policy undo` restores an earlier policy as a new revision, so the rollback also appears in the history.

Changes that loosen protection require approval. The daemon checks approval before accepting the change and preserves rules locked by higher policy layers.
