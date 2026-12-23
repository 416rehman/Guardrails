# Delivery sink kinds

One TOML file per delivery sink kind the server ships. A destination's `sink_kind.kind` names one of these, and the server runs the transport and codec the file declares. A new destination that fits the transports and codecs the server already has is a new file here, or an entry in the operator's `GRDR_OUTBOX_SINK_MANIFESTS_FILE`, with no code change.

Each file sets `kind`, `transport`, `codec`, `streams`, the `settings` the kind takes and requires, and an `[auth]` table with the schemes a destination may choose. The full field list and an example are in [Adding a delivery destination](../../../resources/docs/content/extending/adding-an-integration-destination.md). `outbox_sink_tests.rs` checks that every file here parses and validates.
