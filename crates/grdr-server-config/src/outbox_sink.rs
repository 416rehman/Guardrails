// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where a stored export destination names its sink, and the name of the signed-webhook
//! sink. `grdr-server` serialises its sinks to these (a test there holds it to them) and
//! `grdr server migrate` finds signed webhooks by them.

/// JSON pointer to the sink's tag in a serialised destination.
pub const SINK_KIND_POINTER: &str = "/sink_kind/kind";
/// The sink a server signs with its delivery key.
pub const SIGNED_WEBHOOK_SINK_KIND: &str = "webhook_ed25519";
