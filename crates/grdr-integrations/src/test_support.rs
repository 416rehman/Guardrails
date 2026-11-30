// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_egress::{EgressPolicy, OrgEgressSettings};

pub(crate) fn strict_policy() -> EgressPolicy {
    EgressPolicy::embedded().expect("policy")
}

/// The policy of an organisation that allowed loopback, so tests can reach local servers.
pub(crate) fn loopback_policy() -> EgressPolicy {
    EgressPolicy::for_org(&OrgEgressSettings {
        allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
        ..OrgEgressSettings::default()
    })
    .expect("policy")
}
