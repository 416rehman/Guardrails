// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_identity::standards_adapters::{
    SecurityEventKind, SetSubjectIdentifier, build_security_event_token,
};
use grdr_model::live_topic::LiveTopic;
use jiff::Timestamp;
use uuid::Uuid;

use crate::auth::AuthContext;

use super::runtime::{
    OrphanOutcome, SponsorMatch, auth_actor, orphan_sponsor_instances_matching,
    push_bounded_ssf_event,
};
use super::scim_protocol::ScimError;
use super::types::{FederationState, ScimUserRecord, TenantFederationState};

/// How an agent instance's sponsor was written when it registered: by the server-minted id, by
/// the user name, or by the identity provider's own external id.
fn sponsor_keys(user: &ScimUserRecord) -> Vec<(&str, SponsorMatch)> {
    let mut keys = vec![
        (user.id.as_str(), SponsorMatch::Exact),
        (user.user_name.as_str(), SponsorMatch::IgnoreAsciiCase),
    ];
    if let Some(external_id) = user.external_id.as_deref() {
        keys.push((external_id, SponsorMatch::Exact));
    }
    keys
}

/// Orphans the instances the user sponsors, revokes their leases and records the session
/// revocation event, so a removed or deactivated user's agents lose access at once.
pub(crate) fn cascade_sponsor_deprovision(
    tenant: &mut TenantFederationState,
    issuer_url: &str,
    max_ssf_events: usize,
    user: &ScimUserRecord,
    now: Timestamp,
) -> Result<OrphanOutcome, ScimError> {
    let mut outcome = OrphanOutcome::default();
    for (key, how) in sponsor_keys(user) {
        outcome.merge(orphan_sponsor_instances_matching(tenant, key, how, now)?);
    }
    if !outcome.orphaned_agis.is_empty() || !outcome.revoked.is_empty() {
        let subject = SetSubjectIdentifier {
            format: "iss_sub".to_string(),
            iss: Some(issuer_url.to_owned()),
            sub: user.id.clone(),
        };
        let event = build_security_event_token(
            issuer_url,
            tenant.ssf_stream.audience(issuer_url),
            &format!("set_{}", Uuid::now_v7().simple()),
            SecurityEventKind::CaepSessionRevoked,
            &subject,
            None,
            now,
        );
        push_bounded_ssf_event(&mut tenant.ssf_events, max_ssf_events, event);
    }
    Ok(outcome)
}

/// Writes the revocations a deprovisioning plans to the shared ledger, before the directory
/// change is persisted, so a replica never serves a token the change has withdrawn.
pub(crate) async fn revoke_planned(
    st: &FederationState,
    tenant_id: &str,
    user: &ScimUserRecord,
    now: Timestamp,
) -> Result<(), ScimError> {
    let plan = {
        let rt = st.runtime.read().await;
        let mut tenant = rt
            .tenant(tenant_id)
            .ok_or_else(|| ScimError::not_found("SCIM user not found"))?
            .clone();
        cascade_sponsor_deprovision(
            &mut tenant,
            &rt.issuer_url,
            rt.limits.federation.max_ssf_events,
            user,
            now,
        )?
    };
    st.ledger
        .revoke(tenant_id, &plan.revoked, &plan.targets, now.as_second())
        .await?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UserLifecycle {
    Activated,
    Deactivated,
    Deleted,
}

impl UserLifecycle {
    fn audit_kind(self) -> &'static str {
        match self {
            Self::Activated => "scim.user.activated",
            Self::Deactivated => "scim.user.deprovisioned",
            Self::Deleted => "scim.user.deleted",
        }
    }

    fn past_tense(self) -> &'static str {
        match self {
            Self::Activated => "activated",
            Self::Deactivated => "deactivated",
            Self::Deleted => "deleted",
        }
    }

    fn live_kind(self) -> LiveTopic {
        match self {
            Self::Activated | Self::Deactivated => LiveTopic::ScimSponsorDeprovisioned,
            Self::Deleted => LiveTopic::ScimSponsorDeleted,
        }
    }
}

pub(crate) async fn record_user_lifecycle(
    st: &FederationState,
    auth: Option<&AuthContext>,
    tenant_id: &str,
    user_id: &str,
    lifecycle: UserLifecycle,
    outcome: &OrphanOutcome,
) -> Result<(), ScimError> {
    let orphaned = outcome.orphaned_agis.len();
    st.append_audit(
        tenant_id,
        lifecycle.audit_kind(),
        auth_actor(auth),
        format!(
            "SCIM user `{user_id}` {}, orphaned {orphaned} instances",
            lifecycle.past_tense()
        ),
        user_id.to_owned(),
    )
    .await?;
    if orphaned > 0 || !outcome.revoked.is_empty() {
        st.app.emit_live(
            tenant_id,
            crate::access::perm::IDP_READ,
            lifecycle.live_kind(),
            format!(
                "SCIM user `{user_id}` {}; orphaned {orphaned} instances",
                lifecycle.past_tense()
            ),
            None,
        );
    }
    Ok(())
}
