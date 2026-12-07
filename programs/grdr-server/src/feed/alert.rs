// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_export::redaction::embedded_brand_identity;
use grdr_integrations::notifications::{ChatButtonPolicy, NotificationAlert};
use grdr_model::{
    ApprovalGrade, ApprovalRequest, ApprovalState, Finding, FindingClass, FindingLifecycle,
    FindingSeverity,
};

use super::record::{FeedEvent, FeedRecord, finding_revision};
use super::subscription::NotifyPreferences;
use crate::store::outbox::dispatch::OutboxDispatchPayload;

const URL_ID_PLACEHOLDER: &str = "{id}";

/// The chat or paging message for a record that needs a person's attention.
pub(super) fn notification_for(
    event: &FeedEvent,
    notify: &NotifyPreferences,
    console_base_url: Option<&str>,
) -> Option<OutboxDispatchPayload> {
    let alert = alert_for(
        event,
        &notify.finding_path,
        &notify.approval_path,
        console_base_url,
    )?;
    Some(OutboxDispatchPayload::Notification {
        alert,
        buttons: ChatButtonPolicy {
            buttons_enabled: notify.buttons_enabled,
        },
        quiet: notify.quiet.clone(),
        brand_name: embedded_brand_identity().product_name.clone(),
    })
}

/// What a person is told about a record: a newly opened finding, or an Ask escalation still
/// waiting for a decision. Later revisions of the same record are not announced again.
pub(super) fn alert_for(
    event: &FeedEvent,
    finding_path: &str,
    approval_path: &str,
    console_base_url: Option<&str>,
) -> Option<NotificationAlert> {
    match &event.record {
        FeedRecord::Finding(finding)
            if event.revision == finding_revision(FindingLifecycle::Open) =>
        {
            Some(finding_alert(finding, finding_path, console_base_url))
        }
        FeedRecord::Approval { request, owner }
            if matches!(request.state, ApprovalState::Pending { .. }) =>
        {
            Some(approval_alert(
                request,
                owner.as_deref(),
                approval_path,
                console_base_url,
            ))
        }
        _ => None,
    }
}

/// The label each channel expects for a finding's severity.
pub(super) const fn severity_label(severity: FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Low => "info",
        FindingSeverity::Medium => "warning",
        FindingSeverity::High => "error",
        FindingSeverity::Critical => "critical",
    }
}

fn finding_alert(
    finding: &Finding,
    path_template: &str,
    console_base_url: Option<&str>,
) -> NotificationAlert {
    NotificationAlert {
        alert_id: finding.id.clone(),
        finding_class: finding.class,
        severity_label: severity_label(finding.severity).to_owned(),
        title: finding.title.clone(),
        untrusted_summary: finding.summary.clone(),
        console_url: link(console_base_url, path_template, &finding.id),
        rule_id: finding.rule_id.clone().unwrap_or_default(),
        rule_min_grade: ApprovalGrade::G1,
        author_principal_id: String::new(),
        created_at: finding.detected_at,
    }
}

fn approval_alert(
    approval: &ApprovalRequest,
    owner: Option<&str>,
    path_template: &str,
    console_base_url: Option<&str>,
) -> NotificationAlert {
    NotificationAlert {
        alert_id: approval.id.clone(),
        finding_class: FindingClass::PolicyViolation,
        severity_label: severity_label(FindingSeverity::Medium).to_owned(),
        title: approval.rule_title.clone(),
        untrusted_summary: approval.reason.clone(),
        console_url: link(console_base_url, path_template, &approval.id),
        rule_id: approval.rule_id.clone(),
        rule_min_grade: approval.required_grade,
        author_principal_id: owner.unwrap_or_default().to_owned(),
        created_at: approval.requested_at,
    }
}

/// The console link for a record, or nothing when the server has no console address.
fn link(console_base_url: Option<&str>, path_template: &str, id: &str) -> String {
    console_base_url.map_or_else(String::new, |base| {
        format!("{base}{}", path_template.replace(URL_ID_PLACEHOLDER, id))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_labels_follow_the_paging_vocabulary() {
        assert_eq!(severity_label(FindingSeverity::Critical), "critical");
        assert_eq!(severity_label(FindingSeverity::Low), "info");
    }
}
