// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_integrations::notifications::QuietHoursPolicy;
use grdr_integrations::outbox::ExportStream;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{CodedError, FindingSeverity};
use serde::{Deserialize, Serialize};

use crate::store::outbox::sink_manifest::{FeedPreferences, SinkManifest};

/// Which server records a destination receives. An empty subscription receives none, so a
/// destination that only takes explicit pushes (for example GRC evidence) stays quiet.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedSubscription {
    #[serde(default)]
    pub streams: BTreeSet<ExportStream>,
    /// Findings below this severity are not sent. Other streams carry no severity.
    #[serde(default)]
    pub min_severity: Option<FindingSeverity>,
    /// Required by notification sinks, which render a chat or paging message.
    #[serde(default)]
    pub notify: Option<NotifyPreferences>,
    /// Required by mail sinks, which write one message per record to a fixed list of people.
    #[serde(default)]
    pub email: Option<EmailPreferences>,
}

/// Who receives mail about records, and in which language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailPreferences {
    pub from_addr: String,
    pub to_addrs: Vec<String>,
    /// A language tag the catalogue has, such as `de-DE`; the text direction follows it.
    pub locale: String,
    pub finding_path: String,
    pub approval_path: String,
}

/// How a chat or paging destination words and links its alerts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyPreferences {
    /// Console path of a finding, after the server's console address; `{id}` is the finding id.
    pub finding_path: String,
    /// Console path of an Ask escalation; `{id}` is the approval id.
    pub approval_path: String,
    pub buttons_enabled: bool,
    pub quiet: QuietHoursPolicy,
}

impl FeedSubscription {
    pub fn validate(&self, sink: &SinkManifest) -> Result<(), CodedError> {
        if let Some(stream) = self.streams.iter().find(|s| !sink.accepts_stream(**s)) {
            return Err(invalid(format!(
                "A `{}` destination cannot receive the `{}` stream.",
                sink.kind,
                stream.as_str()
            )));
        }
        self.validate_mail(sink)?;
        let is_notification = sink.feed_preferences == FeedPreferences::Notify;
        match (&self.notify, is_notification) {
            (None, true) if !self.streams.is_empty() => Err(invalid(
                "A notification destination that subscribes to streams needs `notify` preferences."
                    .to_owned(),
            )),
            (Some(_), false) => Err(invalid(format!(
                "A `{}` destination does not take `notify` preferences.",
                sink.kind
            ))),
            _ => Ok(()),
        }
    }

    fn validate_mail(&self, sink: &SinkManifest) -> Result<(), CodedError> {
        let is_mail = sink.feed_preferences == FeedPreferences::Email;
        match (&self.email, is_mail) {
            (None, true) if !self.streams.is_empty() => Err(invalid(
                "A mail destination that subscribes to streams needs `email` preferences."
                    .to_owned(),
            )),
            (Some(prefs), true) if prefs.to_addrs.is_empty() => Err(invalid(
                "A mail destination needs at least one recipient.".to_owned(),
            )),
            (Some(_), false) => Err(invalid(format!(
                "A `{}` destination does not take `email` preferences.",
                sink.kind
            ))),
            _ => Ok(()),
        }
    }

    pub fn wants(&self, stream: ExportStream, severity: Option<FindingSeverity>) -> bool {
        if !self.streams.contains(&stream) {
            return false;
        }
        match (self.min_severity, severity) {
            (Some(floor), Some(actual)) => actual >= floor,
            _ => true,
        }
    }
}

fn invalid(message: String) -> CodedError {
    CodedError::new(
        CODE_INVALID_INPUT,
        message,
        "Fix the destination's feed subscription.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_floor_applies_only_to_records_that_carry_one() {
        let sub = FeedSubscription {
            streams: BTreeSet::from([ExportStream::Finding, ExportStream::Audit]),
            min_severity: Some(FindingSeverity::High),
            notify: None,
            email: None,
        };
        assert!(sub.wants(ExportStream::Finding, Some(FindingSeverity::Critical)));
        assert!(!sub.wants(ExportStream::Finding, Some(FindingSeverity::Medium)));
        assert!(sub.wants(ExportStream::Audit, None));
        assert!(!sub.wants(ExportStream::Decision, None));
    }
}
