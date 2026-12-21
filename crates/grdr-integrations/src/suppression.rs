// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::IntegrationError;
use crate::mailer::{EmailDeliveryStatus, MailDeliveryReceipt};

/// Why an address is on an organisation's suppression list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionReason {
    Bounced,
    Complained,
}

/// The addresses one organisation has stopped mailing after a bounce or complaint.
pub trait SuppressionList: Send + Sync {
    fn is_suppressed(&self, email: &str) -> Result<bool, IntegrationError>;
    fn record_receipt(&self, receipt: &MailDeliveryReceipt) -> Result<(), IntegrationError>;
}

impl SuppressionReason {
    /// The reason a delivery with `status` puts its recipient on the list, if it does.
    #[must_use]
    pub fn of_status(status: EmailDeliveryStatus) -> Option<Self> {
        match status {
            EmailDeliveryStatus::Bounced => Some(Self::Bounced),
            EmailDeliveryStatus::Complained => Some(Self::Complained),
            EmailDeliveryStatus::AcceptedByRelay
            | EmailDeliveryStatus::Deferred
            | EmailDeliveryStatus::Reverified => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bounced => "bounced",
            Self::Complained => "complained",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "bounced" => Some(Self::Bounced),
            "complained" => Some(Self::Complained),
            _ => None,
        }
    }
}

/// The form every list stores an address in, so a lookup never misses on case or padding.
#[must_use]
pub fn normalise_address(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}
