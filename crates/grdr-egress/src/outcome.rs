// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::http::HttpResponse;

const REASON_SNIPPET_CHARS: usize = 240;
const HTTP_REQUEST_TIMEOUT: u16 = 408;
const HTTP_TOO_EARLY: u16 = 425;
const HTTP_TOO_MANY_REQUESTS: u16 = 429;
const HTTP_SERVER_ERROR_FLOOR: u16 = 500;

/// What became of one delivery, for every kind of destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum DeliveryOutcome {
    Delivered {
        http_status: u16,
        bytes_sent: usize,
    },
    RetryableFailure {
        http_status: u16,
        retry_after_secs: Option<u64>,
        reason: String,
    },
    DeadLetter {
        http_status: u16,
        reason: String,
    },
    PartialSuccessRejected {
        rejected_count: u64,
        reason: String,
    },
    Deferred {
        retry_after_secs: u64,
        reason: String,
    },
}

impl DeliveryOutcome {
    /// Classifies an HTTP answer: 2xx delivered, 408, 425, 429 and 5xx retryable, the rest final.
    #[must_use]
    pub fn from_http(resp: &HttpResponse, bytes_sent: usize) -> Self {
        let status = resp.http_status;
        if (200..300).contains(&status) {
            return Self::Delivered {
                http_status: status,
                bytes_sent,
            };
        }
        let snippet: String = String::from_utf8_lossy(&resp.body)
            .chars()
            .take(REASON_SNIPPET_CHARS)
            .collect();
        let reason = format!("HTTP {status}: {snippet}");
        if status == HTTP_REQUEST_TIMEOUT
            || status == HTTP_TOO_EARLY
            || status == HTTP_TOO_MANY_REQUESTS
            || status >= HTTP_SERVER_ERROR_FLOOR
        {
            return Self::RetryableFailure {
                http_status: status,
                retry_after_secs: resp.retry_after_secs,
                reason,
            };
        }
        Self::DeadLetter {
            http_status: status,
            reason,
        }
    }

    /// The reason text of any outcome other than `Delivered`.
    #[must_use]
    pub fn failure_reason(&self) -> Option<&str> {
        match self {
            Self::Delivered { .. } => None,
            Self::RetryableFailure { reason, .. }
            | Self::DeadLetter { reason, .. }
            | Self::PartialSuccessRejected { reason, .. }
            | Self::Deferred { reason, .. } => Some(reason),
        }
    }
}
