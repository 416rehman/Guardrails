// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The closed vocabularies metric labels draw from. A label value is one of these, never text
//! from a request, an organisation or a person.

use axum::http::StatusCode;

use super::family::Dimension;

pub(crate) trait Label: Copy + PartialEq + 'static {
    const ALL: &'static [Self];

    fn as_str(self) -> &'static str;

    /// The position of this value among `ALL`, the index a family addresses its series by.
    fn ordinal(self) -> usize {
        Self::ALL
            .iter()
            .position(|v| *v == self)
            .unwrap_or(usize::MAX)
    }
}

pub(crate) fn dimension<L: Label>(label: &'static str) -> Dimension {
    Dimension {
        label,
        values: L::ALL.iter().map(|v| v.as_str().to_owned()).collect(),
    }
}

/// Which listener's router served a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Plane {
    Console,
    Operator,
}

/// How a request ended, from its HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Ok,
    ClientError,
    Unauthenticated,
    Forbidden,
    RateLimited,
    ServerError,
}

/// Why a request was refused before its work began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DenialReason {
    Unauthenticated,
    Forbidden,
    RateLimited,
}

/// A path the synthetic sensor probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbePath {
    Decide,
    Ingest,
    Detect,
    Approval,
    Query,
}

impl Label for Plane {
    const ALL: &'static [Self] = &[Self::Console, Self::Operator];

    fn as_str(self) -> &'static str {
        match self {
            Self::Console => "console",
            Self::Operator => "operator",
        }
    }
}

impl Label for Outcome {
    const ALL: &'static [Self] = &[
        Self::Ok,
        Self::ClientError,
        Self::Unauthenticated,
        Self::Forbidden,
        Self::RateLimited,
        Self::ServerError,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::ClientError => "client_error",
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::RateLimited => "rate_limited",
            Self::ServerError => "server_error",
        }
    }
}

impl Label for DenialReason {
    const ALL: &'static [Self] = &[Self::Unauthenticated, Self::Forbidden, Self::RateLimited];

    fn as_str(self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::RateLimited => "rate_limited",
        }
    }
}

impl Label for ProbePath {
    const ALL: &'static [Self] = &[
        Self::Decide,
        Self::Ingest,
        Self::Detect,
        Self::Approval,
        Self::Query,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Decide => "decide",
            Self::Ingest => "ingest",
            Self::Detect => "detect",
            Self::Approval => "approval",
            Self::Query => "query",
        }
    }
}

impl Outcome {
    pub(crate) fn of(status: StatusCode) -> Self {
        match status {
            StatusCode::UNAUTHORIZED => Self::Unauthenticated,
            StatusCode::FORBIDDEN => Self::Forbidden,
            StatusCode::TOO_MANY_REQUESTS => Self::RateLimited,
            status if status.is_server_error() => Self::ServerError,
            status if status.is_client_error() => Self::ClientError,
            _ => Self::Ok,
        }
    }

    pub(crate) fn denial(self) -> Option<DenialReason> {
        match self {
            Self::Unauthenticated => Some(DenialReason::Unauthenticated),
            Self::Forbidden => Some(DenialReason::Forbidden),
            Self::RateLimited => Some(DenialReason::RateLimited),
            Self::Ok | Self::ClientError | Self::ServerError => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_map_to_the_outcome_that_alerts_read() {
        for (status, outcome) in [
            (StatusCode::OK, Outcome::Ok),
            (StatusCode::NO_CONTENT, Outcome::Ok),
            (StatusCode::FOUND, Outcome::Ok),
            (StatusCode::BAD_REQUEST, Outcome::ClientError),
            (StatusCode::NOT_FOUND, Outcome::ClientError),
            (StatusCode::UNAUTHORIZED, Outcome::Unauthenticated),
            (StatusCode::FORBIDDEN, Outcome::Forbidden),
            (StatusCode::TOO_MANY_REQUESTS, Outcome::RateLimited),
            (StatusCode::INTERNAL_SERVER_ERROR, Outcome::ServerError),
            (StatusCode::SERVICE_UNAVAILABLE, Outcome::ServerError),
        ] {
            assert_eq!(Outcome::of(status), outcome, "{status}");
        }
    }

    #[test]
    fn only_refusals_count_as_denials() {
        assert_eq!(Outcome::Ok.denial(), None);
        assert_eq!(Outcome::ServerError.denial(), None);
        assert_eq!(Outcome::Forbidden.denial(), Some(DenialReason::Forbidden));
    }

    #[test]
    fn every_value_has_its_own_ordinal_and_name() {
        for (i, plane) in Plane::ALL.iter().enumerate() {
            assert_eq!(plane.ordinal(), i);
        }
        let names: std::collections::BTreeSet<_> =
            ProbePath::ALL.iter().map(|p| p.as_str()).collect();
        assert_eq!(names.len(), ProbePath::ALL.len());
    }
}
