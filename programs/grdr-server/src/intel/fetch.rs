// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::future::Future;
use std::time::Duration;

use grdr_model::CodedError;
use grdr_schema::limits::IntelLimits;
use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};

use super::CODE_INTEL_FETCH_FAILED;

const BYTES_PER_KIB: usize = 1024;
const MAX_REDIRECTS: usize = 3;
const ACCEPT_JSON: &str = "application/json";

/// How much of a response is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadLimit {
    /// The whole body; a longer one fails the request.
    Whole(usize),
    /// The first bytes of a body, however long it is.
    Prefix(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FetchError {
    Unreachable,
    Status(u16),
    TooLarge,
}

/// Where feed bytes come from. The server reads them over HTTPS; tests script them.
pub(super) trait Transport: Send + Sync + 'static {
    fn get(
        &self,
        url: &str,
        read: ReadLimit,
    ) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send;
}

pub(super) struct HttpTransport {
    client: reqwest::Client,
}

impl HttpTransport {
    pub(super) fn new(limits: &IntelLimits) -> Result<Self, CodedError> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static(ACCEPT_JSON));
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECTS))
            .timeout(Duration::from_secs(limits.mirror_fetch_timeout_s))
            .user_agent(concat!(
                env!("CARGO_PKG_NAME"),
                "/",
                env!("CARGO_PKG_VERSION")
            ))
            .default_headers(headers)
            .build()
            .map_err(|_| {
                CodedError::new(
                    CODE_INTEL_FETCH_FAILED,
                    "The intel mirror could not build its HTTPS client.",
                    "Check the server's TLS roots and restart.",
                )
            })?;
        Ok(Self { client })
    }
}

impl Transport for HttpTransport {
    async fn get(&self, url: &str, read: ReadLimit) -> Result<Vec<u8>, FetchError> {
        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| FetchError::Unreachable)?;
        if !response.status().is_success() {
            return Err(FetchError::Status(response.status().as_u16()));
        }
        let (limit, stops_at_limit) = match read {
            ReadLimit::Whole(max) => (max, false),
            ReadLimit::Prefix(max) => (max, true),
        };
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| FetchError::Unreachable)?
        {
            let room = limit.saturating_sub(body.len());
            if chunk.len() > room {
                if !stops_at_limit {
                    return Err(FetchError::TooLarge);
                }
                body.extend(chunk.iter().take(room));
                break;
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

impl FetchError {
    pub(super) fn describe(self) -> String {
        match self {
            Self::Unreachable => "the feed could not be reached".to_owned(),
            Self::Status(code) => format!("the feed answered with HTTP status {code}"),
            Self::TooLarge => {
                "the feed answered with more data than intel.mirror_fetch_max_kb allows".to_owned()
            }
        }
    }
}

pub(super) const fn kib(value: usize) -> usize {
    value.saturating_mul(BYTES_PER_KIB)
}
