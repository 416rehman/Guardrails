// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::time::Duration;

use grdr_wire::enrolment_file::{ENROLMENT_CREDENTIAL_HEADER, ENROLMENT_VERIFY_PATH};
use grdr_wire::x509_ca::parse_x509_ca_constraints_der;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER};
use reqwest::{Client, ClientBuilder, Method, Response};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use rustls_platform_verifier::BuilderVerifierExt as _;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::EgressError;
use crate::policy::EgressPolicy;
use crate::target::{PinnedTarget, pin_url};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub content_type: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponse {
    pub http_status: u16,
    pub retry_after_secs: Option<u64>,
    /// Header names in lower case.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Resolves, checks and pins `req.url`, then sends `req` there. Redirects are refused, because
/// following one would reach an address nobody checked.
pub async fn send(req: &HttpRequest, policy: &EgressPolicy) -> Result<HttpResponse, EgressError> {
    let target = pin_url(&req.url, policy).await?;
    send_pinned(&target, req, policy).await
}

/// Sends `req` to an already pinned target. `req.url` must be the target's URL; callers pin
/// first when they must sign over the resolved host.
pub async fn send_pinned(
    target: &PinnedTarget,
    req: &HttpRequest,
    policy: &EgressPolicy,
) -> Result<HttpResponse, EgressError> {
    if Url::parse(&req.url).ok().as_ref() != Some(&target.url) {
        return Err(EgressError::InvalidRequest(
            "request URL differs from the pinned target".to_owned(),
        ));
    }
    let method = Method::from_bytes(req.method.as_bytes())
        .map_err(|e| EgressError::InvalidRequest(format!("invalid HTTP method: {e}")))?;
    let headers = header_map(&req.content_type, &req.headers)?;
    let mut builder = pinned_client(target, policy.request_timeout());
    if target.url.scheme() == "https" {
        let cfg = crate::tls::default_tls_client_config()?;
        builder = builder.tls_backend_preconfigured((*cfg).clone());
    }
    let resp = builder
        .build()
        .map_err(client_setup_error)?
        .request(method, target.url.clone())
        .headers(headers)
        .body(req.body.clone())
        .send()
        .await
        .map_err(classify_send_error)?;

    let http_status = resp.status().as_u16();
    if resp.status().is_redirection() {
        return Err(EgressError::Denied(format!(
            "HTTP {http_status} redirect refused"
        )));
    }
    let retry_after_secs = resp
        .headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let headers = resp
        .headers()
        .iter()
        .filter_map(|(name, val)| {
            val.to_str()
                .ok()
                .map(|text| (name.as_str().to_ascii_lowercase(), text.to_owned()))
        })
        .collect();
    let body = read_bounded_body(resp, policy.max_response_bytes()).await?;
    Ok(HttpResponse {
        http_status,
        retry_after_secs,
        headers,
        body,
    })
}

/// Checks a credential at an already vetted enrolment origin using its optional private roots.
pub async fn verify_enrolment(
    mut target: PinnedTarget,
    token: &str,
    anchors: Option<&str>,
    timeout: Duration,
) -> Result<u16, EgressError> {
    target.url.set_path(ENROLMENT_VERIFY_PATH);
    let provider = crate::fips_rustls_provider()?;
    let versioned = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| EgressError::Settings(format!("TLS 1.3 setup failed: {e}")))?;
    let tls_config = match anchors {
        Some(pem) => {
            let mut roots = RootCertStore::empty();
            for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                let cert =
                    item.map_err(|_| EgressError::Settings("invalid enrolment CA bundle".into()))?;
                parse_x509_ca_constraints_der(cert.as_ref())
                    .map_err(|_| EgressError::Settings("invalid enrolment CA anchor".into()))?;
                roots
                    .add(cert)
                    .map_err(|_| EgressError::Settings("invalid enrolment CA root".into()))?;
            }
            if roots.is_empty() {
                return Err(EgressError::Settings("empty enrolment CA bundle".into()));
            }
            versioned
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        None => versioned
            .with_platform_verifier()
            .map_err(|e| EgressError::Settings(format!("platform TLS verifier failed: {e}")))?
            .with_no_client_auth(),
    };
    let builder = pinned_client(&target, timeout)
        .https_only(true)
        .tls_backend_preconfigured(tls_config);
    let mut credential = HeaderValue::from_str(token)
        .map_err(|_| EgressError::InvalidRequest("invalid enrolment credential".into()))?;
    credential.set_sensitive(true);
    let response = builder
        .build()
        .map_err(client_setup_error)?
        .post(target.url)
        .header(ENROLMENT_CREDENTIAL_HEADER, credential)
        .send()
        .await
        .map_err(classify_send_error)?;
    Ok(response.status().as_u16())
}

fn pinned_client(target: &PinnedTarget, timeout: Duration) -> ClientBuilder {
    let mut builder = Client::builder()
        .https_only(target.url.scheme() != "http")
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout);
    if let Some(domain) = target.url.domain() {
        builder = builder.resolve_to_addrs(domain, &target.addrs);
    }
    builder
}

fn client_setup_error(err: reqwest::Error) -> EgressError {
    EgressError::Settings(format!("pinned HTTP client failed to build: {err}"))
}

fn header_map(
    content_type: &str,
    extra: &BTreeMap<String, String>,
) -> Result<HeaderMap, EgressError> {
    let mut headers = HeaderMap::new();
    if !content_type.is_empty() {
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_str(content_type)
                .map_err(|e| EgressError::InvalidRequest(format!("invalid content type: {e}")))?,
        );
    }
    for (k, v) in extra {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| EgressError::InvalidRequest(format!("invalid header name `{k}`: {e}")))?;
        let val = HeaderValue::from_str(v).map_err(|e| {
            EgressError::InvalidRequest(format!("invalid header value for `{k}`: {e}"))
        })?;
        headers.insert(name, val);
    }
    Ok(headers)
}

fn classify_send_error(err: reqwest::Error) -> EgressError {
    let transient = err.is_connect() || err.is_timeout() || err.is_request() || err.is_body();
    let detail = err.without_url().to_string();
    if transient {
        EgressError::Transient(format!("HTTP send failed: {detail}"))
    } else {
        EgressError::Denied(format!("HTTP send failed: {detail}"))
    }
}

async fn read_bounded_body(mut resp: Response, cap: usize) -> Result<Vec<u8>, EgressError> {
    let cap_u64 = u64::try_from(cap).unwrap_or(u64::MAX);
    if let Some(len) = resp.content_length()
        && len > cap_u64
    {
        return Err(EgressError::ResponseRejected(format!(
            "response length {len} exceeds the {cap} byte cap"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| EgressError::ResponseRejected(format!("response read failed: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > cap {
            return Err(EgressError::ResponseRejected(format!(
                "response body exceeds the {cap} byte cap"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}
