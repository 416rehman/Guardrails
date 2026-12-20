// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER};
use reqwest::{Client, ClientBuilder, Method, Proxy, Response};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::EgressError;
use crate::policy::EgressPolicy;
use crate::target::{PinnedTarget, pin_url};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub content_type: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: BTreeMap<&str, &str> = self
            .headers
            .keys()
            .map(|name| (name.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("content_type", &self.content_type)
            .field("headers", &redacted_headers)
            .field("body_len", &self.body.len())
            .finish()
    }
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
        let cfg = match policy.tls_client_config()? {
            Some(custom) => custom,
            None => crate::tls::default_tls_client_config()?,
        };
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

/// Reports whether an environment proxy applies to `url` (respecting `NO_PROXY`/`no_proxy`).
pub fn proxy_applies_to(url: &Url) -> bool {
    proxy_applies_to_with(url, |key| std::env::var(key).ok())
}

pub(crate) fn proxy_applies_to_with(url: &Url, lookup: impl Fn(&str) -> Option<String>) -> bool {
    let candidates: &[&str] = match url.scheme() {
        "https" => &["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"],
        "http" => &["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"],
        _ => &[],
    };
    let has_proxy = candidates
        .iter()
        .any(|key| lookup(key).is_some_and(|val| !val.trim().is_empty()));
    if !has_proxy {
        return false;
    }
    let no_proxy = lookup("no_proxy")
        .filter(|v| !v.trim().is_empty())
        .or_else(|| lookup("NO_PROXY").filter(|v| !v.trim().is_empty()));
    !no_proxy.is_some_and(|rules| no_proxy_matches(url, &rules))
}

fn no_proxy_matches(url: &Url, raw: &str) -> bool {
    let Some(host_str) = url.host_str() else {
        return false;
    };
    let host = clean_no_proxy_host(host_str);
    let host_ip: Option<IpAddr> = host.parse().ok();
    let url_port = url.port_or_known_default();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if entry == "*" {
            return true;
        }
        let (raw_host, rule_port) = split_no_proxy_rule(entry);
        if let Some(expected_port) = rule_port
            && url_port != Some(expected_port)
        {
            continue;
        }
        let rule_host = clean_no_proxy_host(raw_host);
        if rule_host.is_empty() {
            continue;
        }
        if let Some(ip) = host_ip
            && (rule_host
                .parse::<IpNet>()
                .is_ok_and(|net| net.contains(&ip))
                || rule_host
                    .parse::<IpAddr>()
                    .is_ok_and(|rule_ip| rule_ip == ip))
        {
            return true;
        }
        let suffix = rule_host.trim_start_matches('.');
        if !suffix.is_empty()
            && (host.eq_ignore_ascii_case(suffix)
                || host
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.')))
        {
            return true;
        }
    }
    false
}

fn clean_no_proxy_host(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn split_no_proxy_rule(entry: &str) -> (&str, Option<u16>) {
    if let Some(rest) = entry.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        return (host, port);
    }
    if let Some((host, port_str)) = entry.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host, Some(port));
    }
    (entry, None)
}

/// The client for an enrolment request: HTTPS only, no redirects, and the configured environment
/// proxy when one applies. Without a proxy it dials vetted addresses; through one, the proxy
/// resolves the name while TLS pinning decides which server receives the key.
pub(crate) fn enrolment_client(
    target: &PinnedTarget,
    timeout: Duration,
    explicit_proxy: Option<Proxy>,
) -> ClientBuilder {
    let proxied = explicit_proxy.is_some() || proxy_applies_to(&target.url);
    let mut builder = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout);
    if let Some(proxy) = explicit_proxy {
        builder = builder.proxy(proxy);
    }
    if !proxied
        && !target.addrs.is_empty()
        && let Some(domain) = target.url.domain()
    {
        builder = builder.resolve_to_addrs(domain, &target.addrs);
    }
    builder
}

pub(crate) fn client_setup_error(err: reqwest::Error) -> EgressError {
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

pub(crate) fn classify_send_error(err: reqwest::Error) -> EgressError {
    let transient = err.is_connect() || err.is_timeout() || err.is_request() || err.is_body();
    let detail = err.without_url().to_string();
    if transient {
        EgressError::Transient(format!("HTTP send failed: {detail}"))
    } else {
        EgressError::Denied(format!("HTTP send failed: {detail}"))
    }
}

pub(crate) async fn read_bounded_body(
    mut resp: Response,
    cap: usize,
) -> Result<Vec<u8>, EgressError> {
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

#[cfg(test)]
mod debug_tests {
    use super::*;

    #[test]
    fn http_request_debug_redacts_header_values() {
        let mut headers = BTreeMap::new();
        let auth_val = ["Bearer SECRET_", "VALUE_958"].concat();
        let api_key_val = ["API_KEY_", "VALUE_958"].concat();
        headers.insert("authorization".to_owned(), auth_val);
        headers.insert("x-api-key".to_owned(), api_key_val);
        let req = HttpRequest {
            method: "POST".to_owned(),
            url: "https://example.test/v1".to_owned(),
            content_type: "application/json".to_owned(),
            headers,
            body: b"{}".to_vec(),
        };
        let rendered = format!("{req:?}");
        assert!(!rendered.contains("SECRET_VALUE_958"));
        assert!(!rendered.contains("API_KEY_VALUE_958"));
        assert!(rendered.contains("authorization"));
        assert!(rendered.contains("x-api-key"));
        assert!(rendered.contains("[REDACTED]"));
    }
}
