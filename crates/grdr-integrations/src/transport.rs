// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ipnet::{Ipv4Net, Ipv6Net};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER};
use reqwest::{Client, Method, Response};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::IntegrationError;
use crate::egress::validate_egress_url;

pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 10_000;
pub const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

const RESERVED_V4_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

const RESERVED_V6_CIDRS: &[&str] = &[
    "::/128",
    "::1/128",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:2::/48",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpTransportPolicy {
    pub allow_private_ranges: bool,
    pub host_constraints: Vec<String>,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestSpec {
    pub method: String,
    pub url: String,
    pub content_type: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponseData {
    pub http_status: u16,
    pub retry_after_secs: Option<u64>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedHttpTarget {
    pub url: Url,
    pub host: String,
    pub port: u16,
    pub resolved_addrs: Vec<SocketAddr>,
}

impl Default for HttpTransportPolicy {
    fn default() -> Self {
        Self {
            allow_private_ranges: false,
            host_constraints: Vec::new(),
            timeout_ms: DEFAULT_HTTP_TIMEOUT_MS,
            max_response_bytes: MAX_HTTP_RESPONSE_BYTES,
        }
    }
}

pub fn validate_ip_addrs(
    addrs: &[SocketAddr],
    allow_private_ranges: bool,
) -> Result<(), IntegrationError> {
    if addrs.is_empty() {
        return Err(IntegrationError::EgressDenied(
            "DNS lookup returned zero addresses".to_owned(),
        ));
    }
    for addr in addrs {
        if is_always_forbidden_metadata(addr.ip())
            || (!allow_private_ranges && is_private_or_reserved_ip(addr.ip()))
        {
            return Err(IntegrationError::EgressDenied(format!(
                "resolved address `{}` rejected by SSRF policy",
                addr.ip()
            )));
        }
    }
    Ok(())
}

pub async fn resolve_pinned_url(
    raw_url: &str,
    policy: &HttpTransportPolicy,
) -> Result<PinnedHttpTarget, IntegrationError> {
    if raw_url.is_empty()
        || raw_url
            .chars()
            .any(|c| c.is_ascii_control() || c.is_ascii_whitespace())
    {
        return Err(IntegrationError::EgressDenied(
            "URL contains forbidden whitespace or control characters".to_owned(),
        ));
    }
    let base_only = raw_url.split(['?', '#']).next().unwrap_or(raw_url);
    validate_egress_url(
        base_only,
        &policy.host_constraints,
        policy.allow_private_ranges,
    )?;

    let url = Url::parse(raw_url)
        .map_err(|e| IntegrationError::EgressDenied(format!("invalid URL `{raw_url}`: {e}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(IntegrationError::EgressDenied(
            "URL must not contain embedded userinfo".to_owned(),
        ));
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let host_str = url
        .host_str()
        .ok_or_else(|| IntegrationError::EgressDenied("URL missing host".to_owned()))?
        .to_owned();

    let resolved: Vec<SocketAddr> = match url.host() {
        Some(Host::Ipv4(ip)) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
        Some(Host::Ipv6(ip)) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
        Some(Host::Domain(domain)) => {
            let timeout = Duration::from_millis(policy.timeout_ms.max(100));
            let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((domain, port)))
                .await
                .map_err(|_| IntegrationError::Transient("DNS lookup timed out".to_owned()))?
                .map_err(|e| IntegrationError::Transient(format!("DNS lookup failed: {e}")))?;
            addrs.collect()
        }
        None => {
            return Err(IntegrationError::EgressDenied(
                "URL missing parsed host".to_owned(),
            ));
        }
    };
    validate_ip_addrs(&resolved, policy.allow_private_ranges)?;
    if url.scheme() == "http"
        && !resolved
            .iter()
            .all(|addr| is_private_or_reserved_ip(addr.ip()))
    {
        return Err(IntegrationError::EgressDenied(
            "plain http is only allowed to private or loopback addresses".to_owned(),
        ));
    }

    Ok(PinnedHttpTarget {
        url,
        host: host_str,
        port,
        resolved_addrs: resolved,
    })
}

pub fn build_pinned_client(
    target: &PinnedHttpTarget,
    policy: &HttpTransportPolicy,
) -> Result<Client, IntegrationError> {
    let mut builder = Client::builder()
        .https_only(target.url.scheme() != "http")
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(policy.timeout_ms.max(100)));

    if target.url.domain().is_some() {
        builder = builder.resolve_to_addrs(&target.host, &target.resolved_addrs);
    }
    builder
        .build()
        .map_err(|e| IntegrationError::EgressDenied(format!("pinned client build failed: {e}")))
}

fn classify_send_error(err: reqwest::Error) -> IntegrationError {
    let transient = err.is_connect() || err.is_timeout() || err.is_request() || err.is_body();
    let detail = err.without_url().to_string();
    if transient {
        IntegrationError::Transient(format!("HTTP send failed: {detail}"))
    } else {
        IntegrationError::EgressDenied(format!("HTTP send failed: {detail}"))
    }
}

pub async fn execute_pinned_http(
    req: &HttpRequestSpec,
    policy: &HttpTransportPolicy,
) -> Result<HttpResponseData, IntegrationError> {
    let target = resolve_pinned_url(&req.url, policy).await?;
    let client = build_pinned_client(&target, policy)?;
    let method = Method::from_bytes(req.method.as_bytes())
        .map_err(|e| IntegrationError::InvalidManifest(format!("invalid HTTP method: {e}")))?;

    let mut headers = HeaderMap::new();
    if !req.content_type.is_empty() {
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_str(&req.content_type).map_err(|e| {
                IntegrationError::InvalidManifest(format!("invalid content_type: {e}"))
            })?,
        );
    }
    for (k, v) in &req.headers {
        let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
            IntegrationError::InvalidManifest(format!("invalid header name `{k}`: {e}"))
        })?;
        let val = HeaderValue::from_str(v).map_err(|e| {
            IntegrationError::InvalidManifest(format!("invalid header value for `{k}`: {e}"))
        })?;
        headers.insert(name, val);
    }

    let resp = client
        .request(method, target.url)
        .headers(headers)
        .body(req.body.clone())
        .send()
        .await
        .map_err(classify_send_error)?;

    let http_status = resp.status().as_u16();
    if (300..400).contains(&http_status) {
        let loc = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        return Err(IntegrationError::EgressDenied(format!(
            "HTTP redirect to `{loc}` blocked by SSRF no-redirect policy"
        )));
    }
    let retry_after_secs = resp
        .headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let mut resp_headers = BTreeMap::new();
    for (name, val) in resp.headers() {
        if let Ok(text) = val.to_str() {
            resp_headers.insert(name.as_str().to_ascii_lowercase(), text.to_owned());
        }
    }
    let body = read_bounded_body(resp, policy.max_response_bytes).await?;

    Ok(HttpResponseData {
        http_status,
        retry_after_secs,
        headers: resp_headers,
        body,
    })
}

async fn read_bounded_body(
    mut resp: Response,
    max_bytes: usize,
) -> Result<Vec<u8>, IntegrationError> {
    let cap = max_bytes.min(MAX_HTTP_RESPONSE_BYTES);
    let cap_u64 = u64::try_from(cap).unwrap_or(u64::MAX);
    if let Some(len) = resp.content_length()
        && len > cap_u64
    {
        return Err(IntegrationError::MalformedPayload(format!(
            "response content-length {len} exceeds {cap} byte limit"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| IntegrationError::MalformedPayload(format!("response read error: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > cap {
            return Err(IntegrationError::MalformedPayload(format!(
                "response exceeds {cap} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn is_always_forbidden_metadata(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || matches!(
                    v4.octets(),
                    [169, 254, 169, 254] | [169, 254, 170, 2] | [100, 100, 100, 200]
                )
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_always_forbidden_metadata(IpAddr::V4(mapped));
            }
            if let Some(compat) = v6.to_ipv4() {
                return is_always_forbidden_metadata(IpAddr::V4(compat));
            }
            if let Some(embedded) = extract_nat64_or_6to4_ipv4(v6)
                && is_always_forbidden_metadata(IpAddr::V4(embedded))
            {
                return true;
            }
            let seg = v6.segments();
            let is_aws_imds_v6 = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            is_aws_imds_v6 || v6.is_unspecified() || v6.is_multicast()
        }
    }
}

fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => RESERVED_V4_CIDRS
            .iter()
            .any(|c| c.parse::<Ipv4Net>().is_ok_and(|net| net.contains(&v4))),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_reserved_ip(IpAddr::V4(mapped));
            }
            if let Some(compat) = v6.to_ipv4() {
                return is_private_or_reserved_ip(IpAddr::V4(compat));
            }
            if let Some(embedded) = extract_nat64_or_6to4_ipv4(v6)
                && is_private_or_reserved_ip(IpAddr::V4(embedded))
            {
                return true;
            }
            RESERVED_V6_CIDRS
                .iter()
                .any(|c| c.parse::<Ipv6Net>().is_ok_and(|net| net.contains(&v6)))
        }
    }
}

fn extract_nat64_or_6to4_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let seg = v6.segments();
    let is_nat64_wk = seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0;
    if is_nat64_wk {
        return Some(Ipv4Addr::new(
            u8::try_from(seg[6] >> 8).unwrap_or(0),
            u8::try_from(seg[6] & 0xff).unwrap_or(0),
            u8::try_from(seg[7] >> 8).unwrap_or(0),
            u8::try_from(seg[7] & 0xff).unwrap_or(0),
        ));
    }
    if seg[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            u8::try_from(seg[1] >> 8).unwrap_or(0),
            u8::try_from(seg[1] & 0xff).unwrap_or(0),
            u8::try_from(seg[2] >> 8).unwrap_or(0),
            u8::try_from(seg[2] & 0xff).unwrap_or(0),
        ));
    }
    None
}
