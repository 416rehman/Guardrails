// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pooled Tokio runtime and pinned `reqwest::Client` cache with bounded streaming HTTP bodies.

use std::collections::BTreeMap;
use std::net::IpAddr;

use grdr_crypto::sha256_hex;
use grdr_wire::device_request::{DEVICE_JSON_CONTENT_TYPE, ENROL_TOKEN_HEADER};
use grdr_wire::fleet_response::{
    HEADER_CONTENT_DIGEST, HEADER_REQUEST_BINDING, HEADER_SIGNATURE, HEADER_SIGNATURE_INPUT,
};
use grdr_wire::limits::embedded_limits;
use reqwest::header::HeaderMap;

use crate::allowlist::parse_https_target;
use crate::auth::{OutboundAuth, Rfc9421RequestHeaders};
use crate::dialer::{
    DialPurpose, DialTarget, Dialer, NetworkMode, ProxySelection, ValidatedDialPlan,
};
use crate::error::UplinkError;
use crate::tls_pin::{TlsPinPolicy, TlsTransportOptions, bounded_async_dns_resolve};
use crate::zstd_codec::decode_http_response_body;

const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 1_048_576;
const MAX_POOLED_CLIENTS: usize = 16;

/// Persistent worker HTTP pool reusing a single Tokio runtime and validated pinned `reqwest::Client`s.
pub(crate) struct WorkerHttpPool {
    runtime: tokio::runtime::Runtime,
    clients: BTreeMap<String, reqwest::Client>,
    #[cfg(test)]
    allow_test_http_loopback: bool,
}

impl std::fmt::Debug for WorkerHttpPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerHttpPool")
            .field("cached_clients", &self.clients.len())
            .finish()
    }
}

impl WorkerHttpPool {
    /// Construct the persistent worker HTTP pool runtime once at worker startup.
    pub(crate) fn new() -> Result<Self, UplinkError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| UplinkError::Transport {
                detail: format!("create persistent uplink HTTP runtime: {e}"),
            })?;
        Ok(Self {
            runtime,
            clients: BTreeMap::new(),
            #[cfg(test)]
            allow_test_http_loopback: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn enable_test_http_loopback(&mut self) {
        self.allow_test_http_loopback = true;
    }

    pub(crate) fn runtime(&self) -> &tokio::runtime::Runtime {
        &self.runtime
    }

    /// Authorize egress against `Dialer`, run bounded async DNS if needed, and return a pooled pinned client.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn client_for_target(
        &mut self,
        network_mode: &NetworkMode,
        proxy: &ProxySelection,
        server_url: &str,
        explicit_ips: &[IpAddr],
        purpose: DialPurpose,
        tls_pins: &TlsPinPolicy,
        tls_options: &TlsTransportOptions,
        now_mono_ms: u64,
    ) -> Result<reqwest::Client, UplinkError> {
        #[cfg(test)]
        if self.allow_test_http_loopback && server_url.starts_with("http://127.0.0.1:") {
            let built = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| UplinkError::Transport {
                    detail: format!("failed building loopback test HTTP client: {e}"),
                })?;
            return Ok(built);
        }
        let parsed = parse_https_target(server_url)?;
        let dialer = Dialer::new(network_mode.clone(), proxy.clone())
            .with_tls_pins(tls_pins.clone())
            .with_tls_options(tls_options.clone());
        // Enforce Isolated allowlist BEFORE any DNS resolution leaks hostnames (P16).
        dialer.check_host_allowed(
            &parsed.host,
            "target destination not in isolated allow_list",
        )?;

        let resolved_ips = if !explicit_ips.is_empty() {
            explicit_ips.to_vec()
        } else if let Some(ip) = parsed.host_ip {
            vec![ip]
        } else {
            bounded_async_dns_resolve(&self.runtime, &parsed.host, parsed.port)?
        };

        let plan = dialer.authorize_dial(
            &DialTarget {
                uri: server_url.to_string(),
                purpose,
                resolved_ips,
            },
            None,
            now_mono_ms,
        )?;
        let cache_key = client_pool_cache_key(network_mode, &plan, tls_pins, tls_options);
        if let Some(existing) = self.clients.get(&cache_key) {
            return Ok(existing.clone());
        }
        let built = dialer.build_http_client_for_plan(Some(&plan))?;
        if self.clients.len() >= MAX_POOLED_CLIENTS
            && let Some(first_key) = self.clients.keys().next().cloned()
        {
            let _ = self.clients.remove(&first_key);
        }
        let _ = self.clients.insert(cache_key, built.clone());
        Ok(built)
    }

    /// Execute bounded JSON POST streaming response chunks under `max_frame_bytes` before allocation.
    pub(crate) fn post_bounded_json(
        &self,
        client: &reqwest::Client,
        url: &str,
        body: &[u8],
        req_headers: &Rfc9421RequestHeaders,
        outbound_auth: &OutboundAuth,
    ) -> Result<(HeaderMap, Vec<u8>), UplinkError> {
        let (status, headers, body) =
            self.post_bounded_json_response(client, url, body, req_headers, outbound_auth)?;
        if !status.is_success() {
            return Err(UplinkError::Transport {
                detail: format!("fleet endpoint returned HTTP {}", status.as_u16()),
            });
        }
        Ok((headers, body))
    }

    pub(crate) fn post_bounded_json_response(
        &self,
        client: &reqwest::Client,
        url: &str,
        body: &[u8],
        req_headers: &Rfc9421RequestHeaders,
        outbound_auth: &OutboundAuth,
    ) -> Result<(reqwest::StatusCode, HeaderMap, Vec<u8>), UplinkError> {
        let max_bytes =
            embedded_limits().map_or(DEFAULT_MAX_HTTP_BODY_BYTES, |l| l.max_frame_bytes);
        if tokio::runtime::Handle::try_current().is_ok() {
            let client = client.clone();
            let url = url.to_owned();
            let body = body.to_vec();
            let headers_copy = req_headers.clone();
            let auth_copy = outbound_auth.clone();
            return std::thread::spawn(move || {
                let fallback_rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| UplinkError::Transport {
                        detail: format!("create fallback uplink HTTP runtime: {e}"),
                    })?;
                fallback_rt.block_on(execute_bounded_post(
                    &client,
                    &url,
                    body,
                    &headers_copy,
                    &auth_copy,
                    max_bytes,
                ))
            })
            .join()
            .map_err(|_| UplinkError::Transport {
                detail: "uplink HTTP worker thread panicked".to_string(),
            })?;
        }
        self.runtime.block_on(execute_bounded_post(
            client,
            url,
            body.to_vec(),
            req_headers,
            outbound_auth,
            max_bytes,
        ))
    }

    pub(crate) fn get_bounded_bytes(
        &self,
        client: &reqwest::Client,
        url: &str,
        max_bytes: usize,
    ) -> Result<(reqwest::StatusCode, HeaderMap, Vec<u8>), UplinkError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            let client = client.clone();
            let url = url.to_owned();
            return std::thread::spawn(move || {
                let fallback_rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| UplinkError::Transport {
                        detail: format!("create fallback uplink HTTP runtime: {e}"),
                    })?;
                fallback_rt.block_on(execute_bounded_get(&client, &url, max_bytes))
            })
            .join()
            .map_err(|_| UplinkError::Transport {
                detail: "uplink GET worker thread panicked".to_string(),
            })?;
        }
        self.runtime
            .block_on(execute_bounded_get(client, url, max_bytes))
    }
}

pub(crate) async fn execute_bounded_get(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<(reqwest::StatusCode, HeaderMap, Vec<u8>), UplinkError> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| UplinkError::Transport {
            detail: format!("HTTPS GET failed: {e}"),
        })?;
    let status = resp.status();
    let headers = resp.headers().clone();
    if let Some(len) = resp.content_length()
        && len > u64::try_from(max_bytes).unwrap_or(u64::MAX)
    {
        return Err(UplinkError::AckUnverified {
            reason: "HTTP response content-length exceeds limit".to_string(),
        });
    }
    let raw_buf = read_bounded_chunks(&mut resp, max_bytes).await?;
    let content_encoding = extract_single_content_encoding(&headers)?;
    let decoded = decode_http_response_body(content_encoding.as_deref(), &raw_buf, max_bytes)?;
    Ok((status, headers, decoded))
}

pub(crate) async fn execute_bounded_post(
    client: &reqwest::Client,
    url: &str,
    body: Vec<u8>,
    req_headers: &Rfc9421RequestHeaders,
    outbound_auth: &OutboundAuth,
    max_bytes: usize,
) -> Result<(reqwest::StatusCode, HeaderMap, Vec<u8>), UplinkError> {
    let mut req = client
        .post(url)
        .header("content-type", DEVICE_JSON_CONTENT_TYPE)
        .header(HEADER_CONTENT_DIGEST, &req_headers.content_digest)
        .header("grdr-device", &req_headers.grdr_device)
        .header(HEADER_REQUEST_BINDING, &req_headers.request_sig_digest_b64);
    if !req_headers.signature.is_empty() {
        req = req
            .header(HEADER_SIGNATURE_INPUT, &req_headers.signature_input)
            .header(HEADER_SIGNATURE, &req_headers.signature);
    }
    if !req_headers.grdr_cert_b64.is_empty() {
        req = req.header("grdr-cert", &req_headers.grdr_cert_b64);
    }
    if let Some(bearer) = outbound_auth
        .bearer_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        req = req.header("authorization", format!("Bearer {bearer}"));
    }
    if let Some(enroll) = outbound_auth
        .enroll_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        req = req.header(ENROL_TOKEN_HEADER, enroll);
    }
    let mut resp = req
        .body(body)
        .send()
        .await
        .map_err(|e| UplinkError::Transport {
            detail: format!("HTTPS POST failed: {e}"),
        })?;

    let status = resp.status();
    let headers = resp.headers().clone();
    if let Some(len) = resp.content_length()
        && len > u64::try_from(max_bytes).unwrap_or(u64::MAX)
    {
        return Err(UplinkError::AckUnverified {
            reason: "HTTP response content-length exceeds frame limit".to_string(),
        });
    }

    let raw_buf = read_bounded_chunks(&mut resp, max_bytes).await?;
    let content_encoding = extract_single_content_encoding(&headers)?;
    let decoded = decode_http_response_body(content_encoding.as_deref(), &raw_buf, max_bytes)?;
    Ok((status, headers, decoded))
}

fn client_pool_cache_key(
    network_mode: &NetworkMode,
    plan: &ValidatedDialPlan,
    tls_pins: &TlsPinPolicy,
    tls_options: &TlsTransportOptions,
) -> String {
    let mode_hash = sha256_hex(&serde_json::to_vec(network_mode).unwrap_or_default());
    let proxy_hash = sha256_hex(&serde_json::to_vec(&plan.proxy).unwrap_or_default());
    format!(
        "mode={mode_hash}|proxy={proxy_hash}|{:?}|target={}:{}->{}|{:?}|{}|{}",
        plan.selected_proxy_ip,
        plan.host,
        plan.port,
        plan.selected_ip,
        plan.resolved_proxy.as_ref().map(|p| (p.scheme, p.port)),
        tls_pins.cache_key(),
        tls_options.cache_key(),
    )
}

fn extract_single_content_encoding(headers: &HeaderMap) -> Result<Option<String>, UplinkError> {
    let values: Vec<&reqwest::header::HeaderValue> = headers
        .get_all(reqwest::header::CONTENT_ENCODING)
        .iter()
        .collect();
    if values.len() > 1 {
        return Err(UplinkError::AckUnverified {
            reason: "multiple Content-Encoding response headers rejected".to_string(),
        });
    }
    let Some(first) = values.first() else {
        return Ok(None);
    };
    let text = first.to_str().map_err(|_| UplinkError::AckUnverified {
        reason: "non-ASCII HTTP response Content-Encoding header".to_string(),
    })?;
    let tokens: Vec<&str> = text
        .split(',')
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .collect();
    if tokens.len() > 1 {
        return Err(UplinkError::AckUnverified {
            reason: format!("chained Content-Encoding values rejected: '{text}'"),
        });
    }
    Ok(tokens.first().map(|s| (*s).to_string()))
}

async fn read_bounded_chunks(
    resp: &mut reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, UplinkError> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| UplinkError::Transport {
        detail: format!("read HTTPS response chunk failed: {e}"),
    })? {
        let next_len =
            buf.len()
                .checked_add(chunk.len())
                .ok_or_else(|| UplinkError::AckUnverified {
                    reason: "HTTP response body size overflow".to_string(),
                })?;
        if next_len > max_bytes {
            return Err(UplinkError::AckUnverified {
                reason: "HTTP response body exceeds operational limit".to_string(),
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn chunked_streaming_reader_aborts_before_buffering_oversized_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut req_buf = [0u8; 2048];
            let _ = sock.read(&mut req_buf).await;
            let hdr = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n";
            let _ = sock.write_all(hdr).await;
            let chunk = vec![b'a'; 1024];
            let chunk_hdr = format!("{:x}\r\n", chunk.len());
            for _ in 0..8 {
                if sock.write_all(chunk_hdr.as_bytes()).await.is_err()
                    || sock.write_all(&chunk).await.is_err()
                    || sock.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let _ = sock.write_all(b"0\r\n\r\n").await;
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        });

        let client = reqwest::Client::new();
        let mut resp = client
            .get(format!("http://127.0.0.1:{port}/"))
            .send()
            .await
            .expect("send");
        let err = read_bounded_chunks(&mut resp, 2_048)
            .await
            .expect_err("must abort oversized chunked stream");
        assert!(matches!(err, UplinkError::AckUnverified { .. }));
        let _ = server.await;
    }

    #[test]
    fn duplicate_and_chained_content_encoding_headers_are_rejected_and_pool_key_is_mode_scoped() {
        let mut hdrs = HeaderMap::new();
        hdrs.append(
            reqwest::header::CONTENT_ENCODING,
            reqwest::header::HeaderValue::from_static("identity"),
        );
        hdrs.append(
            reqwest::header::CONTENT_ENCODING,
            reqwest::header::HeaderValue::from_static("zstd"),
        );
        assert!(extract_single_content_encoding(&hdrs).is_err());

        let mut chained = HeaderMap::new();
        chained.insert(
            reqwest::header::CONTENT_ENCODING,
            reqwest::header::HeaderValue::from_static("gzip, zstd"),
        );
        assert!(extract_single_content_encoding(&chained).is_err());

        let mut single = HeaderMap::new();
        single.insert(
            reqwest::header::CONTENT_ENCODING,
            reqwest::header::HeaderValue::from_static("zstd"),
        );
        assert_eq!(
            extract_single_content_encoding(&single).expect("single ok"),
            Some("zstd".to_string())
        );

        let plan = ValidatedDialPlan {
            host: "fleet.example.com".to_string(),
            port: 443,
            selected_ip: "93.184.216.34".parse().expect("ip"),
            selected_proxy_ip: None,
            proxy: ProxySelection::Direct,
            rung: crate::dialer_ladder::TransportRung::Http2Direct,
            health: crate::error::UplinkHealthCondition::Healthy,
            resolved_proxy: None,
        };
        let pins = TlsPinPolicy::default();
        let k_std = client_pool_cache_key(
            &NetworkMode::Standard,
            &plan,
            &pins,
            &TlsTransportOptions::default(),
        );
        let k_iso = client_pool_cache_key(
            &NetworkMode::Isolated {
                allow_list: Vec::new(),
            },
            &plan,
            &pins,
            &TlsTransportOptions::default(),
        );
        let opts_fb = TlsTransportOptions {
            version_policy: crate::tls_pin::TlsVersionPolicy::AllowTls12FallbackWhenUnpinned,
            ..Default::default()
        };
        let k_fb = client_pool_cache_key(&NetworkMode::Standard, &plan, &pins, &opts_fb);
        assert_ne!(k_std, k_iso);
        assert_ne!(k_std, k_fb);
    }
}
