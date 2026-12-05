// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! HTTPS transport for OpenBao Transit. Calls run on a dedicated worker thread with its own
//! runtime so the synchronous `KeyPort` can be used from any context.

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Certificate, Client, Method, redirect};
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

use grdr_ports::KeyError;

use crate::openbao::{TransitMethod, TransitReply, TransitTransport};

const TOKEN_HEADER: &str = "x-vault-token";
const NAMESPACE_HEADER: &str = "x-vault-namespace";
const MAX_TOKEN_BYTES: u64 = 8_192;
const MAX_CA_BYTES: u64 = 262_144;

/// Connection settings for an OpenBao (or Vault) server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenBaoEndpoint {
    pub address: Url,
    pub namespace: Option<String>,
    /// File holding the client token, re-read on every call so an agent can renew it.
    pub token_file: PathBuf,
    pub ca_cert_file: Option<PathBuf>,
    pub connect_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub max_response_bytes: u64,
}

pub struct HttpTransit {
    endpoint: OpenBaoEndpoint,
    sender: Option<mpsc::Sender<Task>>,
    worker: Option<thread::JoinHandle<()>>,
}

struct Task {
    method: Method,
    url: Url,
    headers: HeaderMap,
    body: Option<Value>,
    reply: mpsc::SyncSender<Result<TransitReply, KeyError>>,
}

impl HttpTransit {
    pub fn new(endpoint: OpenBaoEndpoint) -> Result<Self, KeyError> {
        validate_address(&endpoint.address)?;
        let client = build_client(&endpoint)?;
        let max_bytes = endpoint.max_response_bytes;
        let (tx, rx) = mpsc::channel::<Task>();
        let worker = thread::Builder::new()
            .name("grdr-keys-openbao".into())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                while let Ok(task) = rx.recv() {
                    let res = rt.block_on(execute(&client, max_bytes, &task));
                    let _ = task.reply.send(res);
                }
            })
            .map_err(|e| unavailable(&format!("cannot start worker thread: {e}")))?;
        Ok(Self {
            endpoint,
            sender: Some(tx),
            worker: Some(worker),
        })
    }

    fn headers(&self) -> Result<HeaderMap, KeyError> {
        let token = read_bounded(&self.endpoint.token_file, MAX_TOKEN_BYTES)?;
        let token = Zeroizing::new(
            String::from_utf8(token.to_vec())
                .map_err(|_| token_error(&self.endpoint.token_file, "not UTF-8"))?,
        );
        let mut value = HeaderValue::from_str(token.trim())
            .map_err(|_| token_error(&self.endpoint.token_file, "not a header value"))?;
        value.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(TOKEN_HEADER, value);
        if let Some(ns) = &self.endpoint.namespace {
            let ns = HeaderValue::from_str(ns).map_err(|_| {
                KeyError::invalid(
                    "OpenBao namespace is not a header value.",
                    "Fix the namespace setting.",
                )
            })?;
            headers.insert(NAMESPACE_HEADER, ns);
        }
        Ok(headers)
    }
}

impl TransitTransport for HttpTransit {
    fn call(
        &self,
        method: TransitMethod,
        path: &str,
        body: Option<&Value>,
    ) -> Result<TransitReply, KeyError> {
        let url = self
            .endpoint
            .address
            .join(&format!("v1/{path}"))
            .map_err(|e| KeyError::invalid(format!("Bad Transit path: {e}"), "Fix the mount."))?;
        let method = match method {
            TransitMethod::Get => Method::GET,
            TransitMethod::Post => Method::POST,
        };
        let sender = self
            .sender
            .as_ref()
            .ok_or_else(|| unavailable("worker stopped"))?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        sender
            .send(Task {
                method,
                url,
                headers: self.headers()?,
                body: body.cloned(),
                reply: reply_tx,
            })
            .map_err(|_| unavailable("worker stopped"))?;
        reply_rx.recv().map_err(|_| unavailable("worker stopped"))?
    }
}

impl Drop for HttpTransit {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

async fn execute(client: &Client, max_bytes: u64, task: &Task) -> Result<TransitReply, KeyError> {
    let mut req = client
        .request(task.method.clone(), task.url.clone())
        .headers(task.headers.clone());
    if let Some(body) = &task.body {
        req = req.json(body);
    }
    let mut resp = req
        .send()
        .await
        .map_err(|e| unavailable(&format!("request failed: {e}")))?;
    let status = resp.status().as_u16();
    let mut buf = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| unavailable(&format!("reading reply failed: {e}")))?
    {
        let next_len = u64::try_from(buf.len().saturating_add(chunk.len())).unwrap_or(u64::MAX);
        if next_len > max_bytes {
            return Err(unavailable(
                "reply exceeds server.keys.kms_max_response_bytes",
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    let body = if buf.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&buf).map_err(|_| unavailable("reply is not JSON"))?
    };
    Ok(TransitReply { status, body })
}

fn build_client(endpoint: &OpenBaoEndpoint) -> Result<Client, KeyError> {
    let mut builder = Client::builder()
        .tls_backend_rustls()
        .tls_version_min(reqwest::tls::Version::TLS_1_2)
        .redirect(redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_millis(endpoint.connect_timeout_ms))
        .timeout(Duration::from_millis(endpoint.request_timeout_ms));
    if let Some(path) = &endpoint.ca_cert_file {
        let pem = read_bounded(path, MAX_CA_BYTES)?;
        let certs = Certificate::from_pem_bundle(&pem).map_err(|e| {
            KeyError::invalid(
                format!("OpenBao CA bundle {} is invalid: {e}", path.display()),
                "Provide PEM-encoded CA certificates.",
            )
        })?;
        builder = builder.tls_certs_only(certs);
    }
    builder.build().map_err(|e| {
        KeyError::invalid(
            format!("Cannot build the OpenBao client: {e}"),
            "Check the TLS settings.",
        )
    })
}

/// HTTPS is required; plain HTTP is accepted only on loopback (the OpenBao dev server).
fn validate_address(address: &Url) -> Result<(), KeyError> {
    let loopback = match address.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    match address.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(KeyError::invalid(
            format!("OpenBao address {address} must use https."),
            "Use an https:// address; plain http is allowed only on loopback.",
        )),
    }
}

fn read_bounded(path: &Path, max: u64) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|e| {
        KeyError::invalid(
            format!("Cannot read {}: {e}", path.display()),
            "Check the path and the server's read permission.",
        )
    })?;
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| unavailable(&format!("reading {} failed: {e}", path.display())))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max {
        return Err(KeyError::invalid(
            format!("{} exceeds {max} bytes.", path.display()),
            "Point the setting at the right file.",
        ));
    }
    Ok(buf)
}

fn token_error(path: &Path, detail: &str) -> KeyError {
    KeyError::invalid(
        format!("OpenBao token file {} is {detail}.", path.display()),
        "Write the client token on a single line.",
    )
}

fn unavailable(detail: &str) -> KeyError {
    KeyError::unavailable(
        format!("OpenBao Transit is unreachable: {detail}."),
        "Check that OpenBao is reachable and unsealed; the server retries.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_only_on_loopback() {
        let ok = [
            "https://bao.example:8200",
            "http://127.0.0.1:8200",
            "http://localhost:8200",
        ];
        for raw in ok {
            assert!(validate_address(&Url::parse(raw).unwrap()).is_ok(), "{raw}");
        }
        let bad = Url::parse("http://bao.example:8200").unwrap();
        assert!(validate_address(&bad).is_err());
    }
}
