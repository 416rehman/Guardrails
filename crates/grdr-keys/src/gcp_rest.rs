// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cloud KMS calls over its v1 REST API. Credentials come from Application Default
//! Credentials (`GOOGLE_APPLICATION_CREDENTIALS`, workload identity federation, the GKE or
//! Compute Engine metadata server). Nothing retries here: transient unwrap failures retry
//! under `[retry.kms_unwrap]`. Every call, token lookup included, runs within the connect plus
//! request timeout, and replies are bounded by `kms_max_response_bytes`.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use google_cloud_auth::credentials::{self, CacheableResource, Credentials};
use reqwest::{Client, Method, StatusCode, redirect};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use url::Url;
use zeroize::Zeroize;

use grdr_ports::{KeyError, SecretBytes};
use grdr_schema::limits::ServerKeysLimits;

use crate::cloud::{CloudFault, TransportFault};
use crate::crc32c::crc32c;
use crate::gcp_kms::{GcpKeyInfo, GcpKmsApi, version_id};
use crate::http_reply::{ReplyError, read_capped, require_https};
use crate::runtime::{ClientRuntime, RunError, call_deadline};

const DEFAULT_ENDPOINT: &str = "https://cloudkms.googleapis.com/";
const API_VERSION: &str = "v1/";
const MALFORMED: CloudFault = CloudFault::Transport(TransportFault::MalformedReply);

pub struct GcpRestKms {
    client: Client,
    credentials: Credentials,
    base: Url,
    max_response_bytes: u64,
    runtime: ClientRuntime,
}

#[derive(Deserialize)]
struct CryptoKeyReply {
    #[serde(default)]
    purpose: String,
    #[serde(default)]
    primary: Option<VersionReply>,
}

#[derive(Deserialize)]
struct VersionReply {
    #[serde(default)]
    name: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    algorithm: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptReply {
    #[serde(default)]
    name: String,
    #[serde(default)]
    ciphertext: String,
    #[serde(default)]
    ciphertext_crc32c: Option<Int64>,
    #[serde(default)]
    verified_plaintext_crc32c: bool,
    #[serde(default)]
    verified_additional_authenticated_data_crc32c: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecryptReply {
    #[serde(default)]
    plaintext: String,
    #[serde(default)]
    plaintext_crc32c: Option<Int64>,
}

/// A protobuf `int64` in JSON: a decimal string, or a number from lenient encoders.
#[derive(Deserialize)]
#[serde(untagged)]
enum Int64 {
    Text(String),
    Number(u64),
}

#[derive(Deserialize)]
struct ErrorReply {
    error: ErrorBody,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    status: String,
}

impl GcpRestKms {
    /// Finds the Application Default Credentials. `endpoint` replaces
    /// `https://cloudkms.googleapis.com/`, for Private Service Connect or a VPC Service
    /// Controls endpoint. Nothing is called on Cloud KMS yet.
    pub fn new(endpoint: Option<&Url>, limits: &ServerKeysLimits) -> Result<Self, KeyError> {
        let base = base_url(endpoint)?;
        let runtime = runtime(limits)?;
        let credentials = runtime
            .run(async { credentials::Builder::default().build() })
            .map_err(|e| e.into_key_error("Cloud KMS"))?
            .map_err(|_| {
                KeyError::invalid(
                    "Cannot load Application Default Credentials for Cloud KMS.",
                    "Give the server a service account through workload identity or the \
                     metadata server, or set GOOGLE_APPLICATION_CREDENTIALS.",
                )
            })?;
        Self::assemble(runtime, base, limits, credentials)
    }

    /// As [`GcpRestKms::new`], with `credentials` instead of Application Default
    /// Credentials, for a host process that manages its own Google Cloud identity.
    pub fn with_credentials(
        endpoint: Option<&Url>,
        limits: &ServerKeysLimits,
        credentials: Credentials,
    ) -> Result<Self, KeyError> {
        Self::assemble(runtime(limits)?, base_url(endpoint)?, limits, credentials)
    }

    fn assemble(
        runtime: ClientRuntime,
        base: Url,
        limits: &ServerKeysLimits,
        credentials: Credentials,
    ) -> Result<Self, KeyError> {
        let client = Client::builder()
            .tls_backend_rustls()
            .tls_version_min(reqwest::tls::Version::TLS_1_2)
            .redirect(redirect::Policy::none())
            .connect_timeout(Duration::from_millis(limits.kms_connect_timeout_ms))
            .timeout(Duration::from_millis(limits.kms_request_timeout_ms))
            .build()
            .map_err(|_| {
                KeyError::invalid(
                    "Cannot build the Cloud KMS client.",
                    "Check the server's TLS support.",
                )
            })?;
        Ok(Self {
            client,
            credentials,
            base,
            max_response_bytes: limits.kms_max_response_bytes,
            runtime,
        })
    }

    fn call<T>(&self, method: Method, path: &str, body: Option<Value>) -> Result<T, CloudFault>
    where
        T: DeserializeOwned + Send + 'static,
    {
        let url = self
            .base
            .join(path)
            .map_err(|_| CloudFault::Transport(TransportFault::Request))?;
        let client = self.client.clone();
        let credentials = self.credentials.clone();
        let max_bytes = self.max_response_bytes;
        self.runtime
            .run(async move { send(&client, &credentials, method, url, body, max_bytes).await })
            .map_err(|e| {
                CloudFault::Transport(match e {
                    RunError::TimedOut => TransportFault::Timeout,
                    RunError::Stopped => TransportFault::Stopped,
                })
            })?
    }
}

impl GcpKmsApi for GcpRestKms {
    fn get_crypto_key(&self, key_name: &str) -> Result<GcpKeyInfo, CloudFault> {
        let key: CryptoKeyReply = self.call(Method::GET, key_name, None)?;
        let primary = key.primary.unwrap_or(VersionReply {
            name: String::new(),
            state: String::new(),
            algorithm: String::new(),
        });
        Ok(GcpKeyInfo {
            purpose: key.purpose,
            primary_state: primary.state,
            primary_algorithm: primary.algorithm,
        })
    }

    fn encrypt(&self, key_name: &str, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CloudFault> {
        let body = json!({
            "plaintext": B64.encode(plaintext),
            "additionalAuthenticatedData": B64.encode(aad),
            "plaintextCrc32c": crc32c(plaintext).to_string(),
            "additionalAuthenticatedDataCrc32c": crc32c(aad).to_string(),
        });
        let reply: EncryptReply =
            self.call(Method::POST, &format!("{key_name}:encrypt"), Some(body))?;
        if !reply.verified_plaintext_crc32c
            || !reply.verified_additional_authenticated_data_crc32c
            || version_id(key_name, &reply.name).is_none()
        {
            return Err(MALFORMED);
        }
        let ciphertext = B64
            .decode(reply.ciphertext.as_bytes())
            .map_err(|_| MALFORMED)?;
        check_crc(&ciphertext, reply.ciphertext_crc32c.as_ref())?;
        Ok(ciphertext)
    }

    fn decrypt(
        &self,
        key_name: &str,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBytes, CloudFault> {
        let body = json!({
            "ciphertext": B64.encode(ciphertext),
            "additionalAuthenticatedData": B64.encode(aad),
            "ciphertextCrc32c": crc32c(ciphertext).to_string(),
            "additionalAuthenticatedDataCrc32c": crc32c(aad).to_string(),
        });
        let mut reply: DecryptReply =
            self.call(Method::POST, &format!("{key_name}:decrypt"), Some(body))?;
        let decoded = B64.decode(reply.plaintext.as_bytes());
        reply.plaintext.zeroize();
        let plaintext = SecretBytes::new(decoded.map_err(|_| MALFORMED)?);
        check_crc(plaintext.expose(), reply.plaintext_crc32c.as_ref())?;
        Ok(plaintext)
    }

    fn create_version(&self, key_name: &str) -> Result<String, CloudFault> {
        let path = format!("{key_name}/cryptoKeyVersions");
        let version: VersionReply = self.call(Method::POST, &path, Some(json!({})))?;
        Ok(version.name)
    }

    fn version_state(&self, version_name: &str) -> Result<String, CloudFault> {
        let version: VersionReply = self.call(Method::GET, version_name, None)?;
        Ok(version.state)
    }

    fn set_primary_version(&self, key_name: &str, version_id: &str) -> Result<(), CloudFault> {
        let body = json!({ "cryptoKeyVersionId": version_id });
        let path = format!("{key_name}:updatePrimaryVersion");
        self.call::<Value>(Method::POST, &path, Some(body))
            .map(drop)
    }
}

/// `<endpoint>/v1/`, checked before any credential is looked up.
fn base_url(endpoint: Option<&Url>) -> Result<Url, KeyError> {
    let root = match endpoint {
        Some(url) => {
            require_https(url, "Cloud KMS endpoint")?;
            url.clone()
        }
        None => Url::parse(DEFAULT_ENDPOINT).map_err(|_| bad_endpoint())?,
    };
    root.join(API_VERSION).map_err(|_| bad_endpoint())
}

fn runtime(limits: &ServerKeysLimits) -> Result<ClientRuntime, KeyError> {
    ClientRuntime::new(
        "grdr-keys-gcp-kms",
        limits.kms_client_threads,
        call_deadline(limits.kms_connect_timeout_ms, limits.kms_request_timeout_ms),
    )
}

async fn send<T: DeserializeOwned>(
    client: &Client,
    credentials: &Credentials,
    method: Method,
    url: Url,
    body: Option<Value>,
    max_bytes: u64,
) -> Result<T, CloudFault> {
    let transport = CloudFault::Transport;
    let headers = match credentials.headers(http::Extensions::new()).await {
        Ok(CacheableResource::New { data, .. }) => data,
        Ok(CacheableResource::NotModified) | Err(_) => {
            return Err(transport(TransportFault::Credentials));
        }
    };
    let mut request = client.request(method, url).headers(headers);
    if let Some(body) = &body {
        request = request.json(body);
    }
    let mut reply = request
        .send()
        .await
        .map_err(|e| transport(request_fault(&e)))?;
    let status = reply.status();
    let bytes = read_capped(&mut reply, max_bytes)
        .await
        .map_err(|e| match e {
            ReplyError::Read => transport(TransportFault::Connect),
            ReplyError::TooLarge => transport(TransportFault::TooLarge),
        })?;
    if status.is_success() {
        return serde_json::from_slice(&bytes).map_err(|_| MALFORMED);
    }
    match serde_json::from_slice::<ErrorReply>(&bytes) {
        Ok(reply) if !reply.error.status.is_empty() => {
            Err(CloudFault::service(&reply.error.status))
        }
        _ => Err(status_fault(status)),
    }
}

/// An error reply without a `google.rpc` status, as a proxy or load balancer sends.
fn status_fault(status: StatusCode) -> CloudFault {
    let code = match status {
        StatusCode::UNAUTHORIZED => "UNAUTHENTICATED",
        StatusCode::FORBIDDEN => "PERMISSION_DENIED",
        StatusCode::TOO_MANY_REQUESTS => "RESOURCE_EXHAUSTED",
        s if s.is_server_error() => "UNAVAILABLE",
        _ => return MALFORMED,
    };
    CloudFault::service(code)
}

fn request_fault(err: &reqwest::Error) -> TransportFault {
    if err.is_timeout() {
        TransportFault::Timeout
    } else if err.is_builder() {
        TransportFault::Request
    } else {
        TransportFault::Connect
    }
}

fn check_crc(data: &[u8], expected: Option<&Int64>) -> Result<(), CloudFault> {
    let expected = match expected {
        Some(Int64::Text(text)) => text.parse::<u64>().ok(),
        Some(Int64::Number(n)) => Some(*n),
        None => None,
    };
    if expected == Some(u64::from(crc32c(data))) {
        Ok(())
    } else {
        Err(MALFORMED)
    }
}

fn bad_endpoint() -> KeyError {
    KeyError::invalid(
        "The Cloud KMS endpoint is not a base URL.",
        "Use the endpoint's root, such as https://cloudkms.googleapis.com/.",
    )
}
