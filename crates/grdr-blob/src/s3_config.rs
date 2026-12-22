// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fmt;
use std::net::IpAddr;

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use url::Url;
use zeroize::Zeroizing;

use grdr_model::CodedError;
use grdr_ports::{CODE_BLOB_INVALID_PATH, CODE_BLOB_IO};

const MAX_BUCKET_LEN: usize = 63;
const MIN_BUCKET_LEN: usize = 3;
const MAX_CA_PEM_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum S3AddressingStyle {
    #[default]
    PathStyle,
    VirtualHosted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum S3TransportSecurity {
    #[default]
    RequireTls,
    AllowInsecureLoopbackHttp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum S3LifecycleMode {
    #[default]
    BucketManaged,
    ServerManaged,
}

#[derive(Clone, PartialEq, Eq)]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3BlobConfig {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub key_prefix: Option<String>,
    pub addressing: S3AddressingStyle,
    pub security: S3TransportSecurity,
    pub lifecycle_mode: S3LifecycleMode,
    pub credentials: S3Credentials,
    pub ca_cert_pem: Option<String>,
    pub connect_timeout_ms: u64,
    pub request_timeout_ms: u64,
}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl S3Credentials {
    pub fn new(access_key_id: impl Into<String>, secret_access_key: impl Into<String>) -> Self {
        Self {
            access_key_id: access_key_id.into(),
            secret_access_key: Zeroizing::new(secret_access_key.into()),
            session_token: None,
        }
    }

    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token = Some(Zeroizing::new(token.into()));
        self
    }
}

impl S3BlobConfig {
    pub fn new(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        region: impl Into<String>,
        credentials: S3Credentials,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            bucket: bucket.into(),
            region: region.into(),
            key_prefix: None,
            addressing: S3AddressingStyle::PathStyle,
            security: S3TransportSecurity::RequireTls,
            lifecycle_mode: S3LifecycleMode::BucketManaged,
            credentials,
            ca_cert_pem: None,
            connect_timeout_ms: 5_000,
            request_timeout_ms: 30_000,
        }
    }

    pub fn with_addressing(mut self, addressing: S3AddressingStyle) -> Self {
        self.addressing = addressing;
        self
    }

    pub fn with_key_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.key_prefix = Some(prefix.into());
        self
    }

    pub fn with_ca_cert_pem(mut self, pem: impl Into<String>) -> Self {
        self.ca_cert_pem = Some(pem.into());
        self
    }

    pub fn with_allow_insecure_loopback_http(mut self) -> Self {
        self.security = S3TransportSecurity::AllowInsecureLoopbackHttp;
        self
    }

    pub fn with_lifecycle_mode(mut self, mode: S3LifecycleMode) -> Self {
        self.lifecycle_mode = mode;
        self
    }

    pub fn with_timeouts_ms(mut self, connect_ms: u64, request_ms: u64) -> Self {
        self.connect_timeout_ms = connect_ms.max(100);
        self.request_timeout_ms = request_ms.max(100);
        self
    }

    pub fn validate(&self) -> Result<(), CodedError> {
        let parsed = Url::parse(self.endpoint.trim()).map_err(|_| {
            CodedError::new(
                CODE_BLOB_INVALID_PATH,
                "Invalid S3 endpoint URL.",
                "Provide a valid https:// S3 endpoint URL.",
            )
        })?;
        match parsed.scheme() {
            "https" => {}
            "http" => {
                if self.security != S3TransportSecurity::AllowInsecureLoopbackHttp {
                    return Err(CodedError::new(
                        CODE_BLOB_IO,
                        "Refusing unencrypted http:// S3 endpoint when TLS is required.",
                        "Use an https:// S3 endpoint.",
                    ));
                }
                let host = parsed.host_str().unwrap_or("");
                if !is_loopback_host(host) {
                    return Err(CodedError::new(
                        CODE_BLOB_IO,
                        "Refusing unencrypted http:// S3 endpoint on a non-loopback host.",
                        "Plaintext S3 HTTP is permitted only on loopback addresses for local tests.",
                    ));
                }
            }
            other => {
                return Err(CodedError::new(
                    CODE_BLOB_INVALID_PATH,
                    format!("Unsupported S3 endpoint URL scheme `{other}`."),
                    "Use https:// (or http:// on loopback only).",
                ));
            }
        }
        let Some(host_kind) = parsed.host() else {
            return Err(CodedError::new(
                CODE_BLOB_INVALID_PATH,
                "S3 endpoint URL must include a hostname.",
                "Specify a valid S3 hostname.",
            ));
        };
        if parsed.host_str().is_none_or(str::is_empty) {
            return Err(CodedError::new(
                CODE_BLOB_INVALID_PATH,
                "S3 endpoint URL must include a hostname.",
                "Specify a valid S3 hostname.",
            ));
        }
        if matches!(host_kind, url::Host::Ipv4(ip) if is_forbidden_ipv4(ip))
            || matches!(host_kind, url::Host::Ipv6(ip) if is_forbidden_ipv6(ip))
        {
            return Err(CodedError::new(
                CODE_BLOB_IO,
                "S3 endpoint cannot target a link-local, metadata, or unspecified IP address.",
                "Configure a routable private (RFC 1918) or public S3 endpoint address.",
            ));
        }
        if self.addressing == S3AddressingStyle::VirtualHosted
            && matches!(host_kind, url::Host::Ipv4(_) | url::Host::Ipv6(_))
        {
            return Err(CodedError::new(
                CODE_BLOB_INVALID_PATH,
                "Virtual-hosted S3 addressing requires a DNS hostname, not an IP literal.",
                "Set path_style = true for IP-addressed S3 endpoints.",
            ));
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(CodedError::new(
                CODE_BLOB_INVALID_PATH,
                "S3 endpoint URL cannot contain userinfo, query string, or #fragment.",
                "Specify a clean S3 scheme://host[:port][/prefix] base URL.",
            ));
        }

        validate_bucket_name(&self.bucket)?;
        validate_sigv4_scope_token("region", &self.region)?;
        validate_sigv4_scope_token("access_key_id", &self.credentials.access_key_id)?;
        if self.credentials.secret_access_key.trim().is_empty()
            || self
                .credentials
                .secret_access_key
                .chars()
                .any(|c| c == '\0' || c.is_control())
        {
            return Err(CodedError::new(
                CODE_BLOB_IO,
                "S3 secret_access_key must be non-empty without control characters.",
                "Configure valid S3 SigV4 credentials.",
            ));
        }
        if let Some(ref token) = self.credentials.session_token
            && token
                .chars()
                .any(|c| matches!(c, '\r' | '\n' | '\0') || c.is_control())
        {
            return Err(CodedError::new(
                CODE_BLOB_IO,
                "S3 session_token contains forbidden control characters.",
                "Configure a valid S3 STS session token.",
            ));
        }
        if let Some(ref prefix) = self.key_prefix {
            validate_key_prefix(prefix)?;
        }
        if let Some(ref pem) = self.ca_cert_pem {
            let _ = parse_ca_pem_certs(pem)?;
        }
        Ok(())
    }

    pub(crate) fn normalized_prefix(&self) -> String {
        self.key_prefix
            .as_deref()
            .map(|p| p.trim().trim_matches('/').to_string())
            .filter(|p| !p.is_empty())
            .unwrap_or_default()
    }
}

pub(crate) fn parse_ca_pem_certs(pem: &str) -> Result<Vec<Vec<u8>>, CodedError> {
    if pem.len() > MAX_CA_PEM_BYTES {
        return Err(CodedError::new(
            CODE_BLOB_IO,
            format!("S3 CA PEM bundle exceeds {MAX_CA_PEM_BYTES} byte limit."),
            "Provide a concise PEM CA bundle.",
        ));
    }
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = item.map_err(|e| {
            CodedError::new(
                CODE_BLOB_IO,
                format!("Invalid PEM certificate in S3 CA bundle: {e}"),
                "Provide valid PEM-encoded X.509 CA certificates.",
            )
        })?;
        certs.push(cert.as_ref().to_vec());
    }
    if certs.is_empty() {
        return Err(CodedError::new(
            CODE_BLOB_IO,
            "S3 CA PEM bundle contained zero certificates.",
            "Provide at least one PEM CA certificate.",
        ));
    }
    Ok(certs)
}

fn validate_bucket_name(bucket: &str) -> Result<(), CodedError> {
    if !(MIN_BUCKET_LEN..=MAX_BUCKET_LEN).contains(&bucket.len()) {
        return Err(CodedError::new(
            CODE_BLOB_INVALID_PATH,
            format!("S3 bucket name `{bucket}` length must be between 3 and 63 characters."),
            "Use a DNS-compliant S3 bucket name.",
        ));
    }
    let valid_chars = bucket
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    let starts_ends_alnum = bucket
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric())
        && bucket
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric());
    if !valid_chars || !starts_ends_alnum || bucket.contains("..") {
        return Err(CodedError::new(
            CODE_BLOB_INVALID_PATH,
            format!("Invalid S3 bucket name `{bucket}`."),
            "Use lowercase alphanumeric characters, hyphens, and non-adjacent dots.",
        ));
    }
    Ok(())
}

fn validate_key_prefix(prefix: &str) -> Result<(), CodedError> {
    if prefix != prefix.trim() {
        return Err(CodedError::new(
            CODE_BLOB_INVALID_PATH,
            "S3 key_prefix must not have leading or trailing whitespace.",
            "Provide a clean relative S3 key prefix.",
        ));
    }
    let trimmed = prefix.trim_matches('/');
    if trimmed.is_empty() {
        return Err(CodedError::new(
            CODE_BLOB_INVALID_PATH,
            "S3 key_prefix must not be empty or contain only slashes.",
            "Omit key_prefix or provide a non-empty relative S3 key prefix.",
        ));
    }
    if trimmed.split('/').any(|seg| {
        seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'='))
    }) {
        return Err(CodedError::new(
            CODE_BLOB_INVALID_PATH,
            "S3 key_prefix contains empty, traversal, or unsafe characters.",
            "Use ASCII letters, digits, '-', '_', '.', '=', and single '/' separators.",
        ));
    }
    Ok(())
}

fn is_forbidden_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [first, ..] = ip.octets();
    first == 0 || ip.is_link_local()
}

fn is_forbidden_ipv6(ip: std::net::Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }
    let [s0, s1, s2, s3, s4, s5, s6, s7] = ip.segments();
    let is_unicast_link_local = (s0 & 0xffc0) == 0xfe80;
    let is_aws_imds_v6 =
        (s0, s1, s2, s3, s4, s5, s6, s7) == (0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
    ip.is_unspecified() || is_unicast_link_local || is_aws_imds_v6
}

fn validate_sigv4_scope_token(field: &str, value: &str) -> Result<(), CodedError> {
    if value.trim().is_empty()
        || value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | ',' | '=' | '\0'))
    {
        return Err(CodedError::new(
            CODE_BLOB_INVALID_PATH,
            format!("S3 {field} contains empty or forbidden scope characters."),
            "Remove whitespace, control chars, '/', ',', and '=' from S3 region and access_key_id.",
        ));
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(endpoint: &str) -> S3BlobConfig {
        S3BlobConfig::new(
            endpoint,
            "grdr-lake",
            "eu-west-1",
            S3Credentials::new("AKID", "SECRET"),
        )
    }

    #[test]
    fn validates_ip_policy_addressing_prefixes_and_redacts_invalid_urls() {
        for bad in [
            "https://169.254.169.254",
            "https://[fe80::1]",
            "https://[fd00:ec2::254]",
            "https://[::ffff:169.254.169.254]",
            "https://0.0.0.0:9000",
            "https://0.1.2.3:9000",
            "https://[::]:9000",
        ] {
            assert!(cfg(bad).validate().is_err(), "{bad} must be refused");
        }
        assert!(cfg("https://10.0.0.5:9000").validate().is_ok());
        assert!(
            cfg("https://10.0.0.5:9000")
                .with_addressing(S3AddressingStyle::VirtualHosted)
                .validate()
                .is_err()
        );
        let err = cfg("not-a-url user:topsecret").validate().unwrap_err();
        assert!(
            !err.message.contains("topsecret"),
            "invalid URL error leaked secret"
        );
        for bad_prefix in [
            "", "   ", "/", "///", "a//b", " lead", "a/./b", "a/../b", "a/b?c", "a/b#c", "a\\b",
            "a b",
        ] {
            assert!(
                cfg("https://s3.example.invalid")
                    .with_key_prefix(bad_prefix)
                    .validate()
                    .is_err(),
                "prefix {bad_prefix:?} must be refused"
            );
        }
        assert!(
            cfg("https://s3.example.invalid")
                .with_key_prefix("prod/env=1/lake-01")
                .validate()
                .is_ok()
        );
    }
}
