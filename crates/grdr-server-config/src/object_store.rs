// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The S3-compatible bucket an `ha` or `distributed` server keeps its lake in. The server,
//! `grdr server preflight` and `grdr server migrate` all read it through [`S3Lake`], so they
//! cannot disagree about where the lake is or how to reach it.

use std::fmt;
use std::path::{Path, PathBuf};

use grdr_model::CodedError;
use zeroize::Zeroizing;

use crate::io::{BootFileTrust, read_secret_file};
use crate::{BootConfig, ObjectStoreConfig, invalid};

const ACCESS_KEY_ENV: [&str; 2] = ["GRDR_OBJECT_STORE_ACCESS_KEY", "AWS_ACCESS_KEY_ID"];
const SECRET_KEY_ENV: [&str; 2] = ["GRDR_OBJECT_STORE_SECRET_KEY", "AWS_SECRET_ACCESS_KEY"];
const SESSION_TOKEN_ENV: [&str; 2] = ["GRDR_OBJECT_STORE_SESSION_TOKEN", "AWS_SESSION_TOKEN"];

const ACCESS_KEY_FIELD: &str = "access_key_id";
const SECRET_KEY_FIELD: &str = "secret_access_key";
const SESSION_TOKEN_FIELD: &str = "session_token";

/// SigV4 credentials for the lake bucket.
#[derive(Clone, PartialEq, Eq)]
pub struct ObjectStoreCredentials {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

/// A lake bucket with everything needed to open it.
#[derive(Clone, PartialEq, Eq)]
pub struct S3Lake {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub prefix: Option<String>,
    pub path_style: bool,
    pub credentials: ObjectStoreCredentials,
    /// The deployment's `tls.ca_file` bundle, pinned for the bucket's certificate.
    pub ca_pem: Option<String>,
}

impl fmt::Debug for S3Lake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Lake")
            .field("endpoint", &redacted_endpoint(&self.endpoint))
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("path_style", &self.path_style)
            .field("credentials", &self.credentials)
            .field("ca_pem", &self.ca_pem.as_ref().map(|_| "[PRESENT]"))
            .finish()
    }
}

fn redacted_endpoint(raw: &str) -> String {
    let Ok(parsed) = url::Url::parse(raw.trim()) else {
        return "[REDACTED]".to_owned();
    };
    let Some(host) = parsed.host_str() else {
        return "[REDACTED]".to_owned();
    };
    match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    }
}

/// Where an `ha` or `distributed` server keeps its lake objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterLake {
    Dir(PathBuf),
    S3(S3Lake),
}

impl fmt::Debug for ObjectStoreCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectStoreCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl ObjectStoreCredentials {
    fn from_file(path: &Path, trust: BootFileTrust<'_>) -> Result<Self, CodedError> {
        let text = read_secret_file(path, trust)?;
        let shown = path.display();
        let table = text.parse::<toml::Table>().map_err(|_| {
            invalid(format!(
                "object-store credentials file {shown} is not valid TOML"
            ))
        })?;
        if let Some(unknown) = table.keys().find(|key| {
            ![ACCESS_KEY_FIELD, SECRET_KEY_FIELD, SESSION_TOKEN_FIELD].contains(&key.as_str())
        }) {
            return Err(invalid(format!(
                "object-store credentials file {shown} has an unknown key `{unknown}`"
            )));
        }
        let field = |name: &str| -> Result<Option<String>, CodedError> {
            match table.get(name) {
                None => Ok(None),
                Some(toml::Value::String(value)) => Ok(Some(value.clone())),
                Some(_) => Err(invalid(format!(
                    "object-store credentials file {shown}: `{name}` must be a string"
                ))),
            }
        };
        let required = |name: &str| -> Result<String, CodedError> {
            let value = field(name)?.ok_or_else(|| {
                invalid(format!(
                    "object-store credentials file {shown} has no `{name}`"
                ))
            })?;
            validate_credential_field(name, &value, &format!("credentials file {shown}"))?;
            Ok(value)
        };
        let session_token = match field(SESSION_TOKEN_FIELD)? {
            Some(value) if value.trim().is_empty() => None,
            Some(value) => {
                validate_credential_field(
                    SESSION_TOKEN_FIELD,
                    &value,
                    &format!("credentials file {shown}"),
                )?;
                Some(Zeroizing::new(value))
            }
            None => None,
        };
        Ok(Self {
            access_key_id: required(ACCESS_KEY_FIELD)?,
            secret_access_key: Zeroizing::new(required(SECRET_KEY_FIELD)?),
            session_token,
        })
    }

    pub fn from_env(env: &dyn Fn(&str) -> Option<String>) -> Result<Option<Self>, CodedError> {
        let first = |names: &[&str; 2]| {
            names
                .iter()
                .find_map(|name| env(name).filter(|value| !value.trim().is_empty()))
                .map(|value| value.trim().to_owned())
        };
        match (first(&ACCESS_KEY_ENV), first(&SECRET_KEY_ENV)) {
            (Some(access_key_id), Some(secret)) => {
                validate_credential_field(ACCESS_KEY_FIELD, &access_key_id, "environment")?;
                validate_credential_field(SECRET_KEY_FIELD, &secret, "environment")?;
                let session_token = match first(&SESSION_TOKEN_ENV) {
                    Some(token) => {
                        validate_credential_field(SESSION_TOKEN_FIELD, &token, "environment")?;
                        Some(Zeroizing::new(token))
                    }
                    None => None,
                };
                Ok(Some(Self {
                    access_key_id,
                    secret_access_key: Zeroizing::new(secret),
                    session_token,
                }))
            }
            (None, None) => Ok(None),
            _ => Err(invalid(
                "object-store credentials need both an access key and a secret key".into(),
            )),
        }
    }
}

fn validate_credential_field(name: &str, value: &str, source: &str) -> Result<(), CodedError> {
    if value.trim().is_empty() || value != value.trim() {
        return Err(invalid(format!(
            "object-store {source} `{name}` must be non-empty without leading or trailing whitespace"
        )));
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(invalid(format!(
            "object-store {source} `{name}` contains forbidden control characters"
        )));
    }
    Ok(())
}

impl BootConfig {
    /// The lake bucket the boot keys name, or `None` when the lake is a directory. The
    /// credentials come from `storage.object_store.credentials_file`, else from the
    /// environment.
    pub fn resolve_s3_lake(
        &self,
        env: &dyn Fn(&str) -> Option<String>,
        ca_pem: Option<&str>,
        trust: BootFileTrust<'_>,
    ) -> Result<Option<S3Lake>, CodedError> {
        let store = &self.object_store;
        let Some(bucket) = store.bucket.as_deref() else {
            return Ok(None);
        };
        let credentials = match store.credentials_file.as_deref() {
            Some(path) => ObjectStoreCredentials::from_file(path, trust)?,
            None => ObjectStoreCredentials::from_env(env)?.ok_or_else(|| {
                invalid(
                    "the S3 lake needs `storage.object_store.credentials_file` or the GRDR_OBJECT_STORE_ACCESS_KEY and GRDR_OBJECT_STORE_SECRET_KEY environment variables"
                        .into(),
                )
            })?,
        };
        let (Some(endpoint), Some(region)) = (store.endpoint.as_deref(), store.region.as_deref())
        else {
            return Err(invalid(
                "the S3 lake needs `storage.object_store.endpoint` and `storage.object_store.region`"
                    .into(),
            ));
        };
        Ok(Some(S3Lake {
            endpoint: endpoint.to_owned(),
            bucket: bucket.to_owned(),
            region: region.to_owned(),
            prefix: store.prefix.clone(),
            path_style: store.path_style,
            credentials,
            ca_pem: ca_pem.map(str::to_owned),
        }))
    }
}

impl ObjectStoreConfig {
    /// Whether any key that only an S3 lake uses is set.
    pub(crate) fn names_s3_lake(&self) -> bool {
        self.bucket.is_some() || self.prefix.is_some() || self.credentials_file.is_some()
    }

    /// Checks the lake keys of a cluster profile: a directory or a bucket, never both, and a
    /// bucket brings the endpoint and region it needs.
    pub(crate) fn validate_lake(&self, has_data_dir: bool) -> Result<(), CodedError> {
        let problem = match (&self.bucket, &self.dir) {
            (None, _) if self.prefix.is_some() || self.credentials_file.is_some() => {
                "storage.object_store.prefix and storage.object_store.credentials_file need storage.object_store.bucket"
            }
            (None, _) => return Ok(()),
            (Some(_), Some(_)) => {
                "storage.object_store.dir and storage.object_store.bucket are alternatives: the lake is a directory or a bucket"
            }
            (Some(_), None) if self.endpoint.is_none() || self.region.is_none() => {
                "an S3 lake needs storage.object_store.endpoint and storage.object_store.region"
            }
            (Some(_), None) if !has_data_dir => {
                "an S3 lake keeps the server's keys and state in server.data_dir"
            }
            (Some(_), None) => return Ok(()),
        };
        Err(invalid(problem.into()))
    }
}
