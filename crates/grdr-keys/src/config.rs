// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Keys back end selection from server settings. With nothing configured the server uses a
//! `local` root key file at the path its state layout names, created on first start.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use url::Url;

use grdr_ports::{KeyBackendKind, KeyError, KeyPort};
use grdr_schema::limits::ServerKeysLimits;

use crate::aws_kms::AwsKms;
use crate::aws_sdk::AwsSdkKms;
use crate::cloud::RotationWait;
use crate::gcp_kms::{GcpKms, check_key_name};
use crate::gcp_rest::GcpRestKms;
use crate::local::{LocalRootKeys, LocalRootSource};
use crate::openbao::OpenBaoTransit;
use crate::openbao_http::{HttpTransit, OpenBaoEndpoint};
use crate::pkcs11::{Pkcs11Endpoint, Pkcs11Helper};

const DEFAULT_TRANSIT_MOUNT: &str = "transit";
const CREDENTIALS_DIRECTORY_ENV: &str = "CREDENTIALS_DIRECTORY";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyBackendConfig {
    Local {
        /// Root key file; defaults to the file the caller names (`root.key` in the server's
        /// state directory).
        #[serde(default)]
        key_file: Option<PathBuf>,
        /// Name of a systemd credential holding the root key file instead (TPM-sealed).
        #[serde(default)]
        systemd_credential: Option<String>,
    },
    OpenbaoTransit {
        address: Url,
        #[serde(default)]
        namespace: Option<String>,
        #[serde(default = "default_mount")]
        mount: String,
        key_name: String,
        token_file: PathBuf,
        #[serde(default)]
        ca_cert_file: Option<PathBuf>,
        /// PEM client certificate chain and private key for OpenBao TLS certificate auth.
        #[serde(default)]
        client_identity_file: Option<PathBuf>,
    },
    /// A hardware security module, reached through the `grdr-keys-pkcs11` helper.
    Pkcs11 {
        /// The helper's Unix socket.
        socket: PathBuf,
    },
    /// An AWS KMS key. The region comes from the ARN and credentials from the AWS SDK's
    /// default chain.
    AwsKms {
        /// Key ARN, `arn:aws:kms:<region>:<account>:key/<key id>`; aliases are refused.
        key_arn: String,
        /// Replaces the regional endpoint, for a FIPS or VPC interface endpoint.
        #[serde(default)]
        endpoint: Option<Url>,
    },
    /// A Google Cloud KMS key. Credentials come from Application Default Credentials.
    GcpKms {
        /// `projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`.
        key_name: String,
        /// Replaces `https://cloudkms.googleapis.com/`, for Private Service Connect.
        #[serde(default)]
        endpoint: Option<Url>,
    },
}

#[derive(Clone, Copy)]
enum LocalRootOpenMode {
    CreateIfMissing,
    ExistingOnly,
}

impl Default for KeyBackendConfig {
    fn default() -> Self {
        Self::Local {
            key_file: None,
            systemd_credential: None,
        }
    }
}

impl KeyBackendConfig {
    /// Reads the settings document `keys.config_file` and `grdr server keys --keys-config` name.
    pub fn from_json(text: &str) -> Result<Self, KeyError> {
        serde_json::from_str(text).map_err(|e| {
            // serde_json diagnostics can echo raw field values from the settings file.
            let kind = match e.classify() {
                serde_json::error::Category::Io => "I/O error",
                serde_json::error::Category::Syntax => "invalid JSON syntax",
                serde_json::error::Category::Data => "invalid value or unknown key",
                serde_json::error::Category::Eof => "unexpected end of input",
            };
            KeyError::invalid(
                format!(
                    "The Keys back end settings are not valid ({kind} near line {}, column {}).",
                    e.line(),
                    e.column()
                ),
                "Fix the settings file; its form is in the grdr-keys README.",
            )
        })
    }

    #[must_use]
    pub const fn backend_kind(&self) -> KeyBackendKind {
        match self {
            Self::Local { .. } => KeyBackendKind::Local,
            Self::OpenbaoTransit { .. } => KeyBackendKind::OpenbaoTransit,
            Self::Pkcs11 { .. } => KeyBackendKind::Pkcs11,
            Self::AwsKms { .. } => KeyBackendKind::AwsKms,
            Self::GcpKms { .. } => KeyBackendKind::GcpKms,
        }
    }
}

/// Opens the configured back end, creating `default_root_key_file` when using a new `local`
/// file.
pub fn open_key_port(
    config: &KeyBackendConfig,
    default_root_key_file: &Path,
    limits: &ServerKeysLimits,
) -> Result<Arc<dyn KeyPort>, KeyError> {
    open_key_port_with_mode(
        config,
        default_root_key_file,
        limits,
        LocalRootOpenMode::CreateIfMissing,
    )
}

/// Opens an already-initialized Keys back end without creating a new `local` root key file.
pub fn open_existing_key_port(
    config: &KeyBackendConfig,
    default_root_key_file: &Path,
    limits: &ServerKeysLimits,
) -> Result<Arc<dyn KeyPort>, KeyError> {
    open_key_port_with_mode(
        config,
        default_root_key_file,
        limits,
        LocalRootOpenMode::ExistingOnly,
    )
}

fn open_key_port_with_mode(
    config: &KeyBackendConfig,
    default_root_key_file: &Path,
    limits: &ServerKeysLimits,
    local_mode: LocalRootOpenMode,
) -> Result<Arc<dyn KeyPort>, KeyError> {
    match config {
        KeyBackendConfig::Local {
            key_file,
            systemd_credential,
        } => {
            let source = match (key_file, systemd_credential) {
                (Some(_), Some(_)) => {
                    return Err(KeyError::invalid(
                        "Set either key_file or systemd_credential for the local back end, not both.",
                        "Remove one of the two settings.",
                    ));
                }
                (_, Some(name)) => LocalRootSource::Credential(credential_path(name)?),
                (Some(path), None) => LocalRootSource::File(path.clone()),
                (None, None) => LocalRootSource::File(default_root_key_file.to_path_buf()),
            };
            let port = match local_mode {
                LocalRootOpenMode::CreateIfMissing => {
                    LocalRootKeys::open(source, limits.max_root_key_versions)?
                }
                LocalRootOpenMode::ExistingOnly => {
                    LocalRootKeys::open_existing(source, limits.max_root_key_versions)?
                }
            };
            Ok(Arc::new(port))
        }
        KeyBackendConfig::OpenbaoTransit {
            address,
            namespace,
            mount,
            key_name,
            token_file,
            ca_cert_file,
            client_identity_file,
        } => {
            let transport = HttpTransit::new(OpenBaoEndpoint {
                address: address.clone(),
                namespace: namespace.clone(),
                token_file: token_file.clone(),
                ca_cert_file: ca_cert_file.clone(),
                client_identity_file: client_identity_file.clone(),
                client_threads: limits.kms_client_threads,
                connect_timeout_ms: limits.kms_connect_timeout_ms,
                request_timeout_ms: limits.kms_request_timeout_ms,
                max_response_bytes: limits.kms_max_response_bytes,
            })?;
            let port = OpenBaoTransit::new(transport, namespace.as_deref(), mount, key_name)?;
            port.verify()?;
            Ok(Arc::new(port))
        }
        KeyBackendConfig::Pkcs11 { socket } => {
            Ok(Arc::new(Pkcs11Helper::connect(Pkcs11Endpoint {
                socket: socket.clone(),
                request_timeout_ms: limits.kms_request_timeout_ms,
                max_frame_bytes: usize::try_from(limits.kms_max_response_bytes)
                    .unwrap_or(usize::MAX),
            })?))
        }
        KeyBackendConfig::AwsKms { key_arn, endpoint } => {
            let api = AwsSdkKms::new(key_arn, endpoint.as_ref(), limits)?;
            let port = AwsKms::new(api, key_arn, RotationWait::from_limits(limits))?;
            port.verify()?;
            Ok(Arc::new(port))
        }
        KeyBackendConfig::GcpKms { key_name, endpoint } => {
            check_key_name(key_name)?;
            let api = GcpRestKms::new(endpoint.as_ref(), limits)?;
            let port = GcpKms::new(api, key_name, RotationWait::from_limits(limits))?;
            port.verify()?;
            Ok(Arc::new(port))
        }
    }
}

fn default_mount() -> String {
    DEFAULT_TRANSIT_MOUNT.into()
}

fn credential_path(name: &str) -> Result<PathBuf, KeyError> {
    if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." {
        return Err(KeyError::invalid(
            format!("systemd credential name `{name}` is not a plain name."),
            "Use the name given to LoadCredentialEncrypted=.",
        ));
    }
    let dir = std::env::var_os(CREDENTIALS_DIRECTORY_ENV).ok_or_else(|| {
        KeyError::invalid(
            "systemd_credential is set but the server was not started with credentials.",
            "Add LoadCredentialEncrypted= to the server's systemd unit.",
        )
    })?;
    Ok(PathBuf::from(dir).join(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_backend_settings() {
        let cfg: KeyBackendConfig = serde_json::from_str(
            r#"{"backend":"openbao_transit","address":"https://bao.internal:8200","key_name":"grdr-root","token_file":"/run/bao/token"}"#,
        )
        .unwrap();
        let KeyBackendConfig::OpenbaoTransit { mount, .. } = cfg else {
            panic!("wrong variant");
        };
        assert_eq!(mount, "transit");
        let unknown =
            serde_json::from_str::<KeyBackendConfig>(r#"{"backend":"local","key_fiel":"/x"}"#);
        assert!(unknown.is_err());
        let hsm: KeyBackendConfig =
            serde_json::from_str(r#"{"backend":"pkcs11","socket":"/run/grdr/keys/pkcs11.sock"}"#)
                .unwrap();
        assert_eq!(
            hsm,
            KeyBackendConfig::Pkcs11 {
                socket: "/run/grdr/keys/pkcs11.sock".into()
            }
        );
        assert_eq!(hsm.backend_kind(), KeyBackendKind::Pkcs11);
    }

    #[test]
    fn credential_names_cannot_traverse() {
        assert!(credential_path("../etc/shadow").is_err());
        assert!(credential_path("").is_err());
    }

    #[test]
    fn from_json_error_does_not_echo_input_values() {
        let probe = "sk-value-never-echo";
        let err = KeyBackendConfig::from_json(&format!(r#"{{"backend":"{probe}"}}"#)).unwrap_err();
        assert_eq!(err.failure, grdr_ports::KeyFailure::Invalid);
        assert!(err.error.message.contains("invalid value or unknown key"));
        assert!(err.error.message.contains("line 1"));
        assert!(err.error.message.contains("column"));
        assert!(!err.error.message.contains(probe), "{:?}", err.failure);

        let syntax = KeyBackendConfig::from_json(&format!(r#"{{"backend":"local","x":{probe}"#))
            .unwrap_err();
        assert_eq!(syntax.failure, grdr_ports::KeyFailure::Invalid);
        assert!(syntax.error.message.contains("invalid JSON syntax"));
        assert!(
            !syntax.error.message.contains(probe),
            "{:?}",
            syntax.failure
        );
    }
}
