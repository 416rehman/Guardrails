// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_bus_nats::NatsConfig;
use grdr_model::{CodedError, StorageMode};
use grdr_ports::transport::{BackendConnection, BackendTransportPolicy, s3_endpoint_verification};
use grdr_ports::{OrgId, ProfileKind};
use grdr_rel_postgres::{PostgresConfig, PostgresOperatorStore, PostgresTransport};
use grdr_server_config::ClusterLake;
use grdr_server_config::state_layout::{self, resolve_cluster_dirs};
use zeroize::Zeroizing;

pub const CODE_STORE_PROFILE_MISMATCH: &str = "GRDR-STORE-0003";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationalAdapterKind {
    Sqlite,
    Postgres,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusAdapterKind {
    Log,
    NatsJetStream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobAdapterKind {
    Filesystem,
    ObjectStore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LakeAdapterKind {
    LocalDisk,
    ObjectStorage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileAdapterSet {
    pub relational: RelationalAdapterKind,
    pub bus: BusAdapterKind,
    pub blobs: BlobAdapterKind,
    pub lake: LakeAdapterKind,
}

#[derive(Clone, PartialEq, Eq)]
pub enum StorageBackend {
    Memory,
    Disk(PathBuf),
    Ha {
        postgres_dsn: Zeroizing<String>,
        /// The operator realm's own database role, the only one granted `operator_kv`.
        operator_postgres_dsn: Zeroizing<String>,
        lake: ClusterLake,
        state_dir: PathBuf,
    },
    Distributed {
        postgres_dsn: Zeroizing<String>,
        operator_postgres_dsn: Zeroizing<String>,
        nats_url: String,
        lake: ClusterLake,
        state_dir: PathBuf,
    },
}

/// Settings that reach back ends beyond the storage backend itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct BackendTrust<'a> {
    /// Deployment `tls.ca_file` bundle, pinned when a connection names no roots of its own.
    pub ca_pem: Option<&'a str>,
    pub bus_credentials: Option<&'a str>,
    /// `storage.object_store.endpoint`, checked here and by `grdr server preflight`.
    pub object_store_endpoint: Option<&'a str>,
    /// The Keys back end settings (`keys.config_file`) the cluster profiles open their signing
    /// key and lake KEK through; unset means a `local` root key in the state directory.
    pub keys_config: Option<&'a str>,
}

impl ProfileAdapterSet {
    pub fn expected_for_profile(profile: ProfileKind) -> Self {
        match profile {
            ProfileKind::Embedded => Self {
                relational: RelationalAdapterKind::Sqlite,
                bus: BusAdapterKind::Log,
                blobs: BlobAdapterKind::Filesystem,
                lake: LakeAdapterKind::LocalDisk,
            },
            ProfileKind::Ha => Self {
                relational: RelationalAdapterKind::Postgres,
                bus: BusAdapterKind::Log,
                blobs: BlobAdapterKind::ObjectStore,
                lake: LakeAdapterKind::ObjectStorage,
            },
            ProfileKind::Distributed => Self {
                relational: RelationalAdapterKind::Postgres,
                bus: BusAdapterKind::NatsJetStream,
                blobs: BlobAdapterKind::ObjectStore,
                lake: LakeAdapterKind::ObjectStorage,
            },
        }
    }

    pub fn for_backend(backend: &StorageBackend) -> Self {
        Self::expected_for_profile(backend.profile())
    }
}

impl StorageBackend {
    pub fn profile(&self) -> ProfileKind {
        match self {
            Self::Memory | Self::Disk(_) => ProfileKind::Embedded,
            Self::Ha { .. } => ProfileKind::Ha,
            Self::Distributed { .. } => ProfileKind::Distributed,
        }
    }

    /// The transport rule `contracts/support.toml` declares for this backend's profile.
    pub fn transport_policy(&self) -> Result<BackendTransportPolicy, CodedError> {
        BackendTransportPolicy::for_profile(self.profile())
    }
}

pub fn validate_profile_adapters(
    profile: ProfileKind,
    adapters: &ProfileAdapterSet,
) -> Result<(), CodedError> {
    let expected = ProfileAdapterSet::expected_for_profile(profile);
    if adapters != &expected {
        return Err(CodedError::new(
            CODE_STORE_PROFILE_MISMATCH,
            format!(
                "Profile `{}` requires adapters {:?}, but received {:?}.",
                profile.as_str(),
                expected,
                adapters
            ),
            "Align --profile with matching relational, bus, blob, and lake adapters (P6/D-33).",
        ));
    }
    Ok(())
}

pub fn validate_backend_endpoints(
    profile: ProfileKind,
    backend: &StorageBackend,
    trust: BackendTrust<'_>,
) -> Result<(), CodedError> {
    validate_profile_adapters(profile, &ProfileAdapterSet::for_backend(backend))?;
    let policy = backend.transport_policy()?;
    match backend {
        StorageBackend::Memory | StorageBackend::Disk(_) => {}
        StorageBackend::Ha {
            postgres_dsn,
            operator_postgres_dsn,
            lake,
            state_dir,
        } => {
            PostgresConfig::parse_dsn_for_policy(postgres_dsn, policy, trust.ca_pem)?;
            PostgresOperatorStore::config_for(
                postgres_dsn,
                operator_postgres_dsn,
                policy,
                trust.ca_pem,
            )?;
            validate_lake(lake, state_dir, "HA", policy)?;
        }
        StorageBackend::Distributed {
            postgres_dsn,
            operator_postgres_dsn,
            nats_url,
            lake,
            state_dir,
        } => {
            PostgresConfig::parse_dsn_for_policy(postgres_dsn, policy, trust.ca_pem)?;
            PostgresOperatorStore::config_for(
                postgres_dsn,
                operator_postgres_dsn,
                policy,
                trust.ca_pem,
            )?;
            NatsConfig::for_policy(nats_url, trust.ca_pem, trust.bus_credentials, policy)?;
            validate_lake(lake, state_dir, "Distributed", policy)?;
        }
    }
    if let Some(endpoint) = trust
        .object_store_endpoint
        .map(str::trim)
        .filter(|endpoint| !endpoint.is_empty())
    {
        policy.check(BackendConnection::S3, s3_endpoint_verification(endpoint))?;
    }
    Ok(())
}

/// A directory lake is separated from the state directory; a bucket lake keeps the state
/// directory where a data directory with no object-store directory puts it.
pub(crate) fn resolve_cluster_lake(
    data_dir: Option<PathBuf>,
    lake: Option<ClusterLake>,
    profile_label: &str,
) -> Result<(ClusterLake, PathBuf), CodedError> {
    match lake {
        Some(ClusterLake::S3(s3)) => {
            let data_dir = data_dir
                .filter(|dir| !dir.as_os_str().is_empty())
                .ok_or_else(|| {
                    CodedError::new(
                        CODE_STORE_PROFILE_MISMATCH,
                        format!("{profile_label} profile with an S3 lake requires --data-dir."),
                        "Set server.data_dir: the server keeps its keys and state there.",
                    )
                })?;
            let (_, state_dir) = resolve_dir_lake(Some(data_dir), None, profile_label)?;
            Ok((ClusterLake::S3(s3), state_dir))
        }
        Some(ClusterLake::Dir(dir)) => resolve_dir_lake(data_dir, Some(dir), profile_label),
        None => resolve_dir_lake(data_dir, None, profile_label),
    }
}

fn resolve_dir_lake(
    data_dir: Option<PathBuf>,
    object_store_dir: Option<PathBuf>,
    profile_label: &str,
) -> Result<(ClusterLake, PathBuf), CodedError> {
    let dirs = resolve_cluster_dirs(
        data_dir,
        object_store_dir,
        profile_label,
        CODE_STORE_PROFILE_MISMATCH,
    )?;
    Ok((ClusterLake::Dir(dirs.object_store_dir), dirs.state_dir))
}

fn validate_lake(
    lake: &ClusterLake,
    state_dir: &Path,
    profile_label: &str,
    policy: BackendTransportPolicy,
) -> Result<(), CodedError> {
    match lake {
        ClusterLake::Dir(object_store_dir) => state_layout::validate_separated_dirs(
            object_store_dir,
            state_dir,
            profile_label,
            CODE_STORE_PROFILE_MISMATCH,
        ),
        ClusterLake::S3(s3) => policy.check(
            BackendConnection::S3,
            s3_endpoint_verification(&s3.endpoint),
        ),
    }
}

impl StorageBackend {
    pub(crate) fn for_organisation(&self, id: &OrgId) -> Result<Self, CodedError> {
        match self {
            Self::Ha {
                postgres_dsn,
                operator_postgres_dsn,
                lake,
                state_dir,
            } => Ok(Self::Ha {
                postgres_dsn: postgres_dsn.clone(),
                operator_postgres_dsn: operator_postgres_dsn.clone(),
                lake: lake.clone(),
                state_dir: organisation_state_dir(state_dir, id)?,
            }),
            Self::Distributed {
                postgres_dsn,
                operator_postgres_dsn,
                nats_url,
                lake,
                state_dir,
            } => Ok(Self::Distributed {
                postgres_dsn: postgres_dsn.clone(),
                operator_postgres_dsn: operator_postgres_dsn.clone(),
                nats_url: nats_url.clone(),
                lake: lake.clone(),
                state_dir: organisation_state_dir(state_dir, id)?,
            }),
            Self::Memory | Self::Disk(_) => Err(CodedError::new(
                CODE_STORE_PROFILE_MISMATCH,
                "This storage profile supports one organisation.",
                "Use HA or distributed storage for multiple organisations.",
            )),
        }
    }

    pub fn from_flags(memory: bool, data_dir: Option<PathBuf>) -> Self {
        if memory {
            Self::Memory
        } else {
            match data_dir {
                Some(dir) => Self::Disk(dir),
                None => Self::Memory,
            }
        }
    }

    pub fn from_profile_flags(
        profile: ProfileKind,
        memory: bool,
        data_dir: Option<PathBuf>,
        postgres_dsn: Option<Zeroizing<String>>,
        operator_postgres_dsn: Option<Zeroizing<String>>,
        nats_url: Option<String>,
        lake: Option<ClusterLake>,
    ) -> Result<Self, CodedError> {
        match profile {
            ProfileKind::Embedded => {
                if postgres_dsn.is_some()
                    || operator_postgres_dsn.is_some()
                    || nats_url.is_some()
                    || lake.is_some()
                {
                    return Err(CodedError::new(
                        CODE_STORE_PROFILE_MISMATCH,
                        "Embedded profile does not accept --postgres-dsn, --operator-postgres-dsn, --nats-url, or --object-store-dir.",
                        "Use --profile ha or --profile distributed for external adapters.",
                    ));
                }
                if memory && data_dir.is_some() {
                    return Err(CodedError::new(
                        CODE_STORE_PROFILE_MISMATCH,
                        "Embedded --memory mode cannot be combined with --data-dir.",
                        "Omit --data-dir for ephemeral memory or omit --memory for disk storage.",
                    ));
                }
                Ok(Self::from_flags(memory, data_dir))
            }
            ProfileKind::Ha => {
                if memory || nats_url.is_some() {
                    return Err(CodedError::new(
                        CODE_STORE_PROFILE_MISMATCH,
                        "HA profile cannot be combined with --memory or --nats-url.",
                        "Omit --memory/--nats-url or switch to --profile distributed.",
                    ));
                }
                let dsn = postgres_dsn.ok_or_else(|| {
                    CodedError::new(
                        CODE_STORE_PROFILE_MISMATCH,
                        "HA profile requires --postgres-dsn (GRDR_POSTGRES_DSN).",
                        "Pass --postgres-dsn postgres://... or use --profile embedded.",
                    )
                })?;
                let operator_dsn = operator_postgres_dsn.ok_or_else(missing_operator_dsn)?;
                let (lake, state_dir) = resolve_cluster_lake(data_dir, lake, "HA")?;
                Ok(Self::Ha {
                    postgres_dsn: dsn,
                    operator_postgres_dsn: operator_dsn,
                    lake,
                    state_dir,
                })
            }
            ProfileKind::Distributed => {
                if memory {
                    return Err(CodedError::new(
                        CODE_STORE_PROFILE_MISMATCH,
                        "Distributed profile cannot be combined with --memory.",
                        "Omit --memory for Distributed mode.",
                    ));
                }
                let dsn = postgres_dsn.ok_or_else(|| {
                    CodedError::new(
                        CODE_STORE_PROFILE_MISMATCH,
                        "Distributed profile requires --postgres-dsn (GRDR_POSTGRES_DSN).",
                        "Pass --postgres-dsn postgres://... or use --profile embedded.",
                    )
                })?;
                let nats = nats_url.ok_or_else(|| {
                    CodedError::new(
                        CODE_STORE_PROFILE_MISMATCH,
                        "Distributed profile requires --nats-url (GRDR_NATS_URL).",
                        "Pass --nats-url tls://... or use --profile ha.",
                    )
                })?;
                let operator_dsn = operator_postgres_dsn.ok_or_else(missing_operator_dsn)?;
                let (lake, state_dir) = resolve_cluster_lake(data_dir, lake, "Distributed")?;
                Ok(Self::Distributed {
                    postgres_dsn: dsn,
                    operator_postgres_dsn: operator_dsn,
                    nats_url: nats,
                    lake,
                    state_dir,
                })
            }
        }
    }

    pub fn storage_mode(&self, schema_version: u32) -> StorageMode {
        match self {
            Self::Memory => StorageMode::Memory,
            Self::Disk(dir) => StorageMode::Sqlite {
                path: dir.display().to_string(),
                schema_version,
            },
            Self::Ha { .. } | Self::Distributed { .. } => StorageMode::Postgres { schema_version },
        }
    }
}

impl fmt::Debug for StorageBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memory => f.write_str("Memory"),
            Self::Disk(dir) => f.debug_tuple("Disk").field(dir).finish(),
            Self::Ha {
                postgres_dsn,
                operator_postgres_dsn,
                lake,
                state_dir,
            } => f
                .debug_struct("Ha")
                .field("postgres_dsn", &redact_pg_dsn_for_debug(postgres_dsn))
                .field(
                    "operator_postgres_dsn",
                    &redact_pg_dsn_for_debug(operator_postgres_dsn),
                )
                .field("lake", lake)
                .field("state_dir", state_dir)
                .finish(),
            Self::Distributed {
                postgres_dsn,
                operator_postgres_dsn,
                nats_url,
                lake,
                state_dir,
            } => f
                .debug_struct("Distributed")
                .field("postgres_dsn", &redact_pg_dsn_for_debug(postgres_dsn))
                .field(
                    "operator_postgres_dsn",
                    &redact_pg_dsn_for_debug(operator_postgres_dsn),
                )
                .field("nats_url", &redact_url_for_debug(nats_url))
                .field("lake", lake)
                .field("state_dir", state_dir)
                .finish(),
        }
    }
}

fn missing_operator_dsn() -> CodedError {
    CodedError::new(
        CODE_STORE_PROFILE_MISMATCH,
        "HA and distributed profiles require --operator-postgres-dsn (GRDR_OPERATOR_POSTGRES_DSN).",
        "Pass the DSN of the grdr_operator role, the only database role granted operator_kv.",
    )
}

fn redact_pg_dsn_for_debug(dsn: &str) -> String {
    match PostgresConfig::parse_dsn(dsn) {
        Ok(cfg) => match &cfg.transport {
            PostgresTransport::OfflineEmbedded => "offline_embedded".into(),
            PostgresTransport::TcpWire {
                endpoint, database, ..
            } => format!(
                "postgres://[REDACTED]@{endpoint}/{database}?sslmode={}",
                cfg.ssl_mode.as_str()
            ),
        },
        Err(_) => "[REDACTED]".into(),
    }
}

fn redact_url_for_debug(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return "[REDACTED]".into();
    };
    let head = rest.split(['?', '#']).next().unwrap_or("");
    let (auth, path_suffix) = match head.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (head, String::new()),
    };
    let host = match auth.rsplit_once('@') {
        Some((_, h)) if !h.is_empty() => format!("[REDACTED]@{h}"),
        Some(_) => return "[REDACTED]".into(),
        None if auth.is_empty() => return "[REDACTED]".into(),
        None => auth.to_string(),
    };
    format!("{scheme}://{host}{path_suffix}")
}

pub(crate) fn organisation_state_dir(state_dir: &Path, id: &OrgId) -> Result<PathBuf, CodedError> {
    resolve_organisation_dir(state_dir, id, true)?
        .ok_or_else(|| state_dir_error(std::io::Error::from(std::io::ErrorKind::NotFound)))
}

/// The organisation's state directory on this replica, or `None` when it has none. Never
/// creates it, so a check for a deleted organisation's leftovers does not bring them back.
pub(crate) fn existing_organisation_state_dir(
    state_dir: &Path,
    id: &OrgId,
) -> Result<Option<PathBuf>, CodedError> {
    resolve_organisation_dir(state_dir, id, false)
}

fn resolve_organisation_dir(
    state_dir: &Path,
    id: &OrgId,
    create: bool,
) -> Result<Option<PathBuf>, CodedError> {
    let mut dir = dunce::canonicalize(state_dir).map_err(state_dir_error)?;
    for component in ["organisations", id.as_str()] {
        dir.push(component);
        if create {
            match fs::create_dir(&dir) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(state_dir_error(err)),
            }
        } else {
            match fs::symlink_metadata(&dir) {
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(state_dir_error(err)),
            }
        }
        if !dir.is_dir() || dunce::canonicalize(&dir).map_err(state_dir_error)? != dir {
            return Err(CodedError::new(
                CODE_STORE_PROFILE_MISMATCH,
                "An organisation state path resolves to a different directory.",
                "Use separate state directories for organisations.",
            ));
        }
    }
    Ok(Some(dir))
}

fn state_dir_error(error: std::io::Error) -> CodedError {
    CodedError::new(
        grdr_model::error::CODE_STORE_IO,
        format!("Organisation state directory: {error}"),
        "Check the state directory permissions.",
    )
}

#[cfg(test)]
mod tests {
    use grdr_server_config::{ObjectStoreCredentials, S3Lake};

    use super::*;

    fn s3_lake() -> S3Lake {
        S3Lake {
            endpoint: "https://s3.example.invalid".into(),
            bucket: "grdr-lake".into(),
            region: "eu-west-1".into(),
            prefix: None,
            path_style: true,
            credentials: ObjectStoreCredentials {
                access_key_id: "AKIDLAKE".into(),
                secret_access_key: "s3cr3t".to_owned().into(),
                session_token: None,
            },
            ca_pem: None,
        }
    }

    fn bucket_lake() -> ClusterLake {
        ClusterLake::S3(s3_lake())
    }

    fn dsn() -> Option<Zeroizing<String>> {
        Some(
            "postgres://grdr@db.example.invalid:5432/grdr"
                .to_owned()
                .into(),
        )
    }

    fn op_dsn() -> Option<Zeroizing<String>> {
        Some(
            "postgres://grdr_operator@db.example.invalid:5432/grdr"
                .to_owned()
                .into(),
        )
    }

    #[test]
    fn a_bucket_lake_keeps_state_where_a_data_directory_alone_puts_it() {
        let backend = StorageBackend::from_profile_flags(
            ProfileKind::Ha,
            false,
            Some(PathBuf::from("/var/lib/grdr")),
            dsn(),
            op_dsn(),
            None,
            Some(bucket_lake()),
        )
        .unwrap();
        let StorageBackend::Ha {
            lake, state_dir, ..
        } = &backend
        else {
            panic!("expected an HA backend, got {backend:?}");
        };
        assert_eq!(state_dir, Path::new("/var/lib/grdr/state"));
        assert_eq!(lake, &bucket_lake());
        let shown = format!("{backend:?}");
        assert!(!shown.contains("s3cr3t"), "{shown}");
    }

    #[test]
    fn a_bucket_lake_without_a_data_directory_is_refused() {
        for (profile, nats_url) in [
            (ProfileKind::Ha, None),
            (
                ProfileKind::Distributed,
                Some("tls://nats.example.invalid:4222".to_owned()),
            ),
        ] {
            let err = StorageBackend::from_profile_flags(
                profile,
                false,
                None,
                dsn(),
                op_dsn(),
                nats_url,
                Some(bucket_lake()),
            )
            .unwrap_err();
            assert_eq!(err.code, CODE_STORE_PROFILE_MISMATCH);
            assert!(err.message.contains("--data-dir"), "{}", err.message);
        }
    }

    #[test]
    fn a_bucket_lake_must_use_verified_tls_in_a_cluster_profile() {
        let s3 = S3Lake {
            endpoint: "http://s3.example.invalid".into(),
            ..s3_lake()
        };
        let backend = StorageBackend::from_profile_flags(
            ProfileKind::Ha,
            false,
            Some(PathBuf::from("/var/lib/grdr")),
            dsn(),
            op_dsn(),
            None,
            Some(ClusterLake::S3(s3)),
        )
        .unwrap();

        let err = validate_backend_endpoints(ProfileKind::Ha, &backend, BackendTrust::default())
            .unwrap_err();

        assert_eq!(err.code, "GRDR-STORE-0008");
    }

    #[test]
    fn an_embedded_profile_refuses_any_lake() {
        let err = StorageBackend::from_profile_flags(
            ProfileKind::Embedded,
            false,
            None,
            None,
            None,
            None,
            Some(bucket_lake()),
        )
        .unwrap_err();
        assert_eq!(err.code, CODE_STORE_PROFILE_MISMATCH);
    }
}
