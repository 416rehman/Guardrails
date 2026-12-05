// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use grdr_bus_nats::NatsConfig;
use grdr_model::{CodedError, StorageMode};
use grdr_ports::{OrgId, ProfileKind};
use grdr_rel_postgres::{PostgresConfig, PostgresTransport};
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
        object_store_dir: PathBuf,
        state_dir: PathBuf,
    },
    Distributed {
        postgres_dsn: Zeroizing<String>,
        nats_url: String,
        object_store_dir: PathBuf,
        state_dir: PathBuf,
    },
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
        match backend {
            StorageBackend::Memory | StorageBackend::Disk(_) => {
                Self::expected_for_profile(ProfileKind::Embedded)
            }
            StorageBackend::Ha { .. } => Self::expected_for_profile(ProfileKind::Ha),
            StorageBackend::Distributed { .. } => {
                Self::expected_for_profile(ProfileKind::Distributed)
            }
        }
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
) -> Result<(), CodedError> {
    validate_profile_adapters(profile, &ProfileAdapterSet::for_backend(backend))?;
    match backend {
        StorageBackend::Memory | StorageBackend::Disk(_) => Ok(()),
        StorageBackend::Ha {
            postgres_dsn,
            object_store_dir,
            state_dir,
        } => {
            PostgresConfig::parse_verified_dsn(postgres_dsn)?.validate()?;
            validate_separated_dirs(object_store_dir, state_dir, "HA")
        }
        StorageBackend::Distributed {
            postgres_dsn,
            nats_url,
            object_store_dir,
            state_dir,
        } => {
            PostgresConfig::parse_verified_dsn(postgres_dsn)?.validate()?;
            NatsConfig::parse_url(nats_url)?.validate_for_server()?;
            validate_separated_dirs(object_store_dir, state_dir, "Distributed")
        }
    }
}

pub(crate) fn resolve_ha_dirs(
    data_dir: Option<PathBuf>,
    object_store_dir: Option<PathBuf>,
    profile_label: &str,
) -> Result<(PathBuf, PathBuf), CodedError> {
    match (object_store_dir, data_dir) {
        (Some(obj), Some(state)) => {
            validate_separated_dirs(&obj, &state, profile_label)?;
            Ok((obj, state))
        }
        (Some(obj), None) => {
            let state = sibling_state_dir(&obj);
            validate_separated_dirs(&obj, &state, profile_label)?;
            Ok((obj, state))
        }
        (None, Some(base)) => Ok((base.join("blobs"), base.join("state"))),
        (None, None) => Err(CodedError::new(
            CODE_STORE_PROFILE_MISMATCH,
            format!("{profile_label} profile requires --object-store-dir or --data-dir."),
            "Provide an object-store directory or bucket path.",
        )),
    }
}

fn sibling_state_dir(object_store_dir: &Path) -> PathBuf {
    let name = object_store_dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "grdr".into());
    object_store_dir.with_file_name(format!("{name}-state"))
}

fn normalize_path_for_overlap(path: &Path) -> PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                } else {
                    stack.push(comp);
                }
            }
            other => stack.push(other),
        }
    }
    let clean: PathBuf = stack.into_iter().collect();
    let mut probe = clean.as_path();
    let mut tail = Vec::new();
    loop {
        if probe.exists()
            && let Ok(canon) = fs::canonicalize(probe)
        {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        let Some(name) = probe.file_name() else {
            return clean;
        };
        tail.push(name.to_os_string());
        let Some(parent) = probe.parent() else {
            return clean;
        };
        probe = parent;
    }
}

fn validate_separated_dirs(
    object_store_dir: &Path,
    state_dir: &Path,
    profile_label: &str,
) -> Result<(), CodedError> {
    if object_store_dir.as_os_str().is_empty() || state_dir.as_os_str().is_empty() {
        return Err(CodedError::new(
            CODE_STORE_PROFILE_MISMATCH,
            format!("{profile_label} profile requires non-empty object_store_dir and state_dir."),
            "Provide --object-store-dir and --data-dir.",
        ));
    }
    let norm_obj = normalize_path_for_overlap(object_store_dir);
    let norm_state = normalize_path_for_overlap(state_dir);
    if norm_state == norm_obj
        || norm_state.starts_with(&norm_obj)
        || norm_obj.starts_with(&norm_state)
    {
        return Err(CodedError::new(
            CODE_STORE_PROFILE_MISMATCH,
            "State/key directory cannot overlap with object_store_dir.",
            "Keep signing.key and lake.kek in a --data-dir outside --object-store-dir.",
        ));
    }
    Ok(())
}

impl StorageBackend {
    pub(crate) fn for_organisation(&self, id: &OrgId) -> Result<Self, CodedError> {
        match self {
            Self::Ha {
                postgres_dsn,
                object_store_dir,
                state_dir,
            } => Ok(Self::Ha {
                postgres_dsn: postgres_dsn.clone(),
                object_store_dir: object_store_dir.clone(),
                state_dir: organisation_state_dir(state_dir, id)?,
            }),
            Self::Distributed {
                postgres_dsn,
                nats_url,
                object_store_dir,
                state_dir,
            } => Ok(Self::Distributed {
                postgres_dsn: postgres_dsn.clone(),
                nats_url: nats_url.clone(),
                object_store_dir: object_store_dir.clone(),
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
        nats_url: Option<String>,
        object_store_dir: Option<PathBuf>,
    ) -> Result<Self, CodedError> {
        match profile {
            ProfileKind::Embedded => {
                if postgres_dsn.is_some() || nats_url.is_some() || object_store_dir.is_some() {
                    return Err(CodedError::new(
                        CODE_STORE_PROFILE_MISMATCH,
                        "Embedded profile does not accept --postgres-dsn, --nats-url, or --object-store-dir.",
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
                let (object_store_dir, state_dir) =
                    resolve_ha_dirs(data_dir, object_store_dir, "HA")?;
                Ok(Self::Ha {
                    postgres_dsn: dsn,
                    object_store_dir,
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
                let (object_store_dir, state_dir) =
                    resolve_ha_dirs(data_dir, object_store_dir, "Distributed")?;
                Ok(Self::Distributed {
                    postgres_dsn: dsn,
                    nats_url: nats,
                    object_store_dir,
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
                object_store_dir,
                state_dir,
            } => f
                .debug_struct("Ha")
                .field("postgres_dsn", &redact_pg_dsn_for_debug(postgres_dsn))
                .field("object_store_dir", object_store_dir)
                .field("state_dir", state_dir)
                .finish(),
            Self::Distributed {
                postgres_dsn,
                nats_url,
                object_store_dir,
                state_dir,
            } => f
                .debug_struct("Distributed")
                .field("postgres_dsn", &redact_pg_dsn_for_debug(postgres_dsn))
                .field("nats_url", &redact_url_for_debug(nats_url))
                .field("object_store_dir", object_store_dir)
                .field("state_dir", state_dir)
                .finish(),
        }
    }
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

fn canonical_local_dir(path: &Path) -> std::io::Result<PathBuf> {
    let canon = fs::canonicalize(path)?;
    #[cfg(windows)]
    if let Some(std::path::Component::Prefix(prefix)) = canon.components().next()
        && let std::path::Prefix::VerbatimDisk(drive) = prefix.kind()
        && let Some(raw) = canon.to_str()
        && let Some(stripped) = raw.strip_prefix(r"\\?\")
        && stripped
            .as_bytes()
            .first()
            .is_some_and(|b| b.eq_ignore_ascii_case(&drive))
    {
        return Ok(PathBuf::from(stripped));
    }
    Ok(canon)
}

pub(crate) fn organisation_state_dir(state_dir: &Path, id: &OrgId) -> Result<PathBuf, CodedError> {
    let io_error = |error: std::io::Error| {
        CodedError::new(
            grdr_model::error::CODE_STORE_IO,
            format!("Organisation state directory: {error}"),
            "Check the state directory permissions.",
        )
    };
    let root = canonical_local_dir(state_dir).map_err(io_error)?;
    let mut dir = root;
    for component in ["organisations", id.as_str()] {
        dir.push(component);
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(io_error(err)),
        }
        if !dir.is_dir() || canonical_local_dir(&dir).map_err(io_error)? != dir {
            return Err(CodedError::new(
                CODE_STORE_PROFILE_MISMATCH,
                "An organisation state path resolves to a different directory.",
                "Use separate state directories for organisations.",
            ));
        }
    }
    Ok(dir)
}
