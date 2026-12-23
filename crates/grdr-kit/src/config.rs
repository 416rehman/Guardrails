// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Configuration types, privacy key validation, and data-driven telemetry source specs.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use grdr_crypto::public_key_id_b64;
use grdr_kit_schema::CaptureLevel;
use grdr_schema::capture::{DEFAULT_CAPTURE_LEVEL, find_capture_level};
use grdr_schema::limits::LimitsConfig;
use zeroize::Zeroize;

use crate::check_abi_version;
use crate::declaration::{SignedAgentDeclaration, VerifiedDeclaration, verify_signed_declaration};
use crate::error::KitError;

const DEFAULT_HOOK_COMMAND: &str = "grdr-hook";

/// Catalogue source used by the discovery collector.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CatalogueSource {
    /// Built-in catalogue compiled from `packs/catalogue/agents/*.yaml`.
    #[default]
    Embedded,
}

/// Optional explicit endpoint filesystem roots overriding OS environment discovery.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscoveryRoots {
    pub home: Option<PathBuf>,
    pub appdata: Option<PathBuf>,
    pub workspace: Option<PathBuf>,
}

/// Data configuration for the read-only periodic agent discovery source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoverySourceConfig {
    /// Polling cadence in milliseconds (`None` uses `[kit].discovery_interval_ms`).
    pub interval_ms: Option<u64>,
    /// Hook command string inspected read-only to report whether hooks are installed.
    pub hook_command: String,
    /// Optional explicit directory roots (primarily for isolated environments or tests).
    pub root_overrides: Option<DiscoveryRoots>,
}

/// Data-driven telemetry source declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KitSourceSpec {
    /// Periodic read-only discovery across catalogue manifests and vendor declarations.
    Discovery(DiscoverySourceConfig),
}

/// Runtime configuration passed to [`crate::Kit::start`].
#[derive(Clone, PartialEq, Eq)]
pub struct KitConfig {
    /// Effective P8 capture ceiling (`metadata` by default from `grdr-schema/capture.toml`).
    pub capture_level: CaptureLevel,
    /// Data-driven list of active sources.
    pub enabled_sources: Vec<KitSourceSpec>,
    /// Catalogue source used for agent discovery.
    pub catalogue: CatalogueSource,
    /// Signed vendor host agent declarations (`#386`).
    pub host_declarations: Vec<SignedAgentDeclaration>,
    /// Base64-encoded Ed25519 verifying keys trusted for `host_declarations`; required when any declaration is supplied.
    pub trusted_declaration_keys: Option<Vec<String>>,
    /// Optional caller-compiled ABI version checked against `grdr_kit::abi_version()`.
    pub expected_abi: Option<u32>,
    /// Reserved local IPC endpoint name for the out-of-process kit service.
    pub local_endpoint: Option<String>,
    /// Optional bounded per-subscriber queue capacity (`1..=[kit].queue_capacity`).
    pub queue_capacity: Option<usize>,
    /// Optional explicit host/device identifier before P8 pseudonymisation.
    pub device_id: Option<String>,
    /// Optional explicit OS user identifier before P8 pseudonymisation.
    pub user_id: Option<String>,
    pseudonym_key: Vec<u8>,
    digest_key: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(crate) struct ValidatedKitConfig {
    pub(crate) capture_level: CaptureLevel,
    pub(crate) sources: Vec<KitSourceSpec>,
    pub(crate) declarations: Vec<VerifiedDeclaration>,
    pub(crate) queue_capacity: usize,
    pub(crate) max_subscribers: usize,
    pub(crate) default_discovery_interval_ms: u64,
    pub(crate) discovery_max_config_bytes: u64,
    pub(crate) discovery_json_max_depth: usize,
    pub(crate) device_id: String,
    pub(crate) user_id: Option<String>,
}

impl Default for DiscoverySourceConfig {
    fn default() -> Self {
        Self {
            interval_ms: None,
            hook_command: DEFAULT_HOOK_COMMAND.to_owned(),
            root_overrides: None,
        }
    }
}

impl KitConfig {
    /// Builds a configuration using default `metadata` capture level and embedded discovery.
    #[must_use]
    pub fn new(pseudonym_key: impl Into<Vec<u8>>, digest_key: impl Into<Vec<u8>>) -> Self {
        Self {
            capture_level: default_kit_capture_level(),
            enabled_sources: vec![KitSourceSpec::Discovery(DiscoverySourceConfig::default())],
            catalogue: CatalogueSource::Embedded,
            host_declarations: Vec::new(),
            trusted_declaration_keys: None,
            expected_abi: None,
            local_endpoint: None,
            queue_capacity: None,
            device_id: None,
            user_id: None,
            pseudonym_key: pseudonym_key.into(),
            digest_key: digest_key.into(),
        }
    }

    /// Sets the outbound capture ceiling.
    #[must_use]
    pub fn with_capture_level(mut self, capture_level: CaptureLevel) -> Self {
        self.capture_level = capture_level;
        self
    }

    /// Replaces the enabled telemetry sources.
    #[must_use]
    pub fn with_sources(mut self, enabled_sources: Vec<KitSourceSpec>) -> Self {
        self.enabled_sources = enabled_sources;
        self
    }

    /// Sets the catalogue source.
    #[must_use]
    pub fn with_catalogue(mut self, catalogue: CatalogueSource) -> Self {
        self.catalogue = catalogue;
        self
    }

    /// Attaches signed vendor host agent declarations (`#386`).
    #[must_use]
    pub fn with_host_declarations(
        mut self,
        host_declarations: Vec<SignedAgentDeclaration>,
    ) -> Self {
        self.host_declarations = host_declarations;
        self
    }

    /// Pins external `host_declarations` to the supplied Base64-encoded Ed25519 verifying keys.
    #[must_use]
    pub fn with_trusted_declaration_keys(mut self, keys: Vec<String>) -> Self {
        self.trusted_declaration_keys = Some(keys);
        self
    }

    /// Requires the caller's compiled ABI version to be compatible with this runtime.
    #[must_use]
    pub fn with_expected_abi(mut self, expected_abi: u32) -> Self {
        self.expected_abi = Some(expected_abi);
        self
    }

    /// Reserves a local out-of-process endpoint identifier for future IPC stream connection.
    #[must_use]
    pub fn with_local_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.local_endpoint = Some(endpoint.into());
        self
    }

    /// Sets a bounded queue capacity within `[1..=[kit].queue_capacity]`.
    #[must_use]
    pub fn with_queue_capacity(mut self, queue_capacity: usize) -> Self {
        self.queue_capacity = Some(queue_capacity);
        self
    }

    /// Overrides the raw device and user identifiers prior to capture-filter pseudonymisation.
    #[must_use]
    pub fn with_identity_hints(
        mut self,
        device_id: Option<String>,
        user_id: Option<String>,
    ) -> Self {
        self.device_id = device_id;
        self.user_id = user_id;
        self
    }

    /// Returns the vendor pseudonymisation key bytes.
    #[must_use]
    pub fn pseudonym_key(&self) -> &[u8] {
        &self.pseudonym_key
    }

    /// Returns the vendor digest key bytes.
    #[must_use]
    pub fn digest_key(&self) -> &[u8] {
        &self.digest_key
    }
}

struct RedactedSource<'a>(&'a KitSourceSpec);

impl fmt::Debug for RedactedSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            KitSourceSpec::Discovery(disc) => f
                .debug_struct("Discovery")
                .field("interval_ms", &disc.interval_ms)
                .field("hook_command_len", &disc.hook_command.len())
                .field("has_root_overrides", &disc.root_overrides.is_some())
                .finish(),
        }
    }
}

impl fmt::Debug for KitConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sources: Vec<RedactedSource<'_>> =
            self.enabled_sources.iter().map(RedactedSource).collect();
        f.debug_struct("KitConfig")
            .field("capture_level", &self.capture_level)
            .field("enabled_sources", &sources)
            .field("catalogue", &self.catalogue)
            .field("host_declarations_count", &self.host_declarations.len())
            .field(
                "trusted_declaration_keys_count",
                &self.trusted_declaration_keys.as_ref().map(Vec::len),
            )
            .field("expected_abi", &self.expected_abi)
            .field("local_endpoint", &self.local_endpoint)
            .field("queue_capacity", &self.queue_capacity)
            .field("pseudonym_key_len", &self.pseudonym_key.len())
            .field("digest_key_len", &self.digest_key.len())
            .finish()
    }
}

impl Drop for KitConfig {
    fn drop(&mut self) {
        self.pseudonym_key.zeroize();
        self.digest_key.zeroize();
    }
}

pub(crate) fn default_kit_capture_level() -> CaptureLevel {
    match find_capture_level(DEFAULT_CAPTURE_LEVEL).map(|spec| spec.name) {
        Some("redacted_arguments") => CaptureLevel::RedactedArguments,
        Some("redacted_content") => CaptureLevel::RedactedContent,
        Some("full_content") => CaptureLevel::FullContent,
        _ => CaptureLevel::Metadata,
    }
}

pub(crate) fn capture_level_name(level: CaptureLevel) -> Option<&'static str> {
    match level {
        CaptureLevel::Unspecified => None,
        CaptureLevel::Metadata => Some("metadata"),
        CaptureLevel::RedactedArguments => Some("redacted_arguments"),
        CaptureLevel::RedactedContent => Some("redacted_content"),
        CaptureLevel::FullContent => Some("full_content"),
    }
}

pub(crate) fn validate_kit_config(
    cfg: &KitConfig,
    limits: &LimitsConfig,
) -> Result<ValidatedKitConfig, KitError> {
    if let Some(expected_abi) = cfg.expected_abi {
        check_abi_version(expected_abi)?;
    }

    let kit_limits = &limits.kit;
    let Some(level_name) = capture_level_name(cfg.capture_level) else {
        return Err(KitError::ConfigRejected {
            detail: "capture_level cannot be unspecified".to_owned(),
        });
    };
    if find_capture_level(level_name).is_none() {
        return Err(KitError::ConfigRejected {
            detail: format!("unknown capture level `{level_name}`"),
        });
    }

    if cfg.pseudonym_key.len() < kit_limits.min_key_bytes {
        return Err(KitError::ConfigRejected {
            detail: format!(
                "pseudonym_key length {} below minimum {} bytes",
                cfg.pseudonym_key.len(),
                kit_limits.min_key_bytes
            ),
        });
    }
    if cfg.digest_key.len() < kit_limits.min_key_bytes {
        return Err(KitError::ConfigRejected {
            detail: format!(
                "digest_key length {} below minimum {} bytes",
                cfg.digest_key.len(),
                kit_limits.min_key_bytes
            ),
        });
    }

    if let Some(endpoint) = &cfg.local_endpoint
        && (endpoint.trim().is_empty() || endpoint.chars().any(char::is_control))
    {
        return Err(KitError::ConfigRejected {
            detail: "local_endpoint must be non-empty and control-character free".to_owned(),
        });
    }

    if cfg.enabled_sources.len() > kit_limits.max_sources {
        return Err(KitError::ResourceExceeded {
            detail: format!(
                "configured source count {} exceeds max_sources {}",
                cfg.enabled_sources.len(),
                kit_limits.max_sources
            ),
        });
    }

    for source in &cfg.enabled_sources {
        match source {
            KitSourceSpec::Discovery(disc) => {
                if let Some(ms) = disc.interval_ms
                    && (ms < kit_limits.discovery_min_interval_ms
                        || ms > kit_limits.discovery_max_interval_ms)
                {
                    return Err(KitError::ConfigRejected {
                        detail: format!(
                            "discovery interval {ms}ms must be in {}..={}ms",
                            kit_limits.discovery_min_interval_ms,
                            kit_limits.discovery_max_interval_ms
                        ),
                    });
                }
                if disc.hook_command.chars().any(char::is_control) {
                    return Err(KitError::ConfigRejected {
                        detail: "discovery hook_command contains control character".to_owned(),
                    });
                }
            }
        }
    }

    let queue_capacity = match cfg.queue_capacity {
        None => kit_limits.queue_capacity,
        Some(cap) if cap == 0 || cap > kit_limits.queue_capacity => {
            return Err(KitError::ConfigRejected {
                detail: format!(
                    "queue_capacity {cap} must be in 1..={}",
                    kit_limits.queue_capacity
                ),
            });
        }
        Some(cap) => cap,
    };

    let mut trusted_key_ids = BTreeSet::new();
    for raw_key in cfg.trusted_declaration_keys.iter().flatten() {
        let key_id = public_key_id_b64(raw_key).map_err(|err| KitError::ConfigRejected {
            detail: format!("invalid trusted declaration verifying key: {err}"),
        })?;
        trusted_key_ids.insert(key_id);
    }

    if cfg.host_declarations.len() > kit_limits.max_declarations {
        return Err(KitError::ResourceExceeded {
            detail: format!(
                "host_declarations count {} exceeds max_declarations {}",
                cfg.host_declarations.len(),
                kit_limits.max_declarations
            ),
        });
    }
    let mut verified_declarations = Vec::with_capacity(cfg.host_declarations.len());
    let mut declared_ids = BTreeSet::new();
    for signed in &cfg.host_declarations {
        let verified = verify_signed_declaration(signed, kit_limits, &trusted_key_ids)?;
        if !declared_ids.insert(verified.declaration.agent_id.clone()) {
            return Err(KitError::DeclarationInvalid {
                detail: format!(
                    "duplicate host declaration for agent_id `{}`",
                    verified.declaration.agent_id
                ),
            });
        }
        verified_declarations.push(verified);
    }

    if cfg
        .device_id
        .as_deref()
        .is_some_and(|s| s.chars().any(char::is_control))
    {
        return Err(KitError::ConfigRejected {
            detail: "device_id contains control character".to_owned(),
        });
    }
    if cfg
        .user_id
        .as_deref()
        .is_some_and(|s| s.chars().any(char::is_control))
    {
        return Err(KitError::ConfigRejected {
            detail: "user_id contains control character".to_owned(),
        });
    }
    let device_id = cfg
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(detect_device_name)
        .ok_or_else(|| KitError::ConfigRejected {
            detail: "device_id is required when the operating system reports no host name"
                .to_owned(),
        })?;
    let user_id = cfg
        .user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(detect_user_name);

    Ok(ValidatedKitConfig {
        capture_level: cfg.capture_level,
        sources: cfg.enabled_sources.clone(),
        declarations: verified_declarations,
        queue_capacity,
        max_subscribers: kit_limits.max_subscribers,
        default_discovery_interval_ms: kit_limits.discovery_interval_ms,
        discovery_max_config_bytes: limits.endpoint.mcp.config_file_max_bytes,
        discovery_json_max_depth: limits.endpoint.mcp.json_max_depth,
        device_id,
        user_id,
    })
}

#[cfg(unix)]
fn detect_device_name() -> Option<String> {
    let node = rustix::system::uname();
    let name = node.nodename().to_string_lossy().trim().to_owned();
    (!name.is_empty()).then_some(name)
}

#[cfg(not(unix))]
fn detect_device_name() -> Option<String> {
    std::env::var("COMPUTERNAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn detect_user_name() -> Option<String> {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_schema::limits::load_embedded_limits;

    fn sample_config() -> KitConfig {
        KitConfig::new(vec![1u8; 32], vec![2u8; 32])
    }

    #[test]
    fn debug_redacts_root_overrides_and_hook_command() {
        let cfg =
            sample_config().with_sources(vec![KitSourceSpec::Discovery(DiscoverySourceConfig {
                interval_ms: Some(100),
                hook_command: "/secret/path/grdr-hook".to_owned(),
                root_overrides: Some(DiscoveryRoots {
                    home: Some(PathBuf::from("/Users/private-user")),
                    appdata: None,
                    workspace: Some(PathBuf::from("/work/secret-repo")),
                }),
            })]);
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("private-user"), "{dbg}");
        assert!(!dbg.contains("secret-repo"), "{dbg}");
        assert!(!dbg.contains("/secret/path/grdr-hook"), "{dbg}");
        assert!(dbg.contains("has_root_overrides: true"), "{dbg}");
    }

    #[test]
    fn validates_max_interval_and_rejects_control_chars_in_identity() {
        let limits = load_embedded_limits().expect("embedded limits");
        let too_high =
            sample_config().with_sources(vec![KitSourceSpec::Discovery(DiscoverySourceConfig {
                interval_ms: Some(limits.kit.discovery_max_interval_ms.saturating_add(1)),
                ..DiscoverySourceConfig::default()
            })]);
        assert!(validate_kit_config(&too_high, &limits).is_err());

        let bad_dev = sample_config().with_identity_hints(Some("host\n1".to_owned()), None);
        assert!(validate_kit_config(&bad_dev, &limits).is_err());

        let bad_user = sample_config().with_identity_hints(None, Some("user\0id".to_owned()));
        assert!(validate_kit_config(&bad_user, &limits).is_err());
    }
}
