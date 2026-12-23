// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, LazyLock, RwLock};

use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};

use super::bootstrap::read_trusted_destinations_file;
use super::sink_manifest::{SinkManifest, SinkManifestFile};

const SINK_MANIFESTS_FILE_ENV: &str = "GRDR_OUTBOX_SINK_MANIFESTS_FILE";

/// The sink kinds the server ships, one manifest file each.
const BUILTIN_MANIFESTS: [&str; 14] = [
    include_str!("../sinks/webhook_ed25519.toml"),
    include_str!("../sinks/webhook_hmac.toml"),
    include_str!("../sinks/splunk_hec.toml"),
    include_str!("../sinks/otlp_http_json.toml"),
    include_str!("../sinks/otlp_http_protobuf.toml"),
    include_str!("../sinks/chronicle_udm.toml"),
    include_str!("../sinks/elastic_bulk.toml"),
    include_str!("../sinks/sentinel_logs.toml"),
    include_str!("../sinks/syslog_rfc5425.toml"),
    include_str!("../sinks/syslog_leef.toml"),
    include_str!("../sinks/object_storage.toml"),
    include_str!("../sinks/notification.toml"),
    include_str!("../sinks/smtp_smart_host.toml"),
    include_str!("../sinks/grpc_plugin.toml"),
];

type Manifests = BTreeMap<String, Arc<SinkManifest>>;

static BUILTIN: LazyLock<Result<Manifests, String>> = LazyLock::new(builtin_manifests);
static DECLARED: LazyLock<RwLock<Manifests>> = LazyLock::new(|| RwLock::new(BTreeMap::new()));

fn builtin_manifests() -> Result<Manifests, String> {
    let mut manifests = BTreeMap::new();
    for text in BUILTIN_MANIFESTS {
        let manifest: SinkManifest =
            toml::from_str(text).map_err(|err| format!("built-in sink manifest: {err}"))?;
        manifest.validate().map_err(|err| err.message)?;
        manifests.insert(manifest.kind.clone(), Arc::new(manifest));
    }
    Ok(manifests)
}

fn builtin() -> Result<&'static Manifests, CodedError> {
    BUILTIN.as_ref().map_err(|detail| {
        CodedError::new(
            CODE_INVALID_INPUT,
            format!("The built-in sink manifests are unusable: {detail}"),
            "Rebuild with valid manifests under programs/grdr-server/sinks.",
        )
    })
}

fn poisoned() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The sink registry is unavailable.",
        "Restart the server.",
    )
}

/// The manifest that declares `kind`, built-in or operator-declared.
pub fn sink_manifest(kind: &str) -> Result<Arc<SinkManifest>, CodedError> {
    if let Some(found) = builtin()?.get(kind) {
        return Ok(Arc::clone(found));
    }
    let declared = DECLARED.read().map_err(|_| poisoned())?;
    declared.get(kind).cloned().ok_or_else(|| {
        let known = builtin().map(|b| b.keys().cloned().collect::<Vec<_>>());
        let known = known
            .into_iter()
            .flatten()
            .chain(declared.keys().cloned())
            .collect::<Vec<_>>();
        CodedError::new(
            CODE_INVALID_INPUT,
            format!("No delivery sink kind `{kind}` is declared."),
            format!("Use one of: {}.", known.join(", ")),
        )
    })
}

/// Declares a new sink kind. A kind that already exists is refused unless the declaration is
/// identical, so loading the same file twice is harmless and no one can replace a built-in.
pub fn register_sink_manifest(manifest: SinkManifest) -> Result<(), CodedError> {
    manifest.validate()?;
    if let Some(existing) = builtin()?.get(&manifest.kind) {
        return refuse_duplicate(&manifest, existing);
    }
    let mut declared = DECLARED.write().map_err(|_| poisoned())?;
    if let Some(existing) = declared.get(&manifest.kind) {
        return refuse_duplicate(&manifest, existing);
    }
    declared.insert(manifest.kind.clone(), Arc::new(manifest));
    Ok(())
}

fn refuse_duplicate(manifest: &SinkManifest, existing: &SinkManifest) -> Result<(), CodedError> {
    if manifest == existing {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_INVALID_INPUT,
        format!("Sink kind `{}` is already declared.", manifest.kind),
        "Choose a kind name that is not in use.",
    ))
}

/// Reads the operator's sink manifests file, if `GRDR_OUTBOX_SINK_MANIFESTS_FILE` names one.
/// Like the destinations file it steers outbound traffic, so it must be trusted and small.
pub fn load_declared_sinks() -> Result<(), CodedError> {
    let Some(path) = std::env::var_os(SINK_MANIFESTS_FILE_ENV) else {
        return Ok(());
    };
    let text = read_trusted_destinations_file(Path::new(&path))?;
    register_sink_manifests_text(&text)
}

pub(crate) fn register_sink_manifests_text(text: &str) -> Result<(), CodedError> {
    let file: SinkManifestFile = toml::from_str(text).map_err(|err| {
        CodedError::new(
            CODE_INVALID_INPUT,
            format!("The sink manifests file is not valid: {err}"),
            "Fix the file; each `[[sink]]` table declares one kind.",
        )
    })?;
    file.sink.into_iter().try_for_each(register_sink_manifest)
}
