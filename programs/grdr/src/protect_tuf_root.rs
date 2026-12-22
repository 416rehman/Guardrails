// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Initial pinned TUF root resolution for `grdr protect`.

use grdr_crypto::constant_time_eq;
use grdr_update::{RootMetadata, SignedMetadata, canonical_sha256};
use jiff::Timestamp;

use super::origin::ProtectTufOrigin;
use crate::airgap::airgap_bundle_tuf::root_fingerprint;
use crate::airgap::verify_artefact_tuf::{PinnedTufRoot, load_pinned_tuf_root};
use crate::enrol::{EnrolCliError, ProtectOptions};
use crate::protect_source::{map_airgap_err, verify_err};
use crate::version::LocalInstallConfig;

const DEPLOY_INITIAL_TUF_ROOT: &str = include_str!("../../../deploy/release/tuf/1.root.json");

struct ParsedRootMetadata {
    meta: SignedMetadata<RootMetadata>,
    fingerprint: String,
    raw: Vec<u8>,
}

pub(super) fn resolve_initial_tuf_root(
    origin: &dyn ProtectTufOrigin,
    opts: &ProtectOptions,
    cfg: &LocalInstallConfig,
    expected_fp: Option<&str>,
    max_meta_usize: usize,
    now: Timestamp,
) -> Result<PinnedTufRoot, EnrolCliError> {
    if let Some(explicit) = opts.root.as_deref().or(cfg.project_root_path.as_deref()) {
        return load_pinned_tuf_root(explicit, expected_fp, now).map_err(map_airgap_err);
    }

    let embedded_meta: SignedMetadata<RootMetadata> = serde_json::from_str(DEPLOY_INITIAL_TUF_ROOT)
        .map_err(|e| verify_err(format!("parse embedded initial TUF root: {e}")))?;
    let embedded_fp = root_fingerprint(&embedded_meta.signed).map_err(verify_err)?;
    let embedded_sha = canonical_sha256(DEPLOY_INITIAL_TUF_ROOT.as_bytes());
    let origin_root = parse_optional_root(origin.read_root_json_opt(max_meta_usize)?)?;

    if let Some(pin) = expected_fp {
        if constant_time_eq(embedded_fp.as_bytes(), pin.as_bytes()) {
            if let Some(ref root) = origin_root
                && root.meta.signed.version <= embedded_meta.signed.version
                && !constant_time_eq(root.fingerprint.as_bytes(), pin.as_bytes())
            {
                return Err(verify_err(format!(
                    "TUF root fingerprint mismatch on `tuf/root.json`: expected {pin}, got {}",
                    root.fingerprint
                )));
            }
            return Ok(PinnedTufRoot {
                metadata: embedded_meta,
                file_sha256: embedded_sha,
                fingerprint: embedded_fp,
            });
        }
        let Some(root) = origin_root else {
            return Err(verify_err(format!(
                "TUF root fingerprint mismatch: embedded root `{embedded_fp}` != expected `{pin}` and {} provides no `tuf/root.json`",
                origin.origin_label()
            )));
        };
        if !constant_time_eq(root.fingerprint.as_bytes(), pin.as_bytes()) {
            return Err(verify_err(format!(
                "TUF root fingerprint mismatch on {} `tuf/root.json`: expected {pin}, got {}",
                origin.origin_label(),
                root.fingerprint
            )));
        }
        return Ok(PinnedTufRoot {
            metadata: root.meta,
            file_sha256: canonical_sha256(&root.raw),
            fingerprint: root.fingerprint,
        });
    }

    if let Some(root) = origin_root
        && root.meta.signed.version <= embedded_meta.signed.version
        && !constant_time_eq(root.fingerprint.as_bytes(), embedded_fp.as_bytes())
    {
        return Err(verify_err(format!(
            "unpinned `tuf/root.json` ({}) differs from embedded TUF root ({embedded_fp}); pass `--expected-fingerprint`",
            root.fingerprint
        )));
    }
    Ok(PinnedTufRoot {
        metadata: embedded_meta,
        file_sha256: embedded_sha,
        fingerprint: embedded_fp,
    })
}

fn parse_optional_root(
    bytes: Option<Vec<u8>>,
) -> Result<Option<ParsedRootMetadata>, EnrolCliError> {
    let Some(raw) = bytes else {
        return Ok(None);
    };
    let meta: SignedMetadata<RootMetadata> = serde_json::from_slice(&raw)
        .map_err(|e| verify_err(format!("parse `tuf/root.json`: {e}")))?;
    let fingerprint = root_fingerprint(&meta.signed).map_err(verify_err)?;
    Ok(Some(ParsedRootMetadata {
        meta,
        fingerprint,
        raw,
    }))
}
