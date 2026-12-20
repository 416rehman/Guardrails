// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Loads the artifact-inspection pack from a signed directory, such as one delivered through a
//! ring or the air-gap mirror. A pack that fails its signature, exceeds
//! `packs.artifact_inspection_max_kb`, falls below a caller-supplied version floor, or holds a
//! file the signature does not list is refused whole.
//!
//! Runtime wiring in `programs/` and pack-ID signer scoping in `trust-roots.toml` are intentionally
//! tracked separately from this loader API.

use std::fs;
use std::path::Path;

use grdr_core::detect::pack_sig::load_signed_detection_pack_from_dir;
use grdr_model::{CodedError, Mode};
use grdr_schema::limits::load_embedded_limits;

use crate::inspection_pack::{INSPECTION_PACK_ID, InspectionPack};

const BYTES_PER_KIB: u64 = 1024;
const CODE_PACK_REFUSED: &str = "GRDR-AGENTS-0011";
const NEXT_STEP: &str =
    "Install a copy of the pack signed by a key in trust-roots.toml, or keep the built-in pack.";

impl InspectionPack {
    /// Verifies `pack_dir` against `trust_roots_path` and reads its rules.
    pub fn load_signed_dir(pack_dir: &Path, trust_roots_path: &Path) -> Result<Self, CodedError> {
        Self::load_signed_dir_with_min_version(pack_dir, trust_roots_path, None)
    }

    /// Verifies `pack_dir` against `trust_roots_path`, checks the rule file size before reading
    /// and enforces `min_version` (strict `MAJOR.MINOR.PATCH`) against rollback when supplied.
    pub fn load_signed_dir_with_min_version(
        pack_dir: &Path,
        trust_roots_path: &Path,
        min_version: Option<&str>,
    ) -> Result<Self, CodedError> {
        let floor = min_version
            .map(parse_pack_version)
            .transpose()
            .map_err(refused)?;
        let max_bytes = inspection_max_bytes().map_err(refused)?;
        precheck_rules_size(pack_dir, max_bytes).map_err(refused)?;
        let (content, verified) = load_signed_detection_pack_from_dir(
            pack_dir,
            trust_roots_path,
            INSPECTION_PACK_ID,
            Mode::Watch,
        )
        .map_err(|e| refused(e.to_string()))?;
        let actual_version = parse_pack_version(&verified.version).map_err(refused)?;
        if let Some(min) = floor
            && actual_version < min
        {
            return Err(refused(format!(
                "signed pack version `{}` is older than required floor `{}`",
                verified.version,
                min_version.unwrap_or_default()
            )));
        }
        match content.raw_rules_yaml.as_slice() {
            [yaml] => Self::parse(yaml),
            other => Err(refused(format!(
                "the pack must hold exactly one rules file, found {}",
                other.len()
            ))),
        }
    }
}

fn inspection_max_bytes() -> Result<u64, String> {
    let kb = load_embedded_limits()
        .map_err(|e| e.to_string())?
        .packs
        .artifact_inspection_max_kb;
    u64::from(kb)
        .checked_mul(BYTES_PER_KIB)
        .ok_or_else(|| "packs.artifact_inspection_max_kb overflows".into())
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn precheck_rules_size(pack_dir: &Path, max_bytes: u64) -> Result<(), String> {
    let root_meta = fs::symlink_metadata(pack_dir)
        .map_err(|e| format!("failed inspecting signed pack dir: {e}"))?;
    if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
        return Err("signed pack dir must be a real non-symlink directory".into());
    }
    let rules_dir = pack_dir.join("rules");
    let Ok(dir_meta) = fs::symlink_metadata(&rules_dir) else {
        return Ok(());
    };
    if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
        return Err("signed pack `rules` entry must be a real directory".into());
    }
    let entries =
        fs::read_dir(&rules_dir).map_err(|e| format!("failed listing signed pack `rules`: {e}"))?;
    let mut total: u64 = 0;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed reading signed pack `rules`: {e}"))?;
        let meta = fs::symlink_metadata(entry.path())
            .map_err(|e| format!("failed inspecting signed pack rule file: {e}"))?;
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err("signed pack `rules` may hold only regular files".into());
        }
        total = total
            .checked_add(meta.len())
            .filter(|sum| *sum <= max_bytes)
            .ok_or_else(|| {
                format!("rules file exceeds packs.artifact_inspection_max_kb ({max_bytes} bytes)")
            })?;
    }
    Ok(())
}

fn parse_pack_version(raw: &str) -> Result<(u64, u64, u64), String> {
    let mut parts = raw.split('.');
    let parse = |part: Option<&str>| -> Result<u64, String> {
        let seg = part.ok_or_else(|| format!("pack version `{raw}` must be MAJOR.MINOR.PATCH"))?;
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("pack version `{raw}` must be MAJOR.MINOR.PATCH"));
        }
        seg.parse::<u64>()
            .map_err(|_| format!("pack version `{raw}` overflows"))
    };
    let major = parse(parts.next())?;
    let minor = parse(parts.next())?;
    let patch = parse(parts.next())?;
    if parts.next().is_some() {
        return Err(format!("pack version `{raw}` must be MAJOR.MINOR.PATCH"));
    }
    Ok((major, minor, patch))
}

fn refused(detail: String) -> CodedError {
    CodedError::new(
        CODE_PACK_REFUSED,
        format!("artifact-inspection pack not loaded: {detail}"),
        NEXT_STEP,
    )
}
