// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Split bundle parts for removable media: writing, verification and reassembly.

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitPartRecord {
    pub index: usize,
    pub filename: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartsSplitManifest {
    pub bundle_id: String,
    pub bundle_version: String,
    pub whole_sha256: String,
    pub whole_bytes: u64,
    pub part_size_bytes: u64,
    pub parts: Vec<SplitPartRecord>,
}

pub fn split_archive_to_parts(
    archive_bytes: &[u8],
    base_out_path: &Path,
    part_size_bytes: u64,
    bundle_id: &str,
    version: &str,
) -> Result<(PartsSplitManifest, PathBuf), AirgapCliError> {
    let limits = AirgapArchiveLimits::from_limits()?;
    if part_size_bytes == 0 || part_size_bytes > limits.max_part_bytes {
        return Err(AirgapCliError::InvalidInput(format!(
            "split part size {part_size_bytes} must be between 1 and {}",
            limits.max_part_bytes
        )));
    }
    let chunk_usize = usize::try_from(part_size_bytes)
        .map_err(|_| AirgapCliError::InvalidInput("split part size exceeds usize".into()))?;
    let whole_sha256 = canonical_sha256(archive_bytes);
    let whole_bytes = u64::try_from(archive_bytes.len()).unwrap_or(u64::MAX);
    let parent_dir = base_out_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = base_out_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("airgap-bundle.tar");

    reject_symlinks_on_existing_prefixes(base_out_path).map_err(|e| AirgapCliError::Io {
        path: base_out_path.display().to_string(),
        detail: e.to_string(),
    })?;

    let mut parts = Vec::new();
    for (idx, chunk) in archive_bytes.chunks(chunk_usize).enumerate() {
        if idx >= limits.max_parts_count {
            return Err(AirgapCliError::InvalidInput(
                "split part count exceeds airgap.max_parts_count".into(),
            ));
        }
        let filename = format!("{stem}.part-{:04}", idx.saturating_add(1));
        let part_path = parent_dir.join(&filename);
        atomic_write_bytes(&part_path, chunk, false).map_err(|e| AirgapCliError::Io {
            path: part_path.display().to_string(),
            detail: e.to_string(),
        })?;
        parts.push(SplitPartRecord {
            index: idx.saturating_add(1),
            filename,
            bytes: u64::try_from(chunk.len()).unwrap_or(u64::MAX),
            sha256: canonical_sha256(chunk),
        });
    }

    let manifest = PartsSplitManifest {
        bundle_id: bundle_id.to_owned(),
        bundle_version: version.to_owned(),
        whole_sha256,
        whole_bytes,
        part_size_bytes,
        parts,
    };
    let parts_manifest_path = parent_dir.join(format!("{stem}.parts.json"));
    let json = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    atomic_write_bytes(&parts_manifest_path, &json, false).map_err(|e| AirgapCliError::Io {
        path: parts_manifest_path.display().to_string(),
        detail: e.to_string(),
    })?;
    Ok((manifest, parts_manifest_path))
}

/// A split bundle whose parts manifest passed its bounds checks; the parts themselves are read
/// and verified by [`PartsReader`] as they stream.
#[derive(Debug, Clone)]
pub struct PartsPlan {
    manifest: PartsSplitManifest,
    ordered: Vec<SplitPartRecord>,
    base_dir: PathBuf,
}

/// A part or the reassembled whole differs from what the parts manifest declares. Carried inside
/// an `io::Error` so it survives the `Read` boundary; [`parts_integrity_error`] unwraps it.
#[derive(Debug)]
pub struct PartsIntegrityFailure {
    target: String,
    detail: String,
}

impl std::fmt::Display for PartsIntegrityFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.target, self.detail)
    }
}

impl std::error::Error for PartsIntegrityFailure {}

pub fn parts_integrity_error(err: std::io::Error) -> Result<AirgapCliError, std::io::Error> {
    match err.downcast::<PartsIntegrityFailure>() {
        Ok(failure) => Ok(UpdateError::ArtifactIntegrity {
            target: failure.target,
            detail: failure.detail,
        }
        .into()),
        Err(other) => Err(other),
    }
}

pub fn load_parts_plan(parts_manifest_path: &Path) -> Result<PartsPlan, AirgapCliError> {
    let limits = AirgapArchiveLimits::from_limits()?;
    let raw_manifest = read_bounded_regular(
        parts_manifest_path,
        airgap_limits()?.max_parts_manifest_bytes,
    )
    .map_err(|e| AirgapCliError::Io {
        path: parts_manifest_path.display().to_string(),
        detail: e.to_string(),
    })?;
    let manifest: PartsSplitManifest = serde_json::from_slice(&raw_manifest)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid parts manifest JSON: {e}")))?;
    if manifest.parts.is_empty() || manifest.parts.len() > limits.max_parts_count {
        return Err(UpdateError::MalformedMetadata(
            "split parts manifest has empty or excessive parts list".into(),
        )
        .into());
    }
    if manifest.whole_bytes == 0 || manifest.whole_bytes > limits.max_archive_bytes {
        return Err(UpdateError::MalformedMetadata(format!(
            "split parts whole_bytes {} exceeds safe archive bound {}",
            manifest.whole_bytes, limits.max_archive_bytes
        ))
        .into());
    }

    let mut ordered = manifest.parts.clone();
    ordered.sort_by_key(|p| p.index);
    let mut cumulative_bytes: u64 = 0;
    for (pos, part) in ordered.iter().enumerate() {
        let expected_idx = pos.saturating_add(1);
        if part.index != expected_idx {
            return Err(UpdateError::ArtifactIntegrity {
                target: part.filename.clone(),
                detail: format!(
                    "part sequence gap: expected {expected_idx}, got {}",
                    part.index
                ),
            }
            .into());
        }
        validate_part_filename(&part.filename)?;
        if part.bytes == 0 || part.bytes > limits.max_part_bytes {
            return Err(UpdateError::MalformedMetadata(format!(
                "split part `{}` size {} out of bounds",
                part.filename, part.bytes
            ))
            .into());
        }
        cumulative_bytes = cumulative_bytes.checked_add(part.bytes).ok_or_else(|| {
            UpdateError::MalformedMetadata("split part cumulative size overflow".into())
        })?;
        if cumulative_bytes > limits.max_archive_bytes || cumulative_bytes > manifest.whole_bytes {
            return Err(UpdateError::MalformedMetadata(
                "split part cumulative size exceeds declared or maximum archive cap".into(),
            )
            .into());
        }
    }
    if cumulative_bytes != manifest.whole_bytes {
        return Err(UpdateError::ArtifactIntegrity {
            target: manifest.bundle_id,
            detail: "split part sizes do not sum to manifest whole_bytes".into(),
        }
        .into());
    }

    let base_dir = parts_manifest_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    Ok(PartsPlan {
        manifest,
        ordered,
        base_dir,
    })
}

struct OpenPart {
    file: fs::File,
    record: SplitPartRecord,
    hasher: Sha256Hasher,
    read: u64,
}

enum PartsCursor {
    Between { next: usize },
    Reading { index: usize, part: OpenPart },
    Done,
}

/// Reads the parts in order as one stream. Each part's size and digest are checked as the part
/// ends, and the whole's at the end of the stream; memory stays at one caller buffer.
pub struct PartsReader {
    plan: PartsPlan,
    cursor: PartsCursor,
    whole: Sha256Hasher,
    whole_read: u64,
}

impl PartsPlan {
    pub fn reader(self) -> PartsReader {
        PartsReader {
            plan: self,
            cursor: PartsCursor::Between { next: 0 },
            whole: Sha256Hasher::new(),
            whole_read: 0,
        }
    }
}

fn integrity_io(target: &str, detail: impl Into<String>) -> std::io::Error {
    std::io::Error::other(PartsIntegrityFailure {
        target: target.to_owned(),
        detail: detail.into(),
    })
}

impl PartsReader {
    fn open_part(&self, index: usize) -> std::io::Result<Option<OpenPart>> {
        let Some(record) = self.plan.ordered.get(index) else {
            return Ok(None);
        };
        let part_path = self.plan.base_dir.join(&record.filename);
        let file = open_regular_read(&part_path)
            .map_err(|e| std::io::Error::other(format!("{}: {e}", part_path.display())))?;
        let on_disk = file.metadata()?.len();
        if on_disk != record.bytes {
            return Err(integrity_io(
                &record.filename,
                format!(
                    "split part size {on_disk} differs from declared {}",
                    record.bytes
                ),
            ));
        }
        Ok(Some(OpenPart {
            file,
            record: record.clone(),
            hasher: Sha256Hasher::new(),
            read: 0,
        }))
    }

    fn finish_part(part: OpenPart) -> std::io::Result<()> {
        if part.read != part.record.bytes || part.hasher.finalize_hex() != part.record.sha256 {
            return Err(integrity_io(
                &part.record.filename,
                "split part size or digest mismatch",
            ));
        }
        Ok(())
    }

    fn finish_whole(&mut self) -> std::io::Result<()> {
        let digest = std::mem::take(&mut self.whole).finalize_hex();
        if self.whole_read != self.plan.manifest.whole_bytes
            || digest != self.plan.manifest.whole_sha256
        {
            return Err(integrity_io(
                &self.plan.manifest.bundle_id,
                "reassembled archive digest mismatch",
            ));
        }
        Ok(())
    }
}

impl Read for PartsReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match std::mem::replace(&mut self.cursor, PartsCursor::Done) {
                PartsCursor::Done => return Ok(0),
                PartsCursor::Between { next } => match self.open_part(next)? {
                    Some(part) => self.cursor = PartsCursor::Reading { index: next, part },
                    None => {
                        self.finish_whole()?;
                        return Ok(0);
                    }
                },
                PartsCursor::Reading { index, mut part } => {
                    let left = part.record.bytes.saturating_sub(part.read);
                    let want = usize::try_from(left).map_or(buf.len(), |l| l.min(buf.len()));
                    let n = match buf.get_mut(..want) {
                        Some(window) if want > 0 => loop {
                            match part.file.read(window) {
                                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                                other => break other?,
                            }
                        },
                        _ => 0,
                    };
                    if n == 0 {
                        Self::finish_part(part)?;
                        self.cursor = PartsCursor::Between {
                            next: index.saturating_add(1),
                        };
                        continue;
                    }
                    let chunk = buf.get(..n).unwrap_or(&[]);
                    part.hasher.update(chunk);
                    self.whole.update(chunk);
                    let added = u64::try_from(n).unwrap_or(u64::MAX);
                    part.read = part.read.saturating_add(added);
                    self.whole_read = self.whole_read.saturating_add(added);
                    self.cursor = PartsCursor::Reading { index, part };
                    return Ok(n);
                }
            }
        }
    }
}

fn validate_part_filename(name: &str) -> Result<(), AirgapCliError> {
    if name.contains('/') {
        return Err(UpdateError::MalformedMetadata(format!(
            "split part filename `{name}` cannot include path separators"
        ))
        .into());
    }
    validate_archive_rel_path(name).map_err(|_| {
        UpdateError::MalformedMetadata(format!("unsafe split part filename `{name}`")).into()
    })
}
