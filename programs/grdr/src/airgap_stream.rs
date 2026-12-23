// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Streaming reader for air-gap bundles of any size: a bundle is one tar file or a set of
//! `.parts.json` parts, read through a fixed buffer, one member at a time. A scan hashes every
//! member; a replay hands chosen members to a sink and re-checks each against the scan.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use grdr_crypto::Sha256Hasher;
use grdr_update::{AirgapArtifactDigest, UpdateError};
use grdr_wire::tar_stream::TarStreamError;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_policy::{PartsPlan, load_parts_plan, parts_integrity_error};
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{StagedFile, ensure_safe_dir_all, open_regular_read, stage_file_stream};
use crate::tar_archive::{
    TarEntryKind, TarError, TarHeader, TarStreamReader, open_tar_stream, validate_archive_rel_path,
};

const PARTS_MANIFEST_SUFFIX: &str = ".parts.json";

type BundleTar = TarStreamReader<Box<dyn Read>>;

/// Where a bundle's bytes come from. Single-file archives keep the handle opened at resolve time
/// pinned across scan, policy, and extract passes so a swapped path cannot serve different bytes.
#[derive(Debug, Clone)]
pub enum BundleSource {
    Archive { path: PathBuf, file: Arc<File> },
    Parts { manifest: PathBuf, plan: PartsPlan },
}

struct PinnedFileReader {
    file: Arc<File>,
    offset: u64,
}

impl Read for PinnedFileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        let n = {
            use std::os::unix::fs::FileExt as _;
            self.file.read_at(buf, self.offset)?
        };
        #[cfg(windows)]
        let n = {
            use std::os::windows::fs::FileExt as _;
            self.file.seek_read(buf, self.offset)?
        };
        self.offset = self
            .offset
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
}

impl BundleSource {
    pub fn resolve(bundle_path: &Path) -> Result<Self, AirgapCliError> {
        let is_parts_manifest = bundle_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(PARTS_MANIFEST_SUFFIX));
        if is_parts_manifest {
            Ok(Self::Parts {
                manifest: bundle_path.to_path_buf(),
                plan: load_parts_plan(bundle_path)?,
            })
        } else {
            let file = open_regular_read(bundle_path).map_err(|e| AirgapCliError::Io {
                path: bundle_path.display().to_string(),
                detail: e.to_string(),
            })?;
            Ok(Self::Archive {
                path: bundle_path.to_path_buf(),
                file: Arc::new(file),
            })
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Archive { path, .. } | Self::Parts { manifest: path, .. } => {
                path.display().to_string()
            }
        }
    }

    fn open(&self) -> Result<BundleTar, AirgapCliError> {
        let chunk = airgap_limits()?.stream_chunk_bytes;
        let raw: Box<dyn Read> = match self {
            Self::Archive { file, .. } => Box::new(PinnedFileReader {
                file: Arc::clone(file),
                offset: 0,
            }),
            Self::Parts { plan, .. } => Box::new(plan.clone().reader()),
        };
        let buffered: Box<dyn Read> = Box::new(BufReader::with_capacity(chunk, raw));
        open_tar_stream(buffered).map_err(|e| AirgapCliError::InvalidInput(e.to_string()))
    }

    pub(crate) fn read_error(&self, err: io::Error) -> AirgapCliError {
        match parts_integrity_error(err) {
            Ok(integrity) => integrity,
            Err(err) => match err.downcast::<TarStreamError>() {
                Ok(typed) => self.stream_error(typed),
                Err(plain) => AirgapCliError::Io {
                    path: self.label(),
                    detail: plain.to_string(),
                },
            },
        }
    }

    fn stream_error(&self, err: TarStreamError) -> AirgapCliError {
        match err {
            TarStreamError::Io(io_err) => self.read_error(io_err),
            other => AirgapCliError::InvalidInput(TarError::from(other).to_string()),
        }
    }
}

/// Whether the member's payload has been checked against its scanned digest yet.
enum MemberProgress {
    Streaming,
    Verified,
}

/// One member's payload, hashed as it is read and checked against its scanned digest.
pub struct MemberReader<'a> {
    source: &'a BundleSource,
    tar: &'a mut BundleTar,
    expected: &'a AirgapArtifactDigest,
    hasher: Sha256Hasher,
    length: u64,
    progress: MemberProgress,
}

impl MemberReader<'_> {
    pub fn path(&self) -> &str {
        &self.expected.path
    }

    pub fn expected(&self) -> &AirgapArtifactDigest {
        self.expected
    }

    /// Reads what is left of the member and fails unless it hashes to the scanned digest. A sink
    /// calls this before it makes the member visible.
    pub fn verify_complete(&mut self) -> Result<(), AirgapCliError> {
        if matches!(self.progress, MemberProgress::Verified) {
            return Ok(());
        }
        io::copy(&mut *self, &mut io::sink()).map_err(|e| self.source.read_error(e))?;
        let actual = std::mem::take(&mut self.hasher).finalize_hex();
        if actual != self.expected.sha256 || self.length != self.expected.length {
            return Err(UpdateError::ArtifactIntegrity {
                target: self.expected.path.clone(),
                detail: "member changed between verification and staging".into(),
            }
            .into());
        }
        self.progress = MemberProgress::Verified;
        Ok(())
    }
}

impl Read for MemberReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = read_retrying(self.tar, buf)?;
        self.hasher.update(buf.get(..n).unwrap_or(&[]));
        self.length = self
            .length
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
}

fn read_retrying(reader: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

pub trait MemberSink {
    fn wants(&self, path: &str) -> bool;
    fn accept(&mut self, member: &mut MemberReader<'_>) -> Result<(), AirgapCliError>;
}

/// Calls `visit` with the payload of every regular member, in archive order. `visit` may leave
/// the payload unread. A bundle that is truncated, padded wrongly, or whose parts disagree with
/// the parts manifest fails here, after the last member.
pub fn for_each_member<F>(source: &BundleSource, mut visit: F) -> Result<(), AirgapCliError>
where
    F: FnMut(&TarHeader, &mut dyn Read) -> Result<(), AirgapCliError>,
{
    let mut tar = source.open()?;
    while let Some(header) = tar.next_entry().map_err(|e| source.stream_error(e))? {
        validate_archive_rel_path(&header.path)
            .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
        if header.kind == TarEntryKind::File {
            visit(&header, &mut tar)?;
        }
    }
    Ok(())
}

/// Streams the bundle again and gives `sink` each member it wants, once, after validating path
/// safety, rejecting unexpected or duplicate entries, checking header length, and verifying the
/// member still hashes to its scanned digest.
pub fn replay_members(
    source: &BundleSource,
    scanned: &[AirgapArtifactDigest],
    allowed_extra: &BTreeSet<String>,
    sink: &mut dyn MemberSink,
) -> Result<(), AirgapCliError> {
    let mut by_path: BTreeMap<&str, &AirgapArtifactDigest> = BTreeMap::new();
    for digest in scanned {
        if by_path.insert(digest.path.as_str(), digest).is_some() {
            return Err(UpdateError::ArtifactIntegrity {
                target: digest.path.clone(),
                detail: "duplicate bundle member in scanned set".into(),
            }
            .into());
        }
    }
    let mut tar = source.open()?;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut delivered = 0_usize;
    while let Some(header) = tar.next_entry().map_err(|e| source.stream_error(e))? {
        validate_archive_rel_path(&header.path)
            .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
        if header.kind != TarEntryKind::File {
            continue;
        }
        if !seen.insert(header.path.clone()) {
            return Err(UpdateError::ArtifactIntegrity {
                target: header.path.clone(),
                detail: "duplicate bundle member during replay".into(),
            }
            .into());
        }
        let Some(expected) = by_path.get(header.path.as_str()).copied() else {
            if !allowed_extra.contains(header.path.as_str()) {
                return Err(UpdateError::ArtifactIntegrity {
                    target: header.path.clone(),
                    detail: "unexpected bundle member absent from scanned manifest set".into(),
                }
                .into());
            }
            continue;
        };
        if header.size != expected.length {
            return Err(UpdateError::ArtifactIntegrity {
                target: header.path.clone(),
                detail: "member length changed between verification and staging".into(),
            }
            .into());
        }
        if !sink.wants(&header.path) {
            continue;
        }
        let mut member = MemberReader {
            source,
            tar: &mut tar,
            expected,
            hasher: Sha256Hasher::new(),
            length: 0,
            progress: MemberProgress::Streaming,
        };
        sink.accept(&mut member)?;
        member.verify_complete()?;
        delivered = delivered.saturating_add(1);
    }
    let wanted = scanned.iter().filter(|d| sink.wants(&d.path)).count();
    if delivered != wanted {
        return Err(UpdateError::ArtifactIntegrity {
            target: source.label(),
            detail: format!("bundle changed between verification and staging: {delivered} of {wanted} members found"),
        }
        .into());
    }
    Ok(())
}

/// SHA-256 and length of a payload read to its end, in the shape the verifier compares.
pub fn digest_payload(
    source: &BundleSource,
    path: &str,
    payload: &mut dyn Read,
) -> Result<AirgapArtifactDigest, AirgapCliError> {
    let mut hasher = Sha256Hasher::new();
    let mut length: u64 = 0;
    let mut buf = vec![0_u8; airgap_limits()?.stream_chunk_bytes];
    loop {
        let n = read_retrying(payload, &mut buf).map_err(|e| source.read_error(e))?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or(&[]));
        length = length.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    Ok(AirgapArtifactDigest {
        path: path.to_owned(),
        sha256: hasher.finalize_hex(),
        length,
    })
}

/// Reads a member that must fit in memory (signed metadata), bounded by `max_bytes`.
pub fn read_small_member(
    source: &BundleSource,
    path: &str,
    payload: &mut dyn Read,
    max_bytes: u64,
) -> Result<Vec<u8>, AirgapCliError> {
    let mut raw = Vec::new();
    payload
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| source.read_error(e))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(UpdateError::MalformedMetadata(format!(
            "bundle member `{path}` exceeds the {max_bytes}-byte metadata bound"
        ))
        .into());
    }
    Ok(raw)
}

/// Stages the members it wants beside their destinations and commits all of them only when
/// [`Self::commit_all`] runs after whole-stream verification succeeds.
pub struct ExtractSink<'a> {
    dest: &'a Path,
    wants: fn(&str) -> bool,
    chunk_bytes: usize,
    staged: Vec<StagedFile>,
}

impl<'a> ExtractSink<'a> {
    pub fn new(dest: &'a Path, wants: fn(&str) -> bool) -> Result<Self, AirgapCliError> {
        ensure_safe_dir_all(dest, false).map_err(|e| AirgapCliError::Io {
            path: dest.display().to_string(),
            detail: e.to_string(),
        })?;
        Ok(Self {
            dest,
            wants,
            chunk_bytes: airgap_limits()?.stream_chunk_bytes,
            staged: Vec::new(),
        })
    }

    pub fn commit_all(self) -> Result<(), AirgapCliError> {
        let dest = self.dest;
        for staged in self.staged {
            staged.commit().map_err(|e| AirgapCliError::Io {
                path: dest.display().to_string(),
                detail: e.to_string(),
            })?;
        }
        Ok(())
    }
}

impl MemberSink for ExtractSink<'_> {
    fn wants(&self, path: &str) -> bool {
        (self.wants)(path)
    }

    fn accept(&mut self, member: &mut MemberReader<'_>) -> Result<(), AirgapCliError> {
        let target = member
            .path()
            .split('/')
            .fold(self.dest.to_path_buf(), |acc, seg| acc.join(seg));
        let io_err = |e: crate::fs_safe::FsSafeError| AirgapCliError::Io {
            path: target.display().to_string(),
            detail: e.to_string(),
        };
        let staged = stage_file_stream(&target, member, self.chunk_bytes).map_err(io_err)?;
        if let Err(err) = member.verify_complete() {
            let _ = staged.discard();
            return Err(err);
        }
        self.staged.push(staged);
        Ok(())
    }
}

#[cfg(test)]
#[path = "airgap_stream_tests.rs"]
mod tests;
