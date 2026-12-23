// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Streaming POSIX ustar reader: one member at a time, memory bounded by the copy buffer.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};

#[path = "tar_stream_header.rs"]
mod header;

use self::header::{extract_header_path, parse_octal_field, verify_header_checksum};
use unicode_normalization::UnicodeNormalization;

use crate::tar_archive::{
    BLOCK_BYTES, BLOCK_BYTES_U64, DEFAULT_FILE_MODE, is_safe_archive_rel_path, tar_limits,
};

const TYPEFLAG_OFFSET: usize = 156;
const TYPEFLAG_REGULAR: u8 = b'0';
const TYPEFLAG_DIRECTORY: u8 = b'5';
const LINKNAME_OFFSET: usize = 157;
const LINKNAME_END: usize = 257;
const MAGIC_OFFSET: usize = 257;
const MAGIC_END: usize = 263;
const USTAR_MAGIC: &[u8] = b"ustar\0";

#[derive(Debug)]
pub enum TarStreamError {
    Io(io::Error),
    UnsafePath(String),
    DuplicateMember(String),
    CaseFoldCollision { first: String, second: String },
    NonZeroPadding(String),
    UnsupportedMember { path: String, typeflag: u8 },
    Malformed(String),
    BoundExceeded(String),
}

impl fmt::Display for TarStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "archive read failed: {err}"),
            Self::UnsafePath(path) => write!(f, "unsafe or invalid archive member path `{path}`"),
            Self::DuplicateMember(path) => write!(f, "duplicate member `{path}` in archive"),
            Self::CaseFoldCollision { first, second } => write!(
                f,
                "archive members `{first}` and `{second}` collide on a case-insensitive filesystem"
            ),
            Self::NonZeroPadding(path) => {
                write!(f, "non-zero block padding after member `{path}`")
            }
            Self::UnsupportedMember { path, typeflag } => write!(
                f,
                "unsupported non-regular member `{path}` (typeflag {typeflag})"
            ),
            Self::Malformed(detail) | Self::BoundExceeded(detail) => f.write_str(detail),
        }
    }
}

impl std::error::Error for TarStreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for TarStreamError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TarEntryKind {
    File,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarHeader {
    pub path: String,
    pub mode: u32,
    pub size: u64,
    pub kind: TarEntryKind,
    /// Offset of the first payload byte from the start of the archive.
    pub data_offset: u64,
}

#[derive(Debug, Clone, Copy)]
struct StreamBounds {
    max_entries: usize,
    max_entry_bytes: u64,
    max_total_bytes: u64,
    chunk_bytes: usize,
}

#[derive(Debug)]
enum ReaderState {
    Header,
    Payload { path: String, remaining: u64 },
    Finished,
}

pub struct TarStreamReader<R: Read> {
    inner: R,
    bounds: StreamBounds,
    consumed: u64,
    entries: usize,
    folded: BTreeMap<String, (String, TarEntryKind)>,
    ancestors: BTreeMap<String, String>,
    state: ReaderState,
}

impl<R: Read> TarStreamReader<R> {
    /// Reads up to the limits in `contracts/limits.toml` (`airgap.max_reassembled_archive_bytes`,
    /// `airgap.max_archive_entries`, `airgap.max_archive_entry_bytes`).
    pub fn new(inner: R) -> Result<Self, TarStreamError> {
        let limits = tar_limits().map_err(|e| TarStreamError::Malformed(e.to_string()))?;
        Ok(Self::with_bounds(
            inner,
            StreamBounds {
                max_entries: limits.max_archive_entries,
                max_entry_bytes: limits.max_archive_entry_bytes,
                max_total_bytes: limits.max_reassembled_archive_bytes,
                chunk_bytes: limits.stream_chunk_bytes,
            },
        ))
    }

    fn with_bounds(inner: R, bounds: StreamBounds) -> Self {
        Self {
            inner,
            bounds,
            consumed: 0,
            entries: 0,
            folded: BTreeMap::new(),
            ancestors: BTreeMap::new(),
            state: ReaderState::Header,
        }
    }

    /// Bytes pulled from the underlying reader so far.
    #[must_use]
    pub fn bytes_consumed(&self) -> u64 {
        self.consumed
    }

    /// Advances to the next member, discarding what is left of the current payload and checking
    /// its block padding. `None` is the end-of-archive marker, after the whole stream is consumed.
    pub fn next_entry(&mut self) -> Result<Option<TarHeader>, TarStreamError> {
        self.finish_payload()?;
        self.read_header()
    }

    fn finish_payload(&mut self) -> Result<(), TarStreamError> {
        match std::mem::replace(&mut self.state, ReaderState::Header) {
            ReaderState::Finished => self.state = ReaderState::Finished,
            ReaderState::Payload { path, remaining } => {
                self.discard(remaining, &path)?;
                self.check_padding(&path)?;
            }
            ReaderState::Header => {}
        }
        Ok(())
    }

    fn read_header(&mut self) -> Result<Option<TarHeader>, TarStreamError> {
        if matches!(self.state, ReaderState::Finished) {
            return Ok(None);
        }
        let mut block = [0_u8; BLOCK_BYTES];
        if !self.fill_block(&mut block)? {
            return Err(TarStreamError::Malformed(
                "tar stream ended without EOF marker".into(),
            ));
        }
        if block.iter().all(|b| *b == 0) {
            self.finish_after_marker()?;
            self.state = ReaderState::Finished;
            return Ok(None);
        }
        let header = self.parse_header(&block)?;
        self.state = ReaderState::Payload {
            path: header.path.clone(),
            remaining: header.size,
        };
        Ok(Some(header))
    }

    fn parse_header(&mut self, block: &[u8; BLOCK_BYTES]) -> Result<TarHeader, TarStreamError> {
        if self.entries >= self.bounds.max_entries {
            return Err(TarStreamError::BoundExceeded(
                "archive entry count exceeds limit".into(),
            ));
        }
        self.entries = self.entries.saturating_add(1);
        verify_header_checksum(block)?;
        if block.get(MAGIC_OFFSET..MAGIC_END) != Some(USTAR_MAGIC) {
            return Err(TarStreamError::Malformed(
                "tar header missing POSIX ustar magic".into(),
            ));
        }
        let raw_path = extract_header_path(block)?;
        let typeflag = block.get(TYPEFLAG_OFFSET).copied().unwrap_or(0);
        let kind = match typeflag {
            0 | TYPEFLAG_REGULAR => TarEntryKind::File,
            TYPEFLAG_DIRECTORY => TarEntryKind::Directory,
            other => {
                return Err(TarStreamError::UnsupportedMember {
                    path: raw_path,
                    typeflag: other,
                });
            }
        };
        if block
            .get(LINKNAME_OFFSET..LINKNAME_END)
            .is_none_or(|field| field.iter().any(|b| *b != 0))
        {
            return Err(TarStreamError::Malformed(format!(
                "member `{raw_path}` has a non-empty linkname field"
            )));
        }
        let path = match kind {
            TarEntryKind::Directory => raw_path.strip_suffix('/').unwrap_or(&raw_path).to_owned(),
            TarEntryKind::File => raw_path,
        };
        if !is_safe_archive_rel_path(&path) {
            return Err(TarStreamError::UnsafePath(path));
        }
        self.register_path(&path, kind)?;
        let size = parse_octal_field(block.get(124..136).unwrap_or(&[]))?;
        if size > self.bounds.max_entry_bytes {
            return Err(TarStreamError::BoundExceeded(format!(
                "member `{path}` size {size} exceeds bound"
            )));
        }
        if kind == TarEntryKind::Directory && size != 0 {
            return Err(TarStreamError::Malformed(format!(
                "directory member `{path}` carries a payload"
            )));
        }
        let mode = u32::try_from(parse_octal_field(block.get(100..108).unwrap_or(&[]))? & 0o777)
            .unwrap_or(DEFAULT_FILE_MODE);
        Ok(TarHeader {
            path,
            mode: if mode == 0 { DEFAULT_FILE_MODE } else { mode },
            size,
            kind,
            data_offset: self.consumed,
        })
    }

    fn register_path(&mut self, path: &str, kind: TarEntryKind) -> Result<(), TarStreamError> {
        let key: String = path.nfc().flat_map(char::to_lowercase).collect();
        if let Some((first, _)) = self.folded.get(&key) {
            return if first == path {
                Err(TarStreamError::DuplicateMember(path.to_owned()))
            } else {
                Err(TarStreamError::CaseFoldCollision {
                    first: first.clone(),
                    second: path.to_owned(),
                })
            };
        }
        if kind == TarEntryKind::File
            && let Some(child) = self.ancestors.get(&key)
        {
            return Err(TarStreamError::Malformed(format!(
                "archive member `{path}` collides with directory containing `{child}`"
            )));
        }
        let mut cursor = 0_usize;
        while let Some(rel) = key.get(cursor..).and_then(|s| s.find('/')) {
            let split = cursor.saturating_add(rel);
            if let Some(anc) = key.get(..split) {
                if let Some((existing, TarEntryKind::File)) = self.folded.get(anc) {
                    return Err(TarStreamError::Malformed(format!(
                        "archive member `{path}` nests beneath regular file `{existing}`"
                    )));
                }
                self.ancestors
                    .entry(anc.to_owned())
                    .or_insert_with(|| path.to_owned());
            }
            cursor = split.saturating_add(1);
        }
        self.folded.insert(key, (path.to_owned(), kind));
        Ok(())
    }

    fn account(&mut self, bytes: usize) -> Result<(), TarStreamError> {
        let added = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.consumed = self.consumed.saturating_add(added);
        if self.consumed > self.bounds.max_total_bytes {
            return Err(TarStreamError::BoundExceeded(
                "archive byte size exceeds maximum reassembled bound".into(),
            ));
        }
        Ok(())
    }

    /// Fills `buf` completely, or returns `false` when the stream ends before its first byte.
    fn fill_block(&mut self, buf: &mut [u8]) -> Result<bool, TarStreamError> {
        let mut filled = 0_usize;
        while filled < buf.len() {
            let Some(rest) = buf.get_mut(filled..) else {
                break;
            };
            let n = read_retrying(&mut self.inner, rest)?;
            if n == 0 {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(TarStreamError::Malformed("truncated tar header".into()));
            }
            self.account(n)?;
            filled = filled.saturating_add(n);
        }
        Ok(true)
    }

    fn discard(&mut self, mut remaining: u64, path: &str) -> Result<(), TarStreamError> {
        let chunk = self.bounds.chunk_bytes.max(1);
        let mut sink = vec![0_u8; chunk];
        while remaining > 0 {
            let want = usize::try_from(remaining).map_or(chunk, |r| r.min(chunk));
            let Some(window) = sink.get_mut(..want) else {
                break;
            };
            let n = read_retrying(&mut self.inner, window)?;
            if n == 0 {
                return Err(TarStreamError::Malformed(format!(
                    "truncated payload for `{path}`"
                )));
            }
            self.account(n)?;
            remaining = remaining.saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
        }
        Ok(())
    }

    fn check_padding(&mut self, path: &str) -> Result<(), TarStreamError> {
        let used =
            usize::try_from(self.consumed.checked_rem(BLOCK_BYTES_U64).unwrap_or(0)).unwrap_or(0);
        if used == 0 {
            return Ok(());
        }
        let mut pad = [0_u8; BLOCK_BYTES];
        let need = BLOCK_BYTES.saturating_sub(used);
        let Some(window) = pad.get_mut(..need) else {
            return Ok(());
        };
        let mut filled = 0_usize;
        while filled < need {
            let Some(rest) = window.get_mut(filled..) else {
                break;
            };
            let n = read_retrying(&mut self.inner, rest)?;
            if n == 0 {
                return Err(TarStreamError::Malformed(format!(
                    "truncated padding after `{path}`"
                )));
            }
            self.account(n)?;
            filled = filled.saturating_add(n);
        }
        if window.iter().any(|b| *b != 0) {
            return Err(TarStreamError::NonZeroPadding(path.to_owned()));
        }
        Ok(())
    }

    fn finish_after_marker(&mut self) -> Result<(), TarStreamError> {
        let mut second = [0_u8; BLOCK_BYTES];
        if !self.fill_block(&mut second)? {
            return Err(TarStreamError::Malformed(
                "tar stream missing second zero EOF block".into(),
            ));
        }
        if second.iter().any(|b| *b != 0) {
            return Err(TarStreamError::Malformed(
                "trailing non-zero payload after tar EOF marker".into(),
            ));
        }
        let mut chunk = vec![0_u8; self.bounds.chunk_bytes.max(1)];
        loop {
            let n = read_retrying(&mut self.inner, &mut chunk)?;
            if n == 0 {
                break;
            }
            self.account(n)?;
            if chunk
                .get(..n)
                .is_some_and(|read| read.iter().any(|b| *b != 0))
            {
                return Err(TarStreamError::Malformed(
                    "trailing non-zero payload after tar EOF marker".into(),
                ));
            }
        }
        if self.consumed.checked_rem(BLOCK_BYTES_U64).unwrap_or(0) != 0 {
            return Err(TarStreamError::Malformed(
                "tar stream length is not a 512-byte multiple".into(),
            ));
        }
        Ok(())
    }
}

impl<R: Read + Seek> TarStreamReader<R> {
    /// Like [`Self::next_entry`], but jumps over an unread payload instead of reading it, so an
    /// archive can be listed without reading its contents. Block padding is not checked on this
    /// path; a full read still does.
    pub fn next_entry_seeking(&mut self) -> Result<Option<TarHeader>, TarStreamError> {
        if let ReaderState::Payload { remaining, .. } = &self.state {
            let leftover = remaining.checked_rem(BLOCK_BYTES_U64).unwrap_or(0);
            let padding = if leftover == 0 {
                0
            } else {
                BLOCK_BYTES_U64.saturating_sub(leftover)
            };
            let skip = remaining.saturating_add(padding);
            let offset = i64::try_from(skip)
                .map_err(|_| TarStreamError::Malformed("member size exceeds seek range".into()))?;
            self.inner.seek(SeekFrom::Current(offset))?;
            self.consumed = self.consumed.saturating_add(skip);
            if self.consumed > self.bounds.max_total_bytes {
                return Err(TarStreamError::BoundExceeded(
                    "archive byte size exceeds maximum reassembled bound".into(),
                ));
            }
            self.state = ReaderState::Header;
        }
        self.finish_payload()?;
        self.read_header()
    }
}

impl<R: Read> Read for TarStreamReader<R> {
    /// Reads the current member's payload; `Ok(0)` ends it.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let ReaderState::Payload { path, remaining } = &mut self.state else {
            return Ok(0);
        };
        if *remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from(*remaining).map_or(buf.len(), |r| r.min(buf.len()));
        let Some(window) = buf.get_mut(..want) else {
            return Ok(0);
        };
        let n = read_retrying(&mut self.inner, window)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("truncated payload for `{path}`"),
            ));
        }
        *remaining = remaining.saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
        let added = u64::try_from(n).unwrap_or(u64::MAX);
        self.consumed = self.consumed.saturating_add(added);
        if self.consumed > self.bounds.max_total_bytes {
            return Err(io::Error::other(TarStreamError::BoundExceeded(
                "archive byte size exceeds maximum reassembled bound".into(),
            )));
        }
        Ok(n)
    }
}

fn read_retrying<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

#[cfg(test)]
#[path = "tar_stream_tests.rs"]
mod tests;
