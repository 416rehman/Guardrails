// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A part is a stream of sealed chunks, one token per line. Every chunk's associated data
//! holds the backup, the entry, the chunk's position and whether it is the last, so a chunk
//! cannot move, repeat, or end the part early without failing to open.

use std::io::{BufRead, Read, Write};
use std::path::Path;

use grdr_crypto::{AeadKey, Sha256Hasher, open_token, seal_token};
use grdr_model::CodedError;

use super::error::{io_error, tampered};

const CHUNK_DOMAIN: &str = "grdr.server-backup.chunk.v1";
const KEY_CHECK_DOMAIN: &str = "grdr.server-backup.key-check.v1";
const KEY_CHECK_TEXT: &[u8] = b"grdr-server-backup";
/// Room for the format byte, nonce, tag and base64 framing around one sealed chunk.
const TOKEN_OVERHEAD_BYTES: usize = 1024;

/// Names one part: the backup it belongs to and the entry it holds.
#[derive(Clone, Copy)]
pub(super) struct PartContext<'a> {
    pub backup_id: &'a str,
    pub entry: &'a str,
    pub path: &'a Path,
}

/// What a part holds, measured while it was written or opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StreamSummary {
    pub plain_bytes: u64,
    pub plain_sha256: String,
    pub chunks: u64,
}

pub(super) struct SealedPart {
    pub summary: StreamSummary,
    pub sealed_bytes: u64,
    pub sealed_sha256: String,
}

struct HashingWriter<'a> {
    inner: &'a mut dyn Write,
    hasher: Sha256Hasher,
    written: u64,
}

impl Write for HashingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let accepted = self.inner.write(buf)?;
        if let Some(done) = buf.get(..accepted) {
            self.hasher.update(done);
        }
        self.written = self
            .written
            .saturating_add(u64::try_from(accepted).unwrap_or(u64::MAX));
        Ok(accepted)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

pub(super) fn seal_key_check(key: &AeadKey, backup_id: &str) -> Result<String, CodedError> {
    seal_token(key, KEY_CHECK_DOMAIN, backup_id.as_bytes(), KEY_CHECK_TEXT)
        .map_err(|err| tampered(format!("The key check could not be sealed: {err}")))
}

pub(super) fn key_check_opens(key: &AeadKey, backup_id: &str, token: &str) -> bool {
    open_token(key, KEY_CHECK_DOMAIN, backup_id.as_bytes(), token)
        .is_ok_and(|text| text == KEY_CHECK_TEXT)
}

fn chunk_aad(ctx: &PartContext<'_>, index: u64, last: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        ctx.backup_id
            .len()
            .saturating_add(ctx.entry.len())
            .saturating_add(16),
    );
    aad.extend_from_slice(ctx.backup_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(ctx.entry.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&index.to_le_bytes());
    aad.push(u8::from(last));
    aad
}

fn read_full(src: &mut dyn Read, buf: &mut [u8], path: &Path) -> Result<usize, CodedError> {
    let mut filled = 0usize;
    while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match src.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(io_error("read", path, &err)),
        }
    }
    Ok(filled)
}

/// Seals `src` into `dest` in chunks of at most `chunk_bytes`.
pub(super) fn seal_stream(
    key: &AeadKey,
    ctx: &PartContext<'_>,
    src: &mut dyn Read,
    dest: &mut dyn Write,
    chunk_bytes: usize,
) -> Result<SealedPart, CodedError> {
    let mut out = HashingWriter {
        inner: dest,
        hasher: Sha256Hasher::new(),
        written: 0,
    };
    let mut plain_hasher = Sha256Hasher::new();
    let mut plain_bytes = 0u64;
    let mut current = vec![0u8; chunk_bytes];
    let mut ahead = vec![0u8; chunk_bytes];
    let mut current_len = read_full(src, &mut current, ctx.path)?;
    let mut index = 0u64;
    loop {
        let ahead_len = if current_len == chunk_bytes {
            read_full(src, &mut ahead, ctx.path)?
        } else {
            0
        };
        let last = ahead_len == 0;
        let plain = current
            .get(..current_len)
            .ok_or_else(|| tampered("A chunk is longer than its buffer."))?;
        let token = seal_token(key, CHUNK_DOMAIN, &chunk_aad(ctx, index, last), plain)
            .map_err(|err| tampered(format!("Entry `{}` could not be sealed: {err}", ctx.entry)))?;
        out.write_all(token.as_bytes())
            .and_then(|()| out.write_all(b"\n"))
            .map_err(|err| io_error("write", ctx.path, &err))?;
        plain_hasher.update(plain);
        plain_bytes = plain_bytes.saturating_add(u64::try_from(plain.len()).unwrap_or(u64::MAX));
        index = index.saturating_add(1);
        if last {
            break;
        }
        std::mem::swap(&mut current, &mut ahead);
        current_len = ahead_len;
    }
    out.flush()
        .map_err(|err| io_error("write", ctx.path, &err))?;
    Ok(SealedPart {
        summary: StreamSummary {
            plain_bytes,
            plain_sha256: plain_hasher.finalize_hex(),
            chunks: index,
        },
        sealed_bytes: out.written,
        sealed_sha256: out.hasher.finalize_hex(),
    })
}

fn read_token_line(
    src: &mut dyn BufRead,
    max_bytes: usize,
    ctx: &PartContext<'_>,
) -> Result<Option<String>, CodedError> {
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut line = String::new();
    let read = (&mut *src)
        .take(cap)
        .read_line(&mut line)
        .map_err(|err| io_error("read", ctx.path, &err))?;
    if read == 0 {
        return Ok(None);
    }
    if !line.ends_with('\n') {
        return Err(tampered(format!(
            "Entry `{}` ends inside a chunk or holds one that is too long.",
            ctx.entry
        )));
    }
    Ok(Some(line))
}

/// Opens every chunk of a part into `sink`, refusing a part that was cut, reordered or altered.
pub(super) fn open_stream(
    key: &AeadKey,
    ctx: &PartContext<'_>,
    src: &mut dyn BufRead,
    sink: &mut dyn Write,
    chunk_bytes: usize,
) -> Result<StreamSummary, CodedError> {
    let max_line = chunk_bytes
        .saturating_mul(2)
        .saturating_add(TOKEN_OVERHEAD_BYTES);
    let mut current = read_token_line(src, max_line, ctx)?
        .ok_or_else(|| tampered(format!("Entry `{}` holds no chunks.", ctx.entry)))?;
    let mut plain_hasher = Sha256Hasher::new();
    let mut plain_bytes = 0u64;
    let mut index = 0u64;
    loop {
        let ahead = read_token_line(src, max_line, ctx)?;
        let last = ahead.is_none();
        let plain = open_token(
            key,
            CHUNK_DOMAIN,
            &chunk_aad(ctx, index, last),
            current.trim_end(),
        )
        .map_err(|_| {
            tampered(format!(
                "Chunk {index} of `{}` does not open: the part was altered, cut or reordered.",
                ctx.entry
            ))
        })?;
        if plain.len() > chunk_bytes {
            return Err(tampered(format!(
                "Chunk {index} of `{}` is larger than the backup's chunk size.",
                ctx.entry
            )));
        }
        sink.write_all(&plain)
            .map_err(|err| io_error("write", ctx.path, &err))?;
        plain_hasher.update(&plain);
        plain_bytes = plain_bytes.saturating_add(u64::try_from(plain.len()).unwrap_or(u64::MAX));
        index = index.saturating_add(1);
        match ahead {
            Some(next) => current = next,
            None => break,
        }
    }
    Ok(StreamSummary {
        plain_bytes,
        plain_sha256: plain_hasher.finalize_hex(),
        chunks: index,
    })
}
