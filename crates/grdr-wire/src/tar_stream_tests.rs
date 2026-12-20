// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::Read;

use super::*;
use crate::tar_archive::build_ustar_header;

fn member(path: &str, body: &[u8]) -> Vec<u8> {
    let mut out = build_ustar_header(path, 0o644, body.len() as u64)
        .unwrap()
        .to_vec();
    out.extend_from_slice(body);
    out.resize(
        out.len().div_ceil(BLOCK_BYTES).saturating_mul(BLOCK_BYTES),
        0,
    );
    out
}

fn directory(path: &str) -> Vec<u8> {
    let mut hdr = build_ustar_header(path, 0o755, 0).unwrap();
    hdr[TYPEFLAG_OFFSET] = TYPEFLAG_DIRECTORY;
    hdr[148..156].copy_from_slice(b"        ");
    let sum: u32 = hdr.iter().map(|b| u32::from(*b)).sum();
    hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    hdr.to_vec()
}

fn end_marker() -> Vec<u8> {
    vec![0_u8; BLOCK_BYTES * 2]
}

fn read_all(archive: &[u8]) -> Result<Vec<(TarHeader, Vec<u8>)>, TarStreamError> {
    let mut reader = TarStreamReader::new(archive)?;
    let mut out = Vec::new();
    while let Some(header) = reader.next_entry()? {
        let mut body = Vec::new();
        reader.read_to_end(&mut body)?;
        out.push((header, body));
    }
    Ok(out)
}

#[test]
fn reads_files_and_directory_entries_in_order() {
    let mut archive = directory("blobs/");
    archive.extend(directory("blobs/sha256/"));
    archive.extend(member("blobs/sha256/aa", b"payload"));
    archive.extend(end_marker());
    let entries = read_all(&archive).unwrap();
    let kinds: Vec<_> = entries
        .iter()
        .map(|(h, _)| (h.path.as_str(), h.kind))
        .collect();
    assert_eq!(
        kinds,
        [
            ("blobs", TarEntryKind::Directory),
            ("blobs/sha256", TarEntryKind::Directory),
            ("blobs/sha256/aa", TarEntryKind::File),
        ]
    );
    assert_eq!(entries[2].1, b"payload");
    assert_eq!(entries[2].0.data_offset, 3 * BLOCK_BYTES_U64);
}

#[test]
fn unread_payload_is_skipped_and_padding_still_checked() {
    let mut archive = member("a", &[7_u8; 700]);
    archive.extend(member("b", b"x"));
    archive.extend(end_marker());
    let mut reader = TarStreamReader::new(archive.as_slice()).unwrap();
    assert_eq!(reader.next_entry().unwrap().unwrap().path, "a");
    assert_eq!(reader.next_entry().unwrap().unwrap().path, "b");
    assert!(reader.next_entry().unwrap().is_none());
    assert_eq!(reader.bytes_consumed(), archive.len() as u64);
}

#[test]
fn non_zero_padding_is_refused() {
    let mut archive = member("a", b"abc");
    archive[BLOCK_BYTES + 100] = 1;
    archive.extend(end_marker());
    let err = read_all(&archive).unwrap_err();
    assert!(matches!(err, TarStreamError::NonZeroPadding(p) if p == "a"));
}

#[test]
fn case_folded_duplicates_are_refused() {
    let mut archive = member("Packs/A", b"1");
    archive.extend(member("packs/a", b"2"));
    archive.extend(end_marker());
    let err = read_all(&archive).unwrap_err();
    assert!(matches!(
        err,
        TarStreamError::CaseFoldCollision { first, second } if first == "Packs/A" && second == "packs/a"
    ));
}

#[test]
fn exact_duplicates_and_directory_file_collisions_are_refused() {
    let mut archive = member("a", b"1");
    archive.extend(member("a", b"2"));
    archive.extend(end_marker());
    assert!(matches!(
        read_all(&archive).unwrap_err(),
        TarStreamError::DuplicateMember(_)
    ));
    let mut mixed = directory("a/");
    mixed.extend(member("a", b"2"));
    mixed.extend(end_marker());
    assert!(matches!(
        read_all(&mixed).unwrap_err(),
        TarStreamError::DuplicateMember(_)
    ));
}

#[test]
fn missing_marker_truncation_and_trailing_bytes_are_refused() {
    let archive = member("a", b"abc");
    assert!(matches!(
        read_all(&archive).unwrap_err(),
        TarStreamError::Malformed(m) if m.contains("EOF marker")
    ));
    let mut cut = member("a", &[1_u8; 600]);
    cut.truncate(BLOCK_BYTES + 100);
    assert!(read_all(&cut).is_err());
    let mut trailing = member("a", b"abc");
    trailing.extend(end_marker());
    trailing.extend([b'A'; BLOCK_BYTES]);
    assert!(matches!(
        read_all(&trailing).unwrap_err(),
        TarStreamError::Malformed(m) if m.contains("trailing")
    ));
}

#[test]
fn bounds_cover_entry_count_entry_size_and_total_bytes() {
    let mut archive = member("a", &[1_u8; 600]);
    archive.extend(member("b", b"x"));
    archive.extend(end_marker());
    let bounds = |max_entries, max_entry_bytes, max_total_bytes| StreamBounds {
        max_entries,
        max_entry_bytes,
        max_total_bytes,
        chunk_bytes: 4096,
    };
    let run = |b: StreamBounds| {
        let mut reader = TarStreamReader::with_bounds(archive.as_slice(), b);
        loop {
            match reader.next_entry() {
                Ok(Some(_)) => {}
                Ok(None) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    };
    assert!(run(bounds(2, 1024, u64::MAX)).is_ok());
    assert!(matches!(
        run(bounds(1, 1024, u64::MAX)).unwrap_err(),
        TarStreamError::BoundExceeded(_)
    ));
    assert!(matches!(
        run(bounds(2, 599, u64::MAX)).unwrap_err(),
        TarStreamError::BoundExceeded(_)
    ));
    assert!(matches!(
        run(bounds(2, 1024, 1024)).unwrap_err(),
        TarStreamError::BoundExceeded(_)
    ));
}

#[test]
fn unsafe_paths_and_special_members_are_refused() {
    let mut traversal = member("x", b"1");
    traversal[..4].copy_from_slice(b"../x");
    traversal[148..156].copy_from_slice(b"        ");
    let sum: u32 = traversal[..BLOCK_BYTES].iter().map(|b| u32::from(*b)).sum();
    traversal[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    traversal.extend(end_marker());
    assert!(matches!(
        read_all(&traversal).unwrap_err(),
        TarStreamError::UnsafePath(_)
    ));

    let mut symlink = member("link", b"");
    symlink[TYPEFLAG_OFFSET] = b'2';
    symlink[148..156].copy_from_slice(b"        ");
    let sum: u32 = symlink[..BLOCK_BYTES].iter().map(|b| u32::from(*b)).sum();
    symlink[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    symlink.extend(end_marker());
    assert!(matches!(
        read_all(&symlink).unwrap_err(),
        TarStreamError::UnsupportedMember { typeflag: b'2', .. }
    ));
}

#[test]
fn seeking_lists_members_without_reading_payloads() {
    let mut archive = member("a", &[9_u8; 5000]);
    archive.extend(member("b/c", b"x"));
    archive.extend(end_marker());
    let mut reader = TarStreamReader::new(std::io::Cursor::new(archive.as_slice())).unwrap();
    let mut seen = Vec::new();
    while let Some(header) = reader.next_entry_seeking().unwrap() {
        seen.push((header.path, header.size, header.data_offset));
    }
    assert_eq!(
        seen,
        [
            ("a".to_owned(), 5000, 512),
            ("b/c".to_owned(), 1, 512 + 5120 + 512)
        ]
    );
}
