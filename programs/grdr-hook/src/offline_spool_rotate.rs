// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Size-capped offline hook spool rotation and atomic drop-counter persistence.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, sync_parent_dir};
use grdr_peer_os::hook_spool_fs::set_offline_spool_file_mode;
use grdr_wire::hook_spool::{
    HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_DROPS_MAX_BYTES, HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES,
    HOOK_OFFLINE_SPOOL_FILE,
};

use crate::offline_spool::{OfflineQueueOutcome, peer_to_io, unique_tmp_path};

pub(crate) struct SpoolRotateCtx<'a> {
    pub protected: bool,
    pub spool_dir: &'a Path,
    pub dropbox_dir: Option<&'a Path>,
    pub cap_bytes: u64,
    pub queue_path: &'a Path,
    pub drops_path: &'a Path,
    pub line: &'a str,
    pub line_len: u64,
    pub existing_drops: u64,
}

pub(crate) fn rotate_spool_queue(ctx: &SpoolRotateCtx<'_>) -> std::io::Result<OfflineQueueOutcome> {
    let SpoolRotateCtx {
        protected,
        spool_dir,
        dropbox_dir,
        cap_bytes,
        queue_path,
        drops_path,
        line,
        line_len,
        existing_drops,
    } = *ctx;
    let (retained, dropped) = retain_recent_spool_lines(queue_path, cap_bytes, line_len);

    write_atomic_spool_file(
        spool_dir,
        HOOK_OFFLINE_SPOOL_FILE,
        queue_path,
        protected,
        dropbox_dir,
        |tmp| {
            for kept in &retained {
                writeln!(tmp, "{kept}")?;
            }
            tmp.write_all(line.as_bytes())
        },
    )?;

    let next_drops = existing_drops.saturating_add(dropped.max(1));
    write_atomic_spool_file(
        spool_dir,
        HOOK_OFFLINE_DROPS_FILE,
        drops_path,
        protected,
        dropbox_dir,
        |tmp| tmp.write_all(next_drops.to_string().as_bytes()),
    )?;

    let total = open_nofollow_file(queue_path, OpenNofollowAccess::ReadOnly, 0o600)
        .and_then(|file| {
            file.metadata()
                .map_err(|err| grdr_peer_os::PeerError::PathUnsafe(err.to_string()))
        })
        .map_or(line_len, |meta| meta.len());
    Ok(OfflineQueueOutcome {
        path: queue_path.to_path_buf(),
        total_bytes: total,
        dropped_count: next_drops,
    })
}

pub(crate) fn read_drops_count(drops_path: &Path) -> u64 {
    let Ok(file) = open_nofollow_file(drops_path, OpenNofollowAccess::ReadOnly, 0o600) else {
        return 0;
    };
    let mut raw = String::new();
    if file
        .take(HOOK_OFFLINE_DROPS_MAX_BYTES)
        .read_to_string(&mut raw)
        .is_ok()
    {
        raw.trim().parse::<u64>().unwrap_or(0)
    } else {
        0
    }
}

fn retain_recent_spool_lines(
    queue_path: &Path,
    cap_bytes: u64,
    line_len: u64,
) -> (Vec<String>, u64) {
    let Ok(existing_file) = open_nofollow_file(queue_path, OpenNofollowAccess::ReadOnly, 0o600)
    else {
        return (Vec::new(), 0);
    };
    let mut raw = Vec::new();
    let read_cap = cap_bytes.saturating_add(HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES);
    if existing_file
        .take(read_cap.saturating_add(1))
        .read_to_end(&mut raw)
        .is_err()
    {
        return (Vec::new(), 0);
    }

    let text = String::from_utf8_lossy(&raw);
    let mut retained = Vec::new();
    let mut dropped = 0u64;
    let mut running = 0u64;
    let keep_budget = cap_bytes.saturating_div(2).saturating_sub(line_len);
    for old_line in text.lines().rev() {
        let line_bytes = u64::try_from(old_line.len().saturating_add(1)).unwrap_or(u64::MAX);
        if running.saturating_add(line_bytes) <= keep_budget {
            running = running.saturating_add(line_bytes);
            retained.push(old_line.to_string());
        } else {
            dropped = dropped.saturating_add(1);
        }
    }
    retained.reverse();
    (retained, dropped)
}

fn write_atomic_spool_file<F>(
    spool_dir: &Path,
    file_name: &str,
    dest_path: &Path,
    protected: bool,
    dropbox_dir: Option<&Path>,
    mut write_body: F,
) -> std::io::Result<()>
where
    F: FnMut(&mut fs::File) -> std::io::Result<()>,
{
    let tmp_path = unique_tmp_path(spool_dir, &format!("{file_name}.tmp"))?;
    {
        let mut tmp = open_nofollow_file(&tmp_path, OpenNofollowAccess::TruncateCreate, 0o600)
            .map_err(peer_to_io)?;
        set_offline_spool_file_mode(&tmp, protected, dropbox_dir).map_err(peer_to_io)?;
        write_body(&mut tmp)?;
        tmp.sync_all()?;
    }
    fs::rename(&tmp_path, dest_path)?;
    sync_parent_dir(spool_dir).map_err(peer_to_io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_peer_os::fs_open::create_private_dir_all;
    use std::path::PathBuf;

    struct RotateTestDir(PathBuf);

    impl Drop for RotateTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl RotateTestDir {
        fn new(label: &str) -> Self {
            let dir = crate::offline_spool::tests::private_test_base()
                .join(format!(".grdr-hook-rotate-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            create_private_dir_all(&dir).expect("create rotate test dir");
            Self(dir)
        }
    }

    #[test]
    fn rotate_spool_queue_retains_newest_lines_and_updates_drops_count() {
        let dir = RotateTestDir::new("retain");
        let queue_path = dir.0.join(HOOK_OFFLINE_SPOOL_FILE);
        let drops_path = dir.0.join(HOOK_OFFLINE_DROPS_FILE);

        let lines = [
            "{\"ts_ms\":1,\"reason\":\"oldest\"}",
            "{\"ts_ms\":2,\"reason\":\"second\"}",
            "{\"ts_ms\":3,\"reason\":\"newest-kept\"}",
        ];
        fs::write(&queue_path, format!("{}\n", lines.join("\n"))).expect("seed spool");
        fs::write(&drops_path, "4").expect("seed drops");

        let new_line = "{\"ts_ms\":4,\"reason\":\"incoming\"}\n";
        let line_len = u64::try_from(new_line.len()).expect("line len");
        let outcome = rotate_spool_queue(&SpoolRotateCtx {
            protected: false,
            spool_dir: &dir.0,
            dropbox_dir: None,
            cap_bytes: 170,
            queue_path: &queue_path,
            drops_path: &drops_path,
            line: new_line,
            line_len,
            existing_drops: read_drops_count(&drops_path),
        })
        .expect("rotate spool");

        assert_eq!(outcome.path, queue_path);
        assert_eq!(outcome.dropped_count, 6);
        assert_eq!(read_drops_count(&drops_path), 6);

        let body = fs::read_to_string(&queue_path).expect("read rotated spool");
        assert_eq!(body, format!("{}\n{new_line}", lines[2]));
        assert_eq!(outcome.total_bytes, u64::try_from(body.len()).expect("len"));
        assert!(outcome.total_bytes <= 170);

        let leftovers: Vec<_> = fs::read_dir(&dir.0)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "unexpected temp files: {leftovers:?}");
    }

    #[test]
    fn read_drops_count_handles_missing_and_malformed_files() {
        let dir = RotateTestDir::new("drops");
        let drops_path = dir.0.join(HOOK_OFFLINE_DROPS_FILE);

        assert_eq!(read_drops_count(&drops_path), 0);

        fs::write(&drops_path, "not-a-number\n").expect("write invalid drops");
        assert_eq!(read_drops_count(&drops_path), 0);

        fs::write(&drops_path, " 19 \n").expect("write valid drops");
        assert_eq!(read_drops_count(&drops_path), 19);
    }
}
