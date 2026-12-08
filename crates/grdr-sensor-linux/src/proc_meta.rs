// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Bounded host-local process metadata extraction (`cwd`, `start_ticks`, `cgroup_id`,
//! executable `sha256`) for Linux sensor observations (`#566`).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use grdr_crypto::{Sha256Hasher, encode_lower_hex};
use grdr_model::log_safe::sanitize_log_fragment;

use crate::catalogue::HarnessCatalogue;
use crate::fs_safe::open_nofollow_bounded_bytes;

const MAX_HASH_CACHE_ENTRIES: usize = 512;
const MAX_HASH_FILE_BYTES: u64 = 64 * 1024 * 1024;
const HASH_READ_CHUNK_BYTES: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcProcessSnapshot {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub comm: String,
    pub cmdline: Vec<String>,
    pub exe_path: Option<String>,
    pub cwd: Option<String>,
    pub start_ticks: Option<u64>,
    pub cgroup_id: Option<u64>,
    pub exe_sha256: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedFileHash {
    len: u64,
    modified: Option<SystemTime>,
    sha256: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ProcFileHashCache {
    entries: BTreeMap<PathBuf, CachedFileHash>,
}

impl ProcFileHashCache {
    pub(crate) fn sha256_file(&mut self, path: &Path) -> Option<String> {
        let meta = fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return None;
        }
        let len = meta.len();
        if len == 0 || len > MAX_HASH_FILE_BYTES {
            return None;
        }
        let modified = meta.modified().ok();
        if let Some(hit) = self.entries.get(path)
            && hit.len == len
            && hit.modified == modified
        {
            return Some(hit.sha256.clone());
        }

        let digest = hash_regular_file_bounded(path, len)?;
        if self.entries.len() >= MAX_HASH_CACHE_ENTRIES
            && let Some(oldest_key) = self.entries.keys().next().cloned()
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(
            path.to_path_buf(),
            CachedFileHash {
                len,
                modified,
                sha256: digest.clone(),
            },
        );
        Some(digest)
    }
}

fn hash_regular_file_bounded(path: &Path, expected_len: u64) -> Option<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file: File = opts.open(path).ok()?;
    let opened = file.metadata().ok()?;
    if opened.file_type().is_symlink() || !opened.is_file() || opened.len() != expected_len {
        return None;
    }

    let mut hasher = Sha256Hasher::new();
    let mut reader = file.take(MAX_HASH_FILE_BYTES.saturating_add(1));
    let mut buf = [0u8; HASH_READ_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let read_n = reader.read(&mut buf).ok()?;
        if read_n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(read_n).unwrap_or(u64::MAX));
        if total > MAX_HASH_FILE_BYTES {
            return None;
        }
        if let Some(chunk) = buf.get(..read_n) {
            hasher.update(chunk);
        }
    }
    Some(encode_lower_hex(&hasher.finalize_digest()))
}

pub(crate) fn read_proc_start_ticks(proc_root: &Path, pid: u32, max_bytes: u64) -> Option<u64> {
    let stat_path = proc_root.join(pid.to_string()).join("stat");
    let bytes = open_nofollow_bounded_bytes(&stat_path, max_bytes, "proc stat").ok()?;
    let raw = String::from_utf8_lossy(&bytes);
    let close_paren = raw.rfind(')')?;
    let after_comm = raw.get(close_paren.saturating_add(1)..)?;
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn parse_proc_cgroup_v2_rel(raw: &str) -> Option<&str> {
    for line in raw.lines() {
        let Some(rest) = line.trim().strip_prefix("0:") else {
            continue;
        };
        let Some((_, path)) = rest.split_once(':') else {
            continue;
        };
        let rel = path.trim();
        if rel.is_empty() || rel.chars().any(char::is_control) {
            continue;
        }
        return Some(rel);
    }
    None
}

pub(crate) fn read_proc_cgroup_id(
    proc_root: &Path,
    cgroup_root: &Path,
    pid: u32,
    max_bytes: u64,
) -> Option<u64> {
    #[cfg(not(unix))]
    {
        let _ = (proc_root, cgroup_root, pid, max_bytes);
        None
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::path::Component;
        let cg_file = proc_root.join(pid.to_string()).join("cgroup");
        let bytes = open_nofollow_bounded_bytes(&cg_file, max_bytes, "proc cgroup").ok()?;
        let raw = String::from_utf8_lossy(&bytes);
        let rel = parse_proc_cgroup_v2_rel(&raw)?;
        let trimmed = rel.trim_start_matches('/');
        let mut dir = cgroup_root.to_path_buf();
        for comp in Path::new(trimmed).components() {
            match comp {
                Component::Normal(seg) => dir.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        let meta = fs::symlink_metadata(&dir).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return None;
        }
        Some(meta.ino())
    }
}

pub fn decode_proc_cmdline(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

pub fn parse_proc_status(raw: &str) -> (String, u32, u32) {
    let mut comm = String::new();
    let mut ppid = 0u32;
    let mut uid = 0u32;

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Name:") {
            comm = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            if let Ok(parsed) = rest.trim().parse::<u32>() {
                ppid = parsed;
            }
        } else if let Some(rest) = line.strip_prefix("Uid:")
            && let Some(first) = rest.split_whitespace().next()
            && let Ok(parsed) = first.parse::<u32>()
        {
            uid = parsed;
        }
    }
    (comm, ppid, uid)
}

pub(crate) fn read_pid_snapshot(
    proc_root: &Path,
    pid: u32,
    max_proc_bytes: u64,
) -> Option<ProcProcessSnapshot> {
    read_pid_snapshot_with_meta(
        proc_root,
        Path::new("/sys/fs/cgroup"),
        pid,
        max_proc_bytes,
        None,
    )
}

pub(crate) fn read_pid_snapshot_with_meta(
    proc_root: &Path,
    cgroup_root: &Path,
    pid: u32,
    max_proc_bytes: u64,
    hash_cache: Option<&mut ProcFileHashCache>,
) -> Option<ProcProcessSnapshot> {
    let dir = proc_root.join(pid.to_string());
    let status_bytes =
        open_nofollow_bounded_bytes(&dir.join("status"), max_proc_bytes, "proc status").ok()?;
    let status_raw = String::from_utf8_lossy(&status_bytes);
    let (raw_comm, ppid, uid) = parse_proc_status(&status_raw);
    let comm = sanitize_log_fragment(&raw_comm, 64);
    let cmd_bytes =
        open_nofollow_bounded_bytes(&dir.join("cmdline"), max_proc_bytes, "proc cmdline")
            .unwrap_or_default();
    let cmdline = decode_proc_cmdline(&cmd_bytes);
    let exe_path = fs::read_link(dir.join("exe"))
        .ok()
        .map(|p| p.display().to_string());
    let cwd = fs::read_link(dir.join("cwd"))
        .ok()
        .map(|p| p.display().to_string());
    let start_ticks = read_proc_start_ticks(proc_root, pid, max_proc_bytes);
    let cgroup_id = read_proc_cgroup_id(proc_root, cgroup_root, pid, max_proc_bytes);
    let exe_sha256 = hash_cache
        .zip(exe_path.as_deref())
        .and_then(|(cache, exe)| cache.sha256_file(Path::new(exe)));

    Some(ProcProcessSnapshot {
        pid,
        ppid,
        uid,
        comm,
        cmdline,
        exe_path,
        cwd,
        start_ticks,
        cgroup_id,
        exe_sha256,
    })
}

pub(crate) fn infer_agent_name(catalogue: &HarnessCatalogue, snap: &ProcProcessSnapshot) -> String {
    if let Some(matched) =
        catalogue.match_process(&snap.comm, &snap.cmdline, snap.exe_path.as_deref(), &[])
    {
        return matched;
    }
    if snap.comm.trim().is_empty() {
        "linux-process".into()
    } else {
        snap.comm.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_regular_file_with_cache_and_rejects_missing() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "grdr-proc-meta-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        let bin = dir.join("agent-bin");
        fs::write(&bin, b"guardrails-test-binary").expect("write bin");

        let mut cache = ProcFileHashCache::default();
        let expected = grdr_crypto::sha256_hex(b"guardrails-test-binary");
        assert_eq!(cache.sha256_file(&bin).as_deref(), Some(expected.as_str()));
        assert_eq!(cache.sha256_file(&bin).as_deref(), Some(expected.as_str()));
        assert!(cache.sha256_file(&dir.join("missing")).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_cgroup_v2_relative_path() {
        assert_eq!(
            parse_proc_cgroup_v2_rel("1:name=systemd:/init.scope\n0::/user.slice/grdr-1\n"),
            Some("/user.slice/grdr-1")
        );
        assert!(parse_proc_cgroup_v2_rel("1:cpuset:/foo").is_none());
    }
}
