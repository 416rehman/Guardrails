// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Root-down `openat(O_NOFOLLOW | O_DIRECTORY)` + `fstatat` path inspection and effective IDs.

use std::path::Path;

use grdr_wire::endpoint::PathComponentFact;
#[cfg(unix)]
use grdr_wire::endpoint::PathNodeKind;

use crate::PeerError;

#[cfg(unix)]
pub fn inspect_unix_path_live(path: &Path) -> Result<Vec<PathComponentFact>, PeerError> {
    inspect_unix_chain(path, false)
}

#[cfg(unix)]
pub fn inspect_unix_directory_live(dir: &Path) -> Result<Vec<PathComponentFact>, PeerError> {
    inspect_unix_chain(dir, true)
}

#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "openat(O_NOFOLLOW | O_DIRECTORY), fstat, and fstatat(AT_SYMLINK_NOFOLLOW)"
)]
fn inspect_unix_chain(
    path: &Path,
    terminal_is_dir: bool,
) -> Result<Vec<PathComponentFact>, PeerError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    if !path.is_absolute() {
        return Err(PeerError::PathUnsafe(
            "endpoint path must be absolute for root-down check".to_string(),
        ));
    }
    let components: Vec<_> = path.components().collect();
    if components.is_empty()
        || components
            .iter()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    {
        return Err(PeerError::PathUnsafe(
            "endpoint path cannot contain `.` or `..`".to_string(),
        ));
    }

    let total = components.len();
    // Linux opens each folder as `O_PATH`, and macOS opens each folder as `O_SEARCH`: identity
    // or search-only traversal, so traverse-only (`0711`) parent folders succeed without `o+r`.
    #[cfg(target_os = "linux")]
    let dir_flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    #[cfg(target_os = "macos")]
    let dir_flags = libc::O_SEARCH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: static `"/"` C-string opened with O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC.
    let root_fd_raw = unsafe { libc::open(c"/".as_ptr(), dir_flags) };
    if root_fd_raw < 0 {
        return Err(PeerError::PathUnsafe(format!(
            "open root `/` failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: validated non-negative fd returned by `open("/")`.
    let mut cur_dir = unsafe { OwnedFd::from_raw_fd(root_fd_raw) };
    let mut facts = Vec::with_capacity(total);
    let mut current_path = std::path::PathBuf::new();

    for (idx, comp) in components.into_iter().enumerate() {
        let is_terminal_socket = !terminal_is_dir && idx.saturating_add(1) == total;
        current_path.push(comp.as_os_str());
        if idx == 0 {
            let st = fstat_fd(cur_dir.as_raw_fd())?;
            facts.push(fact_from_stat(&current_path, false, &st));
            continue;
        }
        let seg_cstr = CString::new(comp.as_os_str().as_bytes())
            .map_err(|_| PeerError::PathUnsafe("interior NUL in endpoint path".to_string()))?;
        if is_terminal_socket {
            let st = fstatat_nofollow(cur_dir.as_raw_fd(), &seg_cstr)?;
            facts.push(fact_from_stat(&current_path, true, &st));
        } else {
            let next_raw;
            // SAFETY: `cur_dir` is an open directory fd and `seg_cstr` is NUL-terminated.
            unsafe {
                next_raw = libc::openat(cur_dir.as_raw_fd(), seg_cstr.as_ptr(), dir_flags);
            }
            if next_raw < 0 {
                return Err(PeerError::PathUnsafe(format!(
                    "openat(O_NOFOLLOW | O_DIRECTORY) failed at segment {idx}: {}",
                    std::io::Error::last_os_error()
                )));
            }
            // SAFETY: validated non-negative fd returned by `openat`.
            let next_dir = unsafe { OwnedFd::from_raw_fd(next_raw) };
            let st = fstat_fd(next_dir.as_raw_fd())?;
            facts.push(fact_from_stat(&current_path, false, &st));
            cur_dir = next_dir;
        }
    }
    Ok(facts)
}

#[cfg(unix)]
pub fn refresh_unix_path_post_connect(
    facts: &mut [PathComponentFact],
    path: &Path,
) -> Result<(), PeerError> {
    let post = inspect_unix_path_live(path)?;
    merge_post_facts(facts, post)
}

#[cfg(unix)]
pub fn refresh_unix_directory_post_check(
    facts: &mut [PathComponentFact],
    dir: &Path,
) -> Result<(), PeerError> {
    let post = inspect_unix_directory_live(dir)?;
    merge_post_facts(facts, post)
}

#[cfg(unix)]
fn merge_post_facts(
    facts: &mut [PathComponentFact],
    post: Vec<PathComponentFact>,
) -> Result<(), PeerError> {
    if post.len() != facts.len() {
        return Err(PeerError::PathUnsafe(
            "endpoint path component count changed across connect".to_string(),
        ));
    }
    for (orig, after) in facts.iter_mut().zip(post) {
        orig.post_dev = after.dev;
        orig.post_ino = after.ino;
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn inspect_unix_path_live(_path: &Path) -> Result<Vec<PathComponentFact>, PeerError> {
    Err(PeerError::PathUnsafe(
        "unix path inspection unavailable on non-unix host".to_string(),
    ))
}

#[cfg(not(unix))]
pub fn inspect_unix_directory_live(_dir: &Path) -> Result<Vec<PathComponentFact>, PeerError> {
    Err(PeerError::PathUnsafe(
        "unix path inspection unavailable on non-unix host".to_string(),
    ))
}

#[cfg(not(unix))]
pub fn refresh_unix_path_post_connect(
    _facts: &mut [PathComponentFact],
    _path: &Path,
) -> Result<(), PeerError> {
    Err(PeerError::PathUnsafe(
        "unix path inspection unavailable on non-unix host".to_string(),
    ))
}

#[cfg(not(unix))]
pub fn refresh_unix_directory_post_check(
    _facts: &mut [PathComponentFact],
    _dir: &Path,
) -> Result<(), PeerError> {
    Err(PeerError::PathUnsafe(
        "unix path inspection unavailable on non-unix host".to_string(),
    ))
}

#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "POSIX fstat on validated open directory descriptor"
)]
fn fstat_fd(fd: libc::c_int) -> Result<libc::stat, PeerError> {
    // SAFETY: `libc::stat` is valid zero-initialized before `fstat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open descriptor and `st` points to stack storage.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(PeerError::PathUnsafe(format!(
            "fstat failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(st)
}

#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "POSIX fstatat(AT_SYMLINK_NOFOLLOW) on open directory fd"
)]
fn fstatat_nofollow(dir_fd: libc::c_int, name: &std::ffi::CStr) -> Result<libc::stat, PeerError> {
    // SAFETY: `libc::stat` is valid zero-initialized before `fstatat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is open and `name` is NUL-terminated.
    if unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(PeerError::PathUnsafe(format!(
            "fstatat(AT_SYMLINK_NOFOLLOW) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(st)
}

#[cfg(unix)]
fn fact_from_stat(path: &Path, is_leaf: bool, st: &libc::stat) -> PathComponentFact {
    #[allow(clippy::useless_conversion)]
    let mode = u32::from(st.st_mode);
    let ftype = st.st_mode & libc::S_IFMT;
    let node_kind = if ftype == libc::S_IFLNK {
        PathNodeKind::Symlink
    } else if ftype == libc::S_IFDIR {
        PathNodeKind::Directory
    } else if ftype == libc::S_IFSOCK {
        PathNodeKind::Socket
    } else {
        PathNodeKind::Other
    };
    #[allow(clippy::cast_sign_loss, clippy::useless_conversion)]
    let dev = u64::try_from(st.st_dev).unwrap_or(0);
    #[allow(clippy::cast_sign_loss, clippy::useless_conversion)]
    let ino = u64::try_from(st.st_ino).unwrap_or(0);
    PathComponentFact {
        path: path.display().to_string(),
        is_leaf,
        node_kind,
        owner_uid: st.st_uid,
        gid: st.st_gid,
        posix_mode: mode,
        dev,
        ino,
        post_dev: 0,
        post_ino: 0,
    }
}

#[cfg(unix)]
#[allow(unsafe_code, reason = "POSIX geteuid and getegid read-only calls")]
#[must_use]
pub fn current_effective_ids() -> Option<(u32, u32)> {
    // SAFETY: `geteuid` and `getegid` are thread-safe read-only POSIX calls with no preconditions.
    Some(unsafe { (libc::geteuid(), libc::getegid()) })
}

#[cfg(not(unix))]
#[must_use]
pub const fn current_effective_ids() -> Option<(u32, u32)> {
    None
}

#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "POSIX thread-safe getgrnam_r read-only group lookup"
)]
#[must_use]
pub fn lookup_unix_group_gid(name: &std::ffi::CStr) -> Option<u32> {
    const MIN_BUF_BYTES: usize = 1024;
    const MAX_BUF_BYTES: usize = 65_536;
    // SAFETY: `sysconf` is thread-safe and queries the standard POSIX group buffer hint.
    let hinted = unsafe { libc::sysconf(libc::_SC_GETGR_R_SIZE_MAX) };
    let mut buf_len = usize::try_from(hinted)
        .ok()
        .filter(|&n| n > 0)
        .unwrap_or(MIN_BUF_BYTES)
        .clamp(MIN_BUF_BYTES, MAX_BUF_BYTES);
    loop {
        let mut buf = vec![0u8; buf_len];
        let mut grp = std::mem::MaybeUninit::<libc::group>::zeroed();
        let mut result: *mut libc::group = std::ptr::null_mut();
        // SAFETY: `name` is NUL-terminated; `grp`, `buf`, and `result` point to valid
        // exclusive storage of `buf.len()` bytes for the `getgrnam_r` call.
        let rc = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                grp.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf_len < MAX_BUF_BYTES {
            buf_len = buf_len.saturating_mul(2).min(MAX_BUF_BYTES);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        // SAFETY: `getgrnam_r` returned 0 with non-null `result` pointing to initialized `grp`.
        let initialized = unsafe { grp.assume_init() };
        let gid: u32 = initialized.gr_gid;
        return Some(gid);
    }
}

#[cfg(not(unix))]
#[must_use]
pub const fn lookup_unix_group_gid(_name: &std::ffi::CStr) -> Option<u32> {
    None
}

/// Extracts the pathname slice from a `sockaddr_un` `sun_path` buffer returned by `getsockname`.
/// Handles BSD/macOS `SUN_LEN` lengths that omit the trailing NUL as well as fixed-size
/// NUL-padded `sockaddr_un` buffers, returning `None` for unnamed or abstract addresses.
#[cfg(any(unix, test))]
#[must_use]
pub fn decode_sockaddr_un_raw_bytes(
    sun_path: &[u8],
    addr_len: usize,
    sun_path_offset: usize,
) -> Option<&[u8]> {
    let raw_len = addr_len.checked_sub(sun_path_offset).filter(|&n| n > 0)?;
    let raw = sun_path.get(..raw_len.min(sun_path.len()))?;
    if raw.first().copied() == Some(0) {
        return None;
    }
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    raw.get(..end).filter(|slice| !slice.is_empty())
}

#[cfg(test)]
mod tests {
    use super::{decode_sockaddr_un_raw_bytes, lookup_unix_group_gid};

    #[test]
    fn nonexistent_group_lookup_returns_none() {
        assert_eq!(lookup_unix_group_gid(c"grdr-nonexistent-group-926"), None);
    }

    #[test]
    fn sockaddr_un_decoder_handles_macos_sun_len_and_padded_buffers() {
        const OFFSET: usize = 2;
        const PATH: &[u8] = b"/Library/Application Support/grdr/run/decide.sock";

        // macOS/BSD `SUN_LEN(&un)` omits the trailing NUL byte in `addr_len`.
        assert_eq!(
            decode_sockaddr_un_raw_bytes(PATH, OFFSET + PATH.len(), OFFSET),
            Some(PATH)
        );

        // Standard `+ 1` NUL-terminated length.
        let mut with_nul = [0u8; 104];
        with_nul[..PATH.len()].copy_from_slice(PATH);
        assert_eq!(
            decode_sockaddr_un_raw_bytes(&with_nul, OFFSET + PATH.len() + 1, OFFSET),
            Some(PATH)
        );

        // Fixed `sizeof(sockaddr_un)` buffer with trailing NUL padding.
        assert_eq!(
            decode_sockaddr_un_raw_bytes(&with_nul, OFFSET + with_nul.len(), OFFSET),
            Some(PATH)
        );

        // Full 104-byte `sun_path` without NUL terminator.
        let full_sun_path = [b'a'; 104];
        assert_eq!(
            decode_sockaddr_un_raw_bytes(&full_sun_path, OFFSET + full_sun_path.len(), OFFSET),
            Some(full_sun_path.as_slice())
        );

        // Unnamed (`len == 0`, `len == offset`, zeroed `sun_path[0] == 0`) or Linux abstract (`\0foo`).
        let zeros = [0u8; 104];
        assert_eq!(decode_sockaddr_un_raw_bytes(&zeros, 0, OFFSET), None);
        assert_eq!(decode_sockaddr_un_raw_bytes(&zeros, OFFSET, OFFSET), None);
        assert_eq!(decode_sockaddr_un_raw_bytes(&zeros, 16, OFFSET), None);
        assert_eq!(
            decode_sockaddr_un_raw_bytes(b"\0grdr-abstract", OFFSET + 14, OFFSET),
            None
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_resolves_wheel_and_admin_gids() {
        assert_eq!(lookup_unix_group_gid(c"wheel"), Some(0));
        assert_eq!(lookup_unix_group_gid(c"admin"), Some(80));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_resolves_root_gid() {
        assert_eq!(lookup_unix_group_gid(c"root"), Some(0));
    }
}
