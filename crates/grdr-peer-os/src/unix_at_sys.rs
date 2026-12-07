// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Safe wrappers around POSIX `*at`, `O_NOFOLLOW`, `fchown`, and `fdopendir` calls.

#[cfg(target_os = "macos")]
use std::ffi::OsStr;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::ptr::NonNull;

use grdr_ports::RegularEntryKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirOpenMode {
    Traverse,
    Read,
}

struct DirStream(NonNull<libc::DIR>);

impl Drop for DirStream {
    #[allow(
        unsafe_code,
        reason = "Closes NonNull<libc::DIR> returned by fdopendir on scope exit"
    )]
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid open `DIR*` returned by `fdopendir`.
        let _ = unsafe { libc::closedir(self.0.as_ptr()) };
    }
}

pub(crate) fn dir_flags(mode: DirOpenMode) -> libc::c_int {
    #[cfg(target_os = "linux")]
    {
        match mode {
            DirOpenMode::Traverse => {
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
            }
            DirOpenMode::Read => {
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mode;
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
    }
}

pub(crate) fn is_symlink(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

pub(crate) fn is_dir_non_symlink(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
}

pub(crate) fn is_regular_non_symlink(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
}

pub(crate) fn classify_stat_kind(st: &libc::stat) -> RegularEntryKind {
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => RegularEntryKind::File,
        libc::S_IFDIR => RegularEntryKind::Dir,
        _ => RegularEntryKind::UnsafeOrOther,
    }
}

pub(crate) fn is_nofollow_errno(err: &io::Error) -> bool {
    let Some(code) = err.raw_os_error() else {
        return false;
    };
    #[cfg(target_os = "freebsd")]
    {
        code == libc::ELOOP || code == libc::EMLINK
    }
    #[cfg(target_os = "netbsd")]
    {
        code == libc::ELOOP || code == libc::EFTYPE
    }
    #[cfg(not(any(target_os = "freebsd", target_os = "netbsd")))]
    {
        code == libc::ELOOP
    }
}

#[allow(
    unsafe_code,
    reason = "Opens root `/` or cwd `.` with O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC"
)]
pub(crate) fn open_anchor_dir(root_based: bool, mode: DirOpenMode) -> io::Result<OwnedFd> {
    let target = if root_based { c"/" } else { c"." };
    // SAFETY: `target` is a static NUL-terminated CStr and `dir_flags` opens directory-only.
    let raw = unsafe { libc::open(target.as_ptr(), dir_flags(mode)) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened non-negative file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[allow(
    unsafe_code,
    reason = "Duplicates borrowed directory fd with F_DUPFD_CLOEXEC"
)]
pub(crate) fn clone_dir_fd(dir_fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    // SAFETY: `dir_fd` is a valid open descriptor and `F_DUPFD_CLOEXEC` duplicates it >= 3.
    let raw = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly duplicated non-negative file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[allow(
    unsafe_code,
    reason = "POSIX openat(O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC) relative to pinned dir fd"
)]
pub(crate) fn openat_dir(
    dir_fd: BorrowedFd<'_>,
    name: &CStr,
    mode: DirOpenMode,
) -> io::Result<OwnedFd> {
    // SAFETY: `dir_fd` is an open directory fd and `name` is NUL-terminated.
    let raw = unsafe { libc::openat(dir_fd.as_raw_fd(), name.as_ptr(), dir_flags(mode)) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened non-negative file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[allow(unsafe_code, reason = "POSIX mkdirat relative to pinned directory fd")]
pub(crate) fn mkdirat_dir(dir_fd: BorrowedFd<'_>, name: &CStr, mode: u32) -> io::Result<()> {
    let posix_mode = libc::mode_t::try_from(mode).map_err(|_| {
        io::Error::new(ErrorKind::InvalidInput, "POSIX directory mode out of range")
    })?;
    // SAFETY: `dir_fd` is an open directory fd and `name` is NUL-terminated.
    if unsafe { libc::mkdirat(dir_fd.as_raw_fd(), name.as_ptr(), posix_mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(
    unsafe_code,
    reason = "POSIX openat(O_NOFOLLOW | O_CLOEXEC) without O_CREAT relative to pinned dir fd"
)]
pub(crate) fn openat_file(
    dir_fd: BorrowedFd<'_>,
    name: &CStr,
    flags: libc::c_int,
) -> io::Result<File> {
    // SAFETY: `dir_fd` is an open directory fd, `name` is NUL-terminated, and flags omit O_CREAT.
    let raw = unsafe { libc::openat(dir_fd.as_raw_fd(), name.as_ptr(), flags) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened non-negative file descriptor.
    Ok(unsafe { File::from_raw_fd(raw) })
}

#[allow(
    unsafe_code,
    reason = "POSIX openat(O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC) relative to pinned dir fd"
)]
pub(crate) fn openat_file_create(
    dir_fd: BorrowedFd<'_>,
    name: &CStr,
    flags: libc::c_int,
    mode: u32,
) -> io::Result<File> {
    let mode_arg: libc::c_uint = mode;
    // SAFETY: `dir_fd` is an open directory fd, `name` is NUL-terminated, and variadic mode is c_uint.
    let raw = unsafe { libc::openat(dir_fd.as_raw_fd(), name.as_ptr(), flags, mode_arg) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened non-negative file descriptor.
    Ok(unsafe { File::from_raw_fd(raw) })
}

#[allow(unsafe_code, reason = "POSIX fstat on validated open descriptor")]
pub(crate) fn fstat_fd(fd: BorrowedFd<'_>) -> io::Result<libc::stat> {
    // SAFETY: `libc::stat` is valid zero-initialized before `fstat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open descriptor and `st` points to stack storage.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

#[allow(
    unsafe_code,
    reason = "POSIX fstatat(AT_SYMLINK_NOFOLLOW) relative to pinned dir fd"
)]
pub(crate) fn fstatat_nofollow(dir_fd: BorrowedFd<'_>, name: &CStr) -> io::Result<libc::stat> {
    // SAFETY: `libc::stat` is valid zero-initialized before `fstatat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is an open directory fd, `name` is NUL-terminated, and `st` is stack storage.
    if unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

#[allow(
    unsafe_code,
    reason = "POSIX unlinkat relative to pinned directory descriptor"
)]
pub(crate) fn unlinkat_entry(
    dir_fd: BorrowedFd<'_>,
    name: &CStr,
    flags: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `dir_fd` is an open directory fd and `name` is NUL-terminated.
    if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), name.as_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(
    unsafe_code,
    reason = "POSIX renameat relative to pinned directory descriptors"
)]
pub(crate) fn renameat_entry(
    old_dir: BorrowedFd<'_>,
    old_name: &CStr,
    new_dir: BorrowedFd<'_>,
    new_name: &CStr,
) -> io::Result<()> {
    // SAFETY: both dir fds are open and both C strings are NUL-terminated.
    if unsafe {
        libc::renameat(
            old_dir.as_raw_fd(),
            old_name.as_ptr(),
            new_dir.as_raw_fd(),
            new_name.as_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(
    unsafe_code,
    reason = "POSIX fchown directly on opened non-symlink regular file descriptor"
)]
pub(crate) fn fchown_fd(fd: BorrowedFd<'_>, uid: libc::uid_t, gid: libc::gid_t) -> io::Result<()> {
    // SAFETY: `fd` is a validated open regular-file descriptor.
    if unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(
    unsafe_code,
    reason = "POSIX fchownat(AT_SYMLINK_NOFOLLOW) relative to pinned parent dir fd"
)]
pub(crate) fn fchownat_nofollow(
    dir_fd: BorrowedFd<'_>,
    name: &CStr,
    uid: libc::uid_t,
    gid: libc::gid_t,
) -> io::Result<()> {
    // SAFETY: `dir_fd` is an open directory fd and `name` is NUL-terminated.
    if unsafe {
        libc::fchownat(
            dir_fd.as_raw_fd(),
            name.as_ptr(),
            uid,
            gid,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[allow(
    unsafe_code,
    reason = "POSIX readlinkat on pinned directory descriptor to validate macOS root aliases"
)]
pub(crate) fn readlinkat_entry(dir_fd: BorrowedFd<'_>, name: &CStr) -> io::Result<PathBuf> {
    let cap = usize::try_from(libc::PATH_MAX)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "invalid PATH_MAX limit"))?;
    let mut buf = vec![0_u8; cap];
    // SAFETY: `dir_fd` is open, `name` is NUL-terminated, and `buf` is writable for `cap` bytes.
    let len = unsafe {
        libc::readlinkat(
            dir_fd.as_raw_fd(),
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }
    let used = usize::try_from(len)
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "readlinkat length negative"))?;
    if used >= cap {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "symlink target exceeded PATH_MAX buffer",
        ));
    }
    let slice = buf
        .get(..used)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "readlinkat length out of range"))?;
    Ok(PathBuf::from(OsStr::from_bytes(slice)))
}

#[allow(
    unsafe_code,
    reason = "Clears thread-local errno prior to POSIX readdir"
)]
fn clear_os_errno() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: `__errno_location()` returns the non-null thread-local errno pointer.
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
    // SAFETY: `__error()` returns the non-null thread-local errno pointer.
    unsafe {
        *libc::__error() = 0;
    }
    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    // SAFETY: `__errno()` returns the non-null thread-local errno pointer.
    unsafe {
        *libc::__errno() = 0;
    }
}

#[allow(
    unsafe_code,
    reason = "Enumerates child entries on an already-opened directory fd via fdopendir/readdir"
)]
pub(crate) fn read_dir_names_at(dir_fd: BorrowedFd<'_>) -> io::Result<Vec<CString>> {
    let dup_fd = clone_dir_fd(dir_fd)?;
    // SAFETY: `dup_fd` is a valid open directory fd owned exclusively here.
    let raw_dir = unsafe { libc::fdopendir(dup_fd.as_raw_fd()) };
    let Some(dir_ptr) = NonNull::new(raw_dir) else {
        return Err(io::Error::last_os_error());
    };
    let _ = dup_fd.into_raw_fd();
    let stream = DirStream(dir_ptr);
    let mut names = Vec::new();
    loop {
        clear_os_errno();
        // SAFETY: `stream.0` is an open `DIR*` whose `dirent` remains valid until next `readdir`/`closedir`.
        let entry = unsafe { libc::readdir(stream.0.as_ptr()) };
        if entry.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error().is_some_and(|code| code != 0) {
                return Err(err);
            }
            break;
        }
        // SAFETY: `entry` is non-null from `readdir` and `d_name` is a NUL-terminated C string.
        let cstr = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = cstr.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let owned = CString::new(bytes)
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "interior NUL in dirent"))?;
        names.push(owned);
    }
    Ok(names)
}
