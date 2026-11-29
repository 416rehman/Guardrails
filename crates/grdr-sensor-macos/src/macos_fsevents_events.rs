// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::ffi::{CStr, c_char, c_void};
use std::path::PathBuf;
use std::sync::Mutex;

use crate::fsevents_queue::{FseventsQueue, WatchTarget};
use crate::seatbelt::canonicalize_macos_path;

const MAX_CALLBACK_BATCH: usize = 4_096;

/// The directories to hand to FSEvents, and the roots to filter its events by.
/// A root that does not exist yet is watched through its nearest existing ancestor.
pub(crate) fn resolve_watch_ancestors(roots: &[PathBuf]) -> (Vec<PathBuf>, Vec<WatchTarget>) {
    let mut ancestors = BTreeSet::new();
    let mut targets = Vec::new();
    for raw_root in roots {
        let canon = PathBuf::from(canonicalize_macos_path(&raw_root.to_string_lossy()));
        targets.push(WatchTarget {
            configured: raw_root.clone(),
            canonical: canon.clone(),
        });
        for anc in canon.ancestors() {
            if anc.components().count() < 3 {
                break;
            }
            if let Ok(meta) = std::fs::symlink_metadata(anc)
                && !meta.file_type().is_symlink()
                && meta.file_type().is_dir()
            {
                ancestors.insert(anc.to_path_buf());
                break;
            }
        }
    }
    (ancestors.into_iter().collect(), targets)
}

#[allow(
    unsafe_code,
    reason = "CoreServices FSEvents callback receiving C-string array of changed paths."
)]
// SAFETY: CoreServices invokes fsevents_callback with valid event_paths array of num_events pointers.
pub(crate) unsafe extern "C" fn fsevents_callback(
    _stream_ref: *const c_void,
    client_call_back_info: *mut c_void,
    num_events: usize,
    event_paths: *mut c_void,
    event_flags: *const u32,
    _event_ids: *const u64,
) {
    if client_call_back_info.is_null()
        || event_paths.is_null()
        || event_flags.is_null()
        || num_events == 0
    {
        return;
    }
    let count = num_events.min(MAX_CALLBACK_BATCH);
    #[allow(
        unsafe_code,
        reason = "Borrow FseventsQueue Arc and C-string path slice."
    )]
    // SAFETY: CoreServices retains context and supplies count non-null C-strings during callback.
    let (events, queue) = unsafe {
        let path_slice = std::slice::from_raw_parts(event_paths.cast::<*const c_char>(), count);
        let flag_slice = std::slice::from_raw_parts(event_flags, count);
        let collected: Vec<(PathBuf, u32)> = path_slice
            .iter()
            .zip(flag_slice)
            .filter(|(p, _)| !p.is_null())
            .filter_map(|(&p, &flags)| {
                let s = CStr::from_ptr(p).to_string_lossy();
                (!s.is_empty()).then(|| (PathBuf::from(canonicalize_macos_path(s.as_ref())), flags))
            })
            .collect();
        (
            collected,
            &*client_call_back_info.cast::<Mutex<FseventsQueue>>(),
        )
    };
    if let Ok(mut guard) = queue.lock() {
        let truncated = num_events.saturating_sub(count);
        if truncated > 0 {
            guard.lose_events(u64::try_from(truncated).unwrap_or(u64::MAX));
        }
        for (event_path, flags) in events {
            guard.record(&event_path, flags);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macos_probes::MAX_QUEUED_EVENTS;
    use std::ffi::CString;
    use std::ptr::null;

    const DIR_RENAMED: u32 = 0x0002_0000 | 0x0000_0800;

    #[test]
    #[allow(
        unsafe_code,
        reason = "Drives the FSEvents callback with a valid C event array."
    )]
    fn callback_rescans_a_swapped_root_and_ignores_its_ancestor() {
        let base =
            std::env::temp_dir().join(format!("grdr-fsevents-callback-{}", std::process::id()));
        let root = base.join(".claude");
        let payload = root.join("commands").join("payload.md");
        std::fs::create_dir_all(payload.parent().expect("payload parent")).expect("create tree");
        std::fs::write(&payload, b"x").expect("write payload");

        let (_, targets) = resolve_watch_ancestors(std::slice::from_ref(&root));
        let queue = Mutex::new(FseventsQueue::new(targets));
        let c_paths: Vec<CString> = [&root, &base]
            .iter()
            .map(|p| CString::new(p.to_string_lossy().as_bytes()).expect("path without NUL"))
            .collect();
        let pointers: Vec<*const c_char> = c_paths.iter().map(|p| p.as_ptr()).collect();
        let flags = [DIR_RENAMED, DIR_RENAMED];
        // SAFETY: pointers and flags hold two valid entries each and outlive the call; queue is a live Mutex.
        unsafe {
            fsevents_callback(
                null(),
                std::ptr::from_ref(&queue).cast_mut().cast::<c_void>(),
                2,
                pointers.as_ptr().cast_mut().cast::<c_void>(),
                flags.as_ptr(),
                null(),
            );
        }

        let drained = queue
            .lock()
            .expect("queue lock")
            .take_pending()
            .expand(MAX_QUEUED_EVENTS);
        assert_eq!(drained.paths, vec![payload]);
        assert_eq!(drained.lost_events, 0);
        let _ = std::fs::remove_dir_all(&base);
    }
}
