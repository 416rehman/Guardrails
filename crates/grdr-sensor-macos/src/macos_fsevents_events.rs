// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::ffi::{CStr, c_char, c_void};
use std::path::PathBuf;
use std::sync::Mutex;

use crate::fsevents_queue::{FseventsQueue, WatchTarget};
use crate::seatbelt::canonicalize_macos_path;

#[derive(Debug)]
pub(crate) struct FseventsCallbackContext {
    pub(crate) queue: Mutex<FseventsQueue>,
    pub(crate) max_callback_batch: usize,
}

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
    // SAFETY: The stream retains the context until callbacks finish. CoreServices supplies
    // num_events paths and flags, and every non-null path points to a C string.
    let (events, context, count) = unsafe {
        let context = &*client_call_back_info.cast::<FseventsCallbackContext>();
        let count = num_events.min(context.max_callback_batch);
        let path_slice = std::slice::from_raw_parts(event_paths.cast::<*const c_char>(), count);
        let flag_slice = std::slice::from_raw_parts(event_flags, count);
        let events: Vec<(PathBuf, u32)> = path_slice
            .iter()
            .zip(flag_slice)
            .filter(|(p, _)| !p.is_null())
            .filter_map(|(&p, &flags)| {
                let s = CStr::from_ptr(p).to_string_lossy();
                (!s.is_empty()).then(|| (PathBuf::from(canonicalize_macos_path(s.as_ref())), flags))
            })
            .collect();
        (events, context, count)
    };
    if let Ok(mut guard) = context.queue.lock() {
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
    use crate::brand::MacOsLimitsSnapshot;
    use std::ffi::CString;
    use std::path::Path;
    use std::ptr::null;

    const DIR_RENAMED: u32 = 0x0002_0000 | 0x0000_0800;

    #[allow(
        unsafe_code,
        reason = "Drives the FSEvents callback with a valid C event array."
    )]
    fn deliver(context: &FseventsCallbackContext, paths: &[&Path], flags: &[u32]) {
        assert_eq!(paths.len(), flags.len());
        let c_paths: Vec<CString> = paths
            .iter()
            .map(|p| CString::new(p.to_string_lossy().as_bytes()).expect("path without NUL"))
            .collect();
        let pointers: Vec<*const c_char> = c_paths.iter().map(|p| p.as_ptr()).collect();
        // SAFETY: The context, C strings, pointers and flags all outlive the callback.
        unsafe {
            fsevents_callback(
                null(),
                std::ptr::from_ref(context).cast_mut().cast::<c_void>(),
                pointers.len(),
                pointers.as_ptr().cast_mut().cast::<c_void>(),
                flags.as_ptr(),
                null(),
            );
        }
    }

    #[test]
    fn callback_rescans_a_swapped_root_and_ignores_its_ancestor() {
        let base =
            std::env::temp_dir().join(format!("grdr-fsevents-callback-{}", std::process::id()));
        let root = base.join(".claude");
        let payload = root.join("commands").join("payload.md");
        std::fs::create_dir_all(payload.parent().expect("payload parent")).expect("create tree");
        std::fs::write(&payload, b"x").expect("write payload");

        let limits = MacOsLimitsSnapshot::try_embedded().expect("embedded limits");
        let (_, targets) = resolve_watch_ancestors(std::slice::from_ref(&root));
        let context = FseventsCallbackContext {
            queue: Mutex::new(FseventsQueue::new(targets, limits.max_queued_events)),
            max_callback_batch: limits.max_callback_batch,
        };
        deliver(&context, &[&root, &base], &[DIR_RENAMED, DIR_RENAMED]);

        let drained = context
            .queue
            .lock()
            .expect("queue lock")
            .take_pending()
            .expand(limits.max_queued_events, limits.max_queued_events);
        assert_eq!(drained.paths, vec![payload]);
        assert_eq!(drained.lost_events, 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn callback_counts_events_past_the_configured_batch() {
        let root = std::env::temp_dir().join(format!("grdr-fsevents-batch-{}", std::process::id()));
        let recorded = root.join("recorded");
        let truncated = root.join("truncated");
        let (_, targets) = resolve_watch_ancestors(std::slice::from_ref(&root));
        let context = FseventsCallbackContext {
            queue: Mutex::new(FseventsQueue::new(targets, 4)),
            max_callback_batch: 1,
        };
        deliver(&context, &[&recorded, &truncated], &[0, 0]);

        let drained = context
            .queue
            .lock()
            .expect("queue lock")
            .take_pending()
            .expand(4, 4);
        assert_eq!(drained.paths, vec![recorded]);
        assert_eq!(drained.lost_events, 1);
    }
}
