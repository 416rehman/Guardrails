// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::ffi::{CString, c_char, c_void};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::brand::MacOsLimitsSnapshot;
use crate::fsevents_queue::{DrainedChanges, FseventsQueue};
use crate::macos_fsevents_events::{
    FseventsCallbackContext, fsevents_callback, resolve_watch_ancestors,
};

const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_CF_RUN_LOOP_ENTRY: usize = 1 << 0;
const K_FS_EVENT_STREAM_EVENT_ID_SINCE_NOW: u64 = 0xFFFF_FFFF_FFFF_FFFF;
const K_FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER: u32 = 0x0000_0002;
const K_FS_EVENT_STREAM_CREATE_FLAG_FILE_EVENTS: u32 = 0x0000_0010;

type FSEventStreamCallback = unsafe extern "C" fn(
    stream_ref: *const c_void,
    client_call_back_info: *mut c_void,
    num_events: usize,
    event_paths: *mut c_void,
    event_flags: *const u32,
    event_ids: *const u64,
);

type CFRunLoopObserverCallBack = unsafe extern "C" fn(*const c_void, usize, *mut c_void);

#[repr(C)]
struct FSEventStreamContext {
    version: isize,
    info: *mut c_void,
    retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    release: Option<unsafe extern "C" fn(*const c_void)>,
    copy_description: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
}

#[repr(C)]
struct CFRunLoopObserverContext {
    version: isize,
    info: *mut c_void,
    retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    release: Option<unsafe extern "C" fn(*const c_void)>,
    copy_description: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
}

struct SendRunLoop(*const c_void);

struct EntrySignalState {
    ready_tx: Mutex<Option<mpsc::Sender<Option<SendRunLoop>>>>,
    run_loop: *const c_void,
}

#[derive(Debug)]
pub(crate) struct DarwinFseventsStream {
    context: Arc<FseventsCallbackContext>,
    run_loop: Option<SendRunLoop>,
    worker: Option<JoinHandle<()>>,
}

#[link(name = "CoreFoundation", kind = "framework")]
#[allow(
    unsafe_code,
    reason = "Apple CoreFoundation bindings for FSEvents run loop and kCFRunLoopEntry observer."
)]
// SAFETY: Standard Apple CoreFoundation C ABI declarations matching CFBase/CFString/CFArray/CFRunLoop.
unsafe extern "C" {
    static kCFRunLoopDefaultMode: *const c_void;
    static kCFTypeArrayCallBacks: u8;
    fn CFRetain(cf: *const c_void) -> *const c_void;
    fn CFRelease(cf: *const c_void);
    fn CFStringCreateWithCString(
        alloc: *const c_void,
        c_str: *const c_char,
        encoding: u32,
    ) -> *const c_void;
    fn CFArrayCreateMutable(
        alloc: *const c_void,
        capacity: isize,
        call_backs: *const c_void,
    ) -> *mut c_void;
    fn CFArrayAppendValue(the_array: *mut c_void, value: *const c_void);
    fn CFRunLoopGetCurrent() -> *const c_void;
    fn CFRunLoopObserverCreate(
        allocator: *const c_void,
        activities: usize,
        repeats: u8,
        order: isize,
        callout: CFRunLoopObserverCallBack,
        context: *mut CFRunLoopObserverContext,
    ) -> *const c_void;
    fn CFRunLoopAddObserver(rl: *const c_void, observer: *const c_void, mode: *const c_void);
    fn CFRunLoopRemoveObserver(rl: *const c_void, observer: *const c_void, mode: *const c_void);
    fn CFRunLoopRun();
    fn CFRunLoopStop(rl: *const c_void);
}

#[link(name = "CoreServices", kind = "framework")]
#[allow(unsafe_code, reason = "Apple CoreServices FSEvents C API bindings.")]
// SAFETY: Standard Apple CoreServices FSEvents declarations matching <CoreServices/CoreServices.h>.
unsafe extern "C" {
    fn FSEventStreamCreate(
        allocator: *const c_void,
        callback: FSEventStreamCallback,
        context: *mut FSEventStreamContext,
        paths_to_watch: *const c_void,
        since_when: u64,
        latency: f64,
        flags: u32,
    ) -> *const c_void;
    fn FSEventStreamScheduleWithRunLoop(
        stream_ref: *const c_void,
        run_loop: *const c_void,
        run_loop_mode: *const c_void,
    );
    fn FSEventStreamStart(stream_ref: *const c_void) -> u8;
    fn FSEventStreamStop(stream_ref: *const c_void);
    fn FSEventStreamInvalidate(stream_ref: *const c_void);
    fn FSEventStreamRelease(stream_ref: *const c_void);
}

#[allow(
    unsafe_code,
    reason = "Apple CoreFoundation documents CFRunLoopStop and CFRetain/CFRelease as thread-safe."
)]
// SAFETY: SendRunLoop wraps a retained CFRunLoopRef stopped cross-thread via thread-safe CFRunLoopStop.
unsafe impl Send for SendRunLoop {}

#[allow(
    unsafe_code,
    reason = "EntrySignalState runs on CoreFoundation worker and Drop sync channel."
)]
// SAFETY: EntrySignalState wraps Send Sender and a retained CFRunLoopRef stopped only after loop entry.
unsafe impl Send for EntrySignalState {}

#[allow(
    unsafe_code,
    reason = "Mutex guards shared ready_tx access across observer and worker setup."
)]
// SAFETY: Inner Sender is guarded by Mutex; run_loop pointer is immutable CFRunLoopRef.
unsafe impl Sync for EntrySignalState {}

impl std::fmt::Debug for SendRunLoop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SendRunLoop(..)")
    }
}

impl DarwinFseventsStream {
    pub(crate) fn start(roots: &[PathBuf], limits: MacOsLimitsSnapshot) -> Option<Self> {
        let (watch_ancestors, targets) = resolve_watch_ancestors(roots);
        if watch_ancestors.is_empty() {
            return None;
        }
        let context = Arc::new(FseventsCallbackContext {
            queue: Mutex::new(FseventsQueue::new(targets, limits.max_queued_events)),
            max_callback_batch: limits.max_callback_batch,
        });
        let worker_context = Arc::clone(&context);
        let latency = Duration::from_millis(limits.fsevents_latency_ms);
        let (tx, rx) = mpsc::channel::<Option<SendRunLoop>>();

        let handle = std::thread::Builder::new()
            .name("grdr-fsevents".to_string())
            .spawn(move || run_fsevents_loop(watch_ancestors, worker_context, latency, tx))
            .ok()?;

        match rx.recv() {
            Ok(Some(rl)) => Some(Self {
                context,
                run_loop: Some(rl),
                worker: Some(handle),
            }),
            _ => {
                let _ = handle.join();
                None
            }
        }
    }

    /// Returns at most `room` paths; work that did not fit, and scans that ran out of room,
    /// go back in the queue for the next poll.
    pub(crate) fn drain(&self, room: usize, max_queued_events: usize) -> DrainedChanges {
        let pending = match self.context.queue.lock() {
            Ok(mut guard) => guard.take_pending(),
            Err(_) => {
                return DrainedChanges {
                    lost_events: 1,
                    ..DrainedChanges::default()
                };
            }
        };
        let mut drained = pending.expand(room, max_queued_events);
        let deferred = std::mem::take(&mut drained.deferred);
        let continued = std::mem::take(&mut drained.continued);
        match self.context.queue.lock() {
            Ok(mut guard) => guard.requeue(deferred, continued),
            Err(_) => drained.lost_events = drained.lost_events.saturating_add(1),
        }
        drained
    }
}

impl Drop for DarwinFseventsStream {
    fn drop(&mut self) {
        if let Some(rl) = self.run_loop.take()
            && !rl.0.is_null()
        {
            #[allow(
                unsafe_code,
                reason = "Stop FSEvents worker CFRunLoop and release retained CFRunLoopRef."
            )]
            // SAFETY: rl.0 was emitted by kCFRunLoopEntry inside CFRunLoopRun and retained for Drop.
            let () = unsafe {
                CFRunLoopStop(rl.0);
                CFRelease(rl.0);
            };
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn run_fsevents_loop(
    roots: Vec<PathBuf>,
    context: Arc<FseventsCallbackContext>,
    latency: Duration,
    ready_tx: mpsc::Sender<Option<SendRunLoop>>,
) {
    let c_strings: Vec<CString> = roots
        .iter()
        .filter_map(|r| CString::new(r.to_string_lossy().as_bytes()).ok())
        .collect();
    if c_strings.is_empty() {
        let _ = ready_tx.send(None);
        return;
    }

    let info_raw = Arc::into_raw(Arc::clone(&context))
        .cast::<c_void>()
        .cast_mut();
    let mut ctx = FSEventStreamContext {
        version: 0,
        info: info_raw,
        retain: Some(arc_retain::<FseventsCallbackContext>),
        release: Some(arc_release::<FseventsCallbackContext>),
        copy_description: None,
    };

    #[allow(
        unsafe_code,
        reason = "Create CoreServices FSEventStream over ancestor directories and attach kCFRunLoopEntry observer."
    )]
    // SAFETY: CFArray, stream, observer, and run-loop refs stay scoped cleanly and release symmetrically on all exit paths.
    unsafe {
        let cf_paths = build_cf_path_array(&c_strings);
        if cf_paths.is_null() {
            drop(Arc::from_raw(info_raw.cast::<FseventsCallbackContext>()));
            let _ = ready_tx.send(None);
            return;
        }
        let stream = FSEventStreamCreate(
            null(),
            fsevents_callback,
            &mut ctx,
            cf_paths.cast::<c_void>(),
            K_FS_EVENT_STREAM_EVENT_ID_SINCE_NOW,
            latency.as_secs_f64(),
            K_FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER | K_FS_EVENT_STREAM_CREATE_FLAG_FILE_EVENTS,
        );
        CFRelease(cf_paths.cast::<c_void>());
        drop(Arc::from_raw(info_raw.cast::<FseventsCallbackContext>()));
        if stream.is_null() {
            let _ = ready_tx.send(None);
            return;
        }

        let rl = CFRunLoopGetCurrent();
        FSEventStreamScheduleWithRunLoop(stream, rl, kCFRunLoopDefaultMode);
        if FSEventStreamStart(stream) == 0 {
            FSEventStreamInvalidate(stream);
            FSEventStreamRelease(stream);
            let _ = ready_tx.send(None);
            return;
        }

        let rl_retained = CFRetain(rl);
        let entry_state = Arc::new(EntrySignalState {
            ready_tx: Mutex::new(Some(ready_tx)),
            run_loop: rl_retained,
        });
        let obs_raw = Arc::into_raw(Arc::clone(&entry_state))
            .cast::<c_void>()
            .cast_mut();
        let mut obs_ctx = CFRunLoopObserverContext {
            version: 0,
            info: obs_raw,
            retain: Some(arc_retain::<EntrySignalState>),
            release: Some(arc_release::<EntrySignalState>),
            copy_description: None,
        };
        let observer = if rl_retained.is_null() {
            null()
        } else {
            CFRunLoopObserverCreate(
                null(),
                K_CF_RUN_LOOP_ENTRY,
                0,
                0,
                runloop_entry_callback,
                &mut obs_ctx,
            )
        };
        drop(Arc::from_raw(obs_raw.cast::<EntrySignalState>()));
        if observer.is_null() {
            fail_entry_signal(&entry_state, rl_retained);
            FSEventStreamStop(stream);
            FSEventStreamInvalidate(stream);
            FSEventStreamRelease(stream);
            return;
        }

        CFRunLoopAddObserver(rl, observer, kCFRunLoopDefaultMode);
        CFRunLoopRun();
        CFRunLoopRemoveObserver(rl, observer, kCFRunLoopDefaultMode);
        CFRelease(observer);
        fail_entry_signal(&entry_state, rl_retained);
        FSEventStreamStop(stream);
        FSEventStreamInvalidate(stream);
        FSEventStreamRelease(stream);
    }
}

#[allow(
    unsafe_code,
    reason = "Build CFMutableArray of UTF-8 CFStringRef paths."
)]
// SAFETY: Returned CFMutableArrayRef must be released by caller via CFRelease if non-null.
unsafe fn build_cf_path_array(c_strings: &[CString]) -> *mut c_void {
    #[allow(unsafe_code, reason = "Call CoreFoundation array/string constructors.")]
    // SAFETY: c_strings elements are NUL-terminated UTF-8 CStrings.
    unsafe {
        let arr = CFArrayCreateMutable(
            null(),
            isize::try_from(c_strings.len()).unwrap_or(0),
            (&raw const kCFTypeArrayCallBacks).cast::<c_void>(),
        );
        if arr.is_null() {
            return null_mut();
        }
        for cs in c_strings {
            let s = CFStringCreateWithCString(null(), cs.as_ptr(), CF_STRING_ENCODING_UTF8);
            if !s.is_null() {
                CFArrayAppendValue(arr, s);
                CFRelease(s);
            }
        }
        arr
    }
}

#[allow(
    unsafe_code,
    reason = "Signal error and release retained CFRunLoopRef when entry observer did not deliver ownership."
)]
// SAFETY: rl_retained is either null or owned CFRunLoopRef not yet sent to Drop.
unsafe fn fail_entry_signal(entry_state: &EntrySignalState, rl_retained: *const c_void) {
    if let Ok(mut tx_slot) = entry_state.ready_tx.lock()
        && let Some(tx) = tx_slot.take()
    {
        if !rl_retained.is_null() {
            #[allow(unsafe_code, reason = "Release unsent retained CFRunLoopRef.")]
            // SAFETY: rl_retained was never passed to SendRunLoop/Drop.
            unsafe {
                CFRelease(rl_retained);
            }
        }
        let _ = tx.send(None);
    }
}

#[allow(
    unsafe_code,
    reason = "CoreFoundation run-loop entry observer firing strictly after CFRunLoopRun starts."
)]
// SAFETY: Invoked by CoreFoundation once CFRunLoopRun has entered its event loop; prevents pre-entry CFRunLoopStop deadlock.
unsafe extern "C" fn runloop_entry_callback(
    _observer: *const c_void,
    _activity: usize,
    info: *mut c_void,
) {
    if info.is_null() {
        return;
    }
    #[allow(
        unsafe_code,
        reason = "Borrow EntrySignalState inside observer callback."
    )]
    // SAFETY: Observer context retains EntrySignalState Arc during callback execution.
    let state = unsafe { &*info.cast::<EntrySignalState>() };
    if let Ok(mut tx_slot) = state.ready_tx.lock()
        && let Some(tx) = tx_slot.take()
        && tx.send(Some(SendRunLoop(state.run_loop))).is_err()
    {
        #[allow(
            unsafe_code,
            reason = "Stop and release CFRunLoopRef if receiver disappeared."
        )]
        // SAFETY: state.run_loop was retained for Drop and unconsumed by channel.
        unsafe {
            CFRunLoopStop(state.run_loop);
            CFRelease(state.run_loop);
        }
    }
}

#[allow(unsafe_code, reason = "Generic CoreFoundation Arc retain callback.")]
// SAFETY: info originates from Arc::into_raw::<T>.
unsafe extern "C" fn arc_retain<T>(info: *const c_void) -> *const c_void {
    if !info.is_null() {
        #[allow(
            unsafe_code,
            reason = "Increment Arc strong count for CoreFoundation context."
        )]
        // SAFETY: Valid non-null Arc raw pointer.
        unsafe {
            Arc::increment_strong_count(info.cast::<T>());
        }
    }
    info
}

#[allow(unsafe_code, reason = "Generic CoreFoundation Arc release callback.")]
// SAFETY: Matches arc_retain::<T> on valid Arc raw pointer.
unsafe extern "C" fn arc_release<T>(info: *const c_void) {
    if !info.is_null() {
        #[allow(
            unsafe_code,
            reason = "Decrement Arc strong count for CoreFoundation context."
        )]
        // SAFETY: Matches prior Arc::into_raw / arc_retain.
        unsafe {
            Arc::decrement_strong_count(info.cast::<T>());
        }
    }
}
