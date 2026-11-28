// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::VecDeque;
use std::ptr::null_mut;
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, GetLastError,
};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION, EvtClose, EvtOpenChannelPath, EvtOpenLog, EvtRender,
    EvtRenderEventXml, EvtSubscribe, EvtSubscribeActionDeliver, EvtSubscribeToFutureEvents,
    EvtSubscribeTolerateQueryErrors,
};

use crate::eventlog::{EventLogChannelKind, EventLogSubscriptionState};

const MAX_EVENTLOG_XML_QUEUE: usize = 2_048;
const MAX_EVT_XML_BYTES: u32 = 131_072;
const ERROR_EVT_CHANNEL_NOT_FOUND: u32 = 15_007;

#[derive(Debug)]
pub(crate) struct EvtRawRecord {
    pub(crate) channel: EventLogChannelKind,
    pub(crate) xml: String,
}

#[derive(Debug)]
pub(crate) struct EvtSharedQueue {
    pub(crate) items: Mutex<VecDeque<EvtRawRecord>>,
}

struct EvtChannelCtx {
    channel: EventLogChannelKind,
    queue: Arc<EvtSharedQueue>,
}

pub(crate) struct WinEvtSubscription {
    handle: EVT_HANDLE,
    _ctx: Box<EvtChannelCtx>,
}

#[allow(
    unsafe_code,
    reason = "WinEvtSubscription closes its thread-safe wevtapi EVT_HANDLE cleanly on drop."
)]
// SAFETY: EVT_HANDLE subscription is closed once via EvtClose before _ctx drops;
// all shared state inside _ctx is synchronized through Arc<EvtSharedQueue>.
unsafe impl Send for WinEvtSubscription {}

#[allow(
    unsafe_code,
    reason = "WinEvtSubscription exposes no unsynchronized shared access to its EVT_HANDLE."
)]
// SAFETY: WinEvtSubscription does not expose unsynchronized shared interior mutation.
unsafe impl Sync for WinEvtSubscription {}

impl Drop for WinEvtSubscription {
    fn drop(&mut self) {
        if self.handle != 0 {
            #[allow(unsafe_code, reason = "Close active wevtapi EvtSubscribe handle.")]
            // SAFETY: self.handle came from EvtSubscribe and is closed once before _ctx drops.
            unsafe {
                let _ = EvtClose(self.handle);
            }
            self.handle = 0;
        }
    }
}

pub(crate) fn probe_channel_availability(channel: &str) -> EventLogSubscriptionState {
    let channel_w = encode_utf16_nul(channel);
    #[allow(
        unsafe_code,
        reason = "Open read-only wevtapi channel probe via EvtOpenLog."
    )]
    // SAFETY: channel_w is NUL-terminated UTF-16.
    let handle = unsafe { EvtOpenLog(0, channel_w.as_ptr(), EvtOpenChannelPath) };
    if handle != 0 {
        #[allow(unsafe_code, reason = "Close temporary wevtapi log handle.")]
        // SAFETY: handle came from EvtOpenLog and is closed immediately.
        unsafe {
            let _ = EvtClose(handle);
        }
        return EventLogSubscriptionState::Active;
    }
    #[allow(unsafe_code, reason = "Inspect Win32 GetLastError after EvtOpenLog.")]
    // SAFETY: Immediate same-thread error query after failing Win32 call.
    let code = unsafe { GetLastError() };
    classify_evt_error(code)
}

pub(crate) fn subscribe_channel(
    kind: EventLogChannelKind,
    channel_path: &str,
    xpath_query: Option<&str>,
    queue: Arc<EvtSharedQueue>,
) -> Result<WinEvtSubscription, (EventLogSubscriptionState, String)> {
    let channel_w = encode_utf16_nul(channel_path);
    let query_w = xpath_query.map(encode_utf16_nul);
    let query_ptr = query_w.as_ref().map_or(std::ptr::null(), |q| q.as_ptr());
    let ctx = Box::new(EvtChannelCtx {
        channel: kind,
        queue,
    });
    let ctx_ptr: *const core::ffi::c_void = (&*ctx as *const EvtChannelCtx).cast();
    let flags = EvtSubscribeToFutureEvents | EvtSubscribeTolerateQueryErrors;

    #[allow(
        unsafe_code,
        reason = "Subscribe to live Windows Event Log channel via EvtSubscribe."
    )]
    // SAFETY: channel_w and query_ptr are NUL-terminated UTF-16; ctx stays pinned inside Box
    // until EvtClose runs in WinEvtSubscription::drop.
    let handle = unsafe {
        EvtSubscribe(
            0,
            null_mut(),
            channel_w.as_ptr(),
            query_ptr,
            0,
            ctx_ptr,
            Some(evt_subscribe_callback),
            flags,
        )
    };
    if handle == 0 {
        #[allow(unsafe_code, reason = "Inspect Win32 GetLastError after EvtSubscribe.")]
        // SAFETY: Immediate same-thread error query after EvtSubscribe returned 0.
        let code = unsafe { GetLastError() };
        let state = classify_evt_error(code);
        return Err((
            state,
            format!("EvtSubscribe failed for `{channel_path}` (win32={code})"),
        ));
    }

    Ok(WinEvtSubscription { handle, _ctx: ctx })
}

#[allow(
    unsafe_code,
    reason = "wevtapi EVT_SUBSCRIBE_CALLBACK bridges delivered events inside catch_unwind."
)]
// SAFETY: Checks action == EvtSubscribeActionDeliver, verifies non-null usercontext and non-zero event handle.
unsafe extern "system" fn evt_subscribe_callback(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    usercontext: *const core::ffi::c_void,
    event: EVT_HANDLE,
) -> u32 {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if action != EvtSubscribeActionDeliver || usercontext.is_null() || event == 0 {
            return;
        }
        // SAFETY: usercontext points to pinned Box<EvtChannelCtx> owned until EvtClose completes.
        let ctx = unsafe { &*(usercontext as *const EvtChannelCtx) };
        let Some(xml) = render_event_xml(event) else {
            return;
        };
        if let Ok(mut guard) = ctx.queue.items.lock() {
            if guard.len() >= MAX_EVENTLOG_XML_QUEUE {
                guard.pop_front();
            }
            guard.push_back(EvtRawRecord {
                channel: ctx.channel,
                xml,
            });
        }
    }));
    0
}

fn render_event_xml(event: EVT_HANDLE) -> Option<String> {
    let mut used: u32 = 0;
    let mut prop_count: u32 = 0;
    #[allow(unsafe_code, reason = "Probe XML size via wevtapi EvtRender.")]
    // SAFETY: event is a live delivered EVT_HANDLE from EvtSubscribe callback.
    let ok1 = unsafe {
        EvtRender(
            0,
            event,
            EvtRenderEventXml,
            0,
            null_mut(),
            &mut used,
            &mut prop_count,
        )
    };
    #[allow(
        unsafe_code,
        reason = "Inspect GetLastError after EvtRender size query."
    )]
    // SAFETY: Immediate same-thread error check after EvtRender.
    let err = unsafe { GetLastError() };
    if ok1 != 0 || err != ERROR_INSUFFICIENT_BUFFER || used == 0 || used > MAX_EVT_XML_BYTES {
        return None;
    }
    let wchars = usize::try_from(used).ok()?.saturating_add(1) / 2;
    let mut buf = vec![0u16; wchars.max(1)];
    let cap_bytes = u32::try_from(buf.len().saturating_mul(2)).ok()?;
    #[allow(unsafe_code, reason = "Render Windows Event XML into UTF-16 buffer.")]
    // SAFETY: buf provides cap_bytes writable memory for EvtRenderEventXml.
    let ok2 = unsafe {
        EvtRender(
            0,
            event,
            EvtRenderEventXml,
            cap_bytes,
            buf.as_mut_ptr().cast(),
            &mut used,
            &mut prop_count,
        )
    };
    if ok2 == 0 {
        return None;
    }
    let actual_wchars = usize::try_from(used).ok()?.saturating_div(2).min(buf.len());
    let slice = buf.get(..actual_wchars)?;
    let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(
        slice.get(..nul_pos).unwrap_or(slice),
    ))
}

fn classify_evt_error(code: u32) -> EventLogSubscriptionState {
    match code {
        ERROR_ACCESS_DENIED => EventLogSubscriptionState::PermissionDenied,
        ERROR_EVT_CHANNEL_NOT_FOUND => EventLogSubscriptionState::ChannelAbsent,
        _ => EventLogSubscriptionState::Faulted,
    }
}

fn encode_utf16_nul(value: &str) -> Vec<u16> {
    value
        .encode_utf16()
        .filter(|&c| c != 0)
        .chain(std::iter::once(0))
        .collect()
}
