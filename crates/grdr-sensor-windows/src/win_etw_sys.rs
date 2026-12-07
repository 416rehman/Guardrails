// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::sync::Arc;
use std::sync::atomic::Ordering;

use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, ENABLE_TRACE_PARAMETERS,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW,
};

use crate::WindowsSensorError;
use crate::etw::EtwLossMetrics;
use crate::sensor_limits::windows_sensor_limits;
use crate::win_etw::{EtwSessionState, EtwSharedQueue, LiveEtwSessionStatus, ParsedGuid};
use crate::win_etw_events::handle_event_record;

const WIN32_ERROR_ACCESS_DENIED: u32 = 5;
const WIN32_ERROR_ALREADY_EXISTS: u32 = 183;

#[derive(Debug)]
pub(crate) struct WinEtwHandle {
    session_name: String,
    trace_handle: u64,
    consumer_handle: u64,
    reader_thread: Option<std::thread::JoinHandle<()>>,
    _shared: Arc<EtwSharedQueue>,
}

struct EtwPropertiesBuf {
    words: Vec<u64>,
}

impl Drop for WinEtwHandle {
    fn drop(&mut self) {
        self.shutdown_internal();
    }
}

impl WinEtwHandle {
    fn shutdown_internal(&mut self) {
        if self.consumer_handle != u64::MAX {
            #[allow(
                unsafe_code,
                reason = "Close ETW consumer handle to stop ProcessTrace."
            )]
            // SAFETY: consumer_handle came from OpenTraceW and is closed once.
            unsafe {
                let _ = CloseTrace(PROCESSTRACE_HANDLE {
                    Value: self.consumer_handle,
                });
            }
            self.consumer_handle = u64::MAX;
        }
        if self.trace_handle != 0 {
            stop_trace_handle(self.trace_handle, &self.session_name);
            self.trace_handle = 0;
        }
        if let Some(join) = self.reader_thread.take() {
            let _ = join.join();
        }
    }
}

impl EtwPropertiesBuf {
    fn allocate(
        wide_name: &[u16],
        session_guid: Option<ParsedGuid>,
    ) -> Result<Self, WindowsSensorError> {
        let header_bytes = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let name_bytes = wide_name
            .len()
            .checked_mul(2)
            .ok_or_else(|| WindowsSensorError::Etw("ETW logger name length overflow".into()))?;
        let total_bytes = header_bytes
            .checked_add(name_bytes)
            .ok_or_else(|| WindowsSensorError::Etw("ETW properties buffer overflow".into()))?;
        let size_bytes = u32::try_from(total_bytes)
            .map_err(|_| WindowsSensorError::Etw("ETW properties size exceeds u32".into()))?;
        let mut words = vec![0u64; total_bytes.div_ceil(8)];
        let props_ptr = words.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        let logger_offset = u32::try_from(header_bytes)
            .map_err(|_| WindowsSensorError::Etw("ETW properties header exceeds u32".into()))?;
        let limits = windows_sensor_limits()?;

        #[allow(
            unsafe_code,
            reason = "Initialize aligned EVENT_TRACE_PROPERTIES header in owned Vec<u64> buffer."
        )]
        // SAFETY: words is 8-byte aligned and sized for EVENT_TRACE_PROPERTIES + trailing logger name.
        unsafe {
            let p = &mut *props_ptr;
            p.Wnode.BufferSize = size_bytes;
            p.LoggerNameOffset = logger_offset;
            if let Some(guid) = session_guid {
                p.Wnode.Guid = to_win_guid(guid);
                p.Wnode.ClientContext = 1;
                p.Wnode.Flags = 0x0002_0000;
                p.BufferSize = limits.etw_buffer_size_kb;
                p.MinimumBuffers = limits.etw_min_buffers;
                p.MaximumBuffers = limits.etw_max_buffers;
                p.FlushTimer = limits.etw_flush_timer_secs;
                p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            }
        }
        Ok(Self { words })
    }

    fn as_mut_ptr(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        self.words.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES
    }
}

pub(crate) fn start_win_etw_session(
    session_name: &str,
    session_guid: ParsedGuid,
    shared: Arc<EtwSharedQueue>,
) -> Result<(Option<WinEtwHandle>, LiveEtwSessionStatus), WindowsSensorError> {
    let mut wide_name = encode_utf16_nul(session_name)?;
    let mut props = EtwPropertiesBuf::allocate(&wide_name, Some(session_guid))?;
    let mut handle = CONTROLTRACE_HANDLE { Value: 0 };

    #[allow(unsafe_code, reason = "Create real-time Win32 ETW trace session.")]
    // SAFETY: props is aligned and zero-initialized with trailing capacity for wide_name.
    let mut status = unsafe { StartTraceW(&mut handle, wide_name.as_ptr(), props.as_mut_ptr()) };

    if status == WIN32_ERROR_ALREADY_EXISTS {
        let mut stop_props = EtwPropertiesBuf::allocate(&wide_name, None)?;
        #[allow(
            unsafe_code,
            reason = "Stop stale ETW trace session before recreating."
        )]
        // SAFETY: stop_props holds an initialized EVENT_TRACE_PROPERTIES buffer.
        unsafe {
            let _ = ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                wide_name.as_ptr(),
                stop_props.as_mut_ptr(),
                EVENT_TRACE_CONTROL_STOP,
            );
            status = StartTraceW(&mut handle, wide_name.as_ptr(), props.as_mut_ptr());
        }
    }

    if status == WIN32_ERROR_ACCESS_DENIED {
        return Ok((
            None,
            LiveEtwSessionStatus {
                session_name: session_name.to_string(),
                session_state: EtwSessionState::DegradedUnprivilegedW0,
                enabled_providers: 0,
                failed_providers: 0,
                detail: "StartTraceW denied; using unprivileged W0 observation fallback"
                    .to_string(),
            },
        ));
    }

    if status != 0 {
        return Err(WindowsSensorError::Etw(format!(
            "StartTraceW failed for `{session_name}` with win32={status}"
        )));
    }

    let (enabled, failed) = enable_etw_providers(handle.Value, session_guid, &shared.providers);
    let context_ptr = Arc::as_ptr(&shared) as *mut core::ffi::c_void;

    #[allow(unsafe_code, reason = "Open real-time ETW trace consumer handle.")]
    // SAFETY: wide_name is NUL-terminated for OpenTraceW and shared stays alive while reader_thread runs.
    let consumer = unsafe {
        let mut logfile: EVENT_TRACE_LOGFILEW = std::mem::zeroed();
        logfile.LoggerName = wide_name.as_mut_ptr();
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(etw_event_record_callback);
        logfile.Context = context_ptr;
        OpenTraceW(&mut logfile)
    };

    if consumer.Value == u64::MAX {
        stop_trace_handle(handle.Value, session_name);
        return Err(WindowsSensorError::Etw(
            "OpenTraceW returned invalid handle".to_string(),
        ));
    }

    let consumer_val = consumer.Value;
    let thread_shared = Arc::clone(&shared);
    let join = std::thread::Builder::new()
        .name("grdr-etw-consumer".to_string())
        .spawn(move || {
            let _keep_alive = thread_shared;
            let handles = [PROCESSTRACE_HANDLE {
                Value: consumer_val,
            }];
            #[allow(
                unsafe_code,
                reason = "Drain ETW records on dedicated consumer thread."
            )]
            // SAFETY: handles[0] stays open until CloseTrace runs in stop_win_etw_session.
            unsafe {
                let _ = ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null());
            }
        })
        .map_err(|e| {
            #[allow(unsafe_code, reason = "Close consumer handle on spawn failure.")]
            // SAFETY: consumer_val is a valid handle returned by OpenTraceW.
            unsafe {
                let _ = CloseTrace(PROCESSTRACE_HANDLE {
                    Value: consumer_val,
                });
            }
            stop_trace_handle(handle.Value, session_name);
            WindowsSensorError::Etw(format!("ETW thread spawn failed: {e}"))
        })?;

    Ok((
        Some(WinEtwHandle {
            session_name: session_name.to_string(),
            trace_handle: handle.Value,
            consumer_handle: consumer_val,
            reader_thread: Some(join),
            _shared: shared,
        }),
        LiveEtwSessionStatus {
            session_name: session_name.to_string(),
            session_state: EtwSessionState::Running,
            enabled_providers: enabled,
            failed_providers: failed,
            detail: format!("ETW trace active ({enabled} providers enabled)"),
        },
    ))
}

pub(crate) fn query_win_etw_loss(
    handle: &WinEtwHandle,
    session_name: &str,
    prior_rate_per_sec: u64,
    current_rate_per_sec: u64,
) -> Result<EtwLossMetrics, WindowsSensorError> {
    let wide_name = encode_utf16_nul(session_name)?;
    let mut props = EtwPropertiesBuf::allocate(&wide_name, None)?;

    #[allow(unsafe_code, reason = "Query ETW EventsLost and BuffersLost counters.")]
    // SAFETY: props is sized and aligned for ControlTraceW query output on active trace_handle.
    let rc = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE {
                Value: handle.trace_handle,
            },
            std::ptr::null(),
            props.as_mut_ptr(),
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    if rc != 0 {
        return Err(WindowsSensorError::Etw(format!(
            "ControlTraceW query failed with win32={rc}"
        )));
    }

    #[allow(unsafe_code, reason = "Read EventsLost and buffer loss counts.")]
    // SAFETY: ControlTraceW succeeded so EVENT_TRACE_PROPERTIES counters are valid.
    let (events_lost, buffers_lost) = unsafe {
        let p = &*props.as_mut_ptr();
        (
            u64::from(p.EventsLost),
            u64::from(p.LogBuffersLost).saturating_add(u64::from(p.RealTimeBuffersLost)),
        )
    };
    Ok(EtwLossMetrics {
        events_lost,
        buffers_lost,
        prior_rate_per_sec,
        current_rate_per_sec,
        degradation: crate::etw::EtwDegradation::default(),
    })
}

pub(crate) fn stop_win_etw_session(mut handle: WinEtwHandle, _session_name: &str) {
    handle.shutdown_internal();
}

fn stop_trace_handle(trace_handle: u64, session_name: &str) {
    if let Ok(wide_name) = encode_utf16_nul(session_name)
        && let Ok(mut props) = EtwPropertiesBuf::allocate(&wide_name, None)
    {
        #[allow(unsafe_code, reason = "Stop real-time ETW trace session.")]
        // SAFETY: props is aligned and sized for ControlTraceW stop request.
        unsafe {
            let _ = ControlTraceW(
                CONTROLTRACE_HANDLE {
                    Value: trace_handle,
                },
                std::ptr::null(),
                props.as_mut_ptr(),
                EVENT_TRACE_CONTROL_STOP,
            );
        }
    }
}

fn enable_etw_providers(
    trace_handle: u64,
    session_guid: ParsedGuid,
    providers: &[crate::etw_manifest::EtwProviderSpec],
) -> (usize, usize) {
    let params = ENABLE_TRACE_PARAMETERS {
        Version: 2,
        EnableProperty: 0,
        ControlFlags: 0,
        SourceId: to_win_guid(session_guid),
        EnableFilterDesc: std::ptr::null_mut(),
        FilterDescCount: 0,
    };
    apply_provider_list(providers, |provider| {
        let win_guid = to_win_guid(provider.provider_guid);
        #[allow(unsafe_code, reason = "Enable ETW provider on active trace session.")]
        // SAFETY: trace_handle is valid and win_guid/params point to initialized stack structs.
        let rc = unsafe {
            EnableTraceEx2(
                CONTROLTRACE_HANDLE {
                    Value: trace_handle,
                },
                &win_guid,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                4,
                provider.match_any_keyword,
                0,
                0,
                &params,
            )
        };
        rc == 0
    })
}

fn apply_provider_list(
    providers: &[crate::etw_manifest::EtwProviderSpec],
    mut enable: impl FnMut(&crate::etw_manifest::EtwProviderSpec) -> bool,
) -> (usize, usize) {
    let mut enabled = 0usize;
    let mut failed = 0usize;
    for provider in providers {
        if enable(provider) {
            enabled = enabled.saturating_add(1);
        } else {
            failed = failed.saturating_add(1);
        }
    }
    (enabled, failed)
}

#[allow(
    unsafe_code,
    reason = "Win32 ProcessTrace event callback bridges EVENT_RECORD headers into RawEtwRecord inside catch_unwind."
)]
// SAFETY: Checks null pointers before reading EVENT_RECORD or UserContext and catches panics across ABI.
unsafe extern "system" fn etw_event_record_callback(event_record: *mut EVENT_RECORD) {
    if event_record.is_null() {
        return;
    }
    // SAFETY: Verified non-null EVENT_RECORD pointer from ProcessTrace.
    let rec = unsafe { &*event_record };
    if rec.UserContext.is_null() {
        return;
    }
    // SAFETY: UserContext points to EtwSharedQueue kept alive by thread_shared Arc in ProcessTrace thread.
    let shared = unsafe { &*(rec.UserContext as *const EtwSharedQueue) };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        handle_event_record(shared, rec)
    })) {
        Ok(Some(record)) => shared.push_record(record),
        Ok(None) => {}
        Err(_) => {
            shared.callback_panics.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn encode_utf16_nul(value: &str) -> Result<Vec<u16>, WindowsSensorError> {
    if value.trim().is_empty() || value.chars().any(|c| c == '\0') {
        return Err(WindowsSensorError::Etw(
            "ETW session name must be non-empty and NUL-free".to_string(),
        ));
    }
    let mut out: Vec<u16> = value.encode_utf16().collect();
    out.push(0);
    Ok(out)
}

const fn to_win_guid(g: ParsedGuid) -> windows_sys::core::GUID {
    windows_sys::core::GUID {
        data1: g.data1,
        data2: g.data2,
        data3: g.data3,
        data4: g.data4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etw_manifest::tests::{ADDED_GUID, signed_sources_with_added_provider};
    use crate::win_etw::{LiveWindowsEtwSource, parse_guid_str};

    #[test]
    fn providers_are_enabled_with_manifest_scoped_keyword_masks() {
        let descriptor = crate::default_etw_session_descriptor().expect("ETW manifest");
        let source = LiveWindowsEtwSource::new(descriptor).expect("configured sources");
        let mut seen = 0usize;
        let (enabled, failed) = apply_provider_list(&source.shared.providers, |spec| {
            seen = seen.saturating_add(1);
            spec.match_any_keyword != 0 && spec.match_any_keyword != u64::MAX
        });
        assert_eq!(seen, source.shared.providers.len());
        assert_eq!(enabled, source.shared.providers.len());
        assert_eq!(failed, 0);
    }

    #[test]
    fn a_signed_additional_source_reaches_provider_registration() {
        let descriptor = signed_sources_with_added_provider();
        let expected = descriptor.providers().len();
        let source = LiveWindowsEtwSource::new(descriptor).expect("configured sources");
        let added = parse_guid_str(ADDED_GUID).expect("additional provider GUID");
        let mut visited = Vec::new();
        let (enabled, failed) = apply_provider_list(&source.shared.providers, |spec| {
            assert_ne!(spec.match_any_keyword, 0);
            assert_ne!(spec.match_any_keyword, u64::MAX);
            visited.push(spec.provider_guid);
            spec.provider_guid == added
        });
        assert_eq!(visited.len(), expected);
        assert!(visited.contains(&added));
        assert_eq!(enabled, 1);
        assert_eq!(failed, expected.saturating_sub(1));
    }
}
