// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Tracing subscriber setup for `grdr-engine`, mirroring log lines to `OutputDebugStringW`
//! when running headless under Windows SCM so startup diagnostics do not vanish into NUL.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

static SCM_DEBUG_LOG_ENABLED: AtomicBool = AtomicBool::new(false);

struct EngineLogLineWriter;

#[derive(Clone, Copy)]
struct EngineLogMakeWriter;

impl io::Write for EngineLogLineWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = match io::stderr().write(buf) {
            Ok(n) => n,
            Err(_) => buf.len(),
        };
        if SCM_DEBUG_LOG_ENABLED.load(Ordering::Relaxed)
            && let Ok(text) = std::str::from_utf8(buf)
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                grdr_os_service::win_scm::emit_windows_debug_log(trimmed);
            }
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = io::stderr().flush();
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for EngineLogMakeWriter {
    type Writer = EngineLogLineWriter;

    fn make_writer(&'a self) -> Self::Writer {
        EngineLogLineWriter
    }
}

/// Initializes process tracing once for `grdr-engine`.
pub fn init_engine_logging(scm_mode: bool) {
    if scm_mode {
        SCM_DEBUG_LOG_ENABLED.store(true, Ordering::Release);
    }
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if tracing_subscriber::fmt()
        .with_writer(EngineLogMakeWriter)
        .with_env_filter(filter)
        .try_init()
        .is_err()
    {
        tracing::debug!("tracing subscriber already initialized");
    }
}
