// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A small runtime owned by a network back end (`kms_client_threads` workers), so the
//! synchronous `KeyPort` can be called from any thread, concurrently, and a runtime that
//! cannot start fails construction. Every call runs under one deadline that covers the whole
//! future, credential lookups included, so a slow token endpoint cannot hold a caller (and the
//! organisation's single-flight lock) for longer than the configured timeouts.

use std::future::Future;
use std::sync::mpsc;
use std::time::Duration;

use tokio::runtime::Runtime;

use grdr_ports::KeyError;

pub(crate) struct ClientRuntime {
    runtime: Option<Runtime>,
    deadline: Duration,
}

/// Why a call produced no output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunError {
    /// The runtime shut down.
    Stopped,
    /// The call did not finish within the deadline.
    TimedOut,
}

impl ClientRuntime {
    /// A runtime with `threads` workers whose calls must finish within `deadline`.
    pub(crate) fn new(
        thread_name: &str,
        threads: u32,
        deadline: Duration,
    ) -> Result<Self, KeyError> {
        let threads = usize::try_from(threads).unwrap_or(1).max(1);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads)
            .thread_name(thread_name)
            .enable_all()
            .build()
            .map_err(|e| {
                KeyError::unavailable(
                    format!("Cannot start the Keys back end client runtime: {e}"),
                    "Check the server's thread limits.",
                )
            })?;
        Ok(Self {
            runtime: Some(runtime),
            deadline,
        })
    }

    /// Runs `work` on the runtime and waits for it on the calling (blocking) thread.
    pub(crate) fn run<F>(&self, work: F) -> Result<F::Output, RunError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let runtime = self.runtime.as_ref().ok_or(RunError::Stopped)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        let deadline = self.deadline;
        runtime.spawn(async move {
            let reply = tokio::time::timeout(deadline, work)
                .await
                .map_err(|_| RunError::TimedOut);
            // The receiver is gone only when the caller stopped waiting; nothing is lost.
            drop(reply_tx.send(reply));
        });
        reply_rx.recv().map_err(|_| RunError::Stopped)?
    }
}

/// The deadline of one call: the connect plus the request timeout.
pub(crate) fn call_deadline(connect_timeout_ms: u64, request_timeout_ms: u64) -> Duration {
    Duration::from_millis(connect_timeout_ms.saturating_add(request_timeout_ms))
}

impl Drop for ClientRuntime {
    /// Shuts the runtime down without blocking, so dropping is safe on an async thread too.
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl RunError {
    pub(crate) fn into_key_error(self, service: &str) -> KeyError {
        match self {
            Self::Stopped => KeyError::unavailable(
                format!("The {service} client stopped."),
                "Restart the server; the client runtime shut down.",
            ),
            Self::TimedOut => KeyError::unavailable(
                format!("{service} did not answer in time."),
                "Check that the service and the server's credential source are reachable; \
                 server.keys.kms_connect_timeout_ms plus kms_request_timeout_ms bound each call.",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_that_outlives_the_deadline_fails() {
        let runtime = ClientRuntime::new("grdr-keys-test", 1, call_deadline(20, 20)).unwrap();
        let slow = runtime.run(async { tokio::time::sleep(Duration::from_secs(30)).await });
        assert_eq!(slow, Err(RunError::TimedOut));
        assert_eq!(runtime.run(async { 7 }), Ok(7));
    }
}
