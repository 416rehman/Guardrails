// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A small runtime owned by a network back end (`kms_client_threads` workers), so the
//! synchronous `KeyPort` can be called from any thread, concurrently, and a runtime that
//! cannot start fails construction.

use std::future::Future;
use std::sync::mpsc;

use tokio::runtime::Runtime;

use grdr_ports::KeyError;

pub(crate) struct ClientRuntime {
    runtime: Option<Runtime>,
}

impl ClientRuntime {
    pub(crate) fn new(thread_name: &str, threads: u32) -> Result<Self, KeyError> {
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
        })
    }

    /// Runs `work` on the runtime and waits for it on the calling (blocking) thread.
    pub(crate) fn run<F>(&self, work: F) -> Result<F::Output, KeyError>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let runtime = self.runtime.as_ref().ok_or_else(stopped)?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        runtime.spawn(async move {
            // The receiver is gone only when the caller stopped waiting; nothing is lost.
            drop(reply_tx.send(work.await));
        });
        reply_rx.recv().map_err(|_| stopped())
    }
}

impl Drop for ClientRuntime {
    /// Shuts the runtime down without blocking, so dropping is safe on an async thread too.
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

fn stopped() -> KeyError {
    KeyError::unavailable(
        "The Keys back end client stopped.",
        "Restart the server; the client runtime shut down.",
    )
}
