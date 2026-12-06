// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Stopping the server: a stop signal (SIGTERM or SIGINT, or a console close, Ctrl+C or
//! system shutdown on Windows) stops the listeners accepting, lets open requests finish
//! for a bounded time, and then the caller frees the event-store lease.

use std::future::Future;
use std::io;
use std::time::Duration;

use tokio::sync::watch;
use tracing::{info, warn};

/// Tells every listener to stop accepting connections.
pub(crate) struct Shutdown {
    stop: watch::Sender<bool>,
}

impl Shutdown {
    pub(crate) fn new() -> Self {
        Self {
            stop: watch::channel(false).0,
        }
    }

    /// Completes once a stop has been requested.
    pub(crate) fn requested(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut stop = self.stop.subscribe();
        async move {
            let _ = stop.wait_for(|stopping| *stopping).await;
        }
    }

    fn trigger(&self) {
        self.stop.send_replace(true);
    }

    /// Runs the listeners until they fail or a stop signal arrives; after a signal, open
    /// requests get `drain` to finish.
    pub(crate) async fn serve<F, T>(&self, servers: F, drain: Duration) -> io::Result<()>
    where
        F: Future<Output = io::Result<T>>,
    {
        self.serve_until(servers, stop_signal(), drain).await
    }

    async fn serve_until<F, T, S>(&self, servers: F, signal: S, drain: Duration) -> io::Result<()>
    where
        F: Future<Output = io::Result<T>>,
        S: Future<Output = io::Result<()>>,
    {
        tokio::pin!(servers);
        tokio::select! {
            result = &mut servers => result.map(|_| ()),
            signal = signal => {
                signal?;
                info!("Stop requested; draining the listeners");
                self.trigger();
                match tokio::time::timeout(drain, &mut servers).await {
                    Ok(result) => result.map(|_| ()),
                    Err(_) => {
                        warn!("Open requests did not finish in time; stopping anyway");
                        Ok(())
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
async fn stop_signal() -> io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    Ok(())
}

#[cfg(windows)]
async fn stop_signal() -> io::Result<()> {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_shutdown};
    let mut interrupt = ctrl_c()?;
    let mut brk = ctrl_break()?;
    let mut close = ctrl_close()?;
    let mut shutdown = ctrl_shutdown()?;
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = brk.recv() => {}
        _ = close.recv() => {}
        _ = shutdown.recv() => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_stop_signal_stops_the_listeners_and_waits_for_them() {
        let shutdown = Shutdown::new();
        let stopped = shutdown.requested();
        let listener = async move {
            stopped.await;
            Ok::<_, io::Error>("drained")
        };
        let result = shutdown
            .serve_until(listener, async { Ok(()) }, Duration::from_secs(5))
            .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn a_listener_that_never_drains_is_abandoned_after_the_drain_time() {
        let shutdown = Shutdown::new();
        let started = std::time::Instant::now();
        let result = shutdown
            .serve_until(
                std::future::pending::<io::Result<()>>(),
                async { Ok(()) },
                Duration::from_millis(50),
            )
            .await;
        assert!(result.is_ok());
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
