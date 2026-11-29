// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{OnceLock, mpsc};

use grdr_crypto::SigningKeypair;
use jiff::Timestamp;
use tokio::runtime::{Handle, Runtime, RuntimeFlavor};

use crate::egress::EgressPolicy;
use crate::sinks::{DeliveryOutcome, HttpExportConfig, deliver_webhook_ed25519};
use crate::{ExportError, ExportSink, SignedExportBundle};

type ExportBridgeTx = mpsc::Sender<Box<dyn FnOnce() + Send>>;
static SHARED_EXPORT_RT: OnceLock<Result<Runtime, String>> = OnceLock::new();
static CURRENT_THREAD_BRIDGE: OnceLock<Result<ExportBridgeTx, String>> = OnceLock::new();

#[derive(Clone)]
pub struct LiveWebhookSink {
    pub sink_id: String,
    pub endpoint_url: String,
    pub egress: EgressPolicy,
    pub signing_key: SigningKeypair,
}

impl std::fmt::Debug for LiveWebhookSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveWebhookSink")
            .field("sink_id", &self.sink_id)
            .field("egress", &self.egress)
            .field("signing_key_id", &self.signing_key.key_id())
            .finish()
    }
}

impl ExportSink for LiveWebhookSink {
    fn sink_name(&self) -> &'static str {
        "live-webhook-export-sink"
    }

    fn emit_bundle(&mut self, bundle: &SignedExportBundle) -> Result<(), ExportError> {
        let cfg = HttpExportConfig {
            endpoint_url: self.endpoint_url.clone(),
            egress: self.egress.clone(),
            extra_headers: BTreeMap::new(),
        };
        let body =
            serde_json::to_string(bundle).map_err(|e| ExportError::Serialization(e.to_string()))?;
        let bundle_id = bundle.bundle_id.clone();
        let now_secs = Timestamp::now().as_second();
        let keypair = self.signing_key.clone();

        let outcome = run_blocking_export(async move {
            deliver_webhook_ed25519(&cfg, &bundle_id, &body, &keypair, now_secs).await
        })?;
        match outcome {
            DeliveryOutcome::Delivered { .. } => Ok(()),
            DeliveryOutcome::RetryableFailure { reason, .. }
            | DeliveryOutcome::Deferred { reason, .. }
            | DeliveryOutcome::DeadLetter { reason, .. }
            | DeliveryOutcome::PartialSuccessRejected { reason, .. } => {
                Err(ExportError::SinkUnavailable(reason))
            }
        }
    }
}

fn run_blocking_export<F, T>(fut: F) -> Result<T, ExportError>
where
    F: Future<Output = Result<T, ExportError>> + Send + 'static,
    T: Send + 'static,
{
    if let Ok(handle) = Handle::try_current() {
        if handle.runtime_flavor() == RuntimeFlavor::MultiThread {
            return tokio::task::block_in_place(|| handle.block_on(fut));
        }
        let sender_res = CURRENT_THREAD_BRIDGE.get_or_init(|| {
            let (tx, rx) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
            std::thread::Builder::new()
                .name("grdr-export-sync".to_owned())
                .spawn(move || {
                    for job in rx {
                        job();
                    }
                })
                .map(|_| tx)
                .map_err(|e| format!("shared export worker thread failed: {e}"))
        });
        let sender = sender_res
            .as_ref()
            .map_err(|e| ExportError::SinkUnavailable(e.clone()))?;
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        sender
            .send(Box::new(move || {
                let res = match shared_export_runtime() {
                    Ok(rt) => rt.block_on(fut),
                    Err(e) => Err(e),
                };
                if let Err(err) = done_tx.send(res) {
                    drop(err);
                }
            }))
            .map_err(|_| {
                ExportError::SinkUnavailable("shared export runtime worker stopped".to_owned())
            })?;
        return done_rx.recv().map_err(|_| {
            ExportError::SinkUnavailable("shared export runtime worker aborted".to_owned())
        })?;
    }
    shared_export_runtime()?.block_on(fut)
}

fn shared_export_runtime() -> Result<&'static Runtime, ExportError> {
    let res = SHARED_EXPORT_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| format!("shared export runtime init failed: {e}"))
    });
    res.as_ref()
        .map_err(|e| ExportError::SinkUnavailable(e.clone()))
}
