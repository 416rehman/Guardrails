// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Control-plane request handlers for `grdr-engine` (`snapshot_sync`, `trust_keys_sync`,
//! `intel_packs_sync`, workspace baseline binding, and quarantined child spawning).

use grdr_wire::messages::LocalRequestFrame;

use crate::pipeline::StatelessEngine;
use crate::types::{
    BindWorkspaceBaselineEnvelope, EngineError, IntelPacksSyncEnvelope, LOCAL_CMD_BIND_BASELINE,
    LOCAL_CMD_INTEL_PACKS_SYNC, LOCAL_CMD_ISSUE_DECLASSIFICATION_GRANT, LOCAL_CMD_SNAPSHOT_EXPORT,
    LOCAL_CMD_SNAPSHOT_SYNC, LOCAL_CMD_SPAWN_QUARANTINED_CHILD, LOCAL_CMD_TRUST_KEYS_SYNC,
    SnapshotRestoreEnvelope, SpawnQuarantinedChildEnvelope, TrustKeysSyncEnvelope,
};

pub(crate) fn handle_control_request(
    engine: &mut StatelessEngine,
    req: &LocalRequestFrame,
    now_wall: jiff::Timestamp,
) -> Result<(String, Vec<u8>), EngineError> {
    match req.argument.as_str() {
        LOCAL_CMD_SNAPSHOT_SYNC => {
            let env: SnapshotRestoreEnvelope =
                serde_json::from_slice(&req.payload).map_err(|e| {
                    EngineError::InvalidBundle(format!("decode control snapshot_sync: {e}"))
                })?;
            Ok((engine.sync_snapshot(env, now_wall)?.to_owned(), Vec::new()))
        }
        LOCAL_CMD_SNAPSHOT_EXPORT => {
            let bytes = engine.export_persisted_snapshot_json()?;
            Ok(("exported".to_owned(), bytes))
        }
        LOCAL_CMD_TRUST_KEYS_SYNC => {
            let env: TrustKeysSyncEnvelope = serde_json::from_slice(&req.payload).map_err(|e| {
                EngineError::InvalidBundle(format!("decode control trust_keys_sync: {e}"))
            })?;
            Ok((engine.sync_trust_keys(env), Vec::new()))
        }
        LOCAL_CMD_INTEL_PACKS_SYNC => sync_intel_packs(engine, &req.payload),
        LOCAL_CMD_SPAWN_QUARANTINED_CHILD => {
            let env: SpawnQuarantinedChildEnvelope =
                serde_json::from_slice(&req.payload).map_err(|e| {
                    EngineError::InvalidBundle(format!(
                        "decode control spawn_quarantined_child: {e}"
                    ))
                })?;
            let child = engine.spawn_quarantined_child(env, now_wall)?;
            let encoded = serde_json::to_vec(&child).map_err(|e| {
                EngineError::ProtocolError(format!("encode quarantined child: {e}"))
            })?;
            Ok((
                format!(
                    "Spawned quarantined child session `{}`.",
                    child.child_session_id
                ),
                encoded,
            ))
        }
        LOCAL_CMD_BIND_BASELINE => {
            let env: BindWorkspaceBaselineEnvelope =
                serde_json::from_slice(&req.payload).map_err(|e| {
                    EngineError::InvalidBundle(format!(
                        "decode control bind_workspace_baseline: {e}"
                    ))
                })?;
            Ok((engine.bind_workspace_baseline(env, now_wall)?, Vec::new()))
        }
        LOCAL_CMD_ISSUE_DECLASSIFICATION_GRANT => {
            let grant: grdr_core::session::taint::DigestDeclassificationGrant =
                serde_json::from_slice(&req.payload).map_err(|e| {
                    EngineError::InvalidBundle(format!(
                        "decode control issue_declassification_grant: {e}"
                    ))
                })?;
            Ok((
                engine.issue_declassification_grant(grant, now_wall)?,
                Vec::new(),
            ))
        }
        other => Err(EngineError::ProtocolError(format!(
            "unsupported engine control request `{other}`"
        ))),
    }
}

fn sync_intel_packs(
    engine: &mut StatelessEngine,
    payload: &[u8],
) -> Result<(String, Vec<u8>), EngineError> {
    let env: IntelPacksSyncEnvelope = serde_json::from_slice(payload).map_err(|_| {
        EngineError::InvalidBundle("intel_packs_sync payload is malformed".to_owned())
    })?;
    let report = engine.sync_org_intel(&env.packs);
    let encoded = serde_json::to_vec(&report).map_err(|_| {
        EngineError::InvalidBundle("intel_packs_sync report could not be encoded".to_owned())
    })?;
    let message = format!(
        "Loaded {} organisation intel pack(s), refused {}.",
        report.loaded,
        report.refused.len()
    );
    Ok((message, encoded))
}
