// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Replays state-log erasures into a restored directory through the event lake's own
//! erasure, so a restored backup never brings back what was erased after it was taken.

use std::path::Path;

use grdr_model::CodedError;
use grdr_ports::{EventsPort, OrgId, SingleCtx};
use grdr_server_config::backup::{StateLogApplier, StateLogRecord};

use crate::server_lake::open_lake;

pub struct LakeErasureReplay;

impl StateLogApplier for LakeErasureReplay {
    fn apply(&self, staged_dir: &Path, record: &StateLogRecord) -> Result<(), CodedError> {
        let StateLogRecord::SessionContentKeyDestruction {
            organisation_id,
            root_session_id,
            reason,
            erased_at_ms,
            ..
        } = record;
        let lake = open_lake(staged_dir)?;
        let ctx = SingleCtx::new(OrgId::new(organisation_id.as_str())?);
        lake.erase_session(&ctx, root_session_id, reason, *erased_at_ms)
            .map(|_| ())
    }
}
