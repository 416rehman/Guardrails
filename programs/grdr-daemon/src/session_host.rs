// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Refuses to start enforcement on a Windows host that serves several people at once, and leaves
//! the reason where the tray and `grdr doctor` read it (`docs/design/08` R14).

use std::path::Path;

use grdr_peer_os::win_session_host::{MultiSessionReason, SessionHostError};
use grdr_wire::host_refusal::{HostRefusal, clear_host_refusal, write_host_refusal};

use crate::DaemonError;

/// Checks this host against the multi-session rule; see [`refuse_multi_session_host_with`].
pub(crate) fn refuse_multi_session_host(state_dir: &Path) -> Result<(), DaemonError> {
    refuse_multi_session_host_with(
        grdr_peer_os::win_session_host::detect_multi_session_host,
        state_dir,
    )
}

/// A multi-session host is refused with a coded error that is also written to `state_dir`; any
/// other host clears an earlier record. A host that cannot be read is refused too.
pub(crate) fn refuse_multi_session_host_with(
    detect: impl FnOnce() -> Result<Option<MultiSessionReason>, SessionHostError>,
    state_dir: &Path,
) -> Result<(), DaemonError> {
    let detected = detect().map_err(|err| DaemonError::InitFailed(err.to_string()))?;
    let Some(reason) = detected else {
        if let Err(err) = clear_host_refusal(state_dir) {
            tracing::warn!(error = %err, "could not remove the earlier host refusal record");
        }
        return Ok(());
    };
    let refusal = DaemonError::UnsupportedHost(reason.describe());
    if let Some(record) = HostRefusal::from_coded_message(&refusal.to_string())
        && let Err(err) = write_host_refusal(state_dir, &record)
    {
        tracing::warn!(error = %err, "could not record the host refusal for the tray and doctor");
    }
    Err(refusal)
}

#[cfg(test)]
mod tests {
    use grdr_wire::host_refusal::read_host_refusal;

    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "grdr-session-host-{tag}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn a_multi_session_host_is_refused_with_a_coded_record_that_a_later_start_clears() {
        let dir = scratch("refuse");
        let err = refuse_multi_session_host_with(
            || Ok(Some(MultiSessionReason::MultiSessionEdition)),
            &dir,
        )
        .expect_err("refused");
        assert!(matches!(err, DaemonError::UnsupportedHost(_)));
        let record = read_host_refusal(&dir).expect("record written");
        assert_eq!(record.code, "GRDR-DAEM-0023");
        assert!(record.detail.contains("multi-session Windows edition"));

        assert_eq!(refuse_multi_session_host_with(|| Ok(None), &dir), Ok(()));
        assert_eq!(read_host_refusal(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_server_hosts_name_their_role() {
        let dir = scratch("terminal");
        let err =
            refuse_multi_session_host_with(|| Ok(Some(MultiSessionReason::TerminalServer)), &dir)
                .expect_err("refused");
        assert!(err.to_string().contains("Remote Desktop Session Host"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_host_that_cannot_be_read_is_refused_without_a_record() {
        let dir = scratch("unreadable");
        let err = refuse_multi_session_host_with(
            || Err(SessionHostError::Query("probe failed".to_owned())),
            &dir,
        )
        .expect_err("refused");
        assert!(matches!(err, DaemonError::InitFailed(_)));
        assert_eq!(read_host_refusal(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
