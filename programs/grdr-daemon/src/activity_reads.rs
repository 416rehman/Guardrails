// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! `ReadActivity`: Activity reads for the local console over the receipts of the calling OS
//! account only (D-42), so on a shared machine one account never sees another's agents.

use grdr_store_local::activity_local::read_for_account;
use grdr_wire::messages::{LocalRequestFrame, LocalResponseFrame};

use crate::local_dispatch::{local_err, local_ok};
use crate::p8_scrub::scrub_p8_text;
use crate::state::{CallerPrincipal, DaemonState, now_wall};

const CODE_LOCAL_REFUSED: &str = "GRDR-DAEM-0004";
const CODE_LOCAL_STATE: &str = "GRDR-DAEM-0002";

/// Runs the read on a read-only recorder connection, so the daemon's state is held only while
/// that connection opens and never while the read scans.
pub(crate) fn handle(
    req: &LocalRequestFrame,
    state: &DaemonState,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    let Some(owner) = caller.account_key() else {
        return local_err(
            req,
            CODE_LOCAL_REFUSED,
            "Activity reads need a caller the operating system identifies.",
        );
    };
    let reader = {
        let Ok(guard) = state.inner.lock() else {
            return local_err(req, CODE_LOCAL_STATE, "state lock poisoned");
        };
        guard.recorder.open_reader()
    };
    let reader = match reader {
        Ok(reader) => reader,
        Err(err) => return local_err(req, CODE_LOCAL_STATE, &scrub_p8_text(&err.to_string())),
    };
    let now_ms = now_wall().as_millisecond();
    match read_for_account(&reader, &owner, req.argument.trim(), &req.payload, now_ms) {
        Ok(bytes) => local_ok(req, "activity", bytes, None),
        Err(err) => local_err(req, &err.coded.code, &scrub_p8_text(&err.coded.message)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::indexing_slicing)]

    use grdr_model::InstallProfile;
    use grdr_proto::api::activity::{
        GetEventRequest, Lens, RelativeWindow, SearchEventsRequest, SearchEventsResponse, lens,
    };
    use grdr_proto::buffa::Message;
    use grdr_wire::messages::{
        DecideRequestFrame, LocalCommandKind, WireActionClass, WireControlPoint, WireVerdict,
    };

    use super::*;
    use crate::decision_outcome::EngineOutcome;
    use crate::local_dispatch::dispatch_local_command;
    use crate::receipt_audit::{now_wall_checked, record_decision_audit};
    use crate::types::Containment;

    fn principal(uid: Option<u32>) -> CallerPrincipal {
        CallerPrincipal {
            uid,
            windows_sid: uid.map(|u| format!("S-1-5-21-7-8-9-{u}")),
            containment: Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        }
    }

    fn decide(state: &DaemonState, attempt: &str, who: &CallerPrincipal) {
        let mut guard = state.inner.lock().expect("lock");
        let now = now_wall_checked().expect("clock");
        record_decision_audit(
            &mut guard,
            attempt,
            &DecideRequestFrame {
                request_id: format!("req-{attempt}"),
                session_id: format!("sess-{attempt}"),
                agent: "claude-code".to_owned(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::Exec as i32,
                target: "bash".to_owned(),
                command_line: "ls".to_owned(),
                ..DecideRequestFrame::default()
            },
            EngineOutcome {
                verdict: WireVerdict::Allow,
                rule_id: String::new(),
                reason: "allowed".to_owned(),
                labels: Vec::new(),
                floor_fallback: false,
                degraded_reason: String::new(),
                consumed_grant_ids: Vec::new(),
                authored_records: Vec::new(),
                approval: None,
                approval_denied: false,
            },
            now,
            who.clone(),
            crate::types::DecisionOrigin::Interactive,
        )
        .expect("receipt");
    }

    fn read(
        state: &DaemonState,
        who: &CallerPrincipal,
        method: &str,
        payload: Vec<u8>,
    ) -> LocalResponseFrame {
        dispatch_local_command(
            &LocalRequestFrame {
                request_id: "activity".to_owned(),
                kind: LocalCommandKind::ReadActivity as i32,
                argument: method.to_owned(),
                payload,
                limit: 0,
            },
            state,
            false,
            who,
        )
    }

    #[test]
    fn each_account_reads_only_its_own_activity() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-activity-owner-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .expect("daemon state");
        let alice = principal(Some(1000));
        let bob = principal(Some(1001));
        decide(&state, "att-alice", &alice);
        decide(&state, "att-bob", &bob);

        let search = SearchEventsRequest {
            lens: Lens {
                window: Some(lens::Window::from(RelativeWindow {
                    seconds: 3_600,
                    ..Default::default()
                })),
                ..Lens::default()
            }
            .into(),
            ..SearchEventsRequest::default()
        }
        .encode_to_vec();
        for (who, own, other) in [
            (&alice, "att-alice", "att-bob"),
            (&bob, "att-bob", "att-alice"),
        ] {
            let reply = read(&state, who, "SearchEvents", search.clone());
            assert!(reply.ok, "{}", reply.message);
            let events = SearchEventsResponse::decode_from_slice(reply.payload.as_slice())
                .expect("decode")
                .events;
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].event_id, own);
            let get = GetEventRequest {
                id: other.to_owned(),
                ..GetEventRequest::default()
            };
            let refused = read(&state, who, "GetEvent", get.encode_to_vec());
            assert!(!refused.ok, "another account's event is not found");
            assert_eq!(refused.error_code, "GRDR-ACTIVITY-0008");
        }

        let anonymous = read(&state, &principal(None), "SearchEvents", search);
        assert!(!anonymous.ok);
        assert_eq!(anonymous.error_code, CODE_LOCAL_REFUSED);
        drop(state);
        let _ = std::fs::remove_dir_all(base);
    }
}
