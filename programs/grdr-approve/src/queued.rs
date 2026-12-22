// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Instant;

use grdr_approve::decision::ApproveReport;
use grdr_approve::error::ApproveError;
use grdr_approve::grant_flow::{ensure_statement_unexpired, is_valid_challenge_token};
use grdr_approve::ipc::{LiveDaemonClient, LocalDaemonClient};
use grdr_approve::os_presence::{EvidenceRequest, StepUpEvidence};
use grdr_approve::os_surface::ApprovalSurface;
use grdr_approve::prompt::{
    ApprovalKind, CanonicalApprovalPrompt, DecisionStatus, PromptInput, RequiredGrade,
    action_class_label, build_prompt,
};
use grdr_model::{
    ApprovalGrade, ApprovalRequest, ApprovalState, GrantScope, InstallProfile, LocalApproval,
    LocalClickApproval, receipt_target_fingerprint,
};
use grdr_os_clock::{Clock, SystemClock};
use grdr_ui_model::{ApprovalChoice, detect_locale, locale_from_tag};
use grdr_wire::approval::ApprovalStatement;
use grdr_wire::approval_frames::{QueuedApprovalChallenge, QueuedApprovalProof};
use grdr_wire::messages::{
    AnswerApprovalFrame, ApprovalAnswer, GetApprovalFrame, LocalCommandKind,
};
use grdr_wire::peer_auth::Profile;

#[cfg(feature = "dev")]
use crate::dev_preview;
use crate::{Cli, approval_surface};

const MILLIS_PER_SECOND: u64 = 1_000;

enum QueuedChallenge {
    None,
    Prepared {
        statement: Box<ApprovalStatement>,
        prepared_at: Instant,
    },
}

fn can_approve_for_profile(profile: Profile, grade: ApprovalGrade) -> bool {
    matches!(
        (profile, grade),
        (Profile::User | Profile::Inherited, ApprovalGrade::G0)
            | (Profile::Protected, ApprovalGrade::G1)
    )
}

fn ensure_queued_challenge_valid(
    request: &ApprovalRequest,
    statement: &ApprovalStatement,
    prepared_at: Instant,
    step_up_timeout_s: u64,
) -> Result<(), ApproveError> {
    ensure_statement_unexpired(statement, prepared_at, step_up_timeout_s)?;
    let now = SystemClock::new()
        .now_wall()
        .map_err(|err| ApproveError::DaemonIpc(err.to_string()))?;
    if !matches!(
        request.state,
        ApprovalState::Pending { expires_at } if expires_at > now
    ) {
        return Err(ApproveError::StepUpFailed(
            "approval challenge expired before verification".to_owned(),
        ));
    }
    Ok(())
}

fn queue_command<T: serde::de::DeserializeOwned>(
    client: &dyn LocalDaemonClient,
    local_endpoint: Option<&str>,
    profile: Profile,
    kind: LocalCommandKind,
    payload: Vec<u8>,
) -> Result<T, ApproveError> {
    let reply = client.send_command(profile, local_endpoint, kind, String::new(), payload, 0)?;
    if !reply.ok {
        return Err(ApproveError::DeniedOrInvalid(format!(
            "{}: {}",
            reply.error_code, reply.message
        )));
    }
    serde_json::from_slice(&reply.payload).map_err(|e| ApproveError::DaemonIpc(e.to_string()))
}

pub(super) fn run_queued(
    cli: &Cli,
    profile: Profile,
    id: &str,
) -> Result<ApproveReport, ApproveError> {
    let surface = approval_surface(cli);
    run_queued_with_surface(cli, profile, id, &surface)
}

fn run_queued_with_surface(
    cli: &Cli,
    profile: Profile,
    id: &str,
    surface: &dyn ApprovalSurface,
) -> Result<ApproveReport, ApproveError> {
    run_queued_with_client(cli, profile, id, surface, &LiveDaemonClient)
}

fn run_queued_with_client(
    cli: &Cli,
    profile: Profile,
    id: &str,
    surface: &dyn ApprovalSurface,
    client: &dyn LocalDaemonClient,
) -> Result<ApproveReport, ApproveError> {
    let endpoint = cli.local_endpoint.as_deref();
    if profile == Profile::Protected && endpoint.is_some() {
        return Err(ApproveError::DeniedOrInvalid(
            "Protected profile prohibits local endpoint overrides".to_owned(),
        ));
    }
    let mut approval: LocalApproval = queue_command(
        client,
        endpoint,
        profile,
        LocalCommandKind::GetApproval,
        GetApprovalFrame::request_payload(id.to_owned()),
    )?;
    if approval.request.id != id {
        return Err(ApproveError::DaemonIpc(
            "The approval reference changed.".to_owned(),
        ));
    }
    let now = SystemClock::new()
        .now_wall()
        .map_err(|err| ApproveError::DaemonIpc(err.to_string()))?;
    let now_s = now.as_second();
    if !matches!(
        approval.request.state,
        ApprovalState::Pending { expires_at } if expires_at > now
    ) {
        return Err(ApproveError::DeniedOrInvalid(
            "This approval is no longer waiting.".to_owned(),
        ));
    }
    let limits = grdr_wire::limits::embedded_limits()
        .map_err(|err| ApproveError::DaemonIpc(err.to_string()))?;
    let challenge = if approval.click_approval == LocalClickApproval::RequiresUserPresence {
        if !can_approve_for_profile(profile, approval.request.required_grade) {
            return Err(ApproveError::StepUpFailed(
                "Approval grade does not match the active profile.".to_owned(),
            ));
        }
        let prepared_at = Instant::now();
        let prepared: QueuedApprovalChallenge = queue_command(
            client,
            endpoint,
            profile,
            LocalCommandKind::PrepareQueuedApproval,
            GetApprovalFrame::request_payload(id.to_owned()),
        )?;
        let request = &approval.request;
        let statement = &prepared.statement;
        const MAX_CLOCK_SKEW_S: i64 = 60;
        let issued_s = i64::try_from(statement.issued_at_unix_ms.checked_div(1_000).unwrap_or(0))
            .unwrap_or(i64::MAX);
        let max_ttl_s = i64::try_from(limits.once_grant_ttl_s).unwrap_or(i64::MAX);
        let valid_issued = issued_s <= now_s.saturating_add(MAX_CLOCK_SKEW_S)
            && issued_s.saturating_add(MAX_CLOCK_SKEW_S) >= now_s
            && issued_s.saturating_add(MAX_CLOCK_SKEW_S) >= request.requested_at.as_second();
        let valid_expiry = statement.expires_at.is_some_and(|exp| {
            exp > now
                && exp > request.requested_at
                && exp.as_second() > issued_s
                && exp.as_second().saturating_sub(issued_s) <= max_ttl_s
                && exp.as_second()
                    <= now_s
                        .saturating_add(max_ttl_s)
                        .saturating_add(MAX_CLOCK_SKEW_S)
        });
        let valid_digest =
            statement
                .action_digest
                .split_once(':')
                .is_some_and(|(digest, context)| {
                    digest == approval.action_digest
                        && context.len() == 64
                        && context.bytes().all(|b| b.is_ascii_hexdigit())
                });
        if statement.purpose != grdr_wire::approval::StatementPurpose::Grant
            || statement.request_id != request.id
            || statement.rule_id != request.rule_id
            || statement.device_id != request.device_id
            || statement.session_id != request.session_id
            || statement.receipt_id != request.receipt_id
            || statement.action_class != request.action_class
            || statement.grade != request.required_grade
            || !can_approve_for_profile(profile, statement.grade)
            || statement.scope != GrantScope::Once
            || statement.remaining_uses != Some(1)
            || statement.summary != request.reason
            || !is_valid_challenge_token(&statement.receipt_id)
            || !is_valid_challenge_token(&statement.daemon_challenge)
            || prepared.target.trim().is_empty()
            || !valid_issued
            || !valid_expiry
            || statement.target_pattern != receipt_target_fingerprint(&prepared.target)
            || !valid_digest
        {
            return Err(ApproveError::DaemonIpc(
                "Approval changed while preparing the prompt.".to_owned(),
            ));
        }
        approval.request.target = prepared.target;
        QueuedChallenge::Prepared {
            statement: Box::new(prepared.statement),
            prepared_at,
        }
    } else {
        QueuedChallenge::None
    };
    let request_snapshot = approval.request.clone();
    let prompt = queued_prompt(cli, profile, approval)?;
    #[cfg(feature = "dev")]
    if let Some(report) = dev_preview(cli, &prompt)? {
        return Ok(report);
    }
    let choice = surface.present_prompt(&prompt)?;
    let answer = match choice {
        ApprovalChoice::Deny => ApprovalAnswer::Deny,
        ApprovalChoice::AllowOnce if prompt.choices.contains(&choice) => {
            ApprovalAnswer::ApproveOnce
        }
        _ => {
            return Err(ApproveError::DeniedOrInvalid(
                "This decision is unavailable for the required grade.".to_owned(),
            ));
        }
    };
    let proof = if answer == ApprovalAnswer::ApproveOnce {
        let QueuedChallenge::Prepared {
            statement,
            prepared_at,
        } = challenge
        else {
            return Err(ApproveError::StepUpFailed(
                "no proof without a daemon challenge: missing prepared challenge".to_owned(),
            ));
        };
        ensure_queued_challenge_valid(
            &request_snapshot,
            &statement,
            prepared_at,
            limits.step_up_timeout_s,
        )?;
        let StepUpEvidence::Signed(proof) = surface.collect_evidence(&EvidenceRequest {
            grade: RequiredGrade::G1UserPresence,
            install_profile: prompt.install_profile,
            statement: &statement,
            timeout_ms: limits.step_up_timeout_s.saturating_mul(MILLIS_PER_SECOND),
        })?
        else {
            return Err(ApproveError::StepUpFailed(
                "This approval needs verified user presence.".to_owned(),
            ));
        };
        ensure_queued_challenge_valid(
            &request_snapshot,
            &statement,
            prepared_at,
            limits.step_up_timeout_s,
        )?;
        serde_json::to_vec(&QueuedApprovalProof {
            daemon_challenge: statement.daemon_challenge,
            proof,
        })
        .map_err(|err| ApproveError::DaemonIpc(err.to_string()))?
    } else {
        Vec::new()
    };
    let updated: LocalApproval = queue_command(
        client,
        endpoint,
        profile,
        LocalCommandKind::AnswerApproval,
        AnswerApprovalFrame::request_payload_with_proof(id.to_owned(), answer, proof),
    )?;
    if updated.request.id != id {
        return Err(ApproveError::DaemonIpc(
            "The approval reference changed.".to_owned(),
        ));
    }
    let (status, grant_id) = match (answer, updated.request.state) {
        (ApprovalAnswer::ApproveOnce, ApprovalState::Approved { grant_id, .. })
            if !grant_id.trim().is_empty() =>
        {
            (DecisionStatus::Approved, Some(grant_id))
        }
        (ApprovalAnswer::Deny, ApprovalState::Denied { .. }) => (DecisionStatus::Denied, None),
        _ => {
            return Err(ApproveError::DaemonIpc(
                "Unexpected approval state.".to_owned(),
            ));
        }
    };
    Ok(ApproveReport {
        status,
        choice,
        grant_id,
        daemon_message: None,
        prompt,
    })
}

fn queued_prompt(
    cli: &Cli,
    profile: Profile,
    approval: LocalApproval,
) -> Result<CanonicalApprovalPrompt, ApproveError> {
    let click_approval = approval.click_approval;
    let requested_by = approval.requested_by;
    let request = approval.request;
    let ApprovalState::Pending { expires_at } = request.state else {
        return Err(ApproveError::DeniedOrInvalid(
            "This approval is no longer waiting.".to_owned(),
        ));
    };
    let grade = match request.required_grade {
        ApprovalGrade::G0 => RequiredGrade::G0Click,
        ApprovalGrade::G1 => RequiredGrade::G1UserPresence,
        ApprovalGrade::G2 => RequiredGrade::G2StepUp,
        ApprovalGrade::G3 => RequiredGrade::G3OutOfBand,
    };
    let locale = cli
        .locale
        .as_deref()
        .and_then(locale_from_tag)
        .unwrap_or_else(detect_locale);
    let mut why = format!(
        "{}\n{}. {}.",
        request.reason,
        grdr_ui_model::approval_grade_label(locale, request.required_grade),
        grdr_ui_model::approval_expiry_label(locale, expires_at),
    );
    why.push_str(match click_approval {
        LocalClickApproval::RequiresUserPresence => " Confirm with the enrolled authenticator.",
        LocalClickApproval::RequiresHigherGrade => {
            " The required grade is unavailable in this prompt."
        }
        LocalClickApproval::RequiresPolicyDecision => {
            " Local approval is unavailable for this policy decision."
        }
        LocalClickApproval::IncompleteTarget => {
            " The full action target could not be shown safely."
        }
        LocalClickApproval::SessionFrozen => {
            " This session is frozen after denied or unanswered approvals."
        }
    });
    let mut prompt = build_prompt(&PromptInput {
        locale,
        kind: ApprovalKind::ApproveAction,
        install_profile: if profile == Profile::Protected {
            InstallProfile::Protected
        } else {
            InstallProfile::User
        },
        managed_org: None,
        request_id: request.id.clone(),
        agent_name: request.agent_name,
        session_id: request.session_id,
        action_class: action_class_label(request.action_class).to_owned(),
        rule_id: request.rule_id,
        rule_title: Some(request.rule_title),
        canonical_call: request.target.clone(),
        target_pattern: request.target,
        why,
        grade,
        mode_change: None,
        server_url: None,
        deployment_fingerprint: None,
    })?;
    prompt.required_grade = grade;
    prompt.challenge_nonce = approval.binding_code;
    prompt.action_digest = approval.action_digest;
    prompt.requested_by = requested_by;
    let can_approve = !prompt.control_chars_stripped
        && click_approval == LocalClickApproval::RequiresUserPresence
        && can_approve_for_profile(profile, request.required_grade);
    let available = |choice| {
        choice == ApprovalChoice::Deny || (can_approve && choice == ApprovalChoice::AllowOnce)
    };
    prompt.choices.retain(|&choice| available(choice));
    prompt.buttons.retain(|button| available(button.choice));
    Ok(prompt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use grdr_approve::prompt::{prompt_notices, prompt_rows};
    use grdr_model::{ActionClass, ApprovalRequest};
    use jiff::Timestamp;

    #[test]
    fn prompt_keeps_the_daemon_reference_and_requires_the_stored_grade() {
        let cli = Cli::try_parse_from(["grdr-approve", "--request", "apr-test"]).unwrap();
        let mut approval = LocalApproval {
            request: ApprovalRequest {
                organisation: None,
                requested_by: None,
                id: "apr-test".to_owned(),
                receipt_id: "rcp-test".to_owned(),
                session_id: "session-test".to_owned(),
                device_id: "device-test".to_owned(),
                device_name: "Workstation".to_owned(),
                agent_name: "Agent".to_owned(),
                action_class: ActionClass::FileRead,
                target: "/work/report.txt".to_owned(),
                rule_id: "file.review".to_owned(),
                rule_title: "Review file reads".to_owned(),
                required_grade: ApprovalGrade::G3,
                reason: "The rule requires approval.".to_owned(),
                requested_at: Timestamp::UNIX_EPOCH,
                state: ApprovalState::Pending {
                    expires_at: Timestamp::MAX,
                },
            },
            action_digest: "stored-digest".to_owned(),
            retry_token: "stored-retry-token".to_owned(),
            binding_code: "abcdef".to_owned(),
            click_approval: LocalClickApproval::RequiresHigherGrade,
            requested_by: grdr_model::RequesterContainment::Standard,
        };
        let prompt = queued_prompt(&cli, Profile::User, approval.clone()).unwrap();
        assert_eq!(prompt.request_id, approval.request.id);
        assert_eq!(prompt.challenge_nonce, approval.binding_code);
        assert_eq!(prompt.action_digest, approval.action_digest);
        assert_eq!(prompt.required_grade, RequiredGrade::G3OutOfBand);
        assert_eq!(prompt.choices, vec![ApprovalChoice::Deny]);

        approval.request.required_grade = ApprovalGrade::G0;
        approval.click_approval = LocalClickApproval::RequiresUserPresence;
        let prompt = queued_prompt(&cli, Profile::User, approval.clone()).unwrap();
        assert!(prompt.choices.contains(&ApprovalChoice::AllowOnce));
        assert!(prompt_notices(&prompt).is_empty());
        assert!(
            prompt_rows(&prompt)
                .iter()
                .all(|r| r.label != "Requested by")
        );

        approval.requested_by = grdr_model::RequesterContainment::Contained;
        let sandboxed_prompt = queued_prompt(&cli, Profile::User, approval).unwrap();
        assert!(
            prompt_rows(&sandboxed_prompt)
                .iter()
                .any(|r| r.label == "Requested by" && r.value == "Sandboxed process")
        );
        assert!(
            prompt_notices(&sandboxed_prompt)
                .iter()
                .any(|n| n.contains("sandboxed process"))
        );
        assert!(
            Cli::try_parse_from([
                "grdr-approve",
                "--request",
                "apr-test",
                "--grade",
                "g0-click"
            ])
            .is_err()
        );
    }

    struct QueuedMockSurface {
        choice: ApprovalChoice,
        presented: std::cell::Cell<bool>,
        key: grdr_crypto::approver_test_keys::TestApproverKey,
    }

    impl ApprovalSurface for QueuedMockSurface {
        fn present_prompt(
            &self,
            _prompt: &CanonicalApprovalPrompt,
        ) -> Result<ApprovalChoice, ApproveError> {
            self.presented.set(true);
            Ok(self.choice)
        }

        fn collect_evidence(
            &self,
            request: &EvidenceRequest<'_>,
        ) -> Result<StepUpEvidence, ApproveError> {
            let sig = self
                .key
                .sign_b64(
                    &request
                        .statement
                        .challenge()
                        .map_err(|e| ApproveError::StepUpFailed(e.to_string()))?,
                )
                .map_err(|e| ApproveError::StepUpFailed(e.to_string()))?;
            Ok(StepUpEvidence::Signed(grdr_wire::approval::StepUpProof {
                method: grdr_wire::approval::VerificationMethod::WindowsHello,
                algorithm: grdr_wire::approval::ProofAlgorithm::EcdsaP256Sha256,
                credential_id: "test-approver".to_owned(),
                signature_b64: sig,
            }))
        }
    }

    #[derive(Clone, Copy)]
    enum QueuedTamper {
        None,
        Grade,
        Purpose,
        RemainingUses,
        MissingExpiry,
        ExcessiveExpiry,
        FutureIssuedAt,
        PastIssuedAt,
        ExpiredChallenge,
        EmptyTarget,
        EmptyChallenge,
        InvalidPolicyContext,
        Summary,
    }

    fn spawn_queued_mock_server(
        tamper: QueuedTamper,
    ) -> (String, std::thread::JoinHandle<Result<(), String>>) {
        use grdr_wire::frame::WirePayload;
        use grdr_wire::messages::{EndpointServiceKind, HandoverStage};
        use grdr_wire::peer_auth::{OsPeerClaims, ServerIdentityPolicy};

        let request_id = "apr-0196a3bc400070008000000000000001".to_owned();
        let target = "/work/secret.txt".to_owned();
        let now = SystemClock::new().now_wall().unwrap();
        let approval = LocalApproval {
            request: grdr_model::ApprovalRequest {
                organisation: None,
                requested_by: None,
                id: request_id.clone(),
                receipt_id: "rcp-queued".to_owned(),
                session_id: "sess-queued".to_owned(),
                device_id: "dev-queued".to_owned(),
                device_name: "Workstation".to_owned(),
                agent_name: "Claude Code".to_owned(),
                action_class: grdr_model::ActionClass::FileRead,
                target: "<redacted-path>".to_owned(),
                rule_id: "file.review".to_owned(),
                rule_title: "Review file reads".to_owned(),
                required_grade: ApprovalGrade::G0,
                reason: "The rule requires approval.".to_owned(),
                requested_at: now,
                state: ApprovalState::Pending {
                    expires_at: now
                        .checked_add(jiff::SignedDuration::from_secs(600))
                        .unwrap(),
                },
            },
            action_digest: "digest-557".to_owned(),
            retry_token: format!("rty_{:032x}", 1u128),
            binding_code: "abcdef".to_owned(),
            click_approval: LocalClickApproval::RequiresUserPresence,
            requested_by: grdr_model::RequesterContainment::Standard,
        };
        let expected_calls = if matches!(tamper, QueuedTamper::None) {
            3
        } else {
            2
        };
        static QUEUED_TEST_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = QUEUED_TEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        #[cfg(windows)]
        let (addr_str, handle) = {
            use grdr_ipc_os::proto_io::ProtoIpcStream;
            use grdr_ipc_os::windows_pipe_server::{
                WindowsNamedPipeAcceptor, WindowsServerPipeStream,
            };
            use grdr_wire::peer_auth::{Evidence, Refusal, accept_deferred_windows};

            let owner_sid = grdr_peer_os::win_peer::current_process_sid().unwrap();
            let sddl = format!("O:{owner_sid}D:(A;;GA;;;OW)(A;;0x00120083;;;AU)S:(ML;;NW;;;ME)");
            let pipe_name = format!(r"\\.\pipe\grdr-user-aprv-{}-{seq}", std::process::id());
            let mut acceptor = WindowsNamedPipeAcceptor::bind(&pipe_name, &sddl).unwrap();
            let handle = std::thread::spawn(move || -> Result<(), String> {
                for step in 0..expected_calls {
                    let link = acceptor
                        .accept(std::time::Duration::from_secs(3))
                        .map_err(|e| e.to_string())?;
                    let connected_at = link.connected_at_100ns();
                    let (pre_claims, proc_hold) =
                        grdr_peer_os::win_peer::read_windows_pipe_client_pre(
                            link.borrowed_handle(),
                        )
                        .map_err(|e| e.to_string())?;
                    let policy = ServerIdentityPolicy {
                        profile: Profile::User,
                        allowed_client_uids: vec![],
                        allowed_windows_sids: vec![pre_claims.peer_sid.clone()],
                        minimum_integrity_rid: 0x2000,
                        reject_app_container: true,
                        require_start_time_before_connect: true,
                        require_open_as_self_pipe_check: true,
                        require_kernel_peer_token: false,
                    };
                    let pending =
                        accept_deferred_windows(ProtoIpcStream::new(link), connected_at, &policy)
                            .map_err(|e| e.to_string())?;
                    let pid = pre_claims.pid;
                    let sid = pre_claims.peer_sid;
                    let (mut chan, _) = pending
                        .first_frame_with_claims(
                            EndpointServiceKind::Local,
                            "sha256:test",
                            1,
                            HandoverStage::Normal,
                            1_048_576,
                            Some(move |s: &mut ProtoIpcStream<WindowsServerPipeStream>| {
                                let verified =
                                    grdr_peer_os::win_peer::verify_windows_pipe_client_post_read(
                                        s.get_ref().borrowed_handle(),
                                        &proc_hold,
                                        pid,
                                        &sid,
                                    )
                                    .map_err(|err| {
                                        Refusal::UnauthenticatedPeer(Evidence::MissingPeerToken {
                                            detail: err.to_string(),
                                        })
                                    })?;
                                Ok(OsPeerClaims::Windows(verified))
                            }),
                        )
                        .map_err(|e| e.to_string())?;
                    let frame = chan.recv_frame().map_err(|e| e.to_string())?;
                    let Some(WirePayload::LocalRequest(req)) = frame.payload else {
                        return Err("expected LocalRequest".into());
                    };
                    handle_queued_step(&approval, &target, tamper, step, req, &mut chan)?;
                }
                Ok(())
            });
            (pipe_name, handle)
        };

        #[cfg(unix)]
        let (addr_str, handle) = {
            use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

            use grdr_ipc_os::LocalEndpointAddress;
            use grdr_ipc_os::proto_io::ProtoIpcStream;
            use grdr_ipc_os::transport::{Acceptor, FixedTimestampSource, IpcDeadline};
            use grdr_ipc_os::unix_domain::UnixDomainAcceptor;
            use grdr_os_clock::{Clock, SystemClock};
            use grdr_wire::endpoint::{PlatformKind, validate_unix_endpoint_path};
            use grdr_wire::peer_auth::accept;

            struct UnixSocketDirGuard(std::path::PathBuf);

            impl Drop for UnixSocketDirGuard {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }

            let platform = if cfg!(target_os = "macos") {
                PlatformKind::MacOs
            } else {
                PlatformKind::Linux
            };
            let dir_name = format!(".ga-{}-{seq}", std::process::id());
            let (sock_dir, sock_path) = ["XDG_RUNTIME_DIR", "HOME"]
                .into_iter()
                .find_map(|key| {
                    let raw = std::env::var_os(key)?;
                    if raw.is_empty() {
                        return None;
                    }
                    let candidate = std::path::PathBuf::from(raw);
                    if !candidate.is_absolute() {
                        return None;
                    }
                    let base = std::fs::canonicalize(&candidate).ok()?;
                    grdr_peer_os::fs_open::check_no_ancestor_symlinks(&base).ok()?;
                    let dir = base.join(&dir_name);
                    let sock = dir.join("l.sock");
                    validate_unix_endpoint_path(&sock, platform).ok()?;
                    Some((dir, sock))
                })
                .expect("private non-/tmp Unix runtime dir within sun_path limit");
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&sock_dir)
                .unwrap();
            std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            grdr_peer_os::fs_open::check_no_ancestor_symlinks(&sock_dir).unwrap();
            let addr_str = sock_path.to_string_lossy().into_owned();
            let acceptor = UnixDomainAcceptor::bind_with_mode(
                LocalEndpointAddress::UnixSocket { path: sock_path },
                0o600,
            )
            .unwrap();
            let handle = std::thread::spawn(move || -> Result<(), String> {
                let _dir_guard = UnixSocketDirGuard(sock_dir);
                let mut acceptor = acceptor;
                let clock = SystemClock::new();
                for step in 0..expected_calls {
                    let now = clock.now_wall().map_err(|e| e.to_string())?;
                    let ts = FixedTimestampSource::new(now);
                    let link = acceptor
                        .accept(IpcDeadline::from_millis_capped(3_000, 3_000), &ts)
                        .map_err(|e| e.to_string())?;
                    let (uid, _) = grdr_peer_os::unix_peer::current_effective_ids()
                        .ok_or_else(|| "uid unavailable".to_string())?;
                    let stamp = grdr_peer_os::unix_peer::UnixConnectStamp {
                        boot_uptime_ms: clock
                            .boot_uptime()
                            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                        wall_unix_us: clock
                            .now_wall()
                            .ok()
                            .and_then(|t| u64::try_from(t.as_microsecond()).ok())
                            .unwrap_or(0),
                    };
                    let hold =
                        grdr_peer_os::unix_peer::read_unix_socket_peer(link.borrowed_fd(), stamp)
                            .map_err(|e| e.to_string())?;
                    let policy = ServerIdentityPolicy {
                        profile: Profile::User,
                        allowed_client_uids: vec![uid, 0],
                        allowed_windows_sids: vec![],
                        minimum_integrity_rid: 0,
                        reject_app_container: false,
                        require_start_time_before_connect: true,
                        require_open_as_self_pipe_check: false,
                        require_kernel_peer_token: true,
                    };
                    let pending = accept(
                        ProtoIpcStream::new(link),
                        &OsPeerClaims::Unix(hold.claims.clone()),
                        stamp.for_platform(),
                        &policy,
                    )
                    .map_err(|e| e.to_string())?;
                    let (mut chan, _) = pending
                        .first_frame(
                            EndpointServiceKind::Local,
                            "sha256:test",
                            1,
                            HandoverStage::Normal,
                            1_048_576,
                        )
                        .map_err(|e| e.to_string())?;
                    let frame = chan.recv_frame().map_err(|e| e.to_string())?;
                    let Some(WirePayload::LocalRequest(req)) = frame.payload else {
                        return Err("expected LocalRequest".into());
                    };
                    handle_queued_step(&approval, &target, tamper, step, req, &mut chan)?;
                }
                Ok(())
            });
            (addr_str, handle)
        };

        (addr_str, handle)
    }

    fn handle_queued_step<L: grdr_ipc_os::proto_io::ProtoTransportIo>(
        approval: &LocalApproval,
        target: &str,
        tamper: QueuedTamper,
        step: usize,
        req: grdr_wire::messages::LocalRequestFrame,
        chan: &mut grdr_wire::peer_auth::AuthenticatedChannel<
            grdr_ipc_os::proto_io::ProtoIpcStream<L>,
        >,
    ) -> Result<(), String> {
        use grdr_wire::frame::{WireFrame, WirePayload};
        use grdr_wire::messages::LocalResponseFrame;
        let kind = LocalCommandKind::try_from(req.kind).map_err(|e| e.to_string())?;
        let payload = match step {
            0 => {
                if kind != LocalCommandKind::GetApproval {
                    return Err(format!("expected GetApproval, got {kind:?}"));
                }
                serde_json::to_vec(approval).map_err(|e| e.to_string())?
            }
            1 => {
                if kind != LocalCommandKind::PrepareQueuedApproval {
                    return Err(format!("expected PrepareQueuedApproval, got {kind:?}"));
                }
                let req = &approval.request;
                let now_s = SystemClock::new()
                    .now_wall()
                    .map_err(|e| e.to_string())?
                    .as_second();
                let prepared_target = if matches!(tamper, QueuedTamper::EmptyTarget) {
                    "   "
                } else {
                    target
                };
                let issued_s = match tamper {
                    QueuedTamper::FutureIssuedAt => 4_070_908_800_i64,
                    QueuedTamper::PastIssuedAt => now_s.saturating_sub(300),
                    _ => now_s,
                };
                let statement = grdr_wire::approval::ApprovalStatement {
                    purpose: if matches!(tamper, QueuedTamper::Purpose) {
                        grdr_wire::approval::StatementPurpose::KillSwitch
                    } else {
                        grdr_wire::approval::StatementPurpose::Grant
                    },
                    request_id: req.id.clone(),
                    rule_id: req.rule_id.clone(),
                    device_id: req.device_id.clone(),
                    session_id: req.session_id.clone(),
                    receipt_id: req.receipt_id.clone(),
                    action_class: req.action_class,
                    target_pattern: receipt_target_fingerprint(prepared_target),
                    scope: GrantScope::Once,
                    grade: if matches!(tamper, QueuedTamper::Grade) {
                        ApprovalGrade::G2
                    } else {
                        req.required_grade
                    },
                    issued_at_unix_ms: u64::try_from(issued_s).unwrap_or(0).saturating_mul(1_000),
                    expires_at: match tamper {
                        QueuedTamper::MissingExpiry => None,
                        QueuedTamper::ExcessiveExpiry => {
                            Some(Timestamp::from_second(now_s.saturating_add(100_000_000)).unwrap())
                        }
                        QueuedTamper::FutureIssuedAt => {
                            Some(Timestamp::from_second(issued_s.saturating_add(600)).unwrap())
                        }
                        QueuedTamper::ExpiredChallenge => {
                            Some(Timestamp::from_second(now_s.saturating_sub(10)).unwrap())
                        }
                        _ => Some(Timestamp::from_second(now_s.saturating_add(600)).unwrap()),
                    },
                    action_digest: if matches!(tamper, QueuedTamper::InvalidPolicyContext) {
                        format!("{}:short", approval.action_digest)
                    } else {
                        format!("{}:{}", approval.action_digest, "a".repeat(64))
                    },
                    summary: if matches!(tamper, QueuedTamper::Summary) {
                        "Tampered reason".to_owned()
                    } else {
                        req.reason.clone()
                    },
                    remaining_uses: if matches!(tamper, QueuedTamper::RemainingUses) {
                        Some(2)
                    } else {
                        Some(1)
                    },
                    daemon_challenge: if matches!(tamper, QueuedTamper::EmptyChallenge) {
                        "   ".to_owned()
                    } else {
                        "chal-557".to_owned()
                    },
                };
                serde_json::to_vec(&QueuedApprovalChallenge {
                    statement,
                    target: prepared_target.to_owned(),
                })
                .map_err(|e| e.to_string())?
            }
            _ => {
                if kind != LocalCommandKind::AnswerApproval {
                    return Err(format!("expected AnswerApproval, got {kind:?}"));
                }
                if !req
                    .payload
                    .windows(b"chal-557".len())
                    .any(|w| w == b"chal-557")
                {
                    return Err("AnswerApproval payload missing daemon challenge proof".into());
                }
                let mut approved = approval.clone();
                approved.request.state = ApprovalState::Approved {
                    grant_id: approved.request.id.clone(),
                    scope: GrantScope::Once,
                    decided_at: Timestamp::UNIX_EPOCH,
                    note: String::new(),
                };
                serde_json::to_vec(&approved).map_err(|e| e.to_string())?
            }
        };
        chan.send_frame(WireFrame::with_payload(
            1,
            2,
            WirePayload::LocalResponse(LocalResponseFrame {
                request_id: req.request_id,
                ok: true,
                error_code: String::new(),
                message: String::new(),
                payload,
                health: None,
            }),
        ))
        .map_err(|e| e.to_string())
    }

    #[test]
    fn queued_ipc_sequence_verifies_challenge_and_rejects_tampered_statement() {
        let id = "apr-0196a3bc400070008000000000000001";
        let (endpoint, handle) = spawn_queued_mock_server(QueuedTamper::None);
        let cli = Cli::try_parse_from([
            "grdr-approve",
            "--request",
            id,
            "--local-endpoint",
            &endpoint,
        ])
        .unwrap();
        let surface = QueuedMockSurface {
            choice: ApprovalChoice::AllowOnce,
            presented: std::cell::Cell::new(false),
            key: grdr_crypto::approver_test_keys::TestApproverKey::generate_ecdsa().unwrap(),
        };
        let report = run_queued_with_surface(&cli, Profile::User, id, &surface).unwrap();
        handle.join().unwrap().unwrap();
        assert!(surface.presented.get());
        assert_eq!(report.status, DecisionStatus::Approved);
        assert_eq!(report.grant_id.as_deref(), Some(id));

        for tamper in [
            QueuedTamper::Grade,
            QueuedTamper::Purpose,
            QueuedTamper::RemainingUses,
            QueuedTamper::MissingExpiry,
            QueuedTamper::ExcessiveExpiry,
            QueuedTamper::FutureIssuedAt,
            QueuedTamper::PastIssuedAt,
            QueuedTamper::ExpiredChallenge,
            QueuedTamper::EmptyTarget,
            QueuedTamper::EmptyChallenge,
            QueuedTamper::InvalidPolicyContext,
            QueuedTamper::Summary,
        ] {
            let (bad_endpoint, bad_handle) = spawn_queued_mock_server(tamper);
            let bad_cli = Cli::try_parse_from([
                "grdr-approve",
                "--request",
                id,
                "--local-endpoint",
                &bad_endpoint,
            ])
            .unwrap();
            let bad_surface = QueuedMockSurface {
                choice: ApprovalChoice::AllowOnce,
                presented: std::cell::Cell::new(false),
                key: grdr_crypto::approver_test_keys::TestApproverKey::generate_ecdsa().unwrap(),
            };
            let err =
                run_queued_with_surface(&bad_cli, Profile::User, id, &bad_surface).unwrap_err();
            bad_handle.join().unwrap().unwrap();
            assert!(!bad_surface.presented.get());
            assert!(matches!(err, ApproveError::DaemonIpc(_)));
        }
    }

    #[derive(Clone, Copy)]
    enum ProtectedQueuedScenario {
        HappyPath,
        AcquireDenied,
        AcquireIpcError,
        DowngradedG0,
        ControlCharChallenge,
        EmptyReceipt,
        ExpiredWhilePromptOpen,
        AnswerDeniedMismatch,
        AnswerIdMismatch,
    }

    struct ProtectedQueuedMockClient {
        scenario: ProtectedQueuedScenario,
        now: Timestamp,
        approval_id: String,
        target: String,
        enrolled: grdr_wire::approval::EnrolledApprover,
        get_calls: std::sync::atomic::AtomicUsize,
        prepare_calls: std::sync::atomic::AtomicUsize,
        answer_calls: std::sync::atomic::AtomicUsize,
        pending_statement: std::sync::Mutex<Option<ApprovalStatement>>,
    }

    impl LocalDaemonClient for ProtectedQueuedMockClient {
        fn send_command(
            &self,
            profile: Profile,
            endpoint_override: Option<&str>,
            kind: LocalCommandKind,
            _argument: String,
            payload: Vec<u8>,
            _limit: u32,
        ) -> Result<grdr_wire::messages::LocalResponseFrame, ApproveError> {
            if profile != Profile::Protected || endpoint_override.is_some() {
                return Err(ApproveError::DeniedOrInvalid(
                    "mock expected Protected profile without endpoint override".to_owned(),
                ));
            }

            let grade = if matches!(self.scenario, ProtectedQueuedScenario::DowngradedG0) {
                ApprovalGrade::G0
            } else {
                ApprovalGrade::G1
            };
            let receipt_id = if matches!(self.scenario, ProtectedQueuedScenario::EmptyReceipt) {
                String::new()
            } else {
                "rcp-protected-1".to_owned()
            };
            let pending_expiry = self
                .now
                .checked_add(jiff::SignedDuration::from_secs(600))
                .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?;
            let base_approval = LocalApproval {
                request: ApprovalRequest {
                    organisation: None,
                    requested_by: None,
                    id: self.approval_id.clone(),
                    receipt_id: receipt_id.clone(),
                    session_id: "sess-protected".to_owned(),
                    device_id: "dev-protected".to_owned(),
                    device_name: "Workstation".to_owned(),
                    agent_name: "Claude Code".to_owned(),
                    action_class: grdr_model::ActionClass::FileRead,
                    target: "<redacted-path>".to_owned(),
                    rule_id: "essentials.cred-store.read".to_owned(),
                    rule_title: "Protect credential stores".to_owned(),
                    required_grade: grade,
                    reason: "Protected action requires step-up.".to_owned(),
                    requested_at: self.now,
                    state: ApprovalState::Pending {
                        expires_at: pending_expiry,
                    },
                },
                action_digest: "digest-protected".to_owned(),
                retry_token: format!("rty_{:032x}", 7u128),
                binding_code: "prot01".to_owned(),
                click_approval: LocalClickApproval::RequiresUserPresence,
                requested_by: grdr_model::RequesterContainment::Standard,
            };

            let resp_payload = match kind {
                LocalCommandKind::GetApproval => {
                    self.get_calls
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if payload != GetApprovalFrame::request_payload(self.approval_id.clone()) {
                        return Err(ApproveError::DaemonIpc(
                            "unexpected GetApproval payload".to_owned(),
                        ));
                    }
                    serde_json::to_vec(&base_approval)
                        .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?
                }
                LocalCommandKind::PrepareQueuedApproval => {
                    self.prepare_calls
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    match self.scenario {
                        ProtectedQueuedScenario::AcquireIpcError => {
                            return Err(ApproveError::DaemonIpc(
                                "daemon challenge pipe closed".to_owned(),
                            ));
                        }
                        ProtectedQueuedScenario::AcquireDenied => {
                            return Ok(grdr_wire::messages::LocalResponseFrame {
                                request_id: "req".to_owned(),
                                ok: false,
                                error_code: "GRDR-DAEM-0004".to_owned(),
                                message: "challenge refused".to_owned(),
                                payload: Vec::new(),
                                health: None,
                            });
                        }
                        _ => {}
                    }
                    let req = &base_approval.request;
                    let expires_at = match self.scenario {
                        ProtectedQueuedScenario::ExpiredWhilePromptOpen => self
                            .now
                            .checked_add(jiff::SignedDuration::from_secs(1))
                            .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?,
                        _ => pending_expiry,
                    };
                    let daemon_challenge = match self.scenario {
                        ProtectedQueuedScenario::ControlCharChallenge => {
                            "chal\nprotected".to_owned()
                        }
                        _ => "live-protected-chal-01".to_owned(),
                    };
                    let statement = ApprovalStatement {
                        purpose: grdr_wire::approval::StatementPurpose::Grant,
                        device_id: req.device_id.clone(),
                        request_id: req.id.clone(),
                        receipt_id,
                        daemon_challenge,
                        rule_id: req.rule_id.clone(),
                        session_id: req.session_id.clone(),
                        action_class: req.action_class,
                        target_pattern: receipt_target_fingerprint(&self.target),
                        scope: GrantScope::Once,
                        grade: req.required_grade,
                        issued_at_unix_ms: u64::try_from(self.now.as_millisecond()).unwrap_or(0),
                        action_digest: format!(
                            "{}:{}",
                            base_approval.action_digest,
                            "b".repeat(64)
                        ),
                        summary: req.reason.clone(),
                        expires_at: Some(expires_at),
                        remaining_uses: Some(1),
                    };
                    *self
                        .pending_statement
                        .lock()
                        .map_err(|_| ApproveError::DaemonIpc("mock lock poisoned".to_owned()))? =
                        Some(statement.clone());
                    serde_json::to_vec(&QueuedApprovalChallenge {
                        statement,
                        target: self.target.clone(),
                    })
                    .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?
                }
                LocalCommandKind::AnswerApproval => {
                    self.answer_calls
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let prefix = AnswerApprovalFrame::request_payload(
                        self.approval_id.clone(),
                        ApprovalAnswer::ApproveOnce,
                    );
                    let rest = payload.strip_prefix(prefix.as_slice()).ok_or_else(|| {
                        ApproveError::DaemonIpc("unexpected AnswerApproval prefix".to_owned())
                    })?;
                    if rest.first().copied() != Some(0x1a) {
                        return Err(ApproveError::DaemonIpc(
                            "expected proof field tag in AnswerApproval".to_owned(),
                        ));
                    }
                    let mut proof_len = 0usize;
                    let mut shift = 0u32;
                    let mut idx = 1usize;
                    while let Some(&byte) = rest.get(idx) {
                        idx = idx.saturating_add(1);
                        proof_len |= usize::from(byte & 0x7f).checked_shl(shift).unwrap_or(0);
                        if (byte & 0x80) == 0 {
                            break;
                        }
                        shift = shift.saturating_add(7);
                    }
                    let proof_end = idx.checked_add(proof_len).ok_or_else(|| {
                        ApproveError::DaemonIpc("proof length overflow".to_owned())
                    })?;
                    let proof_slice = rest.get(idx..proof_end).ok_or_else(|| {
                        ApproveError::DaemonIpc("truncated AnswerApproval proof".to_owned())
                    })?;
                    let queued_proof: QueuedApprovalProof = serde_json::from_slice(proof_slice)
                        .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?;
                    let expected_stmt = self
                        .pending_statement
                        .lock()
                        .map_err(|_| ApproveError::DaemonIpc("mock lock poisoned".to_owned()))?
                        .take()
                        .ok_or_else(|| {
                            ApproveError::DaemonIpc("missing pending challenge".to_owned())
                        })?;
                    if queued_proof.daemon_challenge != expected_stmt.daemon_challenge {
                        return Err(ApproveError::DaemonIpc(
                            "daemon_challenge mismatch".to_owned(),
                        ));
                    }
                    let verified = grdr_wire::approval::verify_proof(
                        &expected_stmt,
                        &queued_proof.proof,
                        std::slice::from_ref(&self.enrolled),
                    )
                    .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?;
                    if verified.grade != ApprovalGrade::G1 {
                        return Err(ApproveError::DaemonIpc(
                            "unexpected verified grade".to_owned(),
                        ));
                    }

                    let mut updated = base_approval;
                    match self.scenario {
                        ProtectedQueuedScenario::AnswerDeniedMismatch => {
                            updated.request.state = ApprovalState::Denied {
                                decided_at: self.now,
                                note: String::new(),
                            };
                        }
                        ProtectedQueuedScenario::AnswerIdMismatch => {
                            updated.request.id = "apr-different".to_owned();
                            updated.request.state = ApprovalState::Approved {
                                grant_id: "apr-different".to_owned(),
                                scope: GrantScope::Once,
                                decided_at: self.now,
                                note: String::new(),
                            };
                        }
                        _ => {
                            updated.request.state = ApprovalState::Approved {
                                grant_id: self.approval_id.clone(),
                                scope: GrantScope::Once,
                                decided_at: self.now,
                                note: String::new(),
                            };
                        }
                    }
                    serde_json::to_vec(&updated)
                        .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?
                }
                other => {
                    return Err(ApproveError::DaemonIpc(format!(
                        "unexpected local command {other:?}"
                    )));
                }
            };

            Ok(grdr_wire::messages::LocalResponseFrame {
                request_id: "req".to_owned(),
                ok: true,
                error_code: String::new(),
                message: String::new(),
                payload: resp_payload,
                health: None,
            })
        }
    }

    struct ProtectedQueuedMockSurface {
        choice: ApprovalChoice,
        presented: std::cell::Cell<bool>,
        collected: std::cell::Cell<bool>,
        prompt_delay: std::time::Duration,
        key: grdr_crypto::approver_test_keys::TestApproverKey,
    }

    impl ApprovalSurface for ProtectedQueuedMockSurface {
        fn present_prompt(
            &self,
            prompt: &CanonicalApprovalPrompt,
        ) -> Result<ApprovalChoice, ApproveError> {
            if prompt.install_profile != InstallProfile::Protected
                || prompt.required_grade != RequiredGrade::G1UserPresence
            {
                return Err(ApproveError::StepUpFailed(
                    "expected Protected G1 prompt".to_owned(),
                ));
            }
            self.presented.set(true);
            if !self.prompt_delay.is_zero() {
                std::thread::sleep(self.prompt_delay);
            }
            Ok(self.choice)
        }

        fn collect_evidence(
            &self,
            request: &EvidenceRequest<'_>,
        ) -> Result<StepUpEvidence, ApproveError> {
            if request.install_profile != InstallProfile::Protected
                || request.grade != RequiredGrade::G1UserPresence
            {
                return Err(ApproveError::StepUpFailed(
                    "expected Protected G1 evidence request".to_owned(),
                ));
            }
            self.collected.set(true);
            let sig = self
                .key
                .sign_b64(
                    &request
                        .statement
                        .challenge()
                        .map_err(|e| ApproveError::StepUpFailed(e.to_string()))?,
                )
                .map_err(|e| ApproveError::StepUpFailed(e.to_string()))?;
            Ok(StepUpEvidence::Signed(grdr_wire::approval::StepUpProof {
                method: grdr_wire::approval::VerificationMethod::WindowsHello,
                algorithm: grdr_wire::approval::ProofAlgorithm::EcdsaP256Sha256,
                credential_id: "protected-approver".to_owned(),
                signature_b64: sig,
            }))
        }
    }

    fn protected_mock_client(
        scenario: ProtectedQueuedScenario,
        id: &str,
        key: &grdr_crypto::approver_test_keys::TestApproverKey,
    ) -> ProtectedQueuedMockClient {
        ProtectedQueuedMockClient {
            scenario,
            now: SystemClock::new().now_wall().unwrap(),
            approval_id: id.to_owned(),
            target: "/Users/dev/.ssh/id_ed25519".to_owned(),
            enrolled: grdr_wire::approval::EnrolledApprover {
                credential_id: "protected-approver".to_owned(),
                algorithm: grdr_wire::approval::ProofAlgorithm::EcdsaP256Sha256,
                public_key: key.public_key(),
                max_grade: ApprovalGrade::G1,
            },
            get_calls: std::sync::atomic::AtomicUsize::new(0),
            prepare_calls: std::sync::atomic::AtomicUsize::new(0),
            answer_calls: std::sync::atomic::AtomicUsize::new(0),
            pending_statement: std::sync::Mutex::new(None),
        }
    }

    #[test]
    fn protected_queued_approval_requests_live_challenge_and_verifies_step_up() {
        let id = "apr-0196a3bc400070008000000000000002";
        let cli = Cli::try_parse_from(["grdr-approve", "--request", id]).unwrap();
        let key = grdr_crypto::approver_test_keys::TestApproverKey::generate_ecdsa().unwrap();
        let client = protected_mock_client(ProtectedQueuedScenario::HappyPath, id, &key);
        let surface = ProtectedQueuedMockSurface {
            choice: ApprovalChoice::AllowOnce,
            presented: std::cell::Cell::new(false),
            collected: std::cell::Cell::new(false),
            prompt_delay: std::time::Duration::ZERO,
            key,
        };
        let report =
            run_queued_with_client(&cli, Profile::Protected, id, &surface, &client).unwrap();
        assert!(surface.presented.get());
        assert!(surface.collected.get());
        assert_eq!(
            client
                .prepare_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            client
                .answer_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(report.status, DecisionStatus::Approved);
        assert_eq!(report.grant_id.as_deref(), Some(id));
        assert_eq!(report.prompt.required_grade, RequiredGrade::G1UserPresence);
    }

    #[test]
    fn protected_queued_approval_fails_closed_on_challenge_failure_expiry_and_mismatch() {
        let id = "apr-0196a3bc400070008000000000000003";
        let cli = Cli::try_parse_from(["grdr-approve", "--request", id]).unwrap();

        for scenario in [
            ProtectedQueuedScenario::AcquireDenied,
            ProtectedQueuedScenario::AcquireIpcError,
            ProtectedQueuedScenario::DowngradedG0,
            ProtectedQueuedScenario::ControlCharChallenge,
            ProtectedQueuedScenario::EmptyReceipt,
        ] {
            let key = grdr_crypto::approver_test_keys::TestApproverKey::generate_ecdsa().unwrap();
            let client = protected_mock_client(scenario, id, &key);
            let surface = ProtectedQueuedMockSurface {
                choice: ApprovalChoice::AllowOnce,
                presented: std::cell::Cell::new(false),
                collected: std::cell::Cell::new(false),
                prompt_delay: std::time::Duration::ZERO,
                key,
            };
            let err = run_queued_with_client(&cli, Profile::Protected, id, &surface, &client)
                .unwrap_err();
            assert!(!matches!(err, ApproveError::Unavailable(_)));
            assert!(!surface.presented.get());
            assert!(!surface.collected.get());
            assert_eq!(
                client
                    .answer_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                0
            );
            if matches!(scenario, ProtectedQueuedScenario::DowngradedG0) {
                assert_eq!(
                    client
                        .prepare_calls
                        .load(std::sync::atomic::Ordering::SeqCst),
                    0
                );
            }
        }

        let key = grdr_crypto::approver_test_keys::TestApproverKey::generate_ecdsa().unwrap();
        let expired_client =
            protected_mock_client(ProtectedQueuedScenario::ExpiredWhilePromptOpen, id, &key);
        let expired_surface = ProtectedQueuedMockSurface {
            choice: ApprovalChoice::AllowOnce,
            presented: std::cell::Cell::new(false),
            collected: std::cell::Cell::new(false),
            prompt_delay: std::time::Duration::from_millis(1_150),
            key,
        };
        let expired_err = run_queued_with_client(
            &cli,
            Profile::Protected,
            id,
            &expired_surface,
            &expired_client,
        )
        .unwrap_err();
        assert!(matches!(expired_err, ApproveError::StepUpFailed(_)));
        assert!(expired_surface.presented.get());
        assert!(!expired_surface.collected.get());
        assert_eq!(
            expired_client
                .answer_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        for bad_answer in [
            ProtectedQueuedScenario::AnswerDeniedMismatch,
            ProtectedQueuedScenario::AnswerIdMismatch,
        ] {
            let key = grdr_crypto::approver_test_keys::TestApproverKey::generate_ecdsa().unwrap();
            let client = protected_mock_client(bad_answer, id, &key);
            let surface = ProtectedQueuedMockSurface {
                choice: ApprovalChoice::AllowOnce,
                presented: std::cell::Cell::new(false),
                collected: std::cell::Cell::new(false),
                prompt_delay: std::time::Duration::ZERO,
                key,
            };
            let err = run_queued_with_client(&cli, Profile::Protected, id, &surface, &client)
                .unwrap_err();
            assert!(matches!(err, ApproveError::DaemonIpc(_)));
        }

        let key = grdr_crypto::approver_test_keys::TestApproverKey::generate_ecdsa().unwrap();
        let override_cli = Cli::try_parse_from([
            "grdr-approve",
            "--request",
            id,
            "--local-endpoint",
            "evil-override",
        ])
        .unwrap();
        let override_client = protected_mock_client(ProtectedQueuedScenario::HappyPath, id, &key);
        let override_surface = ProtectedQueuedMockSurface {
            choice: ApprovalChoice::AllowOnce,
            presented: std::cell::Cell::new(false),
            collected: std::cell::Cell::new(false),
            prompt_delay: std::time::Duration::ZERO,
            key,
        };
        let override_err = run_queued_with_client(
            &override_cli,
            Profile::Protected,
            id,
            &override_surface,
            &override_client,
        )
        .unwrap_err();
        assert!(matches!(override_err, ApproveError::DeniedOrInvalid(_)));
        assert!(!override_surface.presented.get());
        assert!(!override_surface.collected.get());
        assert_eq!(
            override_client
                .get_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(
            override_client
                .prepare_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(
            override_client
                .answer_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }
}
