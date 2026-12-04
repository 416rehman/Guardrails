// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_approve::decision::ApproveReport;
use grdr_approve::error::ApproveError;
use grdr_approve::ipc::send_local_command;
use grdr_approve::os_presence::{EvidenceRequest, StepUpEvidence};
use grdr_approve::os_surface::ApprovalSurface;
use grdr_approve::prompt::{
    ApprovalKind, CanonicalApprovalPrompt, DecisionStatus, PromptInput, RequiredGrade,
    action_class_label, build_prompt,
};
use grdr_model::{
    ApprovalGrade, ApprovalState, GrantScope, InstallProfile, LocalApproval, LocalClickApproval,
    receipt_target_fingerprint,
};
use grdr_os_clock::{Clock, SystemClock};
use grdr_ui_model::{ApprovalChoice, detect_locale, locale_from_tag};
use grdr_wire::approval_frames::{QueuedApprovalChallenge, QueuedApprovalProof};
use grdr_wire::messages::{
    AnswerApprovalFrame, ApprovalAnswer, GetApprovalFrame, LocalCommandKind,
};
use grdr_wire::peer_auth::Profile;

#[cfg(feature = "dev")]
use crate::dev_preview;
use crate::{Cli, approval_surface};

fn queue_command<T: serde::de::DeserializeOwned>(
    cli: &Cli,
    profile: Profile,
    kind: LocalCommandKind,
    payload: Vec<u8>,
) -> Result<T, ApproveError> {
    let reply = send_local_command(
        profile,
        cli.local_endpoint.as_deref(),
        kind,
        String::new(),
        payload,
        0,
    )?;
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
    let mut approval: LocalApproval = queue_command(
        cli,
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
        let prepared: QueuedApprovalChallenge = queue_command(
            cli,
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
            || statement.scope != GrantScope::Once
            || statement.remaining_uses != Some(1)
            || statement.summary != request.reason
            || statement.daemon_challenge.trim().is_empty()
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
        Some(prepared.statement)
    } else {
        None
    };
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
    let proof = if answer == ApprovalAnswer::ApproveOnce
        && let Some(statement) = challenge
    {
        let StepUpEvidence::Signed(proof) = surface.collect_evidence(&EvidenceRequest {
            grade: RequiredGrade::G1UserPresence,
            install_profile: prompt.install_profile,
            statement: &statement,
            timeout_ms: limits.step_up_timeout_s.saturating_mul(1_000),
        })?
        else {
            return Err(ApproveError::StepUpFailed(
                "This approval needs verified user presence.".to_owned(),
            ));
        };
        serde_json::to_vec(&QueuedApprovalProof {
            daemon_challenge: statement.daemon_challenge,
            proof,
        })
        .map_err(|err| ApproveError::DaemonIpc(err.to_string()))?
    } else {
        Vec::new()
    };
    let updated: LocalApproval = queue_command(
        cli,
        profile,
        LocalCommandKind::AnswerApproval,
        AnswerApprovalFrame::request_payload_with_proof(id.to_owned(), answer, proof),
    )?;
    let (status, grant_id) = match updated.request.state {
        ApprovalState::Approved { grant_id, .. } => (DecisionStatus::Approved, Some(grant_id)),
        ApprovalState::Denied { .. } => (DecisionStatus::Denied, None),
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
    let can_approve = !prompt.control_chars_stripped
        && click_approval == LocalClickApproval::RequiresUserPresence
        && matches!(
            (profile, request.required_grade),
            (Profile::User | Profile::Inherited, ApprovalGrade::G0)
                | (Profile::Protected, ApprovalGrade::G1)
        );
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
    use grdr_model::{ActionClass, ApprovalRequest};
    use jiff::Timestamp;

    #[test]
    fn prompt_keeps_the_daemon_reference_and_requires_the_stored_grade() {
        let cli = Cli::try_parse_from(["grdr-approve", "--request", "apr-test"]).unwrap();
        let mut approval = LocalApproval {
            request: ApprovalRequest {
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
        };
        let prompt = queued_prompt(&cli, Profile::User, approval.clone()).unwrap();
        assert_eq!(prompt.request_id, approval.request.id);
        assert_eq!(prompt.challenge_nonce, approval.binding_code);
        assert_eq!(prompt.action_digest, approval.action_digest);
        assert_eq!(prompt.required_grade, RequiredGrade::G3OutOfBand);
        assert_eq!(prompt.choices, vec![ApprovalChoice::Deny]);

        approval.request.required_grade = ApprovalGrade::G0;
        approval.click_approval = LocalClickApproval::RequiresUserPresence;
        let prompt = queued_prompt(&cli, Profile::User, approval).unwrap();
        assert!(prompt.choices.contains(&ApprovalChoice::AllowOnce));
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

            let pipe_name = format!(r"\\.\pipe\grdr-user-aprv-{}-{seq}", std::process::id());
            let mut acceptor = WindowsNamedPipeAcceptor::bind(
                &pipe_name,
                "D:(A;;GA;;;OW)(A;;0x00120083;;;AU)S:(ML;;NW;;;ME)",
            )
            .unwrap();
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
}
