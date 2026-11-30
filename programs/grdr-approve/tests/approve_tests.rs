// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_approve::assertion::{
    ApprovalStatement, ProofAlgorithm, StatementPurpose, StepUpNote, StepUpProof,
    VerificationMethod,
};
use grdr_approve::grant_flow::{ApprovalSpec, GrantSigner, build_grant, seal_grant, step_up_note};
use grdr_approve::ipc::{derive_device_id, load_user_daemon_keypair};
use grdr_approve::os_presence::{EvidenceRequest, StepUpEvidence, collect_evidence};
use grdr_approve::os_surface::{ApprovalSurface, OsApprovalSurface, SurfaceMode};
use grdr_approve::prompt::{
    ActionDigestInput, ApprovalKind, PromptInput, RequiredGrade, build_prompt,
    compute_action_digest,
};
use grdr_crypto::SigningKeypair;
use grdr_model::{
    ActionClass, ApprovalGrade, GrantScope, InstallProfile, SignatureStatus, TrustedKeyInfo,
    verify_grant,
};
use grdr_schema::special_actions::{SpecialActionClass, rule_id_for_class};
use grdr_strings::Locale;
use grdr_ui_model::ApprovalChoice;
use grdr_wire::limits::embedded_limits;
use grdr_wire::peer_auth::Profile;

#[test]
fn prompt_sanitizes_bidi_and_enforces_ethical_arming_and_default_deny() {
    let prompt = build_prompt(&PromptInput {
        locale: Locale::EnUs,
        kind: ApprovalKind::ApproveAction,
        install_profile: InstallProfile::Protected,
        managed_org: None,
        request_id: "req-1".to_owned(),
        agent_name: "Runner\u{202E}Fake".to_owned(),
        session_id: "sess-1".to_owned(),
        action_class: "file.read".to_owned(),
        rule_id: "essentials.cred-store.read".to_owned(),
        rule_title: None,
        canonical_call: "cat ~/.ssh/id_rsa\u{202E}".to_owned(),
        target_pattern: "~/.ssh/id_rsa".to_owned(),
        why: "Credential store access requires check.".to_owned(),
        grade: RequiredGrade::G1UserPresence,
        mode_change: None,
        server_url: None,
        deployment_fingerprint: None,
    })
    .expect("build prompt");
    assert!(prompt.control_chars_stripped);
    assert!(!prompt.what.contains('\u{202E}'));
    assert_eq!(prompt.default_choice, ApprovalChoice::Deny);
    assert_eq!(prompt.choices[0], ApprovalChoice::Deny);
    assert_eq!(
        prompt.arm_delay_ms,
        embedded_limits().expect("limits").prompt_arm_default_ms
    );
    assert_eq!(prompt.widening_time_lock_seconds, None);
}

#[test]
fn widening_and_join_enforce_2s_delay_and_d31_timelock_scope() {
    let user_widen = build_prompt(&PromptInput {
        locale: Locale::EnUs,
        kind: ApprovalKind::ConfirmWidening,
        install_profile: InstallProfile::User,
        managed_org: None,
        request_id: "w-1".to_owned(),
        agent_name: "Local".to_owned(),
        session_id: "s-1".to_owned(),
        action_class: "policy".to_owned(),
        rule_id: "install.profile".to_owned(),
        rule_title: None,
        canonical_call: "lower mode".to_owned(),
        target_pattern: "install_profile".to_owned(),
        why: "User requested change".to_owned(),
        grade: RequiredGrade::G1UserPresence,
        mode_change: None,
        server_url: None,
        deployment_fingerprint: None,
    })
    .expect("build user widen prompt");
    let irreversible_ms = embedded_limits()
        .expect("limits")
        .prompt_arm_irreversible_ms;
    assert_eq!(user_widen.arm_delay_ms, irreversible_ms);
    assert_eq!(user_widen.widening_time_lock_seconds, Some(600));

    let protected_widen = build_prompt(&PromptInput {
        locale: Locale::EnUs,
        kind: ApprovalKind::ConfirmWidening,
        install_profile: InstallProfile::Protected,
        managed_org: None,
        request_id: "w-2".to_owned(),
        agent_name: "Local".to_owned(),
        session_id: "s-1".to_owned(),
        action_class: "policy".to_owned(),
        rule_id: "install.profile".to_owned(),
        rule_title: None,
        canonical_call: "lower mode".to_owned(),
        target_pattern: "install_profile".to_owned(),
        why: "Protected step-up".to_owned(),
        grade: RequiredGrade::G2StepUp,
        mode_change: None,
        server_url: None,
        deployment_fingerprint: None,
    })
    .expect("build protected widen prompt");
    assert_eq!(
        protected_widen.arm_delay_ms,
        embedded_limits()
            .expect("limits")
            .prompt_arm_irreversible_ms
    );
    assert_eq!(protected_widen.widening_time_lock_seconds, None);

    let join = build_prompt(&PromptInput {
        locale: Locale::EnUs,
        kind: ApprovalKind::ConfirmJoinTeam,
        install_profile: InstallProfile::User,
        managed_org: Some("Acme".to_owned()),
        request_id: "j-1".to_owned(),
        agent_name: "CLI".to_owned(),
        session_id: "local".to_owned(),
        action_class: "enrol".to_owned(),
        rule_id: "enrol.join".to_owned(),
        rule_title: None,
        canonical_call: "join".to_owned(),
        target_pattern: "https://guardrails.example.invalid".to_owned(),
        why: "Enrol device".to_owned(),
        grade: RequiredGrade::G2StepUp,
        mode_change: None,
        server_url: Some("https://guardrails.example.invalid".to_owned()),
        deployment_fingerprint: Some("sha256:root-fp-123".to_owned()),
    })
    .expect("build join prompt");
    assert_eq!(
        join.arm_delay_ms,
        embedded_limits()
            .expect("limits")
            .prompt_arm_irreversible_ms
    );
    assert_eq!(join.join_fingerprint.as_deref(), Some("sha256:root-fp-123"));
}

#[test]
fn protected_profile_refuses_direct_keypair_read_and_tty_downgrade() {
    let dummy_dir = std::path::Path::new(".");
    let err = load_user_daemon_keypair(Profile::Protected, dummy_dir)
        .err()
        .expect("Protected must forbid direct daemon-signing.key access");
    assert!(err.to_string().contains("GRDR-APRV-0002"));

    let prompt = build_prompt(&PromptInput {
        locale: Locale::EnUs,
        kind: ApprovalKind::ConfirmWidening,
        install_profile: InstallProfile::Protected,
        managed_org: None,
        request_id: "req-tty".to_owned(),
        agent_name: "Claude Code".to_owned(),
        session_id: "sess-tty".to_owned(),
        action_class: "config.change".to_owned(),
        rule_id: "device.kill_switch".to_owned(),
        rule_title: None,
        canonical_call: "Pause protection".to_owned(),
        target_pattern: "freeze".to_owned(),
        why: "Pause protection".to_owned(),
        grade: RequiredGrade::G1UserPresence,
        mode_change: None,
        server_url: None,
        deployment_fingerprint: None,
    })
    .expect("build tty prompt");
    assert_eq!(prompt.required_grade, RequiredGrade::G2StepUp);
    assert_eq!(prompt.widening_time_lock_seconds, None);
    assert!(!prompt.challenge_nonce.is_empty());
    assert!(!prompt.action_digest.is_empty());

    let surface = OsApprovalSurface {
        mode: SurfaceMode::Terminal,
    };
    let tty_err = surface
        .present_prompt(&prompt)
        .expect_err("Protected profile must reject Terminal downgrade");
    assert!(tty_err.to_string().contains("GRDR-APRV-0002"));
}

fn spec(grade: ApprovalGrade, target: &str) -> ApprovalSpec {
    ApprovalSpec {
        request_id: "gr-test-1".to_owned(),
        receipt_id: "rcpt-1".to_owned(),
        daemon_challenge: "chal-1".to_owned(),
        rule_id: "essentials.cred-store.read".to_owned(),
        session_id: "sess-1".to_owned(),
        action_class: ActionClass::FileRead,
        target_pattern: target.to_owned(),
        scope: GrantScope::OneHour,
        grade,
        action_digest: "digest-1".to_owned(),
        summary: "approve action".to_owned(),
    }
}

fn click() -> StepUpEvidence {
    StepUpEvidence::Click {
        verified_at_unix_ms: 1_000,
    }
}

fn proof() -> StepUpProof {
    StepUpProof {
        method: VerificationMethod::WindowsHello,
        algorithm: ProofAlgorithm::RsaPkcs1Sha256,
        credential_id: "hello-1".to_owned(),
        signature_b64: "AAAA".to_owned(),
    }
}

#[test]
fn user_profile_grant_is_signed_by_the_daemon_key_at_g0_only() {
    let kp = SigningKeypair::generate().expect("daemon key");
    let signer = GrantSigner::DaemonKey(Box::new(kp.clone()));
    let device_id = derive_device_id(&kp);
    let keys = vec![TrustedKeyInfo::new(
        kp.key_id(),
        kp.public_key_b64(),
        &[grdr_model::KeyPurpose::Grant],
    )];

    let g0_spec = spec(ApprovalGrade::G0, "~/.ssh/id_ed25519");
    let grant = build_grant(device_id.clone(), &g0_spec).expect("grant");
    let note = step_up_note(&g0_spec, None, &click());
    let sealed = seal_grant(&signer, grant, &note).expect("sealed");
    assert_eq!(sealed.device_id, device_id);
    assert_eq!(verify_grant(&sealed, &keys), SignatureStatus::Verified);
    let decoded: StepUpNote = serde_json::from_str(&sealed.note).expect("note json");
    assert_eq!(decoded.action_digest, "digest-1");
    assert!(decoded.proof.is_none());

    let g1_spec = spec(ApprovalGrade::G1, "~/.ssh/id_ed25519");
    let g1_grant = build_grant(device_id, &g1_spec).expect("grant");
    let refused = seal_grant(&signer, g1_grant, &note);
    assert!(refused.is_err(), "User profile never claims above G0");
}

#[test]
fn protected_profile_leaves_the_grant_unsigned_and_only_with_a_proof() {
    let g1_spec = spec(ApprovalGrade::G1, "~/.ssh/id_ed25519");
    let grant = build_grant("dev-protected".to_owned(), &g1_spec).expect("grant");

    let clicked = step_up_note(&g1_spec, None, &click());
    assert!(seal_grant(&GrantSigner::ProofOnly, grant.clone(), &clicked).is_err());

    let proven = StepUpEvidence::Signed(proof());
    let note = step_up_note(&g1_spec, None, &proven);
    let sealed = seal_grant(&GrantSigner::ProofOnly, grant, &note).expect("sealed");
    assert!(sealed.signature.is_none());
    assert_eq!(sealed.device_id, "dev-protected");
    let decoded: StepUpNote = serde_json::from_str(&sealed.note).expect("note json");
    assert_eq!(decoded.proof, Some(proof()));
}

#[test]
fn statement_for_a_built_grant_changes_when_scope_target_or_device_changes() {
    let base = spec(ApprovalGrade::G1, "/srv/a");
    let grant = build_grant("dev-1".to_owned(), &base).expect("grant");
    let note = step_up_note(&base, None, &click());
    let original = ApprovalStatement::for_grant(&grant, &note);
    assert_eq!(original.purpose, StatementPurpose::Grant);
    let challenge = original.challenge().expect("challenge");

    let mut wider = grant.clone();
    wider.scope = GrantScope::Session;
    let mut elsewhere = grant.clone();
    elsewhere.target_pattern = "/srv/b".to_owned();
    let mut other_device = grant;
    other_device.device_id = "dev-2".to_owned();
    for changed in [wider, elsewhere, other_device] {
        let statement = ApprovalStatement::for_grant(&changed, &note);
        assert_ne!(statement.challenge().expect("challenge"), challenge);
    }
}

#[test]
fn grants_reject_wildcard_targets() {
    for target in ["*", "**", "  ", ""] {
        let wildcard = spec(ApprovalGrade::G0, target);
        assert!(build_grant("dev-1".to_owned(), &wildcard).is_err());
    }
}

#[test]
fn evidence_is_refused_when_no_verifiable_proof_can_exist() {
    let base = spec(ApprovalGrade::G1, "/srv/a");
    let grant = build_grant("dev-1".to_owned(), &base).expect("grant");
    let statement = ApprovalStatement::for_grant(&grant, &step_up_note(&base, None, &click()));
    let request = |grade, install_profile| EvidenceRequest {
        grade,
        install_profile,
        statement: &statement,
        timeout_ms: 1,
    };

    assert!(collect_evidence(&request(RequiredGrade::G0Click, InstallProfile::Protected)).is_err());
    assert!(
        collect_evidence(&request(RequiredGrade::G2StepUp, InstallProfile::Protected)).is_err()
    );
    assert!(collect_evidence(&request(RequiredGrade::G2StepUp, InstallProfile::User)).is_err());
    assert!(matches!(
        collect_evidence(&request(RequiredGrade::G0Click, InstallProfile::User)),
        Ok(StepUpEvidence::Click { .. })
    ));
    #[cfg(not(windows))]
    assert!(
        collect_evidence(&request(
            RequiredGrade::G1UserPresence,
            InstallProfile::Protected
        ))
        .is_err()
    );
}

#[test]
fn user_profile_prompt_requires_only_g0_while_protected_keeps_the_grade() {
    let input = |install_profile| PromptInput {
        locale: Locale::EnUs,
        kind: ApprovalKind::ApproveAction,
        install_profile,
        managed_org: None,
        request_id: "req-grade".to_owned(),
        agent_name: "Runner".to_owned(),
        session_id: "sess-grade".to_owned(),
        action_class: "file.read".to_owned(),
        rule_id: "essentials.cred-store.read".to_owned(),
        rule_title: None,
        canonical_call: "cat key".to_owned(),
        target_pattern: "key".to_owned(),
        why: "Needs key".to_owned(),
        grade: RequiredGrade::G1UserPresence,
        mode_change: None,
        server_url: None,
        deployment_fingerprint: None,
    };
    let user = build_prompt(&input(InstallProfile::User)).expect("user prompt");
    let protected = build_prompt(&input(InstallProfile::Protected)).expect("protected prompt");
    assert_eq!(user.required_grade, RequiredGrade::G0Click);
    assert_eq!(protected.required_grade, RequiredGrade::G1UserPresence);
}

#[test]
fn zero_width_characters_in_the_call_are_stripped_and_flagged() {
    let prompt = build_prompt(&PromptInput {
        locale: Locale::EnUs,
        kind: ApprovalKind::ApproveAction,
        install_profile: InstallProfile::Protected,
        managed_org: None,
        request_id: "req-zw".to_owned(),
        agent_name: "Runner".to_owned(),
        session_id: "sess-zw".to_owned(),
        action_class: "file.read".to_owned(),
        rule_id: "essentials.cred-store.read".to_owned(),
        rule_title: None,
        canonical_call: "cat\u{200B} key".to_owned(),
        target_pattern: "key".to_owned(),
        why: "Zero-width check".to_owned(),
        grade: RequiredGrade::G1UserPresence,
        mode_change: None,
        server_url: None,
        deployment_fingerprint: None,
    })
    .expect("prompt");
    assert!(prompt.control_chars_stripped);
    assert!(!prompt.what.contains('\u{200B}'));
}

#[test]
fn join_digest_binds_server_and_fingerprint() {
    let digest = |url: &str, fingerprint: &str| {
        compute_action_digest(&ActionDigestInput {
            request_id: "j-1",
            rule_id: "enrol.join",
            action_class: "enrol",
            canonical_call: "join",
            target_pattern: "https://a.example",
            session_id: "local",
            server_url: Some(url),
            deployment_fingerprint: Some(fingerprint),
        })
    };
    let base = digest("https://a.example", "sha256:fp-one");
    assert_ne!(base, digest("https://b.example", "sha256:fp-one"));
    assert_ne!(base, digest("https://a.example", "sha256:fp-two"));
}

#[test]
fn no_proof_is_produced_without_a_daemon_challenge() {
    let mut base = spec(ApprovalGrade::G1, "/srv/a");
    base.daemon_challenge = String::new();
    let grant = build_grant("dev-1".to_owned(), &base).expect("grant");
    let statement = ApprovalStatement::for_grant(&grant, &step_up_note(&base, None, &click()));
    let refused = collect_evidence(&EvidenceRequest {
        grade: RequiredGrade::G1UserPresence,
        install_profile: InstallProfile::Protected,
        statement: &statement,
        timeout_ms: 1,
    });
    assert!(
        refused
            .expect_err("no challenge")
            .to_string()
            .contains("daemon challenge")
    );
}

#[test]
fn the_daemon_challenge_and_receipt_are_part_of_what_is_signed() {
    let base = spec(ApprovalGrade::G1, "/srv/a");
    let grant = build_grant("dev-1".to_owned(), &base).expect("grant");
    let note = step_up_note(&base, None, &click());
    let original = ApprovalStatement::for_grant(&grant, &note)
        .challenge()
        .expect("challenge");
    let mut other_challenge = note.clone();
    other_challenge.daemon_challenge = "chal-2".to_owned();
    let mut other_receipt = note;
    other_receipt.receipt_id = "rcpt-2".to_owned();
    for changed in [other_challenge, other_receipt] {
        let statement = ApprovalStatement::for_grant(&grant, &changed);
        assert_ne!(statement.challenge().expect("challenge"), original);
    }
}

#[test]
fn high_risk_rules_wait_longer_and_offer_only_allow_once() {
    let base = |rule_id: &str| PromptInput {
        locale: Locale::EnUs,
        kind: ApprovalKind::ApproveAction,
        install_profile: InstallProfile::User,
        managed_org: None,
        request_id: "rcpt-1".to_owned(),
        agent_name: "Runner".to_owned(),
        session_id: "sess-1".to_owned(),
        action_class: "file.read".to_owned(),
        rule_id: rule_id.to_owned(),
        rule_title: None,
        canonical_call: "cat key".to_owned(),
        target_pattern: "key".to_owned(),
        why: "Held".to_owned(),
        grade: RequiredGrade::G0Click,
        mode_change: None,
        server_url: None,
        deployment_fingerprint: None,
    };
    let plain = build_prompt(&base("essentials.other")).expect("prompt");
    let risky = build_prompt(&base("essentials.agent-control-files")).expect("prompt");
    assert!(risky.high_risk && !plain.high_risk);
    assert_eq!(
        risky.choices,
        vec![ApprovalChoice::Deny, ApprovalChoice::AllowOnce]
    );
    assert!(risky.arm_delay_ms > plain.arm_delay_ms);
    assert_eq!(plain.choices.len(), 4);
}

struct ScriptedSurface {
    time_lock: grdr_approve::os_surface::TimeLockOutcome,
    presented: std::cell::Cell<bool>,
}

impl ApprovalSurface for ScriptedSurface {
    fn present_prompt(
        &self,
        _prompt: &grdr_approve::prompt::CanonicalApprovalPrompt,
    ) -> Result<ApprovalChoice, grdr_approve::error::ApproveError> {
        self.presented.set(true);
        Ok(ApprovalChoice::AllowOnce)
    }

    fn wait_time_lock(
        &self,
        _prompt: &grdr_approve::prompt::CanonicalApprovalPrompt,
        _seconds: u64,
    ) -> Result<grdr_approve::os_surface::TimeLockOutcome, grdr_approve::error::ApproveError> {
        Ok(self.time_lock)
    }
}

fn device_input(kind: ApprovalKind, rule_id: &str) -> PromptInput {
    PromptInput {
        locale: Locale::EnUs,
        kind,
        install_profile: InstallProfile::User,
        managed_org: None,
        request_id: String::new(),
        agent_name: "Guardrails".to_owned(),
        session_id: String::new(),
        action_class: "config.change".to_owned(),
        rule_id: rule_id.to_owned(),
        rule_title: None,
        canonical_call: "Freeze".to_owned(),
        target_pattern: "freeze".to_owned(),
        why: "Test".to_owned(),
        grade: RequiredGrade::G0Click,
        mode_change: None,
        server_url: Some("https://team.example".to_owned()),
        deployment_fingerprint: Some("sha256:fp".to_owned()),
    }
}

fn device_prompt(kind: ApprovalKind) -> Option<grdr_approve::prompt::CanonicalApprovalPrompt> {
    let rule_id = match kind {
        ApprovalKind::ConfirmJoinTeam => rule_id_for_class(SpecialActionClass::JoinTeam)?,
        _ => "essentials.example-rule",
    };
    build_prompt(&device_input(kind, rule_id)).ok()
}

fn decision_env(dir: &std::path::Path) -> grdr_approve::decision::DecisionEnv<'_> {
    grdr_approve::decision::DecisionEnv {
        profile: Profile::User,
        data_dir: dir,
        local_endpoint: Some("unreachable-endpoint-for-test"),
        daemon_device_id: Some("dev-1"),
    }
}

#[test]
fn a_cancelled_time_lock_submits_nothing() {
    let dir = std::env::temp_dir();
    let surface = ScriptedSurface {
        time_lock: grdr_approve::os_surface::TimeLockOutcome::Cancelled,
        presented: std::cell::Cell::new(false),
    };
    let prompt = device_prompt(ApprovalKind::ConfirmWidening).expect("prompt");
    assert!(prompt.widening_time_lock_seconds.is_some());
    let report = grdr_approve::decision::execute_approval_decision(
        &decision_env(&dir),
        &surface,
        &prompt,
        ActionClass::ConfigChange,
    )
    .expect("cancel is a denial, not an error");
    assert_eq!(report.status, grdr_approve::prompt::DecisionStatus::Denied);
    assert!(report.grant_id.is_none());
    assert!(surface.presented.get());
}

#[test]
fn freezing_is_exempt_from_the_time_lock_but_resuming_is_locked() {
    let rule_id = rule_id_for_class(SpecialActionClass::KillSwitch).expect("manifest rule");
    let mut input = device_input(ApprovalKind::ConfirmWidening, rule_id);
    input.target_pattern = "freeze".to_owned();
    let freeze = build_prompt(&input).expect("prompt");
    assert!(freeze.widening_time_lock_seconds.is_none());
    input.target_pattern = "resume".to_owned();
    let resume = build_prompt(&input).expect("prompt");
    assert!(resume.widening_time_lock_seconds.is_some());
    assert_ne!(freeze.heading, resume.heading);
}

#[test]
fn joining_a_team_reports_unavailable_before_any_prompt() {
    let dir = std::env::temp_dir();
    let surface = ScriptedSurface {
        time_lock: grdr_approve::os_surface::TimeLockOutcome::Elapsed,
        presented: std::cell::Cell::new(false),
    };
    let prompt = device_prompt(ApprovalKind::ConfirmJoinTeam).expect("prompt");
    let err = grdr_approve::decision::execute_approval_decision(
        &decision_env(&dir),
        &surface,
        &prompt,
        ActionClass::ConfigChange,
    )
    .expect_err("join must not report success");
    assert!(err.to_string().contains("GRDR-APRV-0004"));
    assert!(!surface.presented.get());
}

#[test]
fn a_time_lock_reported_elapsed_too_soon_is_treated_as_cancelled() {
    let dir = std::env::temp_dir();
    let surface = ScriptedSurface {
        time_lock: grdr_approve::os_surface::TimeLockOutcome::Elapsed,
        presented: std::cell::Cell::new(false),
    };
    let prompt = device_prompt(ApprovalKind::ConfirmWidening).expect("prompt");
    let report = grdr_approve::decision::execute_approval_decision(
        &decision_env(&dir),
        &surface,
        &prompt,
        ActionClass::ConfigChange,
    )
    .expect("a short lock is a denial, not an error");
    assert_eq!(report.status, grdr_approve::prompt::DecisionStatus::Denied);
}

fn kill_switch_input(target: &str, call: &str) -> PromptInput {
    let rule_id = rule_id_for_class(SpecialActionClass::KillSwitch).unwrap_or_default();
    let mut input = device_input(ApprovalKind::ConfirmWidening, rule_id);
    input.target_pattern = target.to_owned();
    input.canonical_call = call.to_owned();
    input
}

#[test]
fn the_kill_switch_target_is_resolved_once_after_the_call_fallback() {
    for empty in ["", "  "] {
        let prompt = build_prompt(&kill_switch_input(empty, "resume")).expect("prompt");
        assert_eq!(
            prompt.kill_switch,
            Some(grdr_approve::prompt::KillSwitchTarget::Resume)
        );
        assert!(prompt.widening_time_lock_seconds.is_some());
        let resume = build_prompt(&kill_switch_input("resume", "resume")).expect("prompt");
        assert_eq!(prompt.heading, resume.heading);
        assert_eq!(prompt.effects, resume.effects);
    }
}

#[test]
fn a_kill_switch_approval_with_no_usable_target_is_refused() {
    assert!(build_prompt(&kill_switch_input("", "")).is_err());
    assert!(build_prompt(&kill_switch_input("  ", "  ")).is_err());
    assert!(build_prompt(&kill_switch_input("", "Pause local endpoint protection")).is_err());
}

#[test]
fn an_agent_name_that_looks_like_a_placeholder_stays_literal_in_the_effect() {
    let mut input = device_input(ApprovalKind::ApproveAction, "essentials.example-rule");
    input.agent_name = "Bot {target}".to_owned();
    input.action_class = "file.read".to_owned();
    input.target_pattern = "/work/file".to_owned();
    let prompt = build_prompt(&input).expect("prompt");
    let effect = prompt.effects.first().expect("effect");
    assert!(effect.contains("Bot {target}"));
    assert!(effect.contains("/work/file"));
}

#[test]
fn buttons_name_their_outcome_and_a_widening_names_the_rule_and_modes() {
    use grdr_approve::prompt::ModeArg;
    let freeze = build_prompt(&kill_switch_input("freeze", "x")).expect("prompt");
    assert!(
        freeze
            .button_label(ApprovalChoice::AllowOnce)
            .contains("Freeze")
    );
    assert_eq!(freeze.button_label(ApprovalChoice::Deny), "Cancel");
    let mut widening = device_input(ApprovalKind::ConfirmWidening, "essentials.cred-store.read");
    widening.rule_title = Some("Guard credential stores".to_owned());
    widening.mode_change = Some((ModeArg::Ask, ModeArg::Watch));
    let prompt = build_prompt(&widening).expect("prompt");
    assert_eq!(
        prompt.button_label(ApprovalChoice::AllowOnce),
        "Switch to Watch"
    );
    let effect = prompt.effects.first().expect("effect");
    assert!(effect.contains("Guard credential stores") && effect.contains("Ask"));
    assert!(!effect.contains("minutes"));
    let notices = grdr_approve::prompt::prompt_notices(&prompt);
    assert!(notices.iter().any(|notice| notice.contains("10 minutes")));
}

#[test]
fn the_rule_shows_by_title_with_its_id_beside_it() {
    use grdr_approve::prompt::prompt_rows;
    let prompt = build_prompt(&device_input(
        ApprovalKind::ApproveAction,
        "essentials.agent-control-files",
    ))
    .expect("prompt");
    assert_ne!(prompt.rule_title, prompt.rule_id);
    let rows = prompt_rows(&prompt);
    assert!(rows.iter().any(|row| row.value == prompt.rule_title));
    assert!(rows.iter().any(|row| row.value == prompt.rule_id));
}

#[test]
fn freeze_and_resume_label_their_effect_by_outcome() {
    use grdr_approve::prompt::prompt_rows;
    let freeze = build_prompt(&kill_switch_input("freeze", "x")).expect("prompt");
    let resume = build_prompt(&kill_switch_input("resume", "x")).expect("prompt");
    assert!(
        prompt_rows(&freeze)
            .iter()
            .any(|row| row.label == "If you freeze")
    );
    assert!(
        prompt_rows(&resume)
            .iter()
            .any(|row| row.label == "If you resume")
    );
}

#[test]
fn the_title_comes_only_from_the_daemon_status_rule_list() {
    let status = br#"{"rules":[{"id":"acme.web-posts","title":"Ask before posting to the web"},{"id":"acme.silent"},{"id":"acme.blank","title":"  "}]}"#;
    let titles = grdr_approve::ipc::rule_titles_from_status(status);
    assert_eq!(
        titles,
        vec![(
            "acme.web-posts".to_owned(),
            "Ask before posting to the web".to_owned()
        )]
    );
    // No daemon title: the dialog reads "Unnamed rule" and shows the id, never a caller's text.
    let prompt =
        build_prompt(&device_input(ApprovalKind::ApproveAction, "acme.silent")).expect("prompt");
    assert_eq!(prompt.rule_title, "Unnamed rule");
    assert_eq!(prompt.rule_id, "acme.silent");
    assert!(
        grdr_approve::prompt::prompt_rows(&prompt)
            .iter()
            .any(|row| row.value == "acme.silent")
    );
}

#[test]
fn a_dialog_showing_ask_to_watch_refuses_a_target_for_another_mode() {
    use grdr_approve::prompt::ModeArg;
    let rule = "essentials.cred-store.read";
    let mut input = device_input(ApprovalKind::ConfirmWidening, rule);
    input.mode_change = Some((ModeArg::Ask, ModeArg::Watch));
    input.target_pattern = grdr_wire::messages::SetRuleModeFrame::approval_target(rule, "off");
    let prompt = build_prompt(&input).expect("prompt");
    let surface = ScriptedSurface {
        time_lock: grdr_approve::os_surface::TimeLockOutcome::Elapsed,
        presented: std::cell::Cell::new(false),
    };
    let dir = std::env::temp_dir();
    let outcome = grdr_approve::decision::execute_approval_decision(
        &decision_env(&dir),
        &surface,
        &prompt,
        ActionClass::ConfigChange,
    );
    assert!(outcome.is_err());
    assert!(!surface.presented.get());
}
