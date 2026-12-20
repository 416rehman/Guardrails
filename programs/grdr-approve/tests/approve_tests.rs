// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_approve::assertion::{
    ApprovalStatement, ProofAlgorithm, StatementPurpose, StepUpNote, StepUpProof,
    VerificationMethod,
};
use grdr_approve::grant_flow::{ApprovalSpec, build_grant, seal_grant, step_up_note};
use grdr_approve::os_presence::{EvidenceRequest, StepUpEvidence, collect_evidence};
use grdr_approve::os_surface::{ApprovalSurface, OsApprovalSurface, SurfaceMode};
use grdr_approve::prompt::{
    ActionDigestInput, ApprovalKind, PromptInput, RequiredGrade, build_prompt,
    compute_action_digest,
};
use grdr_model::{ActionClass, ApprovalGrade, GrantScope, InstallProfile};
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
fn protected_profile_refuses_tty_downgrade() {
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
    assert_eq!(prompt.required_grade, RequiredGrade::G1UserPresence);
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
fn grant_submission_requires_proof_and_leaves_signing_to_the_daemon() {
    for grade in [ApprovalGrade::G0, ApprovalGrade::G1] {
        let spec = spec(grade, "~/.ssh/id_ed25519");
        let grant = build_grant("dev-1".to_owned(), &spec).expect("grant");
        let clicked = step_up_note(&spec, None, Some(&click()));
        assert!(seal_grant(grant.clone(), &clicked).is_err());

        let note = step_up_note(&spec, None, Some(&StepUpEvidence::Signed(proof())));
        let sealed = seal_grant(grant, &note).expect("sealed");
        assert!(sealed.key_id.is_none());
        assert!(sealed.signature.is_none());
        let decoded: StepUpNote = serde_json::from_str(&sealed.note).expect("note JSON");
        assert_eq!(decoded.action_digest, spec.action_digest);
        assert_eq!(decoded.proof, Some(proof()));
    }
}

#[test]
fn statement_for_a_built_grant_changes_when_scope_target_or_device_changes() {
    let base = spec(ApprovalGrade::G1, "/srv/a");
    let grant = build_grant("dev-1".to_owned(), &base).expect("grant");
    let note = step_up_note(&base, None, Some(&click()));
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
    let statement =
        ApprovalStatement::for_grant(&grant, &step_up_note(&base, None, Some(&click())));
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
fn both_install_profiles_show_the_required_presence_check() {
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
    assert_eq!(user.required_grade, RequiredGrade::G1UserPresence);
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
    let statement =
        ApprovalStatement::for_grant(&grant, &step_up_note(&base, None, Some(&click())));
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
    let note = step_up_note(&base, None, Some(&click()));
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

fn decision_env() -> grdr_approve::decision::DecisionEnv<'static> {
    grdr_approve::decision::DecisionEnv {
        profile: Profile::User,
        local_endpoint: Some("unreachable-endpoint-for-test"),
        daemon_device_id: Some("dev-1"),
    }
}

#[test]
fn a_cancelled_time_lock_submits_nothing() {
    let surface = ScriptedSurface {
        time_lock: grdr_approve::os_surface::TimeLockOutcome::Cancelled,
        presented: std::cell::Cell::new(false),
    };
    let prompt = device_prompt(ApprovalKind::ConfirmWidening).expect("prompt");
    assert!(prompt.widening_time_lock_seconds.is_some());
    let report = grdr_approve::decision::execute_approval_decision(
        &decision_env(),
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
fn a_finished_decision_is_reported_in_the_prompts_language() {
    let surface = ScriptedSurface {
        time_lock: grdr_approve::os_surface::TimeLockOutcome::Cancelled,
        presented: std::cell::Cell::new(false),
    };
    let mut prompt = device_prompt(ApprovalKind::ConfirmWidening).expect("prompt");
    let mut report = grdr_approve::decision::execute_approval_decision(
        &decision_env(),
        &surface,
        &prompt,
        ActionClass::ConfigChange,
    )
    .expect("cancel is a denial, not an error");
    assert_eq!(report.summary_line(), "Decision: Denied");

    report.status = grdr_approve::prompt::DecisionStatus::Approved;
    report.choice = ApprovalChoice::AllowOneHour;
    assert_eq!(report.summary_line(), "Decision: Allowed for one hour");

    report.status = grdr_approve::prompt::DecisionStatus::ProposalSubmitted;
    assert_eq!(report.summary_line(), "Decision: Proposal submitted");

    prompt.locale = Locale::EnXa;
    report.prompt = prompt;
    assert_ne!(report.summary_line(), "Decision: Proposal submitted");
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
    let surface = ScriptedSurface {
        time_lock: grdr_approve::os_surface::TimeLockOutcome::Elapsed,
        presented: std::cell::Cell::new(false),
    };
    let prompt = device_prompt(ApprovalKind::ConfirmJoinTeam).expect("prompt");
    let err = grdr_approve::decision::execute_approval_decision(
        &decision_env(),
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
    let surface = ScriptedSurface {
        time_lock: grdr_approve::os_surface::TimeLockOutcome::Elapsed,
        presented: std::cell::Cell::new(false),
    };
    let prompt = device_prompt(ApprovalKind::ConfirmWidening).expect("prompt");
    let report = grdr_approve::decision::execute_approval_decision(
        &decision_env(),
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
    let outcome = grdr_approve::decision::execute_approval_decision(
        &decision_env(),
        &surface,
        &prompt,
        ActionClass::ConfigChange,
    );
    assert!(outcome.is_err());
    assert!(!surface.presented.get());
}

struct ProtectedStepUpSurface<'a> {
    presented: std::cell::Cell<bool>,
    collected: std::cell::Cell<bool>,
    key: &'a grdr_crypto::approver_test_keys::TestApproverKey,
    credential_id: String,
}

impl ApprovalSurface for ProtectedStepUpSurface<'_> {
    fn present_prompt(
        &self,
        prompt: &grdr_approve::prompt::CanonicalApprovalPrompt,
    ) -> Result<ApprovalChoice, grdr_approve::error::ApproveError> {
        if prompt.install_profile != InstallProfile::Protected {
            return Err(grdr_approve::error::ApproveError::StepUpFailed(
                "expected Protected prompt".to_owned(),
            ));
        }
        self.presented.set(true);
        Ok(ApprovalChoice::AllowOnce)
    }

    fn collect_evidence(
        &self,
        request: &EvidenceRequest<'_>,
    ) -> Result<StepUpEvidence, grdr_approve::error::ApproveError> {
        if request.install_profile != InstallProfile::Protected
            || !matches!(
                request.grade,
                RequiredGrade::G1UserPresence | RequiredGrade::G2StepUp
            )
        {
            return Err(grdr_approve::error::ApproveError::StepUpFailed(
                "expected Protected step-up evidence request".to_owned(),
            ));
        }
        self.collected.set(true);
        let challenge = request
            .statement
            .challenge()
            .map_err(|e| grdr_approve::error::ApproveError::StepUpFailed(e.to_string()))?;
        let signature_b64 = self
            .key
            .sign_b64(&challenge)
            .map_err(|e| grdr_approve::error::ApproveError::StepUpFailed(e.to_string()))?;
        Ok(StepUpEvidence::Signed(StepUpProof {
            method: VerificationMethod::WindowsHello,
            algorithm: ProofAlgorithm::EcdsaP256Sha256,
            credential_id: self.credential_id.clone(),
            signature_b64,
        }))
    }
}

#[derive(Clone, Copy)]
enum PrepareTamper {
    None,
    AcquireDenied,
    AcquireIpcErr,
    InvalidJson,
    EmptyChallenge,
    WhitespaceChallenge,
    ControlCharChallenge,
    WhitespaceReceipt,
    TamperedDeviceId,
    TamperedTargetPattern,
    TamperedGrade,
    TamperedScope,
    TamperedActionDigest,
    TamperedRequestId,
    TamperedPurpose,
    ExpiredStatement,
    SubmitDenied,
}

struct VerifyingProtectedDaemonClient {
    tamper: PrepareTamper,
    expected_profile: Profile,
    enrolled: grdr_wire::approval::EnrolledApprover,
    challenge_seq: std::sync::atomic::AtomicU64,
    prepare_calls: std::sync::atomic::AtomicUsize,
    submit_calls: std::sync::atomic::AtomicUsize,
    pending: std::sync::Mutex<Option<ApprovalStatement>>,
}

impl VerifyingProtectedDaemonClient {
    fn new(
        tamper: PrepareTamper,
        expected_profile: Profile,
        key: &grdr_crypto::approver_test_keys::TestApproverKey,
        max_grade: ApprovalGrade,
    ) -> Self {
        Self {
            tamper,
            expected_profile,
            enrolled: grdr_wire::approval::EnrolledApprover {
                credential_id: "protected-key-1".to_owned(),
                algorithm: ProofAlgorithm::EcdsaP256Sha256,
                public_key: key.public_key(),
                max_grade,
            },
            challenge_seq: std::sync::atomic::AtomicU64::new(1),
            prepare_calls: std::sync::atomic::AtomicUsize::new(0),
            submit_calls: std::sync::atomic::AtomicUsize::new(0),
            pending: std::sync::Mutex::new(None),
        }
    }
}

impl grdr_approve::ipc::LocalDaemonClient for VerifyingProtectedDaemonClient {
    fn send_command(
        &self,
        profile: Profile,
        endpoint_override: Option<&str>,
        kind: grdr_wire::messages::LocalCommandKind,
        argument: String,
        payload: Vec<u8>,
        _limit: u32,
    ) -> Result<grdr_wire::messages::LocalResponseFrame, grdr_approve::error::ApproveError> {
        use grdr_approve::error::ApproveError;
        use grdr_wire::messages::{LocalCommandKind, LocalResponseFrame};

        if profile != self.expected_profile {
            return Err(ApproveError::DaemonIpc("unexpected profile".to_owned()));
        }
        if self.expected_profile == Profile::Protected && endpoint_override.is_some() {
            return Err(ApproveError::DeniedOrInvalid(
                "Protected profile prohibits local endpoint overrides".to_owned(),
            ));
        }

        match kind {
            LocalCommandKind::PrepareApproval => {
                self.prepare_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                match self.tamper {
                    PrepareTamper::AcquireIpcErr => {
                        return Err(ApproveError::DaemonIpc(
                            "daemon pipe unavailable".to_owned(),
                        ));
                    }
                    PrepareTamper::AcquireDenied => {
                        return Ok(LocalResponseFrame {
                            request_id: "prep-err".to_owned(),
                            ok: false,
                            error_code: "GRDR-DAEM-0004".to_owned(),
                            message: "approval challenge denied".to_owned(),
                            payload: Vec::new(),
                            health: None,
                        });
                    }
                    PrepareTamper::InvalidJson => {
                        return Ok(LocalResponseFrame {
                            request_id: "prep-bad-json".to_owned(),
                            ok: true,
                            error_code: String::new(),
                            message: String::new(),
                            payload: b"{not-json".to_vec(),
                            health: None,
                        });
                    }
                    _ => {}
                }

                let mut stmt: ApprovalStatement = serde_json::from_slice(&payload)
                    .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?;
                let seq = self
                    .challenge_seq
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                stmt.daemon_challenge = match self.tamper {
                    PrepareTamper::EmptyChallenge => String::new(),
                    PrepareTamper::WhitespaceChallenge => "   ".to_owned(),
                    PrepareTamper::ControlCharChallenge => format!("chal\n{seq}"),
                    _ => format!("live-chal-{seq:04}"),
                };
                if stmt.receipt_id.is_empty() {
                    stmt.receipt_id = match self.tamper {
                        PrepareTamper::WhitespaceReceipt => " \t ".to_owned(),
                        _ => stmt.daemon_challenge.clone(),
                    };
                }
                match self.tamper {
                    PrepareTamper::TamperedDeviceId => stmt.device_id = "dev-evil".to_owned(),
                    PrepareTamper::TamperedTargetPattern => {
                        stmt.target_pattern = "/etc/shadow".to_owned()
                    }
                    PrepareTamper::TamperedGrade => stmt.grade = ApprovalGrade::G0,
                    PrepareTamper::TamperedScope => stmt.scope = GrantScope::Session,
                    PrepareTamper::TamperedActionDigest => {
                        stmt.action_digest = "tampered-digest".to_owned()
                    }
                    PrepareTamper::TamperedRequestId => stmt.request_id = "tampered-req".to_owned(),
                    PrepareTamper::TamperedPurpose => stmt.purpose = StatementPurpose::KillSwitch,
                    PrepareTamper::ExpiredStatement => {
                        let expired = jiff::Timestamp::now()
                            .checked_sub(jiff::SignedDuration::from_secs(5))
                            .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?;
                        stmt.expires_at = Some(expired);
                    }
                    _ => {}
                }
                *self
                    .pending
                    .lock()
                    .map_err(|_| ApproveError::DaemonIpc("mock lock poisoned".to_owned()))? =
                    Some(stmt.clone());
                let resp_bytes = serde_json::to_vec(&stmt)
                    .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?;
                Ok(LocalResponseFrame {
                    request_id: "prep-ok".to_owned(),
                    ok: true,
                    error_code: String::new(),
                    message: "approval-prepared".to_owned(),
                    payload: resp_bytes,
                    health: None,
                })
            }
            LocalCommandKind::IssueGrant => {
                self.submit_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if matches!(self.tamper, PrepareTamper::SubmitDenied) {
                    return Ok(LocalResponseFrame {
                        request_id: "sub-err".to_owned(),
                        ok: false,
                        error_code: "GRDR-DAEM-0004".to_owned(),
                        message: "challenge expired or invalid".to_owned(),
                        payload: Vec::new(),
                        health: None,
                    });
                }
                let grant = grdr_store_local::daemon_codecs::decode_grant_json(&payload)
                    .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?;
                let note: StepUpNote = serde_json::from_str(&grant.note)
                    .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?;
                let expected = self
                    .pending
                    .lock()
                    .map_err(|_| ApproveError::DaemonIpc("mock lock poisoned".to_owned()))?
                    .take()
                    .ok_or_else(|| {
                        ApproveError::DaemonIpc("single-use challenge must exist".to_owned())
                    })?;
                let rebuilt = ApprovalStatement::for_grant(&grant, &note);
                if rebuilt != expected {
                    return Err(ApproveError::DaemonIpc(
                        "grant statement mismatch".to_owned(),
                    ));
                }
                let now = jiff::Timestamp::now();
                if grant.expires_at.is_some_and(|exp| exp <= now)
                    || expected.expires_at.is_some_and(|exp| exp <= now)
                    || now.as_second().saturating_sub(grant.granted_at.as_second()) > 180
                    || grant.granted_at.as_second().saturating_sub(now.as_second()) > 60
                {
                    return Err(ApproveError::DaemonIpc(
                        "grant or approval challenge expired".to_owned(),
                    ));
                }
                let proof = note
                    .proof
                    .as_ref()
                    .ok_or_else(|| ApproveError::DaemonIpc("missing signed proof".to_owned()))?;
                grdr_wire::approval::verify_proof(
                    &expected,
                    proof,
                    std::slice::from_ref(&self.enrolled),
                )
                .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?;
                Ok(LocalResponseFrame {
                    request_id: "grant-ok".to_owned(),
                    ok: true,
                    error_code: String::new(),
                    message: format!("grant-issued:{}", grant.grant_id),
                    payload: Vec::new(),
                    health: None,
                })
            }
            LocalCommandKind::RevokeGrant
            | LocalCommandKind::Reload
            | LocalCommandKind::SetKillSwitch => {
                self.submit_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if matches!(self.tamper, PrepareTamper::SubmitDenied) {
                    return Ok(LocalResponseFrame {
                        request_id: "cmd-err".to_owned(),
                        ok: false,
                        error_code: "GRDR-DAEM-0004".to_owned(),
                        message: "challenge expired or invalid".to_owned(),
                        payload: Vec::new(),
                        health: None,
                    });
                }
                let note: StepUpNote = serde_json::from_str(&argument)
                    .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?;
                let expected = self
                    .pending
                    .lock()
                    .map_err(|_| ApproveError::DaemonIpc("mock lock poisoned".to_owned()))?
                    .take()
                    .ok_or_else(|| {
                        ApproveError::DaemonIpc("single-use challenge must exist".to_owned())
                    })?;
                if note.daemon_challenge != expected.daemon_challenge
                    || note.receipt_id != expected.receipt_id
                    || note.statement.as_ref() != Some(&expected)
                {
                    return Err(ApproveError::DaemonIpc(
                        "command challenge or statement mismatch".to_owned(),
                    ));
                }
                let now = jiff::Timestamp::now();
                if expected.expires_at.is_some_and(|exp| exp <= now) {
                    return Err(ApproveError::DaemonIpc(
                        "command challenge expired".to_owned(),
                    ));
                }
                let proof = note
                    .proof
                    .as_ref()
                    .ok_or_else(|| ApproveError::DaemonIpc("missing signed proof".to_owned()))?;
                grdr_wire::approval::verify_proof(
                    &expected,
                    proof,
                    std::slice::from_ref(&self.enrolled),
                )
                .map_err(|e| ApproveError::DaemonIpc(e.to_string()))?;
                Ok(LocalResponseFrame {
                    request_id: "cmd-ok".to_owned(),
                    ok: true,
                    error_code: String::new(),
                    message: "command-verified".to_owned(),
                    payload: Vec::new(),
                    health: None,
                })
            }
            other => Err(ApproveError::DaemonIpc(format!(
                "unexpected command {other:?}"
            ))),
        }
    }
}

fn protected_prompt_for(
    kind: ApprovalKind,
) -> Option<grdr_approve::prompt::CanonicalApprovalPrompt> {
    use grdr_approve::prompt::ModeArg;
    let (rule_id, target_pattern, mode_change, server_url, fp) = match kind {
        ApprovalKind::ConfirmRevokeGrant => (
            String::new(),
            "apr-0196a3bc400070008000000000000010".to_owned(),
            None,
            None,
            None,
        ),
        ApprovalKind::ConfirmReload => (
            String::new(),
            grdr_wire::approval::RELOAD_TARGET.to_owned(),
            None,
            None,
            None,
        ),
        ApprovalKind::ConfirmJoinTeam => (
            rule_id_for_class(SpecialActionClass::JoinTeam)?.to_owned(),
            "https://team.example".to_owned(),
            None,
            Some("https://team.example".to_owned()),
            Some("sha256:fp-team".to_owned()),
        ),
        ApprovalKind::ConfirmWidening => (
            "essentials.cred-store.read".to_owned(),
            grdr_wire::messages::SetRuleModeFrame::approval_target(
                "essentials.cred-store.read",
                "watch",
            ),
            Some((ModeArg::Ask, ModeArg::Watch)),
            None,
            None,
        ),
        _ => (
            "essentials.cred-store.read".to_owned(),
            "~/.ssh/id_ed25519".to_owned(),
            None,
            None,
            None,
        ),
    };
    build_prompt(&PromptInput {
        locale: Locale::EnUs,
        kind,
        install_profile: InstallProfile::Protected,
        managed_org: None,
        request_id: String::new(),
        agent_name: "Guardrails".to_owned(),
        session_id: "sess-protected".to_owned(),
        action_class: "config.change".to_owned(),
        rule_id,
        rule_title: Some("Protected setting".to_owned()),
        canonical_call: target_pattern.clone(),
        target_pattern,
        why: "Operator confirmed".to_owned(),
        grade: RequiredGrade::G1UserPresence,
        mode_change,
        server_url,
        deployment_fingerprint: fp,
    })
    .ok()
}

#[test]
fn protected_approvals_request_live_challenge_and_complete_step_up_instead_of_unavailable() {
    let protected_env = grdr_approve::decision::DecisionEnv {
        profile: Profile::Protected,
        local_endpoint: None,
        daemon_device_id: Some("dev-protected-1"),
    };

    let key = grdr_crypto::approver_test_keys::TestApproverKey::generate_ecdsa().unwrap();
    let mut freeze_input = device_input(
        ApprovalKind::ConfirmWidening,
        rule_id_for_class(SpecialActionClass::KillSwitch).unwrap(),
    );
    freeze_input.install_profile = InstallProfile::Protected;
    freeze_input.target_pattern = "freeze".to_owned();
    freeze_input.canonical_call = "freeze".to_owned();
    freeze_input.grade = RequiredGrade::G1UserPresence;
    let freeze_prompt = build_prompt(&freeze_input).unwrap();

    for (prompt, expected_status) in [
        (
            protected_prompt_for(ApprovalKind::ApproveAction).expect("approve action prompt"),
            grdr_approve::prompt::DecisionStatus::Approved,
        ),
        (
            protected_prompt_for(ApprovalKind::ConfirmRevokeGrant).expect("revoke prompt"),
            grdr_approve::prompt::DecisionStatus::Approved,
        ),
        (
            protected_prompt_for(ApprovalKind::ConfirmReload).expect("reload prompt"),
            grdr_approve::prompt::DecisionStatus::Approved,
        ),
        (
            freeze_prompt,
            grdr_approve::prompt::DecisionStatus::ProposalSubmitted,
        ),
        (
            protected_prompt_for(ApprovalKind::ConfirmWidening).expect("widening prompt"),
            grdr_approve::prompt::DecisionStatus::ProposalSubmitted,
        ),
        (
            protected_prompt_for(ApprovalKind::ConfirmJoinTeam).expect("join prompt"),
            grdr_approve::prompt::DecisionStatus::ProposalSubmitted,
        ),
    ] {
        let client = VerifyingProtectedDaemonClient::new(
            PrepareTamper::None,
            Profile::Protected,
            &key,
            ApprovalGrade::G2,
        );
        let surface = ProtectedStepUpSurface {
            presented: std::cell::Cell::new(false),
            collected: std::cell::Cell::new(false),
            key: &key,
            credential_id: "protected-key-1".to_owned(),
        };
        let report = grdr_approve::decision::execute_approval_decision_with_client(
            &protected_env,
            &surface,
            &client,
            &prompt,
            ActionClass::ConfigChange,
        )
        .expect("Protected approval must succeed via live daemon challenge");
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
                .submit_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(report.status, expected_status);
        assert!(report.grant_id.is_some());
    }
}

#[test]
fn protected_challenge_failure_mismatch_and_expiry_fail_closed() {
    let protected_env = grdr_approve::decision::DecisionEnv {
        profile: Profile::Protected,
        local_endpoint: None,
        daemon_device_id: Some("dev-protected-2"),
    };
    let key = grdr_crypto::approver_test_keys::TestApproverKey::generate_ecdsa().unwrap();

    for tamper in [
        PrepareTamper::AcquireDenied,
        PrepareTamper::AcquireIpcErr,
        PrepareTamper::InvalidJson,
        PrepareTamper::EmptyChallenge,
        PrepareTamper::WhitespaceChallenge,
        PrepareTamper::ControlCharChallenge,
        PrepareTamper::WhitespaceReceipt,
        PrepareTamper::TamperedDeviceId,
        PrepareTamper::TamperedTargetPattern,
        PrepareTamper::TamperedGrade,
        PrepareTamper::TamperedScope,
        PrepareTamper::TamperedActionDigest,
        PrepareTamper::TamperedRequestId,
        PrepareTamper::TamperedPurpose,
        PrepareTamper::ExpiredStatement,
    ] {
        let prompt = protected_prompt_for(ApprovalKind::ConfirmWidening).expect("widening prompt");
        let client = VerifyingProtectedDaemonClient::new(
            tamper,
            Profile::Protected,
            &key,
            ApprovalGrade::G2,
        );
        let surface = ProtectedStepUpSurface {
            presented: std::cell::Cell::new(false),
            collected: std::cell::Cell::new(false),
            key: &key,
            credential_id: "protected-key-1".to_owned(),
        };
        let err = grdr_approve::decision::execute_approval_decision_with_client(
            &protected_env,
            &surface,
            &client,
            &prompt,
            ActionClass::ConfigChange,
        )
        .expect_err("tampered or unavailable challenge must fail closed");
        assert!(!matches!(
            err,
            grdr_approve::error::ApproveError::Unavailable(_)
        ));
        assert!(!surface.collected.get());
        assert_eq!(
            client
                .submit_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    let submit_denied_client = VerifyingProtectedDaemonClient::new(
        PrepareTamper::SubmitDenied,
        Profile::Protected,
        &key,
        ApprovalGrade::G2,
    );
    let submit_denied_surface = ProtectedStepUpSurface {
        presented: std::cell::Cell::new(false),
        collected: std::cell::Cell::new(false),
        key: &key,
        credential_id: "protected-key-1".to_owned(),
    };
    let submit_err = grdr_approve::decision::execute_approval_decision_with_client(
        &protected_env,
        &submit_denied_surface,
        &submit_denied_client,
        &protected_prompt_for(ApprovalKind::ConfirmRevokeGrant).expect("revoke prompt"),
        ActionClass::ConfigChange,
    )
    .expect_err("daemon rejection of expired/replayed challenge must fail closed");
    assert!(matches!(
        submit_err,
        grdr_approve::error::ApproveError::DaemonIpc(_)
    ));

    let mut mismatched_prompt = device_prompt(ApprovalKind::ConfirmRevokeGrant).unwrap();
    mismatched_prompt.install_profile = InstallProfile::User;
    let client = VerifyingProtectedDaemonClient::new(
        PrepareTamper::None,
        Profile::Protected,
        &key,
        ApprovalGrade::G2,
    );
    let surface = ProtectedStepUpSurface {
        presented: std::cell::Cell::new(false),
        collected: std::cell::Cell::new(false),
        key: &key,
        credential_id: "protected-key-1".to_owned(),
    };
    assert!(
        grdr_approve::decision::execute_approval_decision_with_client(
            &protected_env,
            &surface,
            &client,
            &mismatched_prompt,
            ActionClass::ConfigChange,
        )
        .is_err()
    );
    assert!(!surface.presented.get());

    let mut g0_prompt =
        protected_prompt_for(ApprovalKind::ConfirmRevokeGrant).expect("revoke prompt");
    g0_prompt.required_grade = RequiredGrade::G0Click;
    assert!(
        grdr_approve::decision::execute_approval_decision_with_client(
            &protected_env,
            &surface,
            &client,
            &g0_prompt,
            ActionClass::ConfigChange,
        )
        .is_err()
    );
    assert!(!surface.presented.get());

    let mut pre_challenged = ApprovalStatement {
        purpose: StatementPurpose::Reload,
        device_id: "dev-protected-2".to_owned(),
        request_id: "req-pre".to_owned(),
        receipt_id: String::new(),
        daemon_challenge: "caller-supplied".to_owned(),
        rule_id: String::new(),
        session_id: String::new(),
        action_class: ActionClass::ConfigChange,
        target_pattern: grdr_wire::approval::RELOAD_TARGET.to_owned(),
        scope: GrantScope::Once,
        grade: ApprovalGrade::G1,
        issued_at_unix_ms: 1_700_000_000_000,
        action_digest: "digest-pre".to_owned(),
        summary: "Reload".to_owned(),
        expires_at: None,
        remaining_uses: None,
    };
    assert!(
        grdr_approve::grant_flow::prepare_statement_with(
            &client,
            Profile::Protected,
            None,
            &pre_challenged,
        )
        .is_err()
    );

    pre_challenged.receipt_id = "rcpt-expired".to_owned();
    pre_challenged.daemon_challenge = "chal-expired".to_owned();
    pre_challenged.expires_at = Some(
        jiff::Timestamp::now()
            .checked_sub(jiff::SignedDuration::from_secs(5))
            .unwrap(),
    );
    assert!(
        collect_evidence(&EvidenceRequest {
            grade: RequiredGrade::G1UserPresence,
            install_profile: InstallProfile::Protected,
            statement: &pre_challenged,
            timeout_ms: 10,
        })
        .is_err()
    );
    assert!(
        grdr_approve::grant_flow::ensure_statement_unexpired(
            &pre_challenged,
            std::time::Instant::now(),
            120,
        )
        .is_err()
    );

    pre_challenged.expires_at = None;
    let expired_instant = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(5))
        .unwrap();
    assert!(
        grdr_approve::grant_flow::ensure_statement_unexpired(&pre_challenged, expired_instant, 1)
            .is_err()
    );

    pre_challenged.daemon_challenge = "chal\twhitespace".to_owned();
    assert!(
        collect_evidence(&EvidenceRequest {
            grade: RequiredGrade::G1UserPresence,
            install_profile: InstallProfile::Protected,
            statement: &pre_challenged,
            timeout_ms: 10,
        })
        .is_err()
    );

    let endpoint_override_env = grdr_approve::decision::DecisionEnv {
        profile: Profile::Protected,
        local_endpoint: Some("evil-override"),
        daemon_device_id: Some("dev-protected-2"),
    };
    let override_surface = ProtectedStepUpSurface {
        presented: std::cell::Cell::new(false),
        collected: std::cell::Cell::new(false),
        key: &key,
        credential_id: "protected-key-1".to_owned(),
    };
    let override_client = VerifyingProtectedDaemonClient::new(
        PrepareTamper::None,
        Profile::Protected,
        &key,
        ApprovalGrade::G2,
    );
    let override_err = grdr_approve::decision::execute_approval_decision_with_client(
        &endpoint_override_env,
        &override_surface,
        &override_client,
        &protected_prompt_for(ApprovalKind::ConfirmWidening).expect("widening prompt"),
        ActionClass::ConfigChange,
    )
    .expect_err("Protected decision must reject local endpoint override before prompt");
    assert!(matches!(
        override_err,
        grdr_approve::error::ApproveError::DeniedOrInvalid(_)
    ));
    assert!(!override_surface.presented.get());
    assert!(!override_surface.collected.get());
    assert_eq!(
        override_client
            .prepare_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(
        override_client
            .submit_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    let user_daemon_env = grdr_approve::decision::DecisionEnv {
        profile: Profile::User,
        local_endpoint: None,
        daemon_device_id: Some("dev-user-mismatch"),
    };
    let user_mismatch_surface = ProtectedStepUpSurface {
        presented: std::cell::Cell::new(false),
        collected: std::cell::Cell::new(false),
        key: &key,
        credential_id: "protected-key-1".to_owned(),
    };
    let mismatch_err = grdr_approve::decision::execute_approval_decision_with_client(
        &user_daemon_env,
        &user_mismatch_surface,
        &override_client,
        &protected_prompt_for(ApprovalKind::ConfirmWidening).expect("widening prompt"),
        ActionClass::ConfigChange,
    )
    .expect_err("User daemon profile must reject Protected prompt symmetrically");
    assert!(matches!(
        mismatch_err,
        grdr_approve::error::ApproveError::StepUpFailed(_)
    ));
    assert!(!user_mismatch_surface.presented.get());

    let mut command_pre_expired = ApprovalStatement {
        purpose: StatementPurpose::Reload,
        device_id: "dev-protected-2".to_owned(),
        request_id: "req-cmd-expired".to_owned(),
        receipt_id: String::new(),
        daemon_challenge: String::new(),
        rule_id: String::new(),
        session_id: String::new(),
        action_class: ActionClass::ConfigChange,
        target_pattern: grdr_wire::approval::RELOAD_TARGET.to_owned(),
        scope: GrantScope::Once,
        grade: ApprovalGrade::G1,
        issued_at_unix_ms: 1_700_000_000_000,
        action_digest: "digest-cmd-expired".to_owned(),
        summary: "Reload".to_owned(),
        expires_at: Some(
            jiff::Timestamp::now()
                .checked_sub(jiff::SignedDuration::from_secs(5))
                .unwrap(),
        ),
        remaining_uses: None,
    };
    let cmd_expired_err = grdr_approve::grant_flow::prepare_statement_with(
        &override_client,
        Profile::Protected,
        None,
        &command_pre_expired,
    )
    .expect_err("already-expired prepared command statement must fail closed");
    assert!(matches!(
        cmd_expired_err,
        grdr_approve::error::ApproveError::StepUpFailed(_)
    ));

    command_pre_expired.receipt_id = "rcpt-replay".to_owned();
    command_pre_expired.daemon_challenge = "chal-replay".to_owned();
    command_pre_expired.expires_at = None;
    let dummy_proof = StepUpProof {
        method: VerificationMethod::WindowsHello,
        algorithm: ProofAlgorithm::EcdsaP256Sha256,
        credential_id: "protected-key-1".to_owned(),
        signature_b64: "AAAA".to_owned(),
    };
    let bad_seal_note = StepUpNote {
        summary: "Grant".to_owned(),
        action_digest: "digest".to_owned(),
        receipt_id: "rcpt\tbad".to_owned(),
        daemon_challenge: "chal-ok".to_owned(),
        statement: None,
        proof: Some(dummy_proof.clone()),
    };
    let sample_grant = grdr_approve::grant_flow::build_grant(
        "dev-protected-2".to_owned(),
        &grdr_approve::grant_flow::ApprovalSpec {
            request_id: "req-bad-seal".to_owned(),
            receipt_id: "rcpt-ok".to_owned(),
            daemon_challenge: "chal-ok".to_owned(),
            rule_id: "essentials.cred-store.read".to_owned(),
            session_id: "sess".to_owned(),
            action_class: ActionClass::ConfigChange,
            target_pattern: "target".to_owned(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G1,
            action_digest: "digest".to_owned(),
            summary: "Grant".to_owned(),
        },
    )
    .unwrap();
    assert!(grdr_approve::grant_flow::seal_grant(sample_grant.clone(), &bad_seal_note).is_err());

    let mut short_grant = sample_grant;
    short_grant.expires_at = Some(
        jiff::Timestamp::now()
            .checked_add(jiff::SignedDuration::from_secs(1))
            .unwrap(),
    );
    let unproven_short = StepUpNote {
        summary: "Grant".to_owned(),
        action_digest: "digest".to_owned(),
        receipt_id: "rcpt-short".to_owned(),
        daemon_challenge: String::new(),
        statement: None,
        proof: None,
    };
    let short_stmt = ApprovalStatement::for_grant(&short_grant, &unproven_short);
    let prepared_short = grdr_approve::grant_flow::prepare_statement_with(
        &client,
        Profile::Protected,
        None,
        &short_stmt,
    )
    .unwrap();
    let prepared_short_at = std::time::Instant::now();
    std::thread::sleep(std::time::Duration::from_millis(1_150));
    let post_collect_err = grdr_approve::grant_flow::ensure_statement_unexpired(
        &prepared_short,
        prepared_short_at,
        120,
    )
    .expect_err("grant statement expiring during step-up collection must fail closed");
    assert!(matches!(
        post_collect_err,
        grdr_approve::error::ApproveError::StepUpFailed(_)
    ));

    let replay_client = VerifyingProtectedDaemonClient::new(
        PrepareTamper::None,
        Profile::Protected,
        &key,
        ApprovalGrade::G2,
    );
    let mut replay_spec = grdr_approve::grant_flow::ApprovalSpec {
        request_id: "req-replay-1".to_owned(),
        receipt_id: String::new(),
        daemon_challenge: String::new(),
        rule_id: "essentials.cred-store.read".to_owned(),
        session_id: "sess".to_owned(),
        action_class: ActionClass::ConfigChange,
        target_pattern: "target".to_owned(),
        scope: GrantScope::Once,
        grade: ApprovalGrade::G1,
        action_digest: "digest".to_owned(),
        summary: "Grant".to_owned(),
    };
    let replay_grant =
        grdr_approve::grant_flow::build_grant("dev-protected-2".to_owned(), &replay_spec).unwrap();
    let replay_unproven = grdr_approve::grant_flow::step_up_note(&replay_spec, None, None);
    let replay_stmt = ApprovalStatement::for_grant(&replay_grant, &replay_unproven);
    let prepared_replay = grdr_approve::grant_flow::prepare_statement_with(
        &replay_client,
        Profile::Protected,
        None,
        &replay_stmt,
    )
    .unwrap();
    replay_spec
        .receipt_id
        .clone_from(&prepared_replay.receipt_id);
    replay_spec
        .daemon_challenge
        .clone_from(&prepared_replay.daemon_challenge);
    let replay_sig = key.sign_b64(&prepared_replay.challenge().unwrap()).unwrap();
    let replay_evidence = StepUpEvidence::Signed(StepUpProof {
        method: VerificationMethod::WindowsHello,
        algorithm: ProofAlgorithm::EcdsaP256Sha256,
        credential_id: "protected-key-1".to_owned(),
        signature_b64: replay_sig,
    });
    let replay_note =
        grdr_approve::grant_flow::step_up_note(&replay_spec, None, Some(&replay_evidence));
    let sealed_replay = grdr_approve::grant_flow::seal_grant(replay_grant, &replay_note).unwrap();
    grdr_approve::grant_flow::submit_grant_with(
        &replay_client,
        Profile::Protected,
        None,
        &sealed_replay,
    )
    .expect("first submission must consume single-use challenge");
    let replay_err = grdr_approve::grant_flow::submit_grant_with(
        &replay_client,
        Profile::Protected,
        None,
        &sealed_replay,
    )
    .expect_err("replaying consumed daemon challenge must fail closed");
    assert!(matches!(
        replay_err,
        grdr_approve::error::ApproveError::DaemonIpc(_)
    ));
}

#[test]
fn protected_endpoint_override_still_fails_closed() {
    let err = grdr_approve::ipc::resolve_local_endpoint(Profile::Protected, Some("evil-override"))
        .expect_err("Protected profile must reject endpoint override");
    assert!(err.to_string().contains("GRDR-APRV-0001"));
}

fn handle_live_ipc_step<L: grdr_ipc_os::proto_io::ProtoTransportIo>(
    step: usize,
    stored_stmt: &mut Option<ApprovalStatement>,
    enrolled: &grdr_wire::approval::EnrolledApprover,
    chan: &mut grdr_wire::peer_auth::AuthenticatedChannel<grdr_ipc_os::proto_io::ProtoIpcStream<L>>,
) -> Result<(), String> {
    use grdr_wire::frame::{WireFrame, WirePayload};
    use grdr_wire::messages::{LocalCommandKind, LocalResponseFrame};

    let frame = chan.recv_frame().map_err(|e| e.to_string())?;
    let Some(WirePayload::LocalRequest(req)) = frame.payload else {
        return Err("expected LocalRequest".into());
    };
    let kind = LocalCommandKind::try_from(req.kind).map_err(|e| e.to_string())?;
    let resp = if step == 0 {
        if kind != LocalCommandKind::PrepareApproval {
            return Err(format!("expected PrepareApproval, got {kind:?}"));
        }
        let mut stmt: ApprovalStatement =
            serde_json::from_slice(&req.payload).map_err(|e| e.to_string())?;
        stmt.daemon_challenge = "live-ipc-chal-1".to_owned();
        stmt.receipt_id = "live-ipc-rcp-1".to_owned();
        *stored_stmt = Some(stmt.clone());
        LocalResponseFrame {
            request_id: req.request_id,
            ok: true,
            error_code: String::new(),
            message: "approval-prepared".to_owned(),
            payload: serde_json::to_vec(&stmt).map_err(|e| e.to_string())?,
            health: None,
        }
    } else {
        if kind != LocalCommandKind::RevokeGrant {
            return Err(format!("expected RevokeGrant, got {kind:?}"));
        }
        let note: StepUpNote = serde_json::from_str(&req.argument).map_err(|e| e.to_string())?;
        let expected = stored_stmt.take().ok_or("missing prepared challenge")?;
        let proof = note.proof.as_ref().ok_or("missing proof")?;
        grdr_wire::approval::verify_proof(&expected, proof, std::slice::from_ref(enrolled))
            .map_err(|e| e.to_string())?;
        LocalResponseFrame {
            request_id: req.request_id,
            ok: true,
            error_code: String::new(),
            message: "grant-revoked".to_owned(),
            payload: Vec::new(),
            health: None,
        }
    };
    chan.send_frame(WireFrame::with_payload(
        1,
        2,
        WirePayload::LocalResponse(resp),
    ))
    .map_err(|e| e.to_string())
}

#[test]
fn live_os_ipc_prepare_approval_and_submit_round_trip() {
    use grdr_wire::messages::{EndpointServiceKind, HandoverStage};
    use grdr_wire::peer_auth::{OsPeerClaims, ServerIdentityPolicy};

    let key = grdr_crypto::approver_test_keys::TestApproverKey::generate_ecdsa().unwrap();
    let enrolled = grdr_wire::approval::EnrolledApprover {
        credential_id: "ipc-approver-1".to_owned(),
        algorithm: ProofAlgorithm::EcdsaP256Sha256,
        public_key: key.public_key(),
        max_grade: ApprovalGrade::G1,
    };
    static IPC_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = IPC_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    #[cfg(windows)]
    let (endpoint, server_handle) = {
        use grdr_ipc_os::proto_io::ProtoIpcStream;
        use grdr_ipc_os::windows_pipe_server::{WindowsNamedPipeAcceptor, WindowsServerPipeStream};
        use grdr_wire::peer_auth::{Evidence, Refusal, accept_deferred_windows};

        let owner_sid = grdr_peer_os::win_peer::current_process_sid().unwrap();
        let sddl = format!("O:{owner_sid}D:(A;;GA;;;OW)(A;;0x00120083;;;AU)S:(ML;;NW;;;ME)");
        let pipe_name = format!(r"\\.\pipe\grdr-user-aprv-dec-{}-{seq}", std::process::id());
        let mut acceptor = WindowsNamedPipeAcceptor::bind(&pipe_name, &sddl).unwrap();
        let handle = std::thread::spawn(move || -> Result<(), String> {
            let mut stored_stmt: Option<ApprovalStatement> = None;
            for step in 0..2 {
                let link = acceptor
                    .accept(std::time::Duration::from_secs(5))
                    .map_err(|e| e.to_string())?;
                let connected_at = link.connected_at_100ns();
                let (pre_claims, proc_hold) =
                    grdr_peer_os::win_peer::read_windows_pipe_client_pre(link.borrowed_handle())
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
                handle_live_ipc_step(step, &mut stored_stmt, &enrolled, &mut chan)?;
            }
            Ok(())
        });
        (pipe_name, handle)
    };

    #[cfg(unix)]
    let (endpoint, server_handle) = {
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
        let dir_name = format!(".ga-dec-{}-{seq}", std::process::id());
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
            let mut stored_stmt: Option<ApprovalStatement> = None;
            for step in 0..2 {
                let now = clock.now_wall().map_err(|e| e.to_string())?;
                let ts = FixedTimestampSource::new(now);
                let link = acceptor
                    .accept(IpcDeadline::from_millis_capped(5_000, 5_000), &ts)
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
                handle_live_ipc_step(step, &mut stored_stmt, &enrolled, &mut chan)?;
            }
            Ok(())
        });
        (addr_str, handle)
    };

    struct LiveIpcSurface {
        key: grdr_crypto::approver_test_keys::TestApproverKey,
    }
    impl ApprovalSurface for LiveIpcSurface {
        fn present_prompt(
            &self,
            _prompt: &grdr_approve::prompt::CanonicalApprovalPrompt,
        ) -> Result<ApprovalChoice, grdr_approve::error::ApproveError> {
            Ok(ApprovalChoice::AllowOnce)
        }
        fn collect_evidence(
            &self,
            request: &EvidenceRequest<'_>,
        ) -> Result<StepUpEvidence, grdr_approve::error::ApproveError> {
            let sig =
                self.key
                    .sign_b64(&request.statement.challenge().map_err(|e| {
                        grdr_approve::error::ApproveError::StepUpFailed(e.to_string())
                    })?)
                    .map_err(|e| grdr_approve::error::ApproveError::StepUpFailed(e.to_string()))?;
            Ok(StepUpEvidence::Signed(StepUpProof {
                method: VerificationMethod::WindowsHello,
                algorithm: ProofAlgorithm::EcdsaP256Sha256,
                credential_id: "ipc-approver-1".to_owned(),
                signature_b64: sig,
            }))
        }
    }

    let prompt = device_prompt(ApprovalKind::ConfirmRevokeGrant).unwrap();
    let env = grdr_approve::decision::DecisionEnv {
        profile: Profile::User,
        local_endpoint: Some(&endpoint),
        daemon_device_id: Some("dev-ipc-1"),
    };
    let report = grdr_approve::decision::execute_approval_decision(
        &env,
        &LiveIpcSurface { key },
        &prompt,
        ActionClass::ConfigChange,
    )
    .expect("live OS IPC approval flow must succeed");
    server_handle.join().unwrap().unwrap();
    assert_eq!(
        report.status,
        grdr_approve::prompt::DecisionStatus::Approved
    );
    assert_eq!(report.daemon_message.as_deref(), Some("grant-revoked"));
}
