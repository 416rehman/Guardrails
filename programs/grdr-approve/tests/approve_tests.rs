// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_approve::ipc::{
    build_and_sign_grant, build_grant_with_evidence, derive_device_id, load_user_daemon_keypair,
};
use grdr_approve::os_surface::{
    ApprovalSurface, OsApprovalSurface, StepUpEvidence, SurfaceMode, VerificationMethod,
    verify_os_presence, verify_os_presence_bound,
};
use grdr_approve::prompt::{
    ApprovalKind, PromptInput, RequiredGrade, build_prompt, compute_action_digest, to_grant_scope,
    to_model_grade,
};
use grdr_crypto::SigningKeypair;
use grdr_model::{
    ActionClass, ApprovalGrade, GrantScope, InstallProfile, SignatureStatus, TrustedKeyInfo,
    verify_grant,
};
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
        canonical_call: "cat ~/.ssh/id_rsa\u{202E}".to_owned(),
        target_pattern: "~/.ssh/id_rsa".to_owned(),
        why: "Credential store access requires check.".to_owned(),
        what_is_new: "Allows once.".to_owned(),
        grade: RequiredGrade::G1UserPresence,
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
        canonical_call: "lower mode".to_owned(),
        target_pattern: "install_profile".to_owned(),
        why: "User requested change".to_owned(),
        what_is_new: "Weakens tamper protection".to_owned(),
        grade: RequiredGrade::G1UserPresence,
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
        canonical_call: "lower mode".to_owned(),
        target_pattern: "install_profile".to_owned(),
        why: "Protected step-up".to_owned(),
        what_is_new: "Requires step-up".to_owned(),
        grade: RequiredGrade::G2StepUp,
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
        canonical_call: "join".to_owned(),
        target_pattern: "https://guardrails.example.invalid".to_owned(),
        why: "Enrol device".to_owned(),
        what_is_new: "Binds device to org policy".to_owned(),
        grade: RequiredGrade::G2StepUp,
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
fn signed_grant_verifies_and_rejects_wildcard_and_protected_g0() {
    let kp = SigningKeypair::generate().expect("generate keypair");
    let grant = build_and_sign_grant(
        &kp,
        "gr-test-1".to_owned(),
        "essentials.cred-store.read".to_owned(),
        "sess-1".to_owned(),
        ActionClass::FileRead,
        "~/.ssh/id_ed25519".to_owned(),
        GrantScope::OneHour,
        ApprovalGrade::G1,
    )
    .expect("build signed grant");
    assert_eq!(grant.device_id, derive_device_id(&kp));
    let keys = vec![TrustedKeyInfo {
        key_id: kp.key_id().to_owned(),
        public_key_b64: kp.public_key_b64(),
    }];
    assert_eq!(verify_grant(&grant, &keys), SignatureStatus::Verified);

    let wildcard_err = build_and_sign_grant(
        &kp,
        "gr-bad".to_owned(),
        "essentials.cred-store.read".to_owned(),
        "sess-1".to_owned(),
        ActionClass::FileRead,
        "*".to_owned(),
        GrantScope::Once,
        ApprovalGrade::G1,
    );
    assert!(wildcard_err.is_err());

    let g0_protected = verify_os_presence(
        RequiredGrade::G0Click,
        InstallProfile::Protected,
        "cannot bypass",
    );
    assert!(g0_protected.is_err());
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
        canonical_call: "Pause protection".to_owned(),
        target_pattern: "protection.pause".to_owned(),
        why: "Pause protection".to_owned(),
        what_is_new: "Temporarily pauses enforcement".to_owned(),
        grade: RequiredGrade::G1UserPresence,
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

#[test]
fn clean_long_call_does_not_trip_control_char_warning_and_bound_grant_succeeds_in_protected() {
    let long_clean = "a".repeat(600);
    let clean_prompt = build_prompt(&PromptInput {
        locale: Locale::EnUs,
        kind: ApprovalKind::ApproveAction,
        install_profile: InstallProfile::Protected,
        managed_org: Some("Acme".to_owned()),
        request_id: "req-long".to_owned(),
        agent_name: "Claude Code".to_owned(),
        session_id: "sess-long".to_owned(),
        action_class: "file.read".to_owned(),
        rule_id: "essentials.cred-store.read".to_owned(),
        canonical_call: long_clean,
        target_pattern: "~/.ssh/id_ed25519".to_owned(),
        why: "Needs key".to_owned(),
        what_is_new: "Once".to_owned(),
        grade: RequiredGrade::G0Click,
        server_url: None,
        deployment_fingerprint: None,
    })
    .expect("build long clean prompt");
    assert!(!clean_prompt.control_chars_stripped);
    assert_eq!(clean_prompt.required_grade, RequiredGrade::G1UserPresence);

    let zw_prompt = build_prompt(&PromptInput {
        locale: Locale::EnUs,
        kind: ApprovalKind::ApproveAction,
        install_profile: InstallProfile::Protected,
        managed_org: None,
        request_id: "req-zw".to_owned(),
        agent_name: "Claude Code".to_owned(),
        session_id: "sess-zw".to_owned(),
        action_class: "file.read".to_owned(),
        rule_id: "essentials.cred-store.read".to_owned(),
        canonical_call: "cat\u{200B} ~/.ssh/id_ed25519".to_owned(),
        target_pattern: "~/.ssh/id_ed25519".to_owned(),
        why: "Zero-width check".to_owned(),
        what_is_new: "Once".to_owned(),
        grade: RequiredGrade::G1UserPresence,
        server_url: None,
        deployment_fingerprint: None,
    })
    .expect("build zw prompt");
    assert!(zw_prompt.control_chars_stripped);

    let dummy_dir = std::path::Path::new(".");
    let bad_ev = StepUpEvidence {
        grade: RequiredGrade::G1UserPresence,
        method: VerificationMethod::WindowsHello,
        verified: false,
        verified_at_unix_ms: 1_000,
        challenge_nonce: String::new(),
        action_digest: String::new(),
    };
    let rejected = build_grant_with_evidence(
        Profile::Protected,
        dummy_dir,
        "gr-bad-ev".to_owned(),
        zw_prompt.rule_id.clone(),
        zw_prompt.session_id.clone(),
        ActionClass::FileRead,
        zw_prompt.target_pattern.clone(),
        to_grant_scope(ApprovalChoice::AllowOnce).expect("scope"),
        to_model_grade(zw_prompt.required_grade),
        &bad_ev,
    );
    assert!(rejected.is_err());

    let good_ev = StepUpEvidence {
        grade: RequiredGrade::G1UserPresence,
        method: VerificationMethod::WindowsHello,
        verified: true,
        verified_at_unix_ms: 1_700_000_000_000,
        challenge_nonce: zw_prompt.challenge_nonce.clone(),
        action_digest: zw_prompt.action_digest.clone(),
    };
    let grant = build_grant_with_evidence(
        Profile::Protected,
        dummy_dir,
        "gr-ok".to_owned(),
        zw_prompt.rule_id,
        zw_prompt.session_id,
        ActionClass::FileRead,
        zw_prompt.target_pattern,
        GrantScope::Once,
        ApprovalGrade::G1,
        &good_ev,
    )
    .expect("Protected step-up payload succeeds without reading daemon key");
    assert!(grant.device_id.is_empty());
    assert!(grant.signature.is_none());
    assert!(grant.note.contains(&zw_prompt.challenge_nonce));
    assert!(grant.note.contains(&zw_prompt.action_digest));

    let g0_grant_err = build_grant_with_evidence(
        Profile::Protected,
        dummy_dir,
        "gr-bad-g0".to_owned(),
        "essentials.cred-store.read".to_owned(),
        "sess-zw".to_owned(),
        ActionClass::FileRead,
        "~/.ssh/id_ed25519".to_owned(),
        GrantScope::Once,
        ApprovalGrade::G0,
        &good_ev,
    );
    assert!(g0_grant_err.is_err());
}

#[test]
fn join_digest_binds_server_and_local_g2_and_unbound_g1_fail_closed() {
    let d1 = compute_action_digest(
        "j-1",
        "enrol.join",
        "enrol",
        "join",
        "https://a.example",
        "local",
        Some("https://a.example"),
        Some("sha256:fp-one"),
    );
    let d2 = compute_action_digest(
        "j-1",
        "enrol.join",
        "enrol",
        "join",
        "https://a.example",
        "local",
        Some("https://b.example"),
        Some("sha256:fp-one"),
    );
    let d3 = compute_action_digest(
        "j-1",
        "enrol.join",
        "enrol",
        "join",
        "https://a.example",
        "local",
        Some("https://a.example"),
        Some("sha256:fp-two"),
    );
    assert_ne!(d1, d2);
    assert_ne!(d1, d3);

    assert!(
        verify_os_presence(
            RequiredGrade::G1UserPresence,
            InstallProfile::User,
            "unbound g1"
        )
        .is_err()
    );
    assert!(
        verify_os_presence_bound(
            RequiredGrade::G1UserPresence,
            InstallProfile::Protected,
            "empty nonce",
            "",
            "digest"
        )
        .is_err()
    );
    assert!(
        verify_os_presence_bound(
            RequiredGrade::G2StepUp,
            InstallProfile::Protected,
            "local g2 never inflated",
            "nonce-123",
            "digest-123"
        )
        .is_err()
    );
}
