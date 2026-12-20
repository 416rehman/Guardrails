// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Integration test executing the full CSA AARM R1-R9 and D-12/D-14/D-15/D-21 conformance suite.

use grdr_conformance::{
    ConformanceError, HOOK_ACK_BUDGET_MS, SHIM_MAX_EXIT_MS, run_full_conformance_suite,
    sign_handover_ack, simulate_shim_fail_safe_eval,
};
use grdr_crypto::SigningKeypair;
use grdr_model::{ActionClass, SigningKeypairExt as _, Verdict};
use jiff::Timestamp;

#[test]
fn full_conformance_suite_passes_all_scenarios() {
    let report_res = run_full_conformance_suite();
    assert!(
        report_res.is_ok(),
        "conformance suite failed: {report_res:?}"
    );
    if let Ok(report) = report_res {
        assert_eq!(report.spec_version, "AARM-1.0");
        assert!(
            report.total >= 14,
            "expected >= 14 conformance scenarios, got {}",
            report.total
        );
        assert!(
            report.all_passed(),
            "conformance failures: {:?}",
            report.results
        );
    }
}

#[test]
fn shim_bounds_enforce_signed_handover_250ms_ack_and_2s_max_ceiling() {
    assert_eq!(HOOK_ACK_BUDGET_MS, 250);
    assert_eq!(SHIM_MAX_EXIT_MS, 2_000);

    let now = Timestamp::from_second(1_700_000_000).unwrap_or(Timestamp::UNIX_EPOCH);
    let kp_res = SigningKeypair::generate();
    assert!(kp_res.is_ok());
    let Ok(kp) = kp_res else {
        return;
    };
    let ack_res = sign_handover_ack(
        &kp,
        1_500,
        2_000,
        Verdict::Deny,
        ActionClass::Exec,
        "claude --dangerously-skip-permissions",
    );
    assert!(ack_res.is_ok());
    let Ok(ack) = ack_res else {
        return;
    };

    let handover_ok = simulate_shim_fail_safe_eval(
        Some(&ack),
        Some(&kp.public_info()),
        Some(2_000),
        ActionClass::Exec,
        "claude-code",
        "claude --dangerously-skip-permissions",
        now,
    );
    assert!(handover_ok.is_ok());
    if let Ok(ok_res) = handover_ok {
        assert!(!ok_res.used_fail_safe_table);
        assert_eq!(ok_res.verdict, Verdict::Deny);
    }

    let handover_expired = simulate_shim_fail_safe_eval(
        None,
        Some(&kp.public_info()),
        Some(2_000),
        ActionClass::Exec,
        "claude-code",
        "claude --dangerously-skip-permissions",
        now,
    );
    assert!(handover_expired.is_ok());
    if let Ok(exp_res) = handover_expired {
        assert!(exp_res.used_fail_safe_table);
        assert_eq!(exp_res.verdict, Verdict::Deny);
    }

    let handover_too_long = simulate_shim_fail_safe_eval(
        None,
        None,
        Some(2_001),
        ActionClass::Exec,
        "claude-code",
        "git status",
        now,
    );
    assert!(matches!(
        handover_too_long,
        Err(ConformanceError::HandoverCeilingExceeded {
            requested_ms: 2_001
        })
    ));
}

#[test]
fn catalogue_aliases_match_canonical_agent_ids_across_core_and_ref() {
    use grdr_core::policy::evaluate;
    use grdr_model::{
        ActionAttempt, ApprovalGrade, ControlPoint, KillSwitchState, Mode, PolicyPack, PolicyRule,
        RuleMatch,
    };
    use grdr_policy_ref::evaluate_ref;

    let now = Timestamp::from_second(1_700_000_000).unwrap_or(Timestamp::UNIX_EPOCH);
    let packs = vec![PolicyPack {
        id: "conformance.alias".into(),
        name: "Conformance Alias".into(),
        description: String::new(),
        version: "1.0.0".into(),
        channel: "local".into(),
        rules: vec![PolicyRule {
            id: "conf.alias.read".into(),
            title: "Alias scope".into(),
            description: String::new(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G2,
            enabled: true,
            locked: false,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::FileRead],
                target_prefixes: vec!["/vault/".into()],
                target_contains: Vec::new(),
                agents: vec!["gemini".into(), "Claude Code".into(), "copilot-cli".into()],
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "Blocked by alias".into(),
            cedar: None,
        }],
        declared_reads: Default::default(),
        key_id: None,
        signature: None,
    }];

    for canon in ["gemini-cli", "claude-code", "github-copilot"] {
        let attempt = ActionAttempt {
            id: format!("conf-{canon}"),
            session_id: "sess-conf".into(),
            device_id: "dev-conf".into(),
            device_name: "host-conf".into(),
            agent_name: canon.into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/vault/secret".into(),
            summary: "/vault/secret".into(),
            timestamp: now,
            ..Default::default()
        };
        let core_res = evaluate(&attempt, &packs, &[], &KillSwitchState::Inactive, now);
        let ref_res = evaluate_ref(&attempt, &packs, &[], &KillSwitchState::Inactive, now);
        assert_eq!(core_res.verdict, Verdict::Deny, "core missed {canon}");
        assert_eq!(ref_res.verdict, Verdict::Deny, "ref missed {canon}");
    }
    let other = ActionAttempt {
        id: "conf-codex".into(),
        session_id: "sess-conf".into(),
        device_id: "dev-conf".into(),
        device_name: "host-conf".into(),
        agent_name: "codex".into(),
        action_class: ActionClass::FileRead,
        control_point: ControlPoint::Hook,
        target: "/vault/secret".into(),
        summary: "/vault/secret".into(),
        timestamp: now,
        ..Default::default()
    };
    assert_eq!(
        evaluate(&other, &packs, &[], &KillSwitchState::Inactive, now).verdict,
        Verdict::Allow
    );
}
