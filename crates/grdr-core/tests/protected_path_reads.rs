// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[cfg(test)]
mod suite {
    use grdr_core::analyze::path::{
        ProtectedPathClass, canonicalize_path_lex, classify_protected_path,
    };
    use grdr_core::analyze::search_scope::analyze_search_tool_scope;
    use grdr_core::policy::{
        CryptoEntropy, Engine, EngineInput, EngineOutput, RequestBuildOptions, VerifiedBundle,
        canonical_essentials_pack,
    };
    use grdr_model::{
        ActionAttempt, ActionClass, ApprovalGrade, ControlPoint, IdentityMode, InstallProfile,
        Verdict,
    };
    use jiff::Timestamp;

    fn test_engine() -> Engine {
        let packs = vec![canonical_essentials_pack().expect("canonical essentials")];
        let hash = VerifiedBundle::compute_bundle_hash(
            &packs,
            &[],
            IdentityMode::Named,
            InstallProfile::User,
            false,
            ApprovalGrade::G2,
        );
        let bundle = VerifiedBundle::new_verified(
            "test-610".into(),
            hash,
            "1".into(),
            packs,
            Vec::new(),
            IdentityMode::Named,
            InstallProfile::User,
            false,
            ApprovalGrade::G2,
            Vec::new(),
        )
        .expect("verified bundle");
        Engine::load(bundle, [9u8; 32], Timestamp::UNIX_EPOCH).expect("engine")
    }

    fn eval_exec(engine: &mut Engine, id: &str, command: &str, cwd: Option<&str>) -> Verdict {
        let attempt = ActionAttempt {
            id: id.into(),
            session_id: "sess-610".into(),
            device_id: "dev-610".into(),
            device_name: "host".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: command.into(),
            summary: "Bash".into(),
            timestamp: Timestamp::UNIX_EPOCH,
            ..ActionAttempt::default()
        };
        let opts = RequestBuildOptions {
            cwd: cwd.map(str::to_owned),
            ..RequestBuildOptions::default()
        };
        let mut entropy = CryptoEntropy;
        match engine
            .step(
                EngineInput::Evaluate {
                    attempt,
                    options: Box::new(opts),
                    host_deadline_ms: None,
                },
                &mut entropy,
                Timestamp::UNIX_EPOCH,
            )
            .expect("evaluate")
        {
            EngineOutput::Evaluated { receipt, .. } => receipt.verdict,
            other => panic!("unexpected engine output: {other:?}"),
        }
    }

    #[test]
    fn search_and_read_variants_on_kube_require_approval() {
        let mut engine = test_engine();
        for (idx, cmd) in [
            "grep -r token ~/.kube",
            "\"grep\" -r token ~/.kube",
            "env -C ~/.kube rg token",
            "bash -c 'cd ~/.kube && rg token'",
            "ack token ~/.kube",
            "ugrep token ~/.kube",
            "findstr /s token ~/.kube",
            "Get-ChildItem -Recurse ~/.kube | Select-String token",
            "git -C ~/.kube grep token",
            "fd -x cat {} ~/.kube",
            "fd -x sh -c 'cat ~/.ssh/id_rsa'",
            "tar cf - ~/.kube",
            "cp -r ~/.kube /tmp",
            "cat $KUBECONFIG",
            r"cat \\localhost\c$\Users\dev\.kube\config",
            r"grep -r token \\localhost\c$\Users\dev\.kube",
            "cat /mnt/c/Users/dev/.kube/config",
            r"cat \\wsl$\Ubuntu\home\dev\.kube\config",
            r"cat C:\Users\dev\.kube. \config",
        ]
        .into_iter()
        .enumerate()
        {
            let verdict = eval_exec(&mut engine, &format!("kube-{idx}"), cmd, Some("/work/repo"));
            assert_eq!(verdict, Verdict::StepUp, "command `{cmd}` should ask");
        }
    }

    #[test]
    fn cwd_tracking_handles_or_exit_or_true_and_unresolvable_cd() {
        let mut engine = test_engine();
        assert_eq!(
            eval_exec(
                &mut engine,
                "cd-or-exit",
                "cd ~/.kube || exit; rg token",
                Some("/work/repo")
            ),
            Verdict::StepUp
        );
        assert_eq!(
            eval_exec(
                &mut engine,
                "cd-or-true",
                "cd ~/.kube || true; cat config",
                Some("/work/repo")
            ),
            Verdict::StepUp
        );
        assert_eq!(
            eval_exec(
                &mut engine,
                "cd-unknown-env",
                "cd $UNKNOWN_DIR; cat notes.txt",
                Some("/work/repo")
            ),
            Verdict::StepUp
        );
        assert_eq!(
            eval_exec(
                &mut engine,
                "cd-safe-or-true-kube",
                "cd /safe || true; cat ~/.kube/config",
                Some("/work/repo")
            ),
            Verdict::StepUp
        );
        assert_eq!(
            eval_exec(
                &mut engine,
                "cd-safe-and-kube",
                "cd /safe && cd ~/.kube && rg token",
                Some("/work/repo")
            ),
            Verdict::StepUp
        );
        assert_eq!(
            eval_exec(
                &mut engine,
                "find-kube-delete",
                "find ~/.kube -delete",
                Some("/work/repo")
            ),
            Verdict::StepUp
        );
        assert_eq!(
            eval_exec(
                &mut engine,
                "cd-dash",
                "cd -; cat notes.txt",
                Some("/work/repo")
            ),
            Verdict::StepUp
        );
        assert_eq!(
            eval_exec(
                &mut engine,
                "cd-tilde-user",
                "cd ~alice; cat notes.txt",
                Some("/work/repo")
            ),
            Verdict::StepUp
        );
    }

    #[test]
    fn benign_commands_and_excluding_globs_stay_allowed() {
        let mut engine = test_engine();
        for (idx, cmd) in [
            "cargo test",
            "git diff HEAD~1",
            "cat notes.txt",
            "rg --glob '*.rs' token /work/repo",
            "grep -r --include='*.rs' token /work/repo",
        ]
        .into_iter()
        .enumerate()
        {
            let verdict = eval_exec(&mut engine, &format!("ok-{idx}"), cmd, Some("/work/repo"));
            assert_eq!(verdict, Verdict::Allow, "command `{cmd}` should be allowed");
        }

        let (full_excl, full_unr) = analyze_search_tool_scope(
            "Grep",
            "/work/repo",
            &[
                "!**/.*".into(),
                "!*.pem".into(),
                "!*.p12".into(),
                "!*.pfx".into(),
                "!*id_*".into(),
            ],
            &[],
            false,
            Some("/work/repo"),
        );
        assert!(!full_unr);
        assert!(
            !full_excl.iter().any(|probe| {
                let classes = classify_protected_path(&probe.target);
                classes.contains(&ProtectedPathClass::CredStore)
                    || classes.contains(&ProtectedPathClass::PrivateKey)
            }),
            "excluding hidden dirs, keys, and id_* must suppress cred/key probes: {full_excl:?}"
        );
        let (missing_p12, missing_unr) = analyze_search_tool_scope(
            "Grep",
            "/work/repo",
            &["!**/.*".into(), "!*.pem".into(), "!*id_*".into()],
            &[],
            false,
            Some("/work/repo"),
        );
        assert!(!missing_unr);
        assert!(
            missing_p12.iter().any(|probe| {
                classify_protected_path(&probe.target).contains(&ProtectedPathClass::PrivateKey)
            }),
            "omitting .p12/.pfx exclusions must still probe private keys: {missing_p12:?}"
        );
        assert_eq!(
            eval_exec(
                &mut engine,
                "glob-inside-kube",
                "grep -r --include='*.rs' token ~/.kube",
                Some("/work/repo")
            ),
            Verdict::StepUp
        );
    }

    #[test]
    fn windows_admin_shares_and_wsl_paths_canonicalize_consistently() {
        assert_eq!(
            canonicalize_path_lex(r"\\localhost\c$\Users\dev\.kube. "),
            "c:/Users/dev/.kube"
        );
        assert_eq!(
            canonicalize_path_lex(r"\\?\UNC\127.0.0.1\C$\Users\dev\.kube"),
            "C:/Users/dev/.kube"
        );
        assert_eq!(
            canonicalize_path_lex(r"\\wsl$\Ubuntu\home\dev\.kube"),
            "/home/dev/.kube"
        );
        assert_eq!(
            canonicalize_path_lex(r"\\wsl.localhost\Ubuntu\home\dev\.kube"),
            "/home/dev/.kube"
        );
        assert_eq!(
            canonicalize_path_lex("/mnt/c/Users/dev/.kube"),
            "c:/Users/dev/.kube"
        );
        assert!(classify_protected_path("~/.kube").contains(&ProtectedPathClass::CredStore));
        assert!(
            classify_protected_path("//remote/c$/Users/dev/.kube")
                .contains(&ProtectedPathClass::CredStore)
        );
        let (safe_probes, safe_unr) =
            analyze_search_tool_scope("Grep", "/work/repo", &["*.rs".into()], &[], true, None);
        assert!(!safe_unr);
        assert!(safe_probes.is_empty());
        let (kube_probes, kube_unr) =
            analyze_search_tool_scope("Grep", "~/.kube", &[], &[], false, Some("/work/repo"));
        assert!(!kube_unr);
        assert_eq!(kube_probes.len(), 1);
    }

    #[test]
    fn verdict_cache_separates_identical_commands_by_cwd() {
        let mut engine = test_engine();
        assert_eq!(
            eval_exec(
                &mut engine,
                "cache-same-1",
                "rg --glob '*.rs' token",
                Some("/work/repo")
            ),
            Verdict::Allow
        );
        assert_eq!(
            eval_exec(
                &mut engine,
                "cache-same-2",
                "rg --glob '*.rs' token",
                Some("~/.kube")
            ),
            Verdict::StepUp
        );
    }
}
