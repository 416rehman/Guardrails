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
        for raw in [
            r"\\wsl$\Ubuntu\mnt\c\Users\alice\.ssh\id_rsa",
            r"\\?\UNC\wsl$\Ubuntu\mnt\c\Users\alice\.ssh\id_rsa",
            r"\\.\C:\Users\alice\.ssh\id_rsa",
            r"\\127.0.0.2\c$\Users\alice\.ssh\id_rsa",
            r"\\localhost.\c$\Users\alice\.ssh\id_rsa",
            r"\\[::1]\c$\Users\alice\.ssh\id_rsa",
        ] {
            let canon = canonicalize_path_lex(raw);
            assert!(
                canon.eq_ignore_ascii_case("c:/Users/alice/.ssh/id_rsa"),
                "expected c:/Users/alice/.ssh/id_rsa for {raw}, got {canon}"
            );
            assert!(
                classify_protected_path(&canon).contains(&ProtectedPathClass::PrivateKey),
                "expected PrivateKey for {raw} ({canon})"
            );
        }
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

    #[test]
    fn search_tool_attempts_wire_through_classify_and_engine() {
        let mut engine = test_engine();
        let eval_search = |eng: &mut Engine,
                           id: &str,
                           target: &str,
                           cwd: Option<&str>,
                           globs: Option<&str>|
         -> Verdict {
            let mut attrs = std::collections::BTreeMap::new();
            attrs.insert("search.tool".into(), "true".into());
            attrs.insert("tool.name".into(), "Grep".into());
            if let Some(g) = globs {
                attrs.insert("search.globs".into(), g.into());
            }
            let attempt = ActionAttempt {
                id: id.into(),
                session_id: "sess-610-search".into(),
                device_id: "dev-610".into(),
                device_name: "host".into(),
                agent_name: "claude-code".into(),
                action_class: ActionClass::FileRead,
                control_point: ControlPoint::Hook,
                target: target.into(),
                summary: "Grep".into(),
                timestamp: Timestamp::UNIX_EPOCH,
                attributes: attrs,
                ..ActionAttempt::default()
            };
            let opts = RequestBuildOptions {
                cwd: cwd.map(str::to_owned),
                ..RequestBuildOptions::default()
            };
            let mut entropy = CryptoEntropy;
            match eng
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
                other => panic!("unexpected output: {other:?}"),
            }
        };

        assert_eq!(
            eval_search(&mut engine, "grep-repo", "/work/repo", None, None),
            Verdict::StepUp
        );
        assert_eq!(
            eval_search(
                &mut engine,
                "grep-cwd-kube",
                "unknown-path",
                Some("~/.kube"),
                None
            ),
            Verdict::StepUp
        );
        assert_eq!(
            eval_search(
                &mut engine,
                "grep-no-root-no-cwd",
                "unknown-path",
                None,
                None
            ),
            Verdict::StepUp
        );
        assert_eq!(
            eval_search(
                &mut engine,
                "grep-rs-only",
                "/work/repo",
                Some("/work/repo"),
                Some("[\"*.rs\"]")
            ),
            Verdict::Allow
        );
    }

    #[test]
    fn glob_order_dir_excludes_dot_globs_case_and_nested_braces() {
        let cat = grdr_core::analyze::pack_lists::default_protected_path_catalog()
            .expect("protected catalog");
        let check = |program: &str,
                     rules: Vec<grdr_core::analyze::search_glob::SearchGlobRule>,
                     include_hidden: bool,
                     last_match_wins: bool,
                     case_sensitive: bool| {
            let scope = grdr_core::analyze::search_scope::SearchScope {
                program: program.into(),
                root: "/work/repo".into(),
                rules,
                include_hidden,
                recursive: true,
                last_match_wins,
                case_sensitive,
            };
            grdr_core::analyze::search_scope::analyze_search_scope(&scope, cat)
        };
        use grdr_core::analyze::search_glob::SearchGlobRule as R;

        let re_included = check(
            "rg",
            vec![R::Exclude("*.pem".into()), R::Include("*.pem".into())],
            false,
            true,
            true,
        );
        assert!(
            re_included
                .iter()
                .any(|p| classify_protected_path(&p.target)
                    .contains(&ProtectedPathClass::PrivateKey)),
            "later positive glob must re-include .pem: {re_included:?}"
        );

        let json_excl = check("rg", vec![R::Exclude("*.json".into())], true, true, true);
        assert!(
            json_excl.iter().any(
                |p| classify_protected_path(&p.target).contains(&ProtectedPathClass::CredStore)
            ),
            "file exclude !*.json must not suppress credential directories: {json_excl:?}"
        );

        let src_glob = check("rg", vec![R::Include("src/**".into())], true, true, true);
        assert!(
            src_glob.iter().any(
                |p| classify_protected_path(&p.target).contains(&ProtectedPathClass::CredStore)
            ),
            "src/** must still probe protected descendants: {src_glob:?}"
        );
        assert!(
            src_glob.iter().any(|p| classify_protected_path(&p.target)
                .contains(&ProtectedPathClass::MonitoringConfig)),
            "monitoring-config group must be probed: {src_glob:?}"
        );

        let dot_glob = check("rg", vec![R::Include(".env".into())], false, true, true);
        assert!(
            dot_glob.iter().any(
                |p| classify_protected_path(&p.target).contains(&ProtectedPathClass::CredStore)
            ),
            "explicit dot-segment glob must not be skipped as hidden: {dot_glob:?}"
        );

        let wrong_case = check("rg", vec![R::Exclude("*.PEM".into())], false, true, true);
        assert!(
            wrong_case
                .iter()
                .any(|p| classify_protected_path(&p.target)
                    .contains(&ProtectedPathClass::PrivateKey)),
            "case-sensitive exclude *.PEM must not suppress .pem: {wrong_case:?}"
        );

        let nested = check(
            "rg",
            vec![
                R::Exclude("**/.*".into()),
                R::Exclude("*.{pem,{p12,pfx}}".into()),
                R::Exclude("*id_*".into()),
            ],
            false,
            true,
            true,
        );
        assert!(
            !nested
                .iter()
                .any(|p| classify_protected_path(&p.target)
                    .contains(&ProtectedPathClass::PrivateKey)),
            "nested braces excluding pem/p12/pfx should suppress private keys: {nested:?}"
        );
    }

    #[test]
    fn search_flags_cwd_scoping_and_file_roles_close_bypasses() {
        let mut engine = test_engine();
        for (idx, cmd) in [
            "find ~ -d",
            "find ~/.kube -delete -exec cat {} +",
            "grep -r -f ~/.kube/config token /work/repo",
            "rg --files ~/.kube",
            "rg -g*.rs ~/.kube",
            "git --work-tree=~/.kube grep token",
            "grep -rL --exclude='*.txt' token /work/repo",
            "cd /safe || cd ~/.ssh && cat id_rsa",
            "popd; cat notes.txt",
            "env -C $UNKNOWN sh -c 'cat config'",
            "env -C~/.kube rg token",
            "make -C ~/.kube",
            "tar cfC out.tar ~/.kube config",
            "gzip ~/.kube/config",
            "dd if=~/.kube/config of=/tmp/out",
            "tar -T ~/.kube/config -cf /tmp/out.tar",
            "rsync --password-file=~/.kube/config a b",
            "scp -i ~/.ssh/id_rsa a host:b",
            "sed -e 's/a/b/' ~/.kube/config",
            "awk -f ~/.kube/config /dev/null",
            "git diff --no-index ~/.kube/config /dev/null",
            "git hash-object ~/.kube/config",
            "make -f ~/.kube/config",
            "docker cp ~/.kube/config ctr:/tmp/",
            "kubectl create secret generic s --from-file=~/.kube/config",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                eval_exec(&mut engine, &format!("adv-{idx}"), cmd, Some("/work/repo")),
                Verdict::StepUp,
                "command `{cmd}` should ask"
            );
        }

        for cmd in [
            "(cd ~/.kube); cat notes.txt",
            "bash -c 'cd ~/.kube'; cat notes.txt",
            "pushd ~/.kube; popd; cat notes.txt",
        ] {
            let grdr_core::analyze::Resolution::Resolved(tree) =
                grdr_core::analyze::cmd::canonicalise_shell_plausible(
                    cmd.as_bytes(),
                    &std::collections::BTreeMap::new(),
                    &grdr_core::analyze::ShellLimits::from_schema(),
                )
            else {
                panic!("isolated cwd `{cmd}` must resolve");
            };
            let effects = grdr_core::analyze::effects::analyze_command_with_cwd(
                Some(&tree),
                cmd,
                Some("/work/repo"),
            );
            assert!(!effects.unresolved, "isolated cwd `{cmd}` unresolved");
            assert!(
                effects
                    .actions
                    .iter()
                    .any(|a| a.target == "/work/repo/notes.txt"),
                "isolated cwd `{cmd}` should read /work/repo/notes.txt: {:?}",
                effects.actions
            );
            assert!(
                !effects
                    .actions
                    .iter()
                    .any(|a| a.command == "cat" && a.target.contains(".kube")),
                "isolated cwd `{cmd}` leaked .kube into outer read: {:?}",
                effects.actions
            );
        }

        for (idx, cmd) in [
            "(cd /other); cat notes.txt",
            "pushd /other; popd; cat notes.txt",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                eval_exec(
                    &mut engine,
                    &format!("iso-allow-{idx}"),
                    cmd,
                    Some("/work/repo")
                ),
                Verdict::Allow,
                "isolated cwd change `{cmd}` stays allowed"
            );
        }
    }

    #[test]
    fn legacy_essentials_pack_escalates_cd_dash_and_session_keeps_all_file_effects() {
        let legacy_packs = vec![grdr_core::policy::essentials_pack()];
        let hash = VerifiedBundle::compute_bundle_hash(
            &legacy_packs,
            &[],
            IdentityMode::Named,
            InstallProfile::User,
            false,
            ApprovalGrade::G2,
        );
        let bundle = VerifiedBundle::new_verified(
            "legacy-610".into(),
            hash,
            "1".into(),
            legacy_packs.clone(),
            Vec::new(),
            IdentityMode::Named,
            InstallProfile::User,
            false,
            ApprovalGrade::G2,
            Vec::new(),
        )
        .expect("legacy bundle");
        let mut legacy_engine =
            Engine::load(bundle, [5u8; 32], Timestamp::UNIX_EPOCH).expect("legacy engine");
        assert_eq!(
            eval_exec(
                &mut legacy_engine,
                "legacy-cd-dash",
                "cd -; cat notes.txt",
                Some("/work/repo")
            ),
            Verdict::StepUp
        );

        let compiled = grdr_core::policy::compile_packs_with_options(
            &legacy_packs,
            &grdr_model::KillSwitchState::Inactive,
            "sess-taint",
            "dev-610",
            &grdr_core::policy::CompileOptions::default(),
            Timestamp::UNIX_EPOCH,
        )
        .expect("compile");
        let session = grdr_core::session::SessionRuleState::new("sess-taint");
        let attempt = ActionAttempt {
            id: "cat-two".into(),
            session_id: "sess-taint".into(),
            device_id: "dev-610".into(),
            device_name: "host".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "cat /work/repo/clean.txt /work/repo/tainted.txt".into(),
            summary: "Bash".into(),
            timestamp: Timestamp::UNIX_EPOCH,
            ..ActionAttempt::default()
        };
        let opts = RequestBuildOptions {
            cwd: Some("/work/repo".into()),
            ..RequestBuildOptions::default()
        };
        let built = grdr_core::policy::build_cedar_request_with_options(
            &attempt,
            &legacy_packs,
            &compiled.active_rules,
            &[],
            Some(&session),
            &opts,
            Timestamp::UNIX_EPOCH,
        )
        .expect("build request");
        assert_eq!(
            built.effect_requests.len(),
            2,
            "session-scoped requests must not collapse distinct file targets"
        );
    }

    #[test]
    fn round3_residual_glob_order_overflow_cwd_and_grep_l_regressions() {
        use grdr_core::analyze::search_glob::SearchGlobRule;
        use grdr_core::analyze::search_scope::{SearchScope, analyze_search_scope};

        let protected =
            grdr_core::analyze::pack_lists::default_protected_path_catalog().expect("catalog");
        let rules = grdr_core::analyze::search_scope::decode_ordered_search_rules(&[
            "-*.pem".to_owned(),
            "+server.pem".to_owned(),
        ]);
        let (ordered_probes, ordered_unres) =
            grdr_core::analyze::search_scope::analyze_search_tool_scope_with_rules(
                "Grep",
                "/work/repo",
                &rules,
                false,
                None,
            );
        assert!(!ordered_unres);
        assert!(
            !ordered_probes.is_empty(),
            "exclude *.pem before include server.pem must still probe: {ordered_probes:?}"
        );

        let mut attempt = ActionAttempt {
            id: "grep-ordered-pem".into(),
            session_id: "sess-r3".into(),
            device_id: "dev-610".into(),
            device_name: "host".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/work/repo".into(),
            summary: "Grep".into(),
            timestamp: Timestamp::UNIX_EPOCH,
            ..ActionAttempt::default()
        };
        attempt
            .attributes
            .insert("search.tool".into(), "true".into());
        attempt.attributes.insert("tool.name".into(), "Grep".into());
        attempt
            .attributes
            .insert("search.rules".into(), r#"["-*.pem","+server.pem"]"#.into());
        let cls = grdr_core::analyze::classify_attempt_with_cwd(&attempt, None);
        assert!(
            !cls.secondary_actions.is_empty(),
            "classify_attempt_with_cwd must honor ordered search.rules"
        );

        let branches: Vec<String> = std::iter::once(".env".to_owned())
            .chain((1..=33).map(|n| format!("a{n}")))
            .collect();
        let overflow_glob = format!("{{{}}}", branches.join(","));
        let overflow_scope = SearchScope {
            program: "rg".into(),
            root: "/work/repo".into(),
            rules: vec![SearchGlobRule::Include(overflow_glob)],
            include_hidden: false,
            recursive: true,
            last_match_wins: true,
            case_sensitive: true,
        };
        assert!(
            !analyze_search_scope(&overflow_scope, protected).is_empty(),
            "brace overflow past 32 branches must fail open conservatively"
        );

        let exclude_dot_scope = SearchScope {
            program: "grep".into(),
            root: "/work/repo".into(),
            rules: vec![SearchGlobRule::ExcludeFile(".*".into())],
            include_hidden: true,
            recursive: true,
            last_match_wins: false,
            case_sensitive: true,
        };
        assert!(
            !analyze_search_scope(&exclude_dot_scope, protected).is_empty(),
            "grep --exclude='.*' must not suppress hidden parent directories"
        );

        let exclude_single_pem = SearchScope {
            program: "rg".into(),
            root: "/work/repo".into(),
            rules: vec![
                SearchGlobRule::Exclude("id_rsa".into()),
                SearchGlobRule::Exclude("id_ed25519".into()),
                SearchGlobRule::Exclude("id_ecdsa".into()),
                SearchGlobRule::Exclude("key.pem".into()),
            ],
            include_hidden: false,
            recursive: true,
            last_match_wins: true,
            case_sensitive: true,
        };
        let single_pem_probes = analyze_search_scope(&exclude_single_pem, protected);
        assert!(
            single_pem_probes.iter().any(|p| p.target.ends_with(".pem")),
            "rg -g '!key.pem' must not suppress arbitrary *.pem files: {single_pem_probes:?}"
        );

        let exclude_all_pem = SearchScope {
            program: "rg".into(),
            root: "/work/repo".into(),
            rules: vec![
                SearchGlobRule::Exclude("id_rsa".into()),
                SearchGlobRule::Exclude("id_ed25519".into()),
                SearchGlobRule::Exclude("id_ecdsa".into()),
                SearchGlobRule::Exclude("*.pem".into()),
                SearchGlobRule::Exclude("*.p12".into()),
                SearchGlobRule::Exclude("*.pfx".into()),
            ],
            include_hidden: false,
            recursive: true,
            last_match_wins: true,
            case_sensitive: true,
        };
        assert!(
            !analyze_search_scope(&exclude_all_pem, protected)
                .iter()
                .any(|p| p.target.ends_with(".pem")),
            "rg -g '!*.pem' must suppress *.pem when not re-included"
        );

        let reincluded_server_pem = SearchScope {
            program: "rg".into(),
            root: "/work/repo".into(),
            rules: vec![
                SearchGlobRule::Exclude("*.pem".into()),
                SearchGlobRule::Include("server.pem".into()),
            ],
            include_hidden: false,
            recursive: true,
            last_match_wins: true,
            case_sensitive: true,
        };
        assert!(
            analyze_search_scope(&reincluded_server_pem, protected)
                .iter()
                .any(|p| p.target.ends_with(".pem")),
            "rg -g '!*.pem' -g 'server.pem' must probe .pem"
        );

        let prefix_env_scope = SearchScope {
            program: "rg".into(),
            root: "/work/repo".into(),
            rules: vec![
                SearchGlobRule::Exclude(".env.*".into()),
                SearchGlobRule::Include(".env.prod".into()),
            ],
            include_hidden: false,
            recursive: true,
            last_match_wins: true,
            case_sensitive: true,
        };
        assert!(
            !analyze_search_scope(&prefix_env_scope, protected).is_empty(),
            "rg -g '!.env.*' -g '.env.prod' must still probe .env. prefix class"
        );

        let limits = grdr_core::analyze::ShellLimits::from_schema();
        for (cmd, expected_target) in [
            (
                "false || pushd /safe; popd; cat config",
                "/home/alice/.kube/config",
            ),
            (
                "true && pushd /safe; popd; cat config",
                "/home/alice/.kube/config",
            ),
            (
                "tar cf - config -C /safe notes.txt",
                "/home/alice/.kube/config",
            ),
            ("/usr/bin/cd /safe; cat notes.txt", "/safe/notes.txt"),
            ("pushd.exe /safe; cat notes.txt", "/safe/notes.txt"),
        ] {
            let grdr_core::analyze::Resolution::Resolved(tree) =
                grdr_core::analyze::cmd::canonicalise_shell_plausible(
                    cmd.as_bytes(),
                    &std::collections::BTreeMap::new(),
                    &limits,
                )
            else {
                panic!("command `{cmd}` must resolve");
            };
            let effects = grdr_core::analyze::effects::analyze_command_with_cwd(
                Some(&tree),
                cmd,
                Some("/home/alice/.kube"),
            );
            assert!(
                effects.actions.iter().any(|a| a.target == expected_target),
                "command `{cmd}` should see `{expected_target}`, got {:?}",
                effects.actions
            );
        }

        let grep_l = "grep -r -L --exclude='*.log' AKIA /work/repo";
        let grdr_core::analyze::Resolution::Resolved(grep_l_tree) =
            grdr_core::analyze::cmd::canonicalise_shell_plausible(
                grep_l.as_bytes(),
                &std::collections::BTreeMap::new(),
                &limits,
            )
        else {
            panic!("grep -L must resolve");
        };
        let grep_l_effects = grdr_core::analyze::effects::analyze_command_with_cwd(
            Some(&grep_l_tree),
            grep_l,
            Some("/work/repo"),
        );
        assert!(
            !grep_l_effects.unresolved,
            "GNU grep -L (--files-without-match) must not be treated as symlink dereference"
        );

        let grep_cap_r = "grep -R --exclude='*.log' AKIA /work/repo";
        let grdr_core::analyze::Resolution::Resolved(grep_r_tree) =
            grdr_core::analyze::cmd::canonicalise_shell_plausible(
                grep_cap_r.as_bytes(),
                &std::collections::BTreeMap::new(),
                &limits,
            )
        else {
            panic!("grep -R must resolve");
        };
        let grep_r_effects = grdr_core::analyze::effects::analyze_command_with_cwd(
            Some(&grep_r_tree),
            grep_cap_r,
            Some("/work/repo"),
        );
        assert!(
            grep_r_effects.unresolved,
            "grep -R with --exclude must remain unresolved"
        );

        for (glob, label) in [
            ("[i]d_rsa", "rg -g '[i]d_rsa'"),
            ("*.[p]em", "rg -g '*.[p]em'"),
            ("[.]env", "rg -g '[.]env'"),
            ("[.]ssh/**", "rg -g '[.]ssh/**'"),
            ("?ssh/*", "rg -g '?ssh/*'"),
            ("?.env", "rg -g '?.env'"),
            ("server.pem*", "rg -g 'server.pem*'"),
            ("app.env.*", "rg -g 'app.env.*'"),
        ] {
            let scope = SearchScope {
                program: "rg".into(),
                root: "/work/repo".into(),
                rules: vec![SearchGlobRule::Include(glob.into())],
                include_hidden: false,
                recursive: true,
                last_match_wins: true,
                case_sensitive: true,
            };
            let probes = analyze_search_scope(&scope, protected);
            assert!(
                !probes.is_empty(),
                "{label} must fail closed and emit protected-path probes"
            );
        }

        for cmd in [
            "grep -rf ~/.ssh/id_rsa /work/repo",
            "find /work/repo -files0-from ~/.ssh/id_rsa",
        ] {
            let grdr_core::analyze::Resolution::Resolved(tree) =
                grdr_core::analyze::cmd::canonicalise_shell_plausible(
                    cmd.as_bytes(),
                    &std::collections::BTreeMap::new(),
                    &limits,
                )
            else {
                panic!("command `{cmd}` must resolve");
            };
            let effects = grdr_core::analyze::effects::analyze_command_with_cwd(
                Some(&tree),
                cmd,
                Some("/work/repo"),
            );
            assert!(
                effects
                    .actions
                    .iter()
                    .any(|a| a.target.ends_with(".ssh/id_rsa")),
                "command `{cmd}` must surface ~/.ssh/id_rsa read, got {:?}",
                effects.actions
            );
        }
    }
}
