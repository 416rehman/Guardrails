// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::path::PathBuf;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use grdr_agents::{
    AgentCatalogue, ManagedHookOs, ManagedInstallOutcome, ManagedTrustMode, MdmTemplateFormat,
    VendorFailClosedGate, compile_managed_hook_policy, quote_hook_executable,
    reconcile_managed_hook, reconcile_managed_hook_with_trust, render_managed_hook,
    render_mdm_hook,
};
use grdr_model::{
    ActionClass, ApprovalGrade, KillSwitchState, Mode, PolicyPack, PolicyRule, RuleMatch,
};
use grdr_peer_os::OsLocalFs;

#[allow(clippy::unwrap_used)]
fn trusted_test_root(tag: &str) -> PathBuf {
    let base = if cfg!(windows) {
        ["LOCALAPPDATA", "USERPROFILE"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from)
            .find(|candidate| {
                candidate.is_absolute()
                    && grdr_peer_os::fs_open::check_no_ancestor_symlinks(candidate).is_ok()
                    && grdr_peer_os::fs_open::open_nofollow_dir(candidate)
                        .and_then(|dir| {
                            grdr_peer_os::fs_open::verify_open_dir_trust(&dir, candidate, false)
                        })
                        .is_ok()
            })
            .unwrap_or_else(std::env::temp_dir)
    } else {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target");
        fs::canonicalize(&dir).unwrap_or(dir)
    };
    let root = base.join(format!("grdr-mh-{tag}-{}", uuid::Uuid::now_v7()));
    fs::create_dir_all(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    root
}

fn custom_locked_pack() -> PolicyPack {
    PolicyPack {
        id: "org-locked-test".into(),
        name: "Org Locked Test".into(),
        description: "Locked policy pack for parity tests".into(),
        version: "1.0.0".into(),
        channel: "org".into(),
        rules: vec![
            PolicyRule {
                id: "org-deny-vault".into(),
                title: "Deny vault reads".into(),
                description: "Blocks reading corporate vault paths".into(),
                mode: Mode::Block,
                min_grade: ApprovalGrade::G3,
                enabled: true,
                locked: true,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::FileRead],
                    target_prefixes: vec!["/etc/corp-vault/".into()],
                    target_contains: vec![],
                    agents: vec![],
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: "Blocked by org vault policy".into(),
                cedar: None,
            },
            PolicyRule {
                id: "org-deny-curl".into(),
                title: "Deny curl execution".into(),
                description: "Blocks curl commands".into(),
                mode: Mode::Block,
                min_grade: ApprovalGrade::G3,
                enabled: true,
                locked: true,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::Exec],
                    target_prefixes: vec!["curl".into()],
                    target_contains: vec![],
                    agents: vec![],
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: "Blocked by org exec policy".into(),
                cedar: None,
            },
        ],
        key_id: None,
        signature: None,
        declared_reads: Default::default(),
    }
}

#[test]
fn native_settings_and_mdm_use_the_same_document_with_custom_locked_pack() {
    let catalogue = AgentCatalogue::embedded().unwrap();
    let packs = [custom_locked_pack()];
    let rules = compile_managed_hook_policy(&packs, &KillSwitchState::Inactive).unwrap();
    for manifest in catalogue
        .agents()
        .iter()
        .filter(|agent| agent.hook.managed_format.is_some())
    {
        let path = "/opt/Guardrails ADR/grdr-hook";
        let os = ManagedHookOs::Linux;
        let local = render_managed_hook(
            manifest,
            path,
            os,
            &packs,
            &rules,
            VendorFailClosedGate::DefaultOpen,
        )
        .unwrap();
        let format = if local.catalogued_path.ends_with(".toml") {
            MdmTemplateFormat::Toml
        } else {
            MdmTemplateFormat::Json
        };
        let mdm = render_mdm_hook(
            manifest,
            path,
            os,
            format,
            &packs,
            &rules,
            VendorFailClosedGate::DefaultOpen,
        )
        .unwrap();
        assert_eq!(local.contents, mdm);
        assert!(mdm.contains(path));
        if manifest.id == "claude-code" {
            assert!(
                mdm.contains("Read(/etc/corp-vault/*)"),
                "custom locked rule must compile into Claude Code managed settings: {mdm}"
            );
        }
    }

    let codex = catalogue.resolve("codex").unwrap();
    let codex_path = r"C:\Program Files\Guardrails ADR\bin\grdr-hook.exe";
    let requirements = render_managed_hook(
        codex,
        codex_path,
        ManagedHookOs::Windows,
        &packs,
        &rules,
        VendorFailClosedGate::DefaultOpen,
    )
    .unwrap();
    assert!(
        requirements
            .contents
            .contains("allow_managed_hooks_only = true")
    );
    assert!(requirements.contents.contains("windows_managed_dir"));
    assert!(
        requirements
            .contents
            .contains("[[hooks.\"PreToolUse\".hooks]]")
    );
    assert!(
        requirements.contents.contains("timeout = 1\n"),
        "Codex requirements.toml must express timeout in whole seconds, got:\n{}",
        requirements.contents
    );
    let parsed_toml: toml::Value =
        toml::from_str(&requirements.contents).expect("rendered requirements.toml must parse");
    assert_eq!(
        parsed_toml["hooks"]["windows_managed_dir"].as_str(),
        Some(r"C:\Program Files\Guardrails ADR\bin")
    );
    assert_eq!(
        parsed_toml["hooks"]["PreToolUse"][0]["hooks"][0]["command"].as_str(),
        Some(
            "\"C:\\Program Files\\Guardrails ADR\\bin\\grdr-hook.exe\" --agent codex --event PreToolUse"
        )
    );
}

#[test]
fn policy_json_quotes_spaces_and_gates_vendor_fail_closed_on_policy_and_self_test() {
    let catalogue = AgentCatalogue::embedded().unwrap();
    let claude = catalogue.resolve("claude-code").unwrap();
    let win_exe = r"C:\Program Files\Guardrails ADR\bin\grdr-hook.exe";

    for gate in [
        VendorFailClosedGate::DefaultOpen,
        VendorFailClosedGate::PolicyBlock {
            self_test_passed: false,
            consecutive_effective_sessions: 3,
        },
        VendorFailClosedGate::PolicyBlock {
            self_test_passed: true,
            consecutive_effective_sessions: 2,
        },
    ] {
        let doc =
            render_managed_hook(claude, win_exe, ManagedHookOs::Windows, &[], &[], gate).unwrap();
        let settings: serde_json::Value = serde_json::from_str(&doc.contents).unwrap();
        assert_eq!(settings["allowManagedHooksOnly"], true);
        assert_eq!(
            settings["permissions"]["disableBypassPermissionsMode"],
            "disable"
        );
        let handler = &settings["hooks"]["PreToolUse"][0]["hooks"][0];
        assert_eq!(
            handler["command"],
            format!("\"{win_exe}\" --agent claude-code --event PreToolUse")
        );
        assert!(handler.get("args").is_none());
        assert!(
            handler.get("onFailure").is_none(),
            "onFailure must stay omitted for gate {gate:?}"
        );
    }

    let armed = render_managed_hook(
        claude,
        win_exe,
        ManagedHookOs::Windows,
        &[],
        &[],
        VendorFailClosedGate::PolicyBlock {
            self_test_passed: true,
            consecutive_effective_sessions: 3,
        },
    )
    .unwrap();
    let armed_json: serde_json::Value = serde_json::from_str(&armed.contents).unwrap();
    assert_eq!(
        armed_json["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"],
        "block"
    );
}

#[test]
fn managed_renderer_rejects_traversal_trailing_separators_and_metacharacters() {
    let catalogue = AgentCatalogue::embedded().unwrap();
    let claude = catalogue.resolve("claude-code").unwrap();
    let oversized_unix = format!("/{}/grdr-hook", "a".repeat(600));
    let bad_unix = [
        "grdr-hook",
        "bin/grdr-hook",
        "/usr/$BIN/grdr-hook",
        "/usr/local/../bin/grdr-hook",
        "/usr/bin/./grdr-hook",
        "/usr/bin/grdr-hook/",
        "/usr/bin/evil",
        "/usr/bin/grdr-hook;id",
        "/usr/bin/a'b/grdr-hook",
        "/usr/bin/a|b/grdr-hook",
        "/usr/bin/a&b/grdr-hook",
        "/usr/bin/a(b)/grdr-hook",
        oversized_unix.as_str(),
    ];
    for path in bad_unix {
        let error = render_managed_hook(
            claude,
            path,
            ManagedHookOs::Linux,
            &[],
            &[],
            VendorFailClosedGate::DefaultOpen,
        )
        .unwrap_err();
        assert_eq!(error.code, "GRDR-AGENTS-0006", "must reject unix {path:?}");
    }

    let bad_windows = [
        r"grdr-hook.exe",
        r"C:\Program Files\Guardrails\",
        r"C:\Program Files\Guardrails\grdr-hook.exe\",
        r"C:\Program Files\..\Guardrails\grdr-hook.exe",
        r"C:\Users\Public\evil.exe",
        r"C:\dir\a'b\grdr-hook.exe",
        r"C:\dir\a&b\grdr-hook.exe",
        r"C:\dir\a^b\grdr-hook.exe",
        r"C:\dir\a<b\grdr-hook.exe",
        r"C:\dir\a(b)\grdr-hook.exe",
        r"C:/Program Files/Guardrails/grdr-hook.exe",
    ];
    for path in bad_windows {
        let error = quote_hook_executable(path, ManagedHookOs::Windows).unwrap_err();
        assert_eq!(
            error.code, "GRDR-AGENTS-0006",
            "must reject windows {path:?}"
        );
    }
}

#[test]
fn mdm_templates_emit_valid_mobileconfig_copilot_key_compact_json_and_reject_bad_domain() {
    let catalogue = AgentCatalogue::embedded().unwrap();
    let claude = catalogue.resolve("claude-code").unwrap();
    let jamf = render_mdm_hook(
        claude,
        "/usr/local/bin/grdr-hook",
        ManagedHookOs::Macos,
        MdmTemplateFormat::Jamf,
        &[],
        &[],
        VendorFailClosedGate::DefaultOpen,
    )
    .unwrap();
    assert!(jamf.contains("<key>PayloadType</key>\n<string>Configuration</string>"));
    assert!(jamf.contains("<key>PayloadScope</key>\n<string>System</string>"));
    assert!(jamf.contains("<key>PayloadContent</key>"));
    assert!(jamf.contains("<string>com.anthropic.claudecode</string>"));

    let win_exe = r"C:\Program Files\Guardrails ADR\bin\grdr-hook.exe";
    let reg = render_mdm_hook(
        claude,
        win_exe,
        ManagedHookOs::Windows,
        MdmTemplateFormat::Reg,
        &[],
        &[],
        VendorFailClosedGate::DefaultOpen,
    )
    .unwrap();
    let intune = render_mdm_hook(
        claude,
        win_exe,
        ManagedHookOs::Windows,
        MdmTemplateFormat::Intune,
        &[],
        &[],
        VendorFailClosedGate::DefaultOpen,
    )
    .unwrap();
    let b64_marker = "FromBase64String('";
    let encoded = intune
        .split_once(b64_marker)
        .unwrap()
        .1
        .split_once("')")
        .unwrap()
        .0;
    let decoded_intune = String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap();
    assert!(
        !decoded_intune.contains('\n'),
        "Intune REG_SZ payload must be compact JSON matching .reg"
    );
    let expected_reg_value = decoded_intune.replace('\\', "\\\\").replace('"', "\\\"");
    assert!(reg.contains(&format!("\"Settings\"=\"{expected_reg_value}\"")));

    let copilot = catalogue.resolve("github-copilot").unwrap();
    let copilot_reg = render_mdm_hook(
        copilot,
        win_exe,
        ManagedHookOs::Windows,
        MdmTemplateFormat::Reg,
        &[],
        &[],
        VendorFailClosedGate::DefaultOpen,
    )
    .unwrap();
    assert!(copilot_reg.contains(r"[HKEY_LOCAL_MACHINE\Software\Policies\GitHub\Copilot]"));
    assert!(!copilot_reg.contains(r"Copilot\Guardrails"));
    assert!(copilot_reg.contains("\"Policy\"="));

    let mut bad_domain_manifest = claude.clone();
    bad_domain_manifest.hook.mdm_ids.plist_domain = Some("com.bad--domain.agent".into());
    assert!(
        render_mdm_hook(
            &bad_domain_manifest,
            "/usr/local/bin/grdr-hook",
            ManagedHookOs::Macos,
            MdmTemplateFormat::Plist,
            &[],
            &[],
            VendorFailClosedGate::DefaultOpen,
        )
        .is_err(),
        "plist_domain containing -- must be rejected"
    );
}

#[test]
fn reconciliation_preserves_settings_from_another_owner() {
    let root = trusted_test_root("ext-owner");
    let journal = root.join("journal");
    fs::create_dir_all(&journal).unwrap();
    let path = root.join("settings.json");
    fs::write(&path, "{\"team\":\"policy\"}").unwrap();
    let result = reconcile_managed_hook_with_trust(
        &path,
        &journal,
        "{}",
        ManagedTrustMode::CurrentUserForTest,
        &OsLocalFs,
    )
    .unwrap();
    assert_eq!(result, ManagedInstallOutcome::ExternalOwner);
    assert_eq!(fs::read_to_string(&path).unwrap(), "{\"team\":\"policy\"}");
    assert!(
        fs::read_dir(&journal)
            .unwrap()
            .all(|entry| entry.unwrap().path().extension().unwrap() == "lock")
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn failed_first_install_leaves_no_orphaned_journal_and_preserves_future_external_owner() {
    let root = trusted_test_root("rollback");
    let journal = root.join("journal");
    fs::create_dir_all(&journal).unwrap();
    let path = root.join("settings.json");

    // Non-elevated runs fail Protected trust verification during staging before journal commit.
    let elevated = {
        #[cfg(unix)]
        {
            grdr_peer_os::unix_peer::current_effective_ids().is_some_and(|(uid, _)| uid == 0)
        }
        #[cfg(windows)]
        {
            grdr_peer_os::windows_pid_is_elevated_admin(std::process::id()).unwrap_or(false)
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    };
    if !elevated {
        assert!(reconcile_managed_hook(&path, &journal, "{\"hooks\":{}}\n", &OsLocalFs).is_err());
        assert!(
            fs::read_dir(&journal)
                .unwrap()
                .all(|entry| entry.unwrap().path().extension().unwrap() != "json"),
            "failed first install must not leave an orphaned journal"
        );
        fs::write(&path, "{\"external\":true}\n").unwrap();
        let outcome = reconcile_managed_hook_with_trust(
            &path,
            &journal,
            "{\"hooks\":{}}\n",
            ManagedTrustMode::CurrentUserForTest,
            &OsLocalFs,
        )
        .unwrap();
        assert_eq!(outcome, ManagedInstallOutcome::ExternalOwner);
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"external\":true}\n");
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn reconciliation_repairs_changed_bytes_and_permissions_without_elevation() {
    let root = trusted_test_root("drift-repair");
    let journal = root.join("journal");
    fs::create_dir_all(&journal).unwrap();
    let file = root.join("settings.json");
    let contents = "{\"hooks\":{}}\n";

    assert_eq!(
        reconcile_managed_hook_with_trust(
            &file,
            &journal,
            contents,
            ManagedTrustMode::CurrentUserForTest,
            &OsLocalFs,
        )
        .unwrap(),
        ManagedInstallOutcome::Installed
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o644, "installed managed file must have mode 0644");
    }
    #[cfg(windows)]
    {
        let open = grdr_peer_os::fs_open::open_nofollow_file(
            &file,
            grdr_peer_os::fs_open::OpenNofollowAccess::ReadOnly,
            0o644,
        )
        .unwrap();
        assert!(
            grdr_peer_os::fs_open::verify_windows_managed_file_readable(&open).unwrap(),
            "installed managed file must grant Users read with protected DACL"
        );
    }

    fs::write(&file, [0xff]).unwrap();
    assert_eq!(
        reconcile_managed_hook_with_trust(
            &file,
            &journal,
            contents,
            ManagedTrustMode::CurrentUserForTest,
            &OsLocalFs,
        )
        .unwrap(),
        ManagedInstallOutcome::Reconciled
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), contents);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            reconcile_managed_hook_with_trust(
                &file,
                &journal,
                contents,
                ManagedTrustMode::CurrentUserForTest,
                &OsLocalFs,
            )
            .unwrap(),
            ManagedInstallOutcome::Reconciled
        );
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o7777,
            0o644
        );
    }

    assert_eq!(
        reconcile_managed_hook_with_trust(
            &file,
            &journal,
            contents,
            ManagedTrustMode::CurrentUserForTest,
            &OsLocalFs,
        )
        .unwrap(),
        ManagedInstallOutcome::Unchanged
    );
    let _ = fs::remove_dir_all(&root);
}
