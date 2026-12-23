// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where each agent loads its hook from, how a block is answered, and what the payload names:
//! all read from the catalogue entry, with no agent-specific branch in code.

use std::fs;
use std::path::PathBuf;

use grdr_agents::{
    AgentCatalogue, BlockSignal, HookDialectTable, HookInstallLayout, HookInstallReport,
    HookInstallState, HookResponseFormat, HookTargetKind, InstallOutcome, MdmTemplateFormat,
    dry_run_hook_diff, hook_status, install_hook_in_state_dir, parse_hook_stdin_with_dialect,
    render_mdm_snippet, uninstall_hook_in_state_dir,
};
use grdr_model::ActionClass;
use grdr_peer_os::OsLocalFs;

const HOOK: &str = "grdr-hook";

struct Home {
    root: PathBuf,
    state_dir: PathBuf,
}

impl Home {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("grdr-layout-{tag}-{}", uuid::Uuid::now_v7()));
        let state_dir = root.join(".local/state/grdr");
        Self { root, state_dir }
    }

    fn install(&self, agent: &str) -> Result<HookInstallReport, String> {
        let target = HookTargetKind::from_name(agent)?;
        install_hook_in_state_dir(target, &self.root, &self.state_dir, HOOK, false, &OsLocalFs)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn cline_answers_with_cancel_true_and_loads_its_hook_from_a_per_event_executable() {
    let table = HookDialectTable::embedded().unwrap();
    let cline = table.resolve("cline").unwrap();
    assert_eq!(cline.response_format, HookResponseFormat::CancelFlag);
    assert_eq!(cline.block_signal, BlockSignal::Reply);

    let catalogue = AgentCatalogue::embedded().unwrap();
    let manifest = catalogue.resolve("cline").unwrap();
    assert_eq!(
        manifest.hook.install_layout,
        HookInstallLayout::PerEventExecutable
    );

    let home = Home::new("cline");
    let report = home.install("cline").unwrap();
    assert_eq!(report.outcome, InstallOutcome::Applied);
    assert_eq!(report.config_path, home.root.join("Documents/Cline/Hooks"));
    let script_path = report.config_path.join("PreToolUse");
    let script = fs::read_to_string(&script_path).unwrap();
    let expected = include_str!("../../../packs/catalogue/hook-scripts/per-event-shell.sh")
        .replace(
            "{argv_shell}",
            "'grdr-hook' '--agent' 'cline' '--event' 'PreToolUse'",
        );
    assert_eq!(script, expected);
    assert!(script.starts_with("#!/bin/sh\n"), "{script}");
    assert!(script.contains("# grdr-managed-hook\n"), "{script}");
    assert!(
        script.ends_with("\nexec 'grdr-hook' '--agent' 'cline' '--event' 'PreToolUse'\n"),
        "{script}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&script_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o111, 0o111, "Cline runs only executable hooks");
    }

    let status = hook_status(
        HookTargetKind::from_name("cline").unwrap(),
        &home.root,
        HOOK,
        &OsLocalFs,
    )
    .unwrap();
    assert_eq!(status.state, HookInstallState::Effective);

    let again = home.install("cline").unwrap();
    assert_eq!(again.outcome, InstallOutcome::AlreadyInstalled);

    let removed = uninstall_hook_in_state_dir(
        HookTargetKind::from_name("cline").unwrap(),
        &home.root,
        &home.state_dir,
        None,
        &OsLocalFs,
    )
    .unwrap();
    assert_eq!(removed.outcome, InstallOutcome::Applied);
    assert!(!script_path.exists());
    assert!(!report.journal_path.exists());
}

#[test]
fn a_hook_script_that_is_not_ours_is_never_replaced() {
    let home = Home::new("foreign");
    let hooks = home.root.join("Documents/Cline/Hooks");
    fs::create_dir_all(&hooks).unwrap();
    fs::write(hooks.join("PreToolUse"), "#!/bin/sh\necho mine\n").unwrap();
    let target = HookTargetKind::from_name("cline").unwrap();
    let err = install_hook_in_state_dir(
        target.clone(),
        &home.root,
        &home.state_dir,
        HOOK,
        false,
        &OsLocalFs,
    )
    .unwrap_err();
    assert!(err.starts_with("GRDR-AGENTS-0002:"), "{err}");
    assert_eq!(
        fs::read_to_string(hooks.join("PreToolUse")).unwrap(),
        "#!/bin/sh\necho mine\n"
    );
    let dry = dry_run_hook_diff(
        &target,
        &home.root,
        HOOK,
        &AgentCatalogue::embedded().unwrap(),
        &OsLocalFs,
    );
    assert!(dry.is_err(), "a dry run refuses the same file");
}

#[test]
fn opencode_loads_its_hook_as_a_plugin_module_that_blocks_by_throwing() {
    let home = Home::new("opencode");
    let report = home.install("opencode").unwrap();
    assert_eq!(report.outcome, InstallOutcome::Applied);
    assert_eq!(
        report.config_path,
        home.root.join(".config/opencode/plugins/grdr-hook.js")
    );
    let module = fs::read_to_string(&report.config_path).unwrap();
    assert!(
        module.contains(
            r#"const HOOK_ARGV = ["grdr-hook","--agent","opencode","--event","tool.execute.before"]"#
        ),
        "{module}"
    );
    assert!(
        module.contains(r#"const HOOK_EVENT = "tool.execute.before""#),
        "{module}"
    );
    assert!(module.contains("[HOOK_EVENT]: async"), "{module}");
    assert!(module.contains("timeout: HOOK_TIMEOUT_MS"), "{module}");
    assert!(module.contains("// grdr-managed-hook"), "{module}");
    assert!(module.contains("throw new Error"));
    assert!(!module.contains("{argv_json}"));
    assert!(!module.contains("{event_json}"));
    assert!(!module.contains("{timeout_ms}"));
    assert!(
        !module.contains("shell: true"),
        "the plugin starts the hook without a shell"
    );
}

#[test]
fn a_script_layout_has_no_policy_template() {
    let catalogue = AgentCatalogue::embedded().unwrap();
    for id in ["cline", "opencode"] {
        let err = render_mdm_snippet(
            catalogue.resolve(id).unwrap(),
            HOOK,
            MdmTemplateFormat::Json,
        )
        .unwrap_err();
        assert_eq!(err.code, "GRDR-AGENTS-0006", "{id}");
    }
}

#[test]
fn windsurf_installs_every_pre_action_event_from_one_event_list() {
    let catalogue = AgentCatalogue::embedded().unwrap();
    let windsurf = catalogue.resolve("windsurf").unwrap();
    let pre = [
        "pre_read_code",
        "pre_write_code",
        "pre_run_command",
        "pre_mcp_tool_use",
    ];
    assert_eq!(windsurf.hook.events, pre);
    assert!(
        pre.iter()
            .all(|event| windsurf.hook.all_events.contains(&(*event).to_owned())),
        "every installed event is also a known event"
    );

    let home = Home::new("windsurf");
    let report = home.install("windsurf").unwrap();
    let config: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report.config_path).unwrap()).unwrap();
    for event in pre {
        let entries = config["hooks"][event].as_array().unwrap();
        assert_eq!(
            entries[0]["command"],
            format!("grdr-hook --agent windsurf --event {event}")
        );
    }
}

#[test]
fn windsurf_payloads_resolve_a_target_from_tool_info() {
    let read = parse_hook_stdin_with_dialect(
        "windsurf",
        r#"{"agent_action_name":"pre_read_code","trajectory_id":"t-1","tool_info":{"file_path":"/home/u/.ssh/id_rsa"}}"#,
        "devbox",
    )
    .unwrap();
    assert_eq!(read.action_class, ActionClass::FileRead);
    assert_eq!(read.target, "/home/u/.ssh/id_rsa");
    assert_eq!(read.session_id, "t-1");

    let write = parse_hook_stdin_with_dialect(
        "windsurf",
        r#"{"agent_action_name":"pre_write_code","tool_info":{"file_path":".claude/settings.json","edits":[]}}"#,
        "devbox",
    )
    .unwrap();
    assert_eq!(write.action_class, ActionClass::FileWrite);
    assert_eq!(write.target, ".claude/settings.json");

    let run = parse_hook_stdin_with_dialect(
        "windsurf",
        r#"{"agent_action_name":"pre_run_command","tool_info":{"command_line":"rm -rf /tmp/x","cwd":"/repo"}}"#,
        "devbox",
    )
    .unwrap();
    assert_eq!(run.action_class, ActionClass::Exec);
    assert_eq!(run.target, "rm -rf /tmp/x");

    let mcp = parse_hook_stdin_with_dialect(
        "windsurf",
        r#"{"agent_action_name":"pre_mcp_tool_use","tool_info":{"mcp_server_name":"github","mcp_tool_name":"create_issue","mcp_tool_arguments":{"title":"x"}}}"#,
        "devbox",
    )
    .unwrap();
    assert_eq!(mcp.action_class, ActionClass::McpCall);
    assert_eq!(mcp.target, "github create_issue");
}

#[test]
fn cline_payloads_resolve_the_tool_and_its_nested_arguments() {
    let exec = parse_hook_stdin_with_dialect(
        "cline",
        r#"{"hookName":"PreToolUse","taskId":"task-7","preToolUse":{"toolName":"execute_command","parameters":{"command":"git push --force"}}}"#,
        "devbox",
    )
    .unwrap();
    assert_eq!(exec.action_class, ActionClass::Exec);
    assert_eq!(exec.target, "git push --force");
    assert_eq!(exec.session_id, "task-7");

    let edit = parse_hook_stdin_with_dialect(
        "cline",
        r#"{"hookName":"PreToolUse","preToolUse":{"toolName":"replace_in_file","parameters":{"path":".cline/settings.json"}}}"#,
        "devbox",
    )
    .unwrap();
    assert_eq!(edit.action_class, ActionClass::FileWrite);
    assert_eq!(edit.target, ".cline/settings.json");
}

#[test]
fn every_installed_hook_command_names_its_agent_so_no_detection_hint_is_needed() {
    let catalogue = AgentCatalogue::embedded().unwrap();
    let home = Home::new("agent-flag");
    let claude = home.install("claude-code").unwrap();
    let settings = fs::read_to_string(claude.config_path).unwrap();
    assert!(
        settings.contains("--agent claude-code --event PreToolUse"),
        "{settings}"
    );
    for agent in catalogue.agents().iter().filter(|a| a.hook.supported) {
        assert!(
            agent.hook.format.is_some(),
            "{} is hook-supported without a hook format",
            agent.id
        );
        assert!(
            agent
                .hook
                .events
                .iter()
                .all(|event| agent.hook.all_events.contains(event)),
            "{}: events not in all_events",
            agent.id
        );
    }
}

#[test]
fn agents_without_a_verified_hook_adapter_are_not_hook_supported() {
    let catalogue = AgentCatalogue::embedded().unwrap();
    for id in ["kiro", "roo-code", "amazon-q", "pi"] {
        let agent = catalogue.resolve(id).unwrap();
        assert!(!agent.hook.supported, "{id}");
        assert!(agent.hook.format.is_none(), "{id}");
        assert!(HookTargetKind::from_name(id).is_err(), "{id}");
    }
}

#[test]
fn claude_code_blocks_through_its_reply_and_codex_through_the_exit_status() {
    let table = HookDialectTable::embedded().unwrap();
    assert_eq!(
        table.resolve("claude-code").unwrap().block_signal,
        BlockSignal::Reply
    );
    assert_eq!(
        table.resolve("codex").unwrap().block_signal,
        BlockSignal::ExitCode
    );
}

#[test]
fn a_script_layout_without_its_script_or_with_a_json_script_is_refused() {
    let base = "schema: grdr.catalogue/v1alpha1\nid: scripted\nkind: cli\nenforcement_routes: [hook, sensor]\nname: Scripted\nroutes:\n  state_dirs: [.scripted]\nhook:\n  supported: true\n  config_rel: .scripted/hooks\n  events: [PreToolUse]\n";
    let no_script = format!("{base}  install_layout: per-event-executable\n");
    assert!(AgentCatalogue::from_agent_yamls([no_script.as_str()]).is_err());
    let unknown = format!("{base}  install_layout: per-event-executable\n  script: nope.sh\n");
    assert!(AgentCatalogue::from_agent_yamls([unknown.as_str()]).is_err());
    let stray = format!("{base}  script: per-event-shell.sh\n");
    assert!(AgentCatalogue::from_agent_yamls([stray.as_str()]).is_err());
    let layout = format!("{base}  install_layout: folder\n");
    assert!(AgentCatalogue::from_agent_yamls([layout.as_str()]).is_err());
    let ok =
        format!("{base}  install_layout: per-event-executable\n  script: per-event-shell.sh\n");
    assert!(AgentCatalogue::from_agent_yamls([ok.as_str()]).is_ok());
}

#[test]
fn a_hook_command_with_backslashes_is_recognised_as_ours_on_a_second_install() {
    let home = Home::new("backslash");
    let command = r"C:\Program Files\grdr\grdr-hook.exe";
    let target = HookTargetKind::from_name("opencode").unwrap();
    let install = || {
        install_hook_in_state_dir(
            target.clone(),
            &home.root,
            &home.state_dir,
            command,
            false,
            &OsLocalFs,
        )
        .unwrap()
    };
    let first = install();
    assert_eq!(first.outcome, InstallOutcome::Applied);
    let module = fs::read_to_string(&first.config_path).unwrap();
    assert!(
        module.contains(r#""C:\\Program Files\\grdr\\grdr-hook.exe","--agent""#),
        "{module}"
    );
    assert_eq!(install().outcome, InstallOutcome::AlreadyInstalled);
}

#[test]
fn plugin_module_rejects_reply_block_signal_and_multiple_events() {
    let base = "schema: grdr.catalogue/v1alpha1\nid: plug\nkind: cli\nenforcement_routes: [hook, sensor]\nname: Plug\nroutes:\n  state_dirs: [.plug]\nhook:\n  supported: true\n  config_rel: .plug/hook.js\n  install_layout: plugin-module\n  script: opencode-plugin.js\n  response_format: hook-specific-output\n  observe_response:\n    stdout: \"\"\n    exit_code: 0\n  default_event: tool.execute.before\n";
    let reply = format!("{base}  events: [tool.execute.before]\n  block_signal: reply\n");
    let err = AgentCatalogue::from_agent_yamls([reply.as_str()]).unwrap_err();
    assert_eq!(err.code, "GRDR-AGENTS-0004");
    assert!(err.message.contains("plugin-module"), "{}", err.message);

    let multi = format!("{base}  events: [ev.a, ev.b]\n");
    let cat = AgentCatalogue::from_agent_yamls([multi.as_str()]).unwrap();
    let home = Home::new("plug-multi");
    let target = HookTargetKind::from_name_with_catalogue("plug", &cat).unwrap();
    let err = grdr_agents::install_hook_with_catalogue(
        &target,
        &home.root,
        &home.state_dir,
        HOOK,
        false,
        &cat,
        &OsLocalFs,
    )
    .unwrap_err();
    assert!(err.starts_with("GRDR-AGENTS-0001:"), "{err}");
}

#[test]
fn per_event_shell_quotes_metacharacters_and_checks_marker_sha_and_exec_bit() {
    let home = Home::new("shell-sec");
    let tricky = "/opt/My Hooks/grdr's; $(id)/grdr-hook";
    let target = HookTargetKind::from_name("cline").unwrap();
    let report = install_hook_in_state_dir(
        target.clone(),
        &home.root,
        &home.state_dir,
        tricky,
        false,
        &OsLocalFs,
    )
    .unwrap();
    let script_path = report.config_path.join("PreToolUse");
    let script = fs::read_to_string(&script_path).unwrap();
    assert!(
        script.contains("exec '/opt/My Hooks/grdr'\\''s; $(id)/grdr-hook' '--agent' 'cline' '--event' 'PreToolUse'"),
        "{script}"
    );
    assert!(
        hook_status(target.clone(), &home.root, tricky, &OsLocalFs)
            .unwrap()
            .installed
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            !hook_status(target.clone(), &home.root, tricky, &OsLocalFs)
                .unwrap()
                .installed,
            "non-executable script must not report installed"
        );
        let repaired = install_hook_in_state_dir(
            target.clone(),
            &home.root,
            &home.state_dir,
            tricky,
            false,
            &OsLocalFs,
        )
        .unwrap();
        assert_eq!(repaired.outcome, InstallOutcome::Applied);
        assert!(
            fs::metadata(&script_path).unwrap().permissions().mode() & 0o111 != 0,
            "re-install restores executable bit"
        );
    }

    // Tampered file (even keeping marker and command) is preserved on uninstall and refused on install.
    let edited = format!("{script}# user edit\n");
    fs::write(&script_path, &edited).unwrap();
    let err = install_hook_in_state_dir(
        target.clone(),
        &home.root,
        &home.state_dir,
        tricky,
        false,
        &OsLocalFs,
    )
    .unwrap_err();
    assert!(err.starts_with("GRDR-AGENTS-0002:"), "{err}");
    uninstall_hook_in_state_dir(
        target.clone(),
        &home.root,
        &home.state_dir,
        None,
        &OsLocalFs,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&script_path).unwrap(), edited);
    assert!(
        report.journal_path.exists(),
        "journal must stay intact when a tampered file is skipped on uninstall"
    );

    // Unmarked file mentioning hook command is treated as foreign and refused.
    let unmarked = format!("#!/bin/sh\n# notes about {tricky}\n");
    fs::write(&script_path, &unmarked).unwrap();
    let err = install_hook_in_state_dir(
        target,
        &home.root,
        &home.state_dir,
        tricky,
        false,
        &OsLocalFs,
    )
    .unwrap_err();
    assert!(err.starts_with("GRDR-AGENTS-0002:"), "{err}");
    assert_eq!(fs::read_to_string(&script_path).unwrap(), unmarked);
}

#[test]
fn multi_event_layout_rolls_back_earlier_files_when_a_later_write_fails() {
    use grdr_ports::{LocalFsPort, RegularEntryKind};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FailSecondWrite(AtomicUsize);
    impl LocalFsPort for FailSecondWrite {
        fn check_no_ancestor_symlinks(&self, p: &Path) -> Result<(), String> {
            OsLocalFs.check_no_ancestor_symlinks(p)
        }
        fn inspect_nofollow(&self, p: &Path) -> Result<RegularEntryKind, String> {
            OsLocalFs.inspect_nofollow(p)
        }
        fn read_bounded_regular_bytes(&self, p: &Path, m: u64) -> Result<Vec<u8>, String> {
            OsLocalFs.read_bounded_regular_bytes(p, m)
        }
        fn read_bounded_regular_string(&self, p: &Path, m: u64) -> Result<String, String> {
            OsLocalFs.read_bounded_regular_string(p, m)
        }
        fn read_dir_entries(&self, d: &Path) -> Result<Vec<PathBuf>, String> {
            OsLocalFs.read_dir_entries(d)
        }
        fn ensure_dir_nofollow(&self, d: &Path, priv_dir: bool) -> Result<(), String> {
            OsLocalFs.ensure_dir_nofollow(d, priv_dir)
        }
        fn atomic_write_nofollow(&self, p: &Path, b: &[u8], priv_f: bool) -> Result<(), String> {
            OsLocalFs.atomic_write_nofollow(p, b, priv_f)
        }
        fn atomic_write_executable_nofollow(&self, p: &Path, b: &[u8]) -> Result<(), String> {
            if self.0.fetch_add(1, Ordering::SeqCst) == 1 {
                return Err("injected write failure".into());
            }
            OsLocalFs.atomic_write_executable_nofollow(p, b)
        }
        fn is_executable_nofollow(&self, p: &Path) -> Result<bool, String> {
            OsLocalFs.is_executable_nofollow(p)
        }
        fn remove_regular_file_nofollow(&self, p: &Path) -> Result<(), String> {
            OsLocalFs.remove_regular_file_nofollow(p)
        }
    }

    let doc = "schema: grdr.catalogue/v1alpha1\nid: multi-sh\nkind: cli\nenforcement_routes: [hook, sensor]\nname: MultiSh\nroutes:\n  state_dirs: [.multish]\nhook:\n  supported: true\n  config_rel: .multish/hooks\n  install_layout: per-event-executable\n  script: per-event-shell.sh\n  response_format: cancel-flag\n  observe_response:\n    stdout: \"\"\n    exit_code: 0\n  default_event: EventA\n  events: [EventA, EventB]\n";
    let cat = AgentCatalogue::from_agent_yamls([doc]).unwrap();
    let home = Home::new("rollback");
    let target = HookTargetKind::from_name_with_catalogue("multi-sh", &cat).unwrap();
    let err = grdr_agents::install_hook_with_catalogue(
        &target,
        &home.root,
        &home.state_dir,
        HOOK,
        false,
        &cat,
        &FailSecondWrite(AtomicUsize::new(0)),
    )
    .unwrap_err();
    assert!(err.contains("injected write failure"), "{err}");
    assert!(!home.root.join(".multish/hooks/EventA").exists());
    assert!(!home.root.join(".multish/hooks/EventB").exists());
    assert!(!target.journal_path(&home.state_dir).exists());
}

#[test]
fn upgrading_a_stale_managed_file_records_prior_and_restores_it_on_uninstall() {
    let home = Home::new("prior-restore");
    let hooks_dir = home.root.join("Documents/Cline/Hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let script_path = hooks_dir.join("PreToolUse");
    let prior = "#!/bin/sh\n# grdr-managed-hook\nexec 'grdr-hook' '--agent' 'cline'\n";
    fs::write(&script_path, prior).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let report = home.install("cline").unwrap();
    assert_eq!(report.outcome, InstallOutcome::Applied);
    let upgraded = fs::read_to_string(&script_path).unwrap();
    assert!(upgraded.contains("'--event' 'PreToolUse'"), "{upgraded}");

    let removed = uninstall_hook_in_state_dir(
        HookTargetKind::from_name("cline").unwrap(),
        &home.root,
        &home.state_dir,
        None,
        &OsLocalFs,
    )
    .unwrap();
    assert_eq!(removed.outcome, InstallOutcome::Applied);
    assert_eq!(fs::read_to_string(&script_path).unwrap(), prior);
    assert!(!report.journal_path.exists());
}
