// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[cfg(test)]
mod suite {
    use std::fs;

    use grdr_agents::{
        AgentCatalogue, HookInstallState, HookTargetKind, InstallOutcome, hook_status,
        install_hook_in_state_dir, probe_action_class, uninstall_hook_in_state_dir,
    };
    use grdr_hook_capture::{AgentSelection, capture_hook};
    use grdr_model::ActionClass;
    use grdr_ports::{LocalFsPort, RegularEntryKind};

    struct TestFs;

    impl LocalFsPort for TestFs {
        fn inspect_nofollow(&self, path: &std::path::Path) -> Result<RegularEntryKind, String> {
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() => Ok(RegularEntryKind::UnsafeOrOther),
                Ok(meta) if meta.is_file() => Ok(RegularEntryKind::File),
                Ok(meta) if meta.is_dir() => Ok(RegularEntryKind::Dir),
                Ok(_) => Ok(RegularEntryKind::UnsafeOrOther),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    Ok(RegularEntryKind::Missing)
                }
                Err(err) => Err(err.to_string()),
            }
        }

        fn check_no_ancestor_symlinks(&self, path: &std::path::Path) -> Result<(), String> {
            for anc in path.ancestors().skip(1) {
                if let Ok(meta) = fs::symlink_metadata(anc)
                    && meta.file_type().is_symlink()
                {
                    return Err(format!("symlink ancestor {}", anc.display()));
                }
            }
            Ok(())
        }

        fn read_bounded_regular_bytes(
            &self,
            path: &std::path::Path,
            max_bytes: u64,
        ) -> Result<Vec<u8>, String> {
            let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
            if meta.len() > max_bytes {
                return Err("file exceeds byte limit".into());
            }
            fs::read(path).map_err(|e| e.to_string())
        }

        fn read_dir_entries(
            &self,
            dir: &std::path::Path,
        ) -> Result<Vec<std::path::PathBuf>, String> {
            let rd = fs::read_dir(dir).map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for entry in rd {
                out.push(entry.map_err(|e| e.to_string())?.path());
            }
            out.sort();
            Ok(out)
        }

        fn ensure_dir_nofollow(
            &self,
            dir: &std::path::Path,
            _private_dir: bool,
        ) -> Result<(), String> {
            fs::create_dir_all(dir).map_err(|e| e.to_string())
        }

        fn read_bounded_regular_string(
            &self,
            path: &std::path::Path,
            max_bytes: u64,
        ) -> Result<String, String> {
            let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
            if meta.len() > max_bytes {
                return Err("file exceeds byte limit".into());
            }
            fs::read_to_string(path).map_err(|e| e.to_string())
        }

        fn atomic_write_nofollow(
            &self,
            path: &std::path::Path,
            bytes: &[u8],
            _owner_only: bool,
        ) -> Result<(), String> {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(path, bytes).map_err(|e| e.to_string())
        }

        fn remove_regular_file_nofollow(&self, path: &std::path::Path) -> Result<(), String> {
            match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err.to_string()),
            }
        }
    }

    fn temp_home(tag: &str) -> std::path::PathBuf {
        let raw = std::env::temp_dir().join(format!("grdr-{tag}-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&raw).expect("mkdir");
        fs::canonicalize(&raw).expect("canonicalize temp home")
    }

    #[test]
    fn catalogue_classifies_search_edit_web_task_skill_and_unknown_tools() {
        for (tool, input, expected) in [
            ("Grep", r#"{"path":"/work/.kube"}"#, ActionClass::FileRead),
            ("Glob", r#"{"path":"/work/.ssh"}"#, ActionClass::FileRead),
            ("LS", r#"{"path":"/work/.aws"}"#, ActionClass::FileRead),
            (
                "NotebookEdit",
                r#"{"file_path":"/work/nb.ipynb"}"#,
                ActionClass::FileWrite,
            ),
            (
                "WebSearch",
                r#"{"query":"guardrails"}"#,
                ActionClass::NetRequest,
            ),
            ("Task", r#"{"prompt":"subtask"}"#, ActionClass::AgentSpawn),
            ("Skill", r#"{"skill":"deploy"}"#, ActionClass::AgentSpawn),
            ("MysteryTool", r#"{"command":"id"}"#, ActionClass::Exec),
        ] {
            let payload =
                format!(r#"{{"session_id":"s1","tool_name":"{tool}","tool_input":{input}}}"#);
            let class = probe_action_class("claude-code", &payload).expect("parse hook payload");
            assert_eq!(class, expected, "tool `{tool}`");
        }
    }

    #[test]
    fn stale_matcher_and_missing_events_are_reported_and_repaired() {
        let home = temp_home("stale-hook");
        let state_dir = home.join(".local/state/grdr");
        let claude_dir = home.join(".claude");
        fs::create_dir_all(&claude_dir).expect("mkdir");
        let settings_path = claude_dir.join("settings.json");
        fs::write(
            &settings_path,
            r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Write",
        "hooks": [
          { "type": "command", "command": "grdr-hook --event PreToolUse", "timeout": 1 }
        ]
      }
    ]
  }
}"#,
        )
        .expect("seed old settings");

        let status =
            hook_status(HookTargetKind::ClaudeCode, &home, "grdr-hook", &TestFs).expect("status");
        assert!(status.installed);
        assert_eq!(status.state, HookInstallState::Outdated);
        assert!(status.stale_matcher);
        assert!(!status.outdated_events.is_empty());

        let repaired = install_hook_in_state_dir(
            HookTargetKind::ClaudeCode,
            &home,
            &state_dir,
            "grdr-hook",
            false,
            &TestFs,
        )
        .expect("repair");
        assert_eq!(repaired.outcome, InstallOutcome::Applied);

        let after_status = hook_status(HookTargetKind::ClaudeCode, &home, "grdr-hook", &TestFs)
            .expect("after status");
        assert_eq!(after_status.state, HookInstallState::Effective);
        assert!(!after_status.stale_matcher);
        assert!(after_status.outdated_events.is_empty());

        let cat = AgentCatalogue::embedded().expect("cat");
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).expect("read")).expect("json");
        assert_eq!(parsed["hooks"]["PreToolUse"][0]["matcher"], ".*");
        for ev in &cat.resolve("claude-code").expect("claude").hook.events {
            assert!(parsed["hooks"].get(ev).is_some(), "missing event `{ev}`");
        }

        let _ = uninstall_hook_in_state_dir(
            HookTargetKind::ClaudeCode,
            &home,
            &state_dir,
            None,
            &TestFs,
        );
        let _ = fs::remove_dir_all(&home);
    }

    const GREP_HEAD: &str =
        r#""session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Grep""#;

    fn grep(tool_input: &str) -> grdr_hook_capture::HookObservation {
        let payload = format!("{{{GREP_HEAD},\"tool_input\":{tool_input}}}");
        capture_hook(payload.as_bytes(), AgentSelection::from_cli("claude-code"))
            .expect("capture grep payload")
    }

    #[test]
    fn grep_captures_structured_search_rules_and_cwd() {
        let observed = grep(
            r#"{"path":"/work/repo","glob":"*.rs","exclude":"vendor/**","hidden":true,"cwd":"/work"}"#,
        );
        let (target, class) = observed.decided().expect("decided");
        assert_eq!(class, ActionClass::FileRead);
        assert!(!target.is_empty());
        assert!(observed.search_hidden());
        assert_eq!(observed.cwd(), "/work");
        assert_eq!(observed.search_rules(), ["+*.rs", "-vendor/**"]);

        let big_pattern = "x".repeat(5000);
        let ordered_large = grep(&format!(
            r#"{{"path":"/work/repo","pattern":"{big_pattern}","exclude":"*.pem","glob":"server.pem","include_hidden":true}}"#
        ));
        assert!(ordered_large.search_hidden());
        assert_eq!(ordered_large.search_rules(), ["-*.pem", "+server.pem"]);

        let nested = grep(
            r#"{"path":"/work/repo","exclude":"*.pem","parameters":{"glob":"server.pem","include_hidden":true}}"#,
        );
        assert!(nested.search_hidden());
        assert_eq!(nested.search_rules(), ["-*.pem", "+server.pem"]);

        let boundary = "a".repeat(1024);
        let too_long = grep(&format!(r#"{{"path":"/work/repo","glob":"{boundary}"}}"#));
        assert!(too_long.search_hidden());
        assert!(too_long.search_rules().is_empty());
    }

    #[test]
    fn a_repeated_key_in_a_grep_payload_is_refused() {
        let payload = format!(
            "{{{GREP_HEAD},\"tool_input\":{{\"path\":\"/work/repo\",\"include_hidden\":true,\"include_hidden\":false}}}}"
        );
        assert!(matches!(
            capture_hook(payload.as_bytes(), AgentSelection::from_cli("claude-code")),
            Err(grdr_hook_capture::HookCodecError::AmbiguousPayload { .. })
        ));
    }

    #[test]
    fn retired_event_only_hooks_report_outdated_never_effective() {
        let home = temp_home("retired-hook");
        let claude_dir = home.join(".claude");
        fs::create_dir_all(&claude_dir).expect("mkdir");
        fs::write(
            claude_dir.join("settings.json"),
            r#"{
  "hooks": {
    "RetiredLegacyEvent": [
      {
        "matcher": ".*",
        "hooks": [
          { "type": "command", "command": "grdr-hook --event RetiredLegacyEvent", "timeout": 1 }
        ]
      }
    ]
  }
}"#,
        )
        .expect("seed retired event");

        let status =
            hook_status(HookTargetKind::ClaudeCode, &home, "grdr-hook", &TestFs).expect("status");
        assert!(status.installed);
        assert_eq!(status.state, HookInstallState::Outdated);
        assert!(!status.outdated_events.is_empty());

        let _ = fs::remove_dir_all(&home);
    }
}
