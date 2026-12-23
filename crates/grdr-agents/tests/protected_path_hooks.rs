// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[cfg(test)]
mod suite {
    use std::fs;

    use grdr_agents::{
        AgentCatalogue, HookInstallState, HookTargetKind, InstallOutcome, hook_status,
        install_hook_in_state_dir, parse_hook_stdin_with_dialect, uninstall_hook_in_state_dir,
    };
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
            let attempt = parse_hook_stdin_with_dialect("claude-code", &payload, "devbox")
                .expect("parse hook payload");
            assert_eq!(attempt.action_class, expected, "tool `{tool}`");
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

        let status = hook_status(
            HookTargetKind::from_name("claude-code").expect("claude-code target"),
            &home,
            "grdr-hook",
            &TestFs,
        )
        .expect("status");
        assert!(status.installed);
        assert_eq!(status.state, HookInstallState::Outdated);
        assert!(status.stale_matcher);
        assert!(!status.outdated_events.is_empty());

        let repaired = install_hook_in_state_dir(
            HookTargetKind::from_name("claude-code").expect("claude-code target"),
            &home,
            &state_dir,
            "grdr-hook",
            false,
            &TestFs,
        )
        .expect("repair");
        assert_eq!(repaired.outcome, InstallOutcome::Applied);

        let after_status = hook_status(
            HookTargetKind::from_name("claude-code").expect("claude-code target"),
            &home,
            "grdr-hook",
            &TestFs,
        )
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
            HookTargetKind::from_name("claude-code").expect("claude-code target"),
            &home,
            &state_dir,
            None,
            &TestFs,
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn grep_extracts_structured_search_attributes_and_cwd() {
        let payload = r#"{"session_id":"s1","tool_name":"Grep","tool_input":{"path":"/work/repo","glob":"*.rs","exclude":"vendor/**","hidden":true,"cwd":"/work"}}"#;
        let attempt = parse_hook_stdin_with_dialect("claude-code", payload, "devbox")
            .expect("parse grep payload");
        assert_eq!(attempt.action_class, ActionClass::FileRead);
        assert_eq!(
            attempt.attributes.get("search.tool").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attempt.attributes.get("tool.name").map(String::as_str),
            Some("Grep")
        );
        assert_eq!(
            attempt.attributes.get("search.hidden").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attempt.attributes.get("cwd").map(String::as_str),
            Some("/work")
        );
        let rules = attempt.attributes.get("search.rules").expect("rules");
        assert!(rules.contains("+*.rs"), "{rules}");
        assert!(rules.contains("-vendor/**"), "{rules}");

        let extracted =
            grdr_agents::hook_codec::extract_search_attributes("Grep", payload.as_bytes());
        assert_eq!(
            extracted.get("search.tool").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            extracted.get("search.hidden").map(String::as_str),
            Some("true")
        );

        let dup_hidden = br#"{"tool_name":"Grep","tool_input":{"path":"/work/repo","include_hidden":true,"include_hidden":false}}"#;
        let dup_attrs = grdr_agents::hook_codec::extract_search_attributes("Grep", dup_hidden);
        assert_eq!(
            dup_attrs.get("search.hidden").map(String::as_str),
            Some("true"),
            "duplicate include_hidden must OR so true wins"
        );

        let big_pattern = "x".repeat(5000);
        let ordered_large = format!(
            r#"{{"tool_name":"Grep","tool_input":{{"path":"/work/repo","pattern":"{big_pattern}","exclude":"*.pem","glob":"server.pem","include_hidden":true}}}}"#
        );
        let ordered_attrs =
            grdr_agents::hook_codec::extract_search_attributes("Grep", ordered_large.as_bytes());
        assert_eq!(
            ordered_attrs.get("search.hidden").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            ordered_attrs.get("search.rules").map(String::as_str),
            Some(r#"["-*.pem","+server.pem"]"#)
        );

        let nested = br#"{"tool_name":"Grep","tool_input":{"path":"/work/repo","exclude":"*.pem","parameters":{"glob":"server.pem","include_hidden":true}}}"#;
        let nested_attrs = grdr_agents::hook_codec::extract_search_attributes("Grep", nested);
        assert_eq!(
            nested_attrs.get("search.hidden").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            nested_attrs.get("search.rules").map(String::as_str),
            Some(r#"["-*.pem","+server.pem"]"#)
        );

        let malformed = br#"{"tool_name":"Grep","tool_input":"{not valid json"}"#;
        let malformed_attrs = grdr_agents::hook_codec::extract_search_attributes("Grep", malformed);
        assert_eq!(
            malformed_attrs.get("search.hidden").map(String::as_str),
            Some("true"),
            "malformed stringified tool_input must fail closed to hidden/overflow"
        );
        assert!(!malformed_attrs.contains_key("search.rules"));

        let boundary = "a".repeat(1024);
        let too_long = format!(
            r#"{{"tool_name":"Grep","tool_input":{{"path":"/work/repo","glob":"{boundary}"}}}}"#
        );
        let overflow_attrs =
            grdr_agents::hook_codec::extract_search_attributes("Grep", too_long.as_bytes());
        assert_eq!(
            overflow_attrs.get("search.hidden").map(String::as_str),
            Some("true")
        );
        assert!(!overflow_attrs.contains_key("search.rules"));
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

        let status = hook_status(
            HookTargetKind::from_name("claude-code").expect("claude-code target"),
            &home,
            "grdr-hook",
            &TestFs,
        )
        .expect("status");
        assert!(status.installed);
        assert_eq!(status.state, HookInstallState::Outdated);
        assert!(!status.outdated_events.is_empty());

        let _ = fs::remove_dir_all(&home);
    }
}
