// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[cfg(test)]
mod suite {
    use std::sync::{Arc, Mutex};

    use grdr_acp::conductor::{AcpConductorConfig, handle_conductor_line};
    use grdr_acp::{DecisionClient, EvalFuture, build_acp_receipt};
    use grdr_model::{ActionAttempt, Verdict};
    use grdr_os_clock::{Clock, SystemClock};
    use serde_json::json;

    #[derive(Default)]
    struct RecordingClient {
        attempts: Mutex<Vec<ActionAttempt>>,
    }

    impl DecisionClient for RecordingClient {
        fn decide<'a>(&'a self, attempt: &'a ActionAttempt) -> EvalFuture<'a> {
            let recorded = attempt.clone();
            self.attempts.lock().expect("lock").push(recorded.clone());
            Box::pin(async move {
                let now = SystemClock::new().now_wall().expect("clock");
                Ok(build_acp_receipt(
                    &recorded,
                    Verdict::Allow,
                    None,
                    "ok",
                    "",
                    None,
                    now,
                ))
            })
        }
    }

    #[tokio::test]
    async fn acp_file_and_terminal_calls_carry_workspace_root_as_cwd() {
        let ws = std::env::temp_dir().join(format!("grdr-acp-cwd-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&ws).expect("mkdir");
        let client = Arc::new(RecordingClient::default());
        let cfg = AcpConductorConfig {
            workspace_root: ws.clone(),
            ..AcpConductorConfig::default()
        };
        let expected = std::fs::canonicalize(&ws).expect("canonicalize ws");

        let fs_read = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "fs/read_text_file",
            "params": { "path": "notes.txt" }
        })
        .to_string();
        let replay = tokio::sync::Mutex::new(grdr_acp::acs_hmac::AcsReplayGuard::new(64, 60));
        let _ = handle_conductor_line(&*client, &cfg, &replay, &fs_read).await;

        let terminal = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "terminal/create",
            "params": { "command": "rg", "args": ["token"] }
        })
        .to_string();
        let _ = handle_conductor_line(&*client, &cfg, &replay, &terminal).await;

        let recorded = client.attempts.lock().expect("lock").clone();
        assert_eq!(recorded.len(), 2);
        for attempt in recorded {
            let cwd = attempt.attributes.get("cwd").expect("cwd attribute");
            assert_eq!(
                std::fs::canonicalize(cwd).expect("canonicalize cwd"),
                expected
            );
        }

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[tokio::test]
    async fn acp_terminal_create_preserves_params_cwd_and_dialect_adapters_forward_cwd() {
        let ws = std::env::temp_dir().join(format!("grdr-acp-subcwd-{}", uuid::Uuid::now_v7()));
        let sub = ws.join("sub");
        std::fs::create_dir_all(&sub).expect("mkdir sub");
        let client = Arc::new(RecordingClient::default());
        let cfg = AcpConductorConfig {
            workspace_root: ws.clone(),
            ..AcpConductorConfig::default()
        };
        let replay = tokio::sync::Mutex::new(grdr_acp::acs_hmac::AcsReplayGuard::new(64, 60));
        let terminal = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "terminal/create",
            "params": { "command": "rg", "args": ["token"], "cwd": "sub" }
        })
        .to_string();
        let _ = handle_conductor_line(&*client, &cfg, &replay, &terminal).await;
        let recorded = client.attempts.lock().expect("lock").clone();
        assert_eq!(recorded.len(), 1);
        let got_cwd = recorded[0].attributes.get("cwd").expect("cwd attribute");
        assert!(
            got_cwd.replace('\\', "/").ends_with("/sub"),
            "expected confined sub cwd, got {got_cwd}"
        );

        for (dialect, payload) in [
            (
                grdr_acp::adapters::AcpProtocolDialect::OwaspAcs,
                json!({
                    "spec_version": "0.1.4",
                    "request_id": "r1",
                    "session_id": "s1",
                    "agent_name": "a1",
                    "hook_point": "pre_tool",
                    "action_kind": "file.read",
                    "target": "notes.txt",
                    "cwd": "/work/sub"
                }),
            ),
            (
                grdr_acp::adapters::AcpProtocolDialect::MicrosoftAgentHooks,
                json!({
                    "protocol": "0.1.0-beta.3",
                    "hook_id": "h1",
                    "session_id": "s1",
                    "agent_name": "a1",
                    "event": "pre_tool",
                    "tool_name": "Read",
                    "action_kind": "file.read",
                    "target": "notes.txt",
                    "cwd": "/work/sub"
                }),
            ),
            (
                grdr_acp::adapters::AcpProtocolDialect::AcpConductor,
                json!({
                    "acp_version": "1.30.0",
                    "call_id": "c1",
                    "session_id": "s1",
                    "conductor_id": "a1",
                    "capability": "fs.read",
                    "action_kind": "file.read",
                    "target": "notes.txt",
                    "cwd": "/work/sub"
                }),
            ),
        ] {
            let parsed = grdr_acp::adapters::parse_dialect_payload(dialect, &payload)
                .expect("parse dialect payload");
            assert_eq!(parsed.cwd.as_deref(), Some("/work/sub"));
        }

        let _ = std::fs::remove_dir_all(&ws);
    }
}
