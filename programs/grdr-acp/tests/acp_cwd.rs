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
        let expected = ws.to_str().expect("utf8 ws").to_owned();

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
            assert_eq!(attempt.attributes.get("cwd"), Some(&expected));
        }

        let _ = std::fs::remove_dir_all(&ws);
    }
}
