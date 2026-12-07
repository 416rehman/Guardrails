// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{BrowserAppPolicy, Mode};

pub(crate) fn demo_browser_policies() -> Vec<BrowserAppPolicy> {
    vec![
        BrowserAppPolicy {
            id: "chatgpt".into(),
            name: "ChatGPT".into(),
            domains: vec!["chatgpt.com".into(), "chat.openai.com".into()],
            mode: Mode::Block,
            block_file_uploads: true,
            block_secret_paste: true,
            managed_extension_only: true,
            events_24h: 142,
            blocked_24h: 11,
        },
        BrowserAppPolicy {
            id: "claude-web".into(),
            name: "Claude Web".into(),
            domains: vec!["claude.ai".into()],
            mode: Mode::Ask,
            block_file_uploads: true,
            block_secret_paste: true,
            managed_extension_only: true,
            events_24h: 96,
            blocked_24h: 2,
        },
        BrowserAppPolicy {
            id: "gemini".into(),
            name: "Google Gemini".into(),
            domains: vec!["gemini.google.com".into(), "aistudio.google.com".into()],
            mode: Mode::Watch,
            block_file_uploads: false,
            block_secret_paste: true,
            managed_extension_only: false,
            events_24h: 64,
            blocked_24h: 0,
        },
        BrowserAppPolicy {
            id: "perplexity".into(),
            name: "Perplexity".into(),
            domains: vec!["perplexity.ai".into()],
            mode: Mode::Block,
            block_file_uploads: true,
            block_secret_paste: true,
            managed_extension_only: true,
            events_24h: 38,
            blocked_24h: 7,
        },
        BrowserAppPolicy {
            id: "m365-copilot".into(),
            name: "Microsoft 365 Copilot".into(),
            domains: vec![
                "copilot.microsoft.com".into(),
                "m365.cloud.microsoft".into(),
            ],
            mode: Mode::Watch,
            block_file_uploads: false,
            block_secret_paste: true,
            managed_extension_only: true,
            events_24h: 118,
            blocked_24h: 0,
        },
    ]
}
