// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! An agent entry declares its native sandbox and how it takes a model credential, and the
//! catalogue reports both with no code change.

use grdr_agents::{AgentCatalogue, NativeSandbox, SandboxDelegation};

const FIXTURE: &str = "schema: grdr.catalogue/v1alpha1
id: acme-agent
name: Acme Agent
macos_sandbox:
  native_sandbox: seatbelt
  delegation_mode: delegate
model_credential:
  vendor_login:
    env:
      ACME_AGENT_LOGIN: \"1\"
      ACME_AGENT_REGION: eu
    flags: [--sign-in, --browser]
routes:
  binaries: [acme]
hook:
  supported: false
";

const BARE_FIXTURE: &str = "schema: grdr.catalogue/v1alpha1
id: bare-agent
name: Bare Agent
routes:
  binaries: [bare]
hook:
  supported: false
";

fn parse(yaml: &str) -> Result<grdr_agents::AgentManifest, String> {
    AgentCatalogue::parse_agent_yaml(yaml).map_err(|e| e.message)
}

#[test]
fn a_declared_agent_gets_its_native_sandbox_and_vendor_login_handoff() {
    let agent = parse(FIXTURE).expect("fixture parses");
    assert_eq!(agent.macos_sandbox.native_sandbox, NativeSandbox::Seatbelt);
    assert_eq!(
        agent.macos_sandbox.delegation_mode,
        SandboxDelegation::Delegate
    );
    let login = &agent.model_credential.vendor_login;
    assert_eq!(
        login.env.get("ACME_AGENT_LOGIN").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        login.env.get("ACME_AGENT_REGION").map(String::as_str),
        Some("eu")
    );
    assert_eq!(
        login.flags,
        vec!["--sign-in".to_owned(), "--browser".to_owned()]
    );
}

#[test]
fn an_agent_with_no_model_credential_block_hands_over_nothing() {
    let agent = parse(BARE_FIXTURE).expect("entry without the block parses");
    assert!(agent.model_credential.vendor_login.env.is_empty());
    assert!(agent.model_credential.vendor_login.flags.is_empty());
    assert_eq!(agent.macos_sandbox.native_sandbox, NativeSandbox::None);
}

#[test]
fn the_shipped_entries_declare_their_vendor_login_handoff() {
    let catalogue = AgentCatalogue::embedded().expect("embedded catalogue");
    let with_env: Vec<_> = catalogue
        .agents()
        .iter()
        .filter(|a| !a.model_credential.vendor_login.env.is_empty())
        .map(|a| a.id.as_str())
        .collect();
    let with_flags: Vec<_> = catalogue
        .agents()
        .iter()
        .filter(|a| !a.model_credential.vendor_login.flags.is_empty())
        .map(|a| a.id.as_str())
        .collect();
    assert_eq!(with_env, vec!["claude-code"]);
    assert_eq!(with_flags, vec!["codex"]);
    let claude = catalogue.resolve("claude-code").expect("claude-code");
    assert_eq!(
        claude
            .model_credential
            .vendor_login
            .env
            .get("CLAUDE_CODE_USE_OAUTH")
            .map(String::as_str),
        Some("1")
    );
}

#[test]
fn an_unknown_field_in_the_block_is_refused() {
    let yaml = FIXTURE.replace(
        "    flags: [--sign-in, --browser]",
        "    flagz: [--sign-in]",
    );
    assert!(
        parse(&yaml)
            .unwrap_err()
            .contains("model_credential.vendor_login.flagz")
    );
    let yaml = FIXTURE.replace("  vendor_login:", "  api_key_login:");
    assert!(
        parse(&yaml)
            .unwrap_err()
            .contains("model_credential.api_key_login")
    );
}

#[test]
fn an_environment_name_that_is_not_an_environment_name_is_refused() {
    for bad in ["acme login", "1ACME", "acme_lower", "ACME;RM"] {
        let yaml = FIXTURE.replace("ACME_AGENT_REGION", bad);
        assert!(
            parse(&yaml)
                .unwrap_err()
                .contains("invalid vendor login environment variable"),
            "{bad}"
        );
    }
}

#[test]
fn a_vendor_login_env_that_is_not_a_map_or_holds_a_nested_value_is_refused() {
    let yaml = FIXTURE.replace(
        "    env:\n      ACME_AGENT_LOGIN: \"1\"\n      ACME_AGENT_REGION: eu\n",
        "    env: [ACME_AGENT_LOGIN]\n",
    );
    assert!(parse(&yaml).unwrap_err().contains("must be a YAML map"));
    let yaml = FIXTURE.replace("ACME_AGENT_REGION: eu", "ACME_AGENT_REGION: [eu]");
    assert!(parse(&yaml).unwrap_err().contains("must be a scalar"));
    let non_map_cred = BARE_FIXTURE.replace("hook:", "model_credential: invalid\nhook:");
    assert!(
        parse(&non_map_cred)
            .unwrap_err()
            .contains("must be a YAML map")
    );
    let non_map_login =
        BARE_FIXTURE.replace("hook:", "model_credential:\n  vendor_login: invalid\nhook:");
    assert!(
        parse(&non_map_login)
            .unwrap_err()
            .contains("must be a YAML map")
    );
    for reserved in ["GRDR_MODEL_CRED_MODE", "OPENAI_API_KEY"] {
        let yaml = FIXTURE.replace("ACME_AGENT_REGION", reserved);
        assert!(
            parse(&yaml)
                .unwrap_err()
                .contains("cannot override reserved environment variable"),
            "{reserved}"
        );
    }
}
