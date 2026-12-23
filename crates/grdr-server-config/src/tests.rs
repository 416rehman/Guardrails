// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_ports::ProfileKind;
use grdr_schema::limits::load_embedded_limits;

use super::io::read_secret_file;
use super::render::{
    RenderApiBoot, RenderBootConfig, RenderOperatorBoot, RenderServerBoot, RenderTlsBoot,
    is_unconfigured_defaults,
};
use super::schema::BOOT_KEYS;
use super::*;
use zeroize::Zeroizing;

const BOTH_DATABASES: DatabaseReferences = DatabaseReferences {
    runtime: true,
    operator: true,
};

fn no_env(_: &str) -> Option<String> {
    None
}

fn write_file(name: &str, text: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("grdr-boot-config-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("server.toml");
    std::fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    }
    path
}

fn no_trust(_: &std::fs::File, _: &Path, _: BootFileKind) -> Result<(), CodedError> {
    Ok(())
}

fn load(path: Option<&Path>, env: &BTreeMap<&str, &str>) -> Result<BootSettings, CodedError> {
    let lookup = |name: &str| env.get(name).map(|v| (*v).to_owned());
    BootSettings::load_unchecked(path, &lookup)
}

#[test]
fn defaults_come_from_the_contract_file() {
    let cfg = BootSettings::load_unchecked(None, &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(cfg.profile, ProfileKind::Embedded);
    assert_eq!(cfg.api.listen, "127.0.0.1:8787");
    assert_eq!(cfg.operator.listen, "127.0.0.1:44444");
    assert_eq!(cfg.data_dir, None);
    assert_eq!(cfg.management_listen, None);
    assert_eq!(cfg.metrics, MetricsConfig::default());
    assert_eq!(cfg.object_store.region, None);
    assert!(!cfg.object_store.path_style);
    assert_eq!(cfg.keys_config_file, None);
    assert_eq!(cfg.tls.server, ServerTlsConfig::Disabled);
    assert_eq!(cfg.tls.ca_file, None);
    assert_eq!(cfg.tls.operator_client_ca_file, None);
}

#[test]
fn realm_tokens_are_independent_across_files_and_environment() {
    let token_file = write_file("operator-token", "operator-only\r\n");
    let path = write_file(
        "token-reference",
        &format!(
            "[server.operator]\nlisten = \"0.0.0.0:44444\"\ntoken_file = {:?}\n",
            token_file.to_str().unwrap()
        ),
    );
    let cfg = BootSettings::load_unchecked(Some(&path), &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    let tokens = cfg
        .resolve_tokens(
            Some(Zeroizing::new("console-only".into())),
            None,
            None,
            &no_trust,
        )
        .unwrap();
    assert_eq!(
        tokens.operator.as_deref().map(String::as_str),
        Some("operator-only")
    );
    for (api, operator, enrolment) in [
        (Some("operator-only"), None, None),
        (None, None, Some("operator-only")),
        (Some("override"), Some("override"), None),
        (Some("enrolment"), None, Some("enrolment")),
    ] {
        let err = cfg
            .resolve_tokens(
                api.map(|s| Zeroizing::new(s.to_owned())),
                operator.map(|s| Zeroizing::new(s.to_owned())),
                enrolment.map(|s| Zeroizing::new(s.to_owned())),
                &no_trust,
            )
            .err()
            .unwrap();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
        assert!(err.message.contains("must be distinct"));
    }
    let err = cfg
        .resolve_tokens(None, Some(Zeroizing::new("  ".into())), None, &no_trust)
        .err()
        .unwrap();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    assert_eq!(err.message, "Operator token override is empty");
}

#[test]
fn omitted_console_token_is_not_populated_from_operator_credentials() {
    for listen in ["0.0.0.0:8787", "server.example.invalid:8787"] {
        let env = BTreeMap::from([("GRDR_SERVER_BIND", listen)]);
        let cfg = load(None, &env).unwrap().resolve().unwrap();
        let tokens = cfg
            .resolve_tokens(
                None,
                Some(Zeroizing::new("operator-only".into())),
                None,
                &no_trust,
            )
            .unwrap();
        assert!(tokens.api.is_none());
        assert_eq!(
            tokens.operator.as_deref().map(String::as_str),
            Some("operator-only")
        );
    }
}

#[test]
fn install_file_overrides_defaults_key_by_key() {
    let path = write_file(
        "file",
        "[server]\nprofile = \"ha\"\ndata_dir = \"/var/lib/grdr\"\n\n[server.api]\nlisten = \"0.0.0.0:9000\"\n\n[storage.object_store]\ndir = \"/objects\"\nregion = \"eu-central-1\"\npath_style = true\n",
    );
    let cfg = BootSettings::load_unchecked(Some(&path), &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(cfg.profile, ProfileKind::Ha);
    assert_eq!(cfg.api.listen, "0.0.0.0:9000");
    assert_eq!(cfg.operator.listen, "127.0.0.1:44444");
    assert_eq!(cfg.data_dir, Some(PathBuf::from("/var/lib/grdr")));
    assert_eq!(cfg.object_store.dir, Some(PathBuf::from("/objects")));
    assert_eq!(cfg.object_store.region.as_deref(), Some("eu-central-1"));
    assert!(cfg.object_store.path_style);
}

#[test]
fn environment_overrides_file_and_flags_override_environment() {
    let path = write_file(
        "layers",
        "[server.api]\nlisten = \"0.0.0.0:9000\"\n[server.operator]\nlisten = \"0.0.0.0:9001\"\n[storage.object_store]\nregion = \"us-west-2\"\n",
    );
    let env = BTreeMap::from([
        ("GRDR_SERVER_BIND", "0.0.0.0:9100"),
        ("GRDR_OBJECT_STORE_REGION", "ap-southeast-1"),
        ("GRDR_OBJECT_STORE_PATH_STYLE", "TRUE"),
        ("GRDR_NATS_URL", "  "),
    ]);
    let mut settings = load(Some(&path), &env).unwrap();
    settings
        .set("server.operator.listen", "0.0.0.0:9200")
        .unwrap();
    let cfg = settings.resolve().unwrap();
    assert_eq!(cfg.api.listen, "0.0.0.0:9100");
    assert_eq!(cfg.operator.listen, "0.0.0.0:9200");
    assert_eq!(cfg.object_store.region.as_deref(), Some("ap-southeast-1"));
    assert!(cfg.object_store.path_style);
    assert_eq!(cfg.bus_url, None);
}

#[test]
fn a_runtime_setting_in_the_boot_file_is_refused_by_name_and_tier() {
    for (name, text, key) in [
        (
            "section",
            "[retention]\npreset = \"default\"\n",
            "retention",
        ),
        (
            "capture",
            "[capture]\nlevel = \"metadata-only\"\n",
            "capture",
        ),
        ("privacy", "[privacy]\notlp_enabled = false\n", "privacy"),
    ] {
        let path = write_file(name, text);
        let err = BootSettings::load_unchecked(Some(&path), &no_env).unwrap_err();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID, "{name}");
        assert!(err.message.contains(&format!("`{key}`")), "{}", err.message);
        assert!(err.message.contains("runtime setting"), "{}", err.message);
        assert!(err.next_step.contains("Operator app"), "{}", err.next_step);
    }

    let nested_unknown = write_file(
        "nested-boot-table-collision",
        "[server.api]\nprivacy = \"standard\"\n",
    );
    let err = BootSettings::load_unchecked(Some(&nested_unknown), &no_env).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    assert!(
        err.message.contains("`server.api.privacy`"),
        "{}",
        err.message
    );
    assert!(
        !err.message.contains("runtime setting"),
        "a leaf under server.api must not be misclassified as top-level privacy: {}",
        err.message
    );
}

#[test]
fn only_the_default_tables_and_dotted_keys_are_runtime_settings() {
    assert!(is_runtime_setting("retention"));
    assert!(is_runtime_setting("retention.preset"));
    assert!(is_runtime_setting("capture.level"));
    assert!(is_runtime_setting("privacy.otlp_enabled"));
    assert!(is_runtime_setting("deployment_key"));
    assert!(!is_runtime_setting("server.api.privacy"));
    assert!(!is_runtime_setting("server.retention"));
    assert!(!is_runtime_setting("options"));
    assert!(!is_runtime_setting("options.capture_levels"));
    assert!(!is_runtime_setting("schema"));
    assert!(!is_runtime_setting("server"));
    assert!(!is_runtime_setting("smtp"));
}

#[test]
fn unknown_key_fails_with_coded_error_naming_it() {
    let path = write_file(
        "unknown",
        "[server.api]\nlisten = \"0.0.0.0:9000\"\nretention_days = 30\n",
    );
    let err = BootSettings::load_unchecked(Some(&path), &no_env).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    assert!(err.message.contains("retention_days"), "{}", err.message);

    let path = write_file("section", "[smtp]\nhost = \"mail.example.com\"\n");
    let err = BootSettings::load_unchecked(Some(&path), &no_env).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    assert!(err.message.contains("smtp"), "{}", err.message);
}

#[test]
fn bad_values_fail_with_coded_errors() {
    let path = write_file("profile", "[server]\nprofile = \"cluster\"\n");
    assert_eq!(
        BootSettings::load_unchecked(Some(&path), &no_env)
            .unwrap_err()
            .code,
        CODE_BOOT_CONFIG_INVALID
    );
    let env = BTreeMap::from([("GRDR_OBJECT_STORE_PATH_STYLE", "yes")]);
    let err = load(None, &env).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    assert!(err.message.contains("GRDR_OBJECT_STORE_PATH_STYLE"));

    let mut settings = BootSettings::load_unchecked(None, &no_env).unwrap();
    assert_eq!(
        settings.set("server.colour", "blue").unwrap_err().code,
        CODE_BOOT_CONFIG_INVALID
    );
}

#[test]
fn invalid_values_are_omitted_from_diagnostics() {
    let path = write_file("secret-in-value", "[server]\nprofile = \"private-value\"\n");
    let err = BootSettings::load_unchecked(Some(&path), &no_env).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    assert!(!err.message.contains("private-value"));

    let env = BTreeMap::from([("GRDR_SERVER_PROFILE", "private-value")]);
    let err = load(None, &env).unwrap_err();
    assert!(err.message.contains("GRDR_SERVER_PROFILE"));
    assert!(!err.message.contains("private-value"));
}

#[test]
fn empty_and_control_char_toml_values_are_rejected() {
    for (name, body) in [
        ("empty-listen", "[server.api]\nlisten = \"   \"\n"),
        ("empty-data", "[server]\ndata_dir = \"\"\n"),
        (
            "newline-region",
            "[storage.object_store]\nregion = \"us-east-1\\nX\"\n",
        ),
        (
            "bad-listen-scheme",
            "[server.api]\nlisten = \"http://127.0.0.1:8787\"\n",
        ),
        (
            "bad-listen-port",
            "[server.api]\nlisten = \"127.0.0.1:99999\"\n",
        ),
        (
            "missing-listen-port",
            "[server.api]\nlisten = \"127.0.0.1\"\n",
        ),
    ] {
        let path = write_file(name, body);
        let err = BootSettings::load_unchecked(Some(&path), &no_env)
            .unwrap()
            .resolve()
            .unwrap_err();
        assert_eq!(
            err.code, CODE_BOOT_CONFIG_INVALID,
            "{name}: {}",
            err.message
        );
    }
}

#[test]
fn missing_file_and_directory_are_unreadable() {
    let err =
        BootSettings::load_unchecked(Some(Path::new("/nonexistent/grdr/server.toml")), &no_env)
            .unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_UNREADABLE);

    let dir = std::env::temp_dir().join(format!("grdr-boot-dir-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let err = BootSettings::load_unchecked(Some(&dir), &no_env).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_UNREADABLE);
    assert!(err.message.contains("regular file"), "{}", err.message);
}

#[test]
fn oversized_file_is_refused() {
    let max = load_embedded_limits()
        .unwrap()
        .server
        .operator
        .boot_file_max_bytes;
    let padding = "#".repeat(usize::try_from(max).unwrap().saturating_add(1));
    let path = write_file("large", &padding);
    let err = BootSettings::load_unchecked(Some(&path), &no_env).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_UNREADABLE);
}

#[test]
fn shared_and_overlapping_listeners_are_refused() {
    for (api, op, mgmt) in [
        ("0.0.0.0:9000", "127.0.0.1:44444", Some("0.0.0.0:9000")),
        ("0.0.0.0:8787", "127.0.0.1:8787", None),
        ("0.0.0.0:8787", "[::ffff:127.0.0.1]:8787", None),
        ("127.0.0.1:8787", "[::ffff:127.0.0.1]:8787", None),
        ("[::1]:8787", "[0:0:0:0:0:0:0:1]:8787", None),
        ("localhost:8787", "127.0.0.1:8787", None),
        ("localhost:8787", "[::ffff:127.0.0.1]:8787", None),
        ("localhost:8787", "[::ffff:0.0.0.0]:8787", None),
    ] {
        let mut env = BTreeMap::from([("GRDR_SERVER_BIND", api), ("GRDR_OPERATOR_BIND", op)]);
        if let Some(m) = mgmt {
            env.insert("GRDR_MANAGEMENT_BIND", m);
        }
        let err = load(None, &env).unwrap().resolve().unwrap_err();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID, "{api} / {op}");
    }
}

#[test]
fn keys_config_file_names_the_keys_back_end_settings() {
    let file = write_file(
        "keys-config",
        "[keys]\nconfig_file = \"/etc/grdr/keys.json\"\n",
    );
    let cfg = BootSettings::load_unchecked(Some(&file), &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(
        cfg.keys_config_file,
        Some(PathBuf::from("/etc/grdr/keys.json"))
    );

    let relative = write_file("keys-relative", "[keys]\nconfig_file = \"keys.json\"\n");
    let cfg = BootSettings::load_unchecked(Some(&relative), &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(
        cfg.keys_config_file,
        relative.parent().map(|dir| dir.join("keys.json"))
    );

    let env = BTreeMap::from([("GRDR_KEYS_CONFIG_FILE", "/run/grdr/keys.json")]);
    let cfg = load(None, &env).unwrap().resolve().unwrap();
    assert_eq!(
        cfg.keys_config_file,
        Some(PathBuf::from("/run/grdr/keys.json"))
    );
}

#[test]
fn the_keys_back_end_settings_file_is_read_through_the_boot_file_trust() {
    let settings = write_file("keys-settings", r#"{"backend":"pkcs11","socket":"/s"}"#);
    let boot = load(None, &BTreeMap::new()).unwrap().resolve().unwrap();
    assert_eq!(boot.read_keys_config(&no_trust).unwrap(), None);

    let env = BTreeMap::from([("GRDR_KEYS_CONFIG_FILE", settings.to_str().unwrap())]);
    let boot = load(None, &env).unwrap().resolve().unwrap();
    assert_eq!(
        boot.read_keys_config(&no_trust).unwrap().as_deref(),
        Some(r#"{"backend":"pkcs11","socket":"/s"}"#)
    );
    let reject = |_: &std::fs::File, _: &Path, _: BootFileKind| {
        Err(CodedError::new(
            CODE_BOOT_CONFIG_UNREADABLE,
            "untrusted",
            "fix it",
        ))
    };
    assert_eq!(
        boot.read_keys_config(&reject).unwrap_err().code,
        CODE_BOOT_CONFIG_UNREADABLE
    );
}

#[test]
fn the_unwired_keys_backend_settings_are_gone() {
    for body in [
        "[keys]\nbackend = \"local\"\n",
        "[keys]\nendpoint = \"https://vault.example.invalid\"\n",
        "[keys]\nkey_id = \"grdr-root\"\n",
        "[keys]\npkcs11_socket = \"/run/grdr/keys/pkcs11.sock\"\n",
    ] {
        let path = write_file("keys-removed", body);
        let err = BootSettings::load_unchecked(Some(&path), &no_env).unwrap_err();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID, "{body}");
    }
}

#[test]
fn tls_files_require_paired_cert_and_key() {
    let valid = write_file(
        "tls-valid",
        "[server]\npublic_url = \"https://console.example.invalid\"\n[server.operator]\nhost = \"ops.example.invalid\"\n[tls]\ncert_file = \"/etc/grdr/tls/tls.crt\"\nkey_file = \"/etc/grdr/tls/tls.key\"\nnext_cert_file = \"/etc/grdr/tls/next.crt\"\nnext_key_file = \"/etc/grdr/tls/next.key\"\noperator_cert_file = \"/etc/grdr/tls/op.crt\"\noperator_key_file = \"/etc/grdr/tls/op.key\"\nca_file = \"/etc/grdr/certs/ca.crt\"\noperator_client_ca_file = \"/etc/grdr/tls/operator-ca.crt\"\n",
    );
    let cfg = BootSettings::load_unchecked(Some(&valid), &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(
        cfg.tls,
        TlsConfig {
            server: ServerTlsConfig::KeyPair {
                cert_file: PathBuf::from("/etc/grdr/tls/tls.crt"),
                key_file: PathBuf::from("/etc/grdr/tls/tls.key"),
            },
            next_server: ServerTlsConfig::KeyPair {
                cert_file: PathBuf::from("/etc/grdr/tls/next.crt"),
                key_file: PathBuf::from("/etc/grdr/tls/next.key"),
            },
            operator: ServerTlsConfig::KeyPair {
                cert_file: PathBuf::from("/etc/grdr/tls/op.crt"),
                key_file: PathBuf::from("/etc/grdr/tls/op.key"),
            },
            ca_file: Some(PathBuf::from("/etc/grdr/certs/ca.crt")),
            operator_client_ca_file: Some(PathBuf::from("/etc/grdr/tls/operator-ca.crt")),
        }
    );
    assert!(cfg.validate_server_support().is_ok());

    for (name, body) in [
        (
            "cert-only",
            "[tls]\ncert_file = \"/etc/grdr/tls/tls.crt\"\n",
        ),
        ("key-only", "[tls]\nkey_file = \"/etc/grdr/tls/tls.key\"\n"),
        (
            "op-cert-only",
            "[tls]\noperator_cert_file = \"/etc/grdr/tls/op.crt\"\n",
        ),
        (
            "op-key-only",
            "[tls]\noperator_key_file = \"/etc/grdr/tls/op.key\"\n",
        ),
        (
            "next-cert-only",
            "[tls]\ncert_file = \"/etc/grdr/tls/tls.crt\"\nkey_file = \"/etc/grdr/tls/tls.key\"\nnext_cert_file = \"/etc/grdr/tls/next.crt\"\n",
        ),
        (
            "tls-traversal",
            "[tls]\ncert_file = \"../escape.pem\"\nkey_file = \"/etc/grdr/tls/tls.key\"\n",
        ),
    ] {
        let path = write_file(name, body);
        let err = BootSettings::load_unchecked(Some(&path), &no_env)
            .unwrap()
            .resolve()
            .unwrap_err();
        assert_eq!(
            err.code, CODE_BOOT_CONFIG_INVALID,
            "{name}: {}",
            err.message
        );
    }

    for (name, body) in [
        (
            "op-tls-missing-host",
            "[tls]\noperator_cert_file = \"/etc/grdr/tls/op.crt\"\noperator_key_file = \"/etc/grdr/tls/op.key\"\n",
        ),
        (
            "next-without-console-tls",
            "[tls]\nnext_cert_file = \"/etc/grdr/tls/next.crt\"\nnext_key_file = \"/etc/grdr/tls/next.key\"\n",
        ),
        (
            "op-client-ca-without-op-tls",
            "[tls]\noperator_client_ca_file = \"/etc/grdr/tls/op-ca.crt\"\n",
        ),
        (
            "d70-same-host",
            "[server]\npublic_url = \"https://app.example.invalid:8443\"\n[server.operator]\nhost = \"APP.example.invalid.\"\n[tls]\noperator_cert_file = \"/etc/grdr/tls/op.crt\"\noperator_key_file = \"/etc/grdr/tls/op.key\"\n",
        ),
        (
            "d70-loopback-alias",
            "[server]\npublic_url = \"https://127.0.0.1:8443\"\n[server.operator]\nhost = \"localhost\"\n[tls]\ncert_file = \"/etc/grdr/tls/tls.crt\"\nkey_file = \"/etc/grdr/tls/tls.key\"\noperator_cert_file = \"/etc/grdr/tls/op.crt\"\noperator_key_file = \"/etc/grdr/tls/op.key\"\n",
        ),
        (
            "d70-loopback-alias-without-public-url",
            "[server.operator]\nhost = \"localhost\"\n[tls]\noperator_cert_file = \"/etc/grdr/tls/op.crt\"\noperator_key_file = \"/etc/grdr/tls/op.key\"\n",
        ),
        (
            "d70-ipv4-mapped-loopback-alias",
            "[server]\npublic_url = \"https://[::ffff:127.0.0.1]:8443\"\n[server.operator]\nhost = \"localhost\"\n[tls]\ncert_file = \"/etc/grdr/tls/tls.crt\"\nkey_file = \"/etc/grdr/tls/tls.key\"\noperator_cert_file = \"/etc/grdr/tls/op.crt\"\noperator_key_file = \"/etc/grdr/tls/op.key\"\n",
        ),
        (
            "d70-ipv4-mapped-address-alias",
            "[server]\npublic_url = \"https://[::ffff:192.0.2.10]:8443\"\n[server.operator]\nhost = \"192.0.2.10\"\n[tls]\ncert_file = \"/etc/grdr/tls/tls.crt\"\nkey_file = \"/etc/grdr/tls/tls.key\"\noperator_cert_file = \"/etc/grdr/tls/op.crt\"\noperator_key_file = \"/etc/grdr/tls/op.key\"\n",
        ),
        (
            "console-tls-missing-public-url",
            "[tls]\ncert_file = \"/etc/grdr/tls/tls.crt\"\nkey_file = \"/etc/grdr/tls/tls.key\"\n",
        ),
    ] {
        let path = write_file(name, body);
        let err = BootSettings::load_unchecked(Some(&path), &no_env)
            .unwrap()
            .resolve()
            .unwrap()
            .validate_server_support()
            .unwrap_err();
        assert_eq!(
            err.code, CODE_BOOT_CONFIG_INVALID,
            "{name}: {}",
            err.message
        );
    }

    let rel_path = write_file(
        "rel-tls",
        "[tls]\ncert_file = \"cert.pem\"\nkey_file = \"key.pem\"\n",
    );
    let rel_cfg = BootSettings::load_unchecked(Some(&rel_path), &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    let expected_dir = std::path::absolute(&rel_path)
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    assert_eq!(
        rel_cfg.tls.server,
        ServerTlsConfig::KeyPair {
            cert_file: expected_dir.join("cert.pem"),
            key_file: expected_dir.join("key.pem"),
        }
    );

    let default_pkg = write_file(
        "default-pkg",
        include_str!("../../../deploy/packaging/systemd/server.toml"),
    );
    assert!(is_unconfigured_defaults(&default_pkg, &no_trust).unwrap());
    assert!(!is_unconfigured_defaults(&valid, &no_trust).unwrap());

    let rendered = RenderBootConfig {
        server: RenderServerBoot {
            profile: Some("embedded".into()),
            data_dir: Some(PathBuf::from("/var/lib/grdr")),
            public_url: Some("https://app.example.invalid".into()),
            enroll_token_file: None,
            api: RenderApiBoot {
                listen: Some("0.0.0.0:8443".into()),
                web_dir: None,
                token_file: None,
            },
            operator: RenderOperatorBoot {
                host: Some("ops.example.invalid".into()),
                listen: Some("127.0.0.1:44444".into()),
                web_dir: None,
                token_file: None,
            },
        },
        tls: RenderTlsBoot {
            cert_file: Some(PathBuf::from("/etc/grdr/tls/tls.crt")),
            key_file: Some(PathBuf::from("/etc/grdr/tls/tls.key")),
            next_cert_file: None,
            next_key_file: None,
            operator_cert_file: Some(PathBuf::from("/etc/grdr/tls/op.crt")),
            operator_key_file: Some(PathBuf::from("/etc/grdr/tls/op.key")),
            ca_file: None,
            operator_client_ca_file: None,
        },
    };
    let rendered_toml = rendered.to_toml().unwrap();
    let rendered_path = write_file("rendered", &rendered_toml);
    assert!(
        BootSettings::load_from_str(&rendered_toml, &rendered_path, &no_env)
            .unwrap()
            .resolve()
            .unwrap()
            .validate_server_support()
            .is_ok()
    );
    assert!(
        BootSettings::load_unchecked(Some(&rendered_path), &no_env)
            .unwrap()
            .resolve()
            .unwrap()
            .validate_server_support()
            .is_ok()
    );

    let principals_path = write_file(
        "principals",
        "{\"schema\":\"grdr.principals.v1alpha1\",\"principals\":[]}\n",
    );
    let p_cfg = BootSettings::load_from_str(
        &format!(
            "[server]\nprincipals_file = {:?}\n",
            principals_path.file_name().unwrap().to_str().unwrap()
        ),
        &principals_path,
        &no_env,
    )
    .unwrap()
    .resolve()
    .unwrap();
    assert!(p_cfg.read_principals_file(&no_trust).unwrap().is_some());
    assert_eq!(
        p_cfg
            .read_principals_file(&|_, _, _| Err(invalid("untrusted".into())))
            .unwrap_err()
            .code,
        CODE_BOOT_CONFIG_INVALID,
    );
}

#[test]
fn every_key_has_one_distinct_environment_variable() {
    let mut envs: Vec<&str> = BOOT_KEYS.iter().map(|k| k.env).collect();
    envs.sort_unstable();
    envs.dedup();
    assert_eq!(envs.len(), BOOT_KEYS.len());
    for key in BOOT_KEYS {
        assert!(
            BOOT_DEFAULTS_TOML.contains(key.key) && BOOT_DEFAULTS_TOML.contains(key.env),
            "{} / {} is not documented in {BOOT_DEFAULTS_NAME}",
            key.key,
            key.env
        );
    }
}

#[test]
fn secret_file_drops_trailing_line_break_and_rejects_empty() {
    let path = write_file("secret", "s3cret-value\r\n");
    assert_eq!(
        read_secret_file(&path, &no_trust).unwrap().as_str(),
        "s3cret-value"
    );

    let empty = write_file("secret-empty", "  \r\n");
    let err = read_secret_file(&empty, &no_trust).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);

    let missing_err =
        read_secret_file(Path::new("/nonexistent/grdr/api.token"), &no_trust).unwrap_err();
    assert_eq!(missing_err.code, CODE_BOOT_CONFIG_UNREADABLE);
    assert!(
        !missing_err.next_step.contains("--config"),
        "{}",
        missing_err.next_step
    );

    let reject_trust = |_: &std::fs::File, _: &Path, kind: BootFileKind| {
        Err(CodedError::new(
            CODE_BOOT_CONFIG_UNREADABLE,
            format!("untrusted {:?}", kind),
            "Fix permissions.",
        ))
    };
    assert_eq!(
        read_secret_file(&path, &reject_trust).unwrap_err().code,
        CODE_BOOT_CONFIG_UNREADABLE
    );
    let cfg_path = write_file("trust-cfg", "[server]\nprofile = \"embedded\"\n");
    assert_eq!(
        BootSettings::load(Some(&cfg_path), &no_env, &reject_trust)
            .unwrap_err()
            .code,
        CODE_BOOT_CONFIG_UNREADABLE
    );
}

#[cfg(unix)]
#[test]
fn writable_boot_files_and_public_secrets_are_refused() {
    use std::os::unix::fs::PermissionsExt as _;

    let path = write_file("world-writable", "[server]\nprofile = \"embedded\"\n");
    for mode in [0o664, 0o646] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let err = BootSettings::load_unchecked(Some(&path), &no_env).unwrap_err();
        assert_eq!(err.code, CODE_BOOT_CONFIG_UNREADABLE);
    }

    let secret = write_file("world-writable-secret", "tok\n");
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = read_secret_file(&secret, &no_trust).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_UNREADABLE);

    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o440)).unwrap();
    let link = secret.with_file_name("mounted-token");
    std::os::unix::fs::symlink(&secret, &link).unwrap();
    assert_eq!(read_secret_file(&link, &no_trust).unwrap().as_str(), "tok");
}

#[test]
fn shipped_install_files_load_with_the_schema() {
    let shipped = [
        (
            "image",
            include_str!("../../../deploy/docker/server.toml"),
            "/var/lib/grdr",
        ),
        (
            "package",
            include_str!("../../../deploy/packaging/systemd/server.toml"),
            "/var/lib/grdr-server",
        ),
    ];
    for (name, text, data_dir) in shipped {
        let path = write_file(name, text);
        let cfg = BootSettings::load_unchecked(Some(&path), &no_env)
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(cfg.data_dir, Some(PathBuf::from(data_dir)), "{name}");
        assert!(cfg.api.web_dir.is_some(), "{name}");
        assert!(cfg.operator.web_dir.is_some(), "{name}");
        let metrics = (name == "image").then_some("0.0.0.0:9090");
        assert_eq!(cfg.metrics.listen.as_deref(), metrics, "{name}");
    }
}

#[test]
fn outbox_key_file_reads_boot_and_env_and_rejects_embedded_or_missing_ha() {
    let path = write_file(
        "ha-outbox",
        "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.invalid\"\ndata_dir = \"/var/lib/grdr\"\n\n[storage.outbox]\nkey_file = \"/etc/grdr/secrets/outbox-key\"\n",
    );
    let cfg = BootSettings::load_unchecked(Some(&path), &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(
        cfg.outbox_key_file,
        Some(PathBuf::from("/etc/grdr/secrets/outbox-key"))
    );
    assert_eq!(cfg.public_url_https(), Some("https://grdr.example.invalid"));
    assert!(cfg.validate_storage(BOTH_DATABASES).is_ok());

    let missing_outbox = write_file(
        "ha-missing-outbox",
        "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.invalid\"\ndata_dir = \"/var/lib/grdr\"\n",
    );
    let missing_cfg = BootSettings::load_unchecked(Some(&missing_outbox), &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    let missing_err = missing_cfg.validate_storage(BOTH_DATABASES).unwrap_err();
    assert_eq!(missing_err.code, CODE_BOOT_CONFIG_INVALID);
    assert!(missing_err.message.contains("storage.outbox.key_file"));

    let env = BTreeMap::from([("GRDR_OUTBOX_KEY_FILE", "/run/secrets/grdr_outbox_key")]);
    let overridden = load(Some(&path), &env).unwrap().resolve().unwrap();
    assert_eq!(
        overridden.outbox_key_file,
        Some(PathBuf::from("/run/secrets/grdr_outbox_key"))
    );

    let embedded = write_file(
        "embedded-outbox",
        "[storage.outbox]\nkey_file = \"/etc/grdr/secrets/outbox-key\"\n",
    );
    let emb_cfg = BootSettings::load_unchecked(Some(&embedded), &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    let err = emb_cfg
        .validate_storage(DatabaseReferences::NONE)
        .unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    assert_eq!(emb_cfg.public_url_https(), None);
}

#[test]
fn the_release_manifest_path_is_a_boot_key_with_file_flag_and_environment_forms() {
    let no_env = |_: &str| None;
    let from_file = BootSettings::load_from_str(
        "[server]\nrelease_manifest = \"release-manifest.json\"\n",
        std::path::Path::new("/etc/grdr-server/server.toml"),
        &no_env,
    )
    .unwrap()
    .resolve()
    .unwrap();
    assert!(
        from_file
            .release_manifest
            .as_deref()
            .is_some_and(|path| path.ends_with("release-manifest.json"))
    );

    let from_env = BootSettings::load_unchecked(None, &|key| {
        (key == "GRDR_RELEASE_MANIFEST").then(|| "/srv/release-manifest.json".to_owned())
    })
    .unwrap()
    .resolve()
    .unwrap();
    assert_eq!(
        from_env.release_manifest.as_deref(),
        Some(std::path::Path::new("/srv/release-manifest.json"))
    );
    assert!(
        BootSettings::load_unchecked(None, &no_env)
            .unwrap()
            .resolve()
            .unwrap()
            .release_manifest
            .is_none()
    );
}

#[test]
fn cluster_storage_needs_the_operator_database_beside_the_runtime_one() {
    let path = write_file(
        "ha-operator-dsn",
        "[server]\nprofile = \"ha\"\npublic_url = \"https://grdr.example.invalid\"\ndata_dir = \"/var/lib/grdr\"\n\n[storage.outbox]\nkey_file = \"/etc/grdr/secrets/outbox-key\"\n\n[storage.database]\noperator_dsn_file = \"/etc/grdr/secrets/operator-dsn\"\n",
    );
    let cfg = BootSettings::load_unchecked(Some(&path), &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(
        cfg.operator_database_dsn_file,
        Some(PathBuf::from("/etc/grdr/secrets/operator-dsn"))
    );
    let runtime_only = DatabaseReferences {
        runtime: true,
        operator: false,
    };
    let err = cfg.validate_storage(runtime_only).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    assert!(err.message.contains("operator PostgreSQL DSN"));
    assert!(cfg.validate_storage(BOTH_DATABASES).is_ok());

    let embedded = DatabaseReferences {
        runtime: false,
        operator: true,
    };
    let embedded_cfg = BootSettings::load_unchecked(None, &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(
        embedded_cfg.validate_storage(embedded).unwrap_err().code,
        CODE_BOOT_CONFIG_INVALID
    );

    let env = BTreeMap::from([(
        "GRDR_OPERATOR_POSTGRES_DSN_FILE",
        "/run/secrets/operator-dsn",
    )]);
    let overridden = load(Some(&path), &env).unwrap().resolve().unwrap();
    assert_eq!(
        overridden.operator_database_dsn_file,
        Some(PathBuf::from("/run/secrets/operator-dsn"))
    );
}

#[test]
fn operator_dsn_value_wins_over_the_referenced_file() {
    let path = write_file(
        "operator-dsn-file",
        "[server]\nprofile = \"ha\"\n\n[storage.database]\noperator_dsn_file = \"/etc/grdr/secrets/operator-dsn\"\n",
    );
    let cfg = BootSettings::load_unchecked(Some(&path), &no_env)
        .unwrap()
        .resolve()
        .unwrap();
    let value = Zeroizing::new("postgres://grdr_operator@db/grdr".to_owned());
    let resolved = cfg
        .resolve_operator_database(Some(value), &no_trust)
        .unwrap();
    assert_eq!(
        resolved.as_deref().map(String::as_str),
        Some("postgres://grdr_operator@db/grdr")
    );
    let empty = cfg.resolve_operator_database(Some(Zeroizing::new(String::new())), &no_trust);
    assert!(empty.is_err());
}

#[test]
fn metrics_keys_come_from_the_file_and_the_environment() {
    let path = write_file(
        "metrics-keys",
        "[server.metrics]\nlisten = \"127.0.0.1:9090\"\notlp_endpoint = \"https://otel.example.com:4318\"\notlp_allowed_internal_ranges = [\"10.0.0.0/8\"]\n",
    );
    let cfg = load(Some(&path), &BTreeMap::new())
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(cfg.metrics.listen.as_deref(), Some("127.0.0.1:9090"));
    assert_eq!(
        cfg.metrics.otlp_endpoint.as_deref(),
        Some("https://otel.example.com:4318")
    );
    assert_eq!(cfg.metrics.otlp_allowed_internal_ranges, ["10.0.0.0/8"]);

    let env = BTreeMap::from([
        ("GRDR_METRICS_BIND", "0.0.0.0:9191"),
        (
            "GRDR_METRICS_OTLP_ENDPOINT",
            "http://collector.example.com:4318",
        ),
        (
            "GRDR_METRICS_OTLP_ALLOWED_RANGES",
            "10.0.0.0/8, 192.168.0.0/16",
        ),
    ]);
    let cfg = load(None, &env).unwrap().resolve().unwrap();
    assert_eq!(cfg.metrics.listen.as_deref(), Some("0.0.0.0:9191"));
    assert_eq!(
        cfg.metrics.otlp_allowed_internal_ranges,
        ["10.0.0.0/8", "192.168.0.0/16"]
    );
}

#[test]
fn the_metrics_listener_cannot_share_an_address_with_another_plane() {
    for (api, operator, management, metrics) in [
        ("127.0.0.1:8787", "127.0.0.1:44444", None, "127.0.0.1:8787"),
        ("127.0.0.1:8787", "127.0.0.1:44444", None, "0.0.0.0:44444"),
        (
            "127.0.0.1:8787",
            "127.0.0.1:44444",
            Some("127.0.0.1:9191"),
            "127.0.0.1:9191",
        ),
    ] {
        let mut env = BTreeMap::from([
            ("GRDR_SERVER_BIND", api),
            ("GRDR_OPERATOR_BIND", operator),
            ("GRDR_METRICS_BIND", metrics),
        ]);
        if let Some(management) = management {
            env.insert("GRDR_MANAGEMENT_BIND", management);
        }
        let err = load(None, &env).unwrap().resolve().unwrap_err();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID, "{metrics}");
        assert!(
            err.message.contains("server.metrics.listen"),
            "{}",
            err.message
        );
    }
}

#[test]
fn an_otlp_endpoint_must_be_a_plain_http_or_https_url() {
    for endpoint in [
        "ftp://otel.example.com",
        "otel.example.com:4318",
        "https://user:pass@otel.example.com",
        "https://otel.example.com/#frag",
        "https://",
    ] {
        let env = BTreeMap::from([("GRDR_METRICS_OTLP_ENDPOINT", endpoint)]);
        let err = load(None, &env).unwrap().resolve().unwrap_err();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID, "{endpoint}");
    }
}

#[test]
fn allowed_otlp_ranges_without_an_endpoint_are_refused() {
    let env = BTreeMap::from([("GRDR_METRICS_OTLP_ALLOWED_RANGES", "10.0.0.0/8")]);
    let err = load(None, &env).unwrap().resolve().unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    assert!(err.message.contains("otlp_endpoint"), "{}", err.message);
}
