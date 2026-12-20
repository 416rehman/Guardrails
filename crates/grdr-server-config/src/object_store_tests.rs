// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::*;

const BOTH_DB: DatabaseReferences = DatabaseReferences {
    runtime: true,
    operator: true,
};
const CLUSTER: &str = "[server]\nprofile = \"ha\"\ndata_dir = \"/var/lib/grdr\"\n\n[storage.outbox]\nkey_file = \"/etc/grdr/outbox-key\"\n\n";
const LAKE: &str = "[storage.object_store]\nendpoint = \"https://s3.example.invalid\"\nbucket = \"grdr-lake\"\nregion = \"eu-west-1\"\n";

fn no_trust(_: &std::fs::File, _: &Path, _: BootFileKind) -> Result<(), CodedError> {
    Ok(())
}

fn write(name: &str, text: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("grdr-s3-lake-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("file");
    std::fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    }
    path
}

fn boot(name: &str, body: &str) -> BootConfig {
    let path = write(name, &format!("{CLUSTER}{body}"));
    BootSettings::load_unchecked(Some(&path), &|_| None)
        .unwrap()
        .resolve()
        .unwrap()
}

fn credentials_file(name: &str) -> PathBuf {
    write(
        name,
        "access_key_id = \"AKIDLAKE\"\nsecret_access_key = \"s3cr3t\"\nsession_token = \"tok\"\n",
    )
}

fn env_of<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    let map: BTreeMap<&str, &str> = pairs.iter().copied().collect();
    move |name| map.get(name).map(|v| (*v).to_owned())
}

#[test]
fn the_lake_keys_load_from_the_file_and_the_environment() {
    let cfg = boot(
        "keys",
        &format!("{LAKE}prefix = \"lake\"\npath_style = true\n"),
    );
    assert_eq!(cfg.object_store.bucket.as_deref(), Some("grdr-lake"));
    assert_eq!(cfg.object_store.prefix.as_deref(), Some("lake"));
    assert!(cfg.object_store.path_style);
    assert!(cfg.validate_storage(BOTH_DB).is_ok());

    let path = write("env", &format!("{CLUSTER}{LAKE}"));
    let env = [
        ("GRDR_OBJECT_STORE_PREFIX", "from-env"),
        ("GRDR_OBJECT_STORE_CREDENTIALS_FILE", "/run/secrets/s3.toml"),
    ];
    let lookup = env_of(&env);
    let cfg = BootSettings::load_unchecked(Some(&path), &lookup)
        .unwrap()
        .resolve()
        .unwrap();
    assert_eq!(cfg.object_store.prefix.as_deref(), Some("from-env"));
    assert_eq!(
        cfg.object_store.credentials_file,
        Some(PathBuf::from("/run/secrets/s3.toml"))
    );
}

#[test]
fn a_directory_and_a_bucket_are_alternatives() {
    let both = boot("both", &format!("{LAKE}dir = \"/objects\"\n"));
    let err = both.validate_storage(BOTH_DB).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    assert!(err.message.contains("alternatives"), "{}", err.message);
}

#[test]
fn a_bucket_needs_its_endpoint_region_and_state_directory() {
    let no_endpoint = boot(
        "no-endpoint",
        "[storage.object_store]\nbucket = \"grdr-lake\"\nregion = \"eu-west-1\"\n",
    );
    assert!(
        no_endpoint
            .validate_storage(BOTH_DB)
            .unwrap_err()
            .message
            .contains("endpoint")
    );
    let no_region = boot(
        "no-region",
        "[storage.object_store]\nbucket = \"grdr-lake\"\nendpoint = \"https://s3.example.invalid\"\n",
    );
    assert!(
        no_region
            .validate_storage(BOTH_DB)
            .unwrap_err()
            .message
            .contains("region")
    );
    let path = write(
        "no-data-dir",
        &format!(
            "[server]\nprofile = \"ha\"\n\n[storage.outbox]\nkey_file = \"/etc/grdr/outbox-key\"\n\n{LAKE}"
        ),
    );
    let cfg = BootSettings::load_unchecked(Some(&path), &|_| None)
        .unwrap()
        .resolve()
        .unwrap();
    let err = cfg.validate_storage(BOTH_DB).unwrap_err();
    assert!(err.message.contains("server.data_dir"), "{}", err.message);
}

#[test]
fn a_prefix_or_credentials_file_without_a_bucket_is_refused() {
    for key in ["prefix = \"lake\"", "credentials_file = \"/run/s3.toml\""] {
        let cfg = boot("no-bucket", &format!("[storage.object_store]\n{key}\n"));
        let err = cfg.validate_storage(BOTH_DB).unwrap_err();
        assert!(err.message.contains("bucket"), "{}", err.message);
    }
}

#[test]
fn an_embedded_server_cannot_name_an_s3_lake() {
    let path = write(
        "embedded",
        &format!("[server]\nprofile = \"embedded\"\n\n{LAKE}"),
    );
    let cfg = BootSettings::load_unchecked(Some(&path), &|_| None)
        .unwrap()
        .resolve()
        .unwrap();
    let err = cfg.validate_storage(DatabaseReferences::NONE).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    assert!(err.message.contains("S3 lake"), "{}", err.message);
}

#[test]
fn a_directory_lake_resolves_to_no_bucket() {
    let cfg = boot("dir-lake", "[storage.object_store]\ndir = \"/objects\"\n");
    assert!(
        cfg.resolve_s3_lake(&|_| None, None, &no_trust)
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_bucket_resolves_with_its_credentials_file_and_trust() {
    let creds = credentials_file("creds");
    let cfg = boot(
        "lake",
        &format!(
            "{LAKE}prefix = \"lake\"\ncredentials_file = {:?}\npath_style = true\n",
            creds.display().to_string()
        ),
    );
    let lake = cfg
        .resolve_s3_lake(&|_| None, Some("PEM"), &no_trust)
        .unwrap()
        .unwrap();
    assert_eq!(lake.endpoint, "https://s3.example.invalid");
    assert_eq!(lake.bucket, "grdr-lake");
    assert_eq!(lake.region, "eu-west-1");
    assert_eq!(lake.prefix.as_deref(), Some("lake"));
    assert!(lake.path_style);
    assert_eq!(lake.ca_pem.as_deref(), Some("PEM"));
    assert_eq!(lake.credentials.access_key_id, "AKIDLAKE");
    assert_eq!(lake.credentials.secret_access_key.as_str(), "s3cr3t");
    assert_eq!(
        lake.credentials
            .session_token
            .as_deref()
            .map(String::as_str),
        Some("tok")
    );
    let shown = format!("{lake:?}");
    assert!(
        !shown.contains("s3cr3t") && !shown.contains("tok\"") && !shown.contains("PEM"),
        "{shown}"
    );
    let sensitive = S3Lake {
        endpoint: "https://user:urlsecret@s3.example.invalid:9443/path?sig=qsecret#frag".into(),
        ..lake
    };
    let redacted = format!("{sensitive:?}");
    assert!(!redacted.contains("urlsecret") && !redacted.contains("qsecret"));
    assert!(redacted.contains("https://s3.example.invalid:9443"));
}

#[test]
fn credentials_reject_blank_or_control_chars_and_drop_blank_session_token() {
    for (name, text) in [
        (
            "empty-ak",
            "access_key_id = \"  \"\nsecret_access_key = \"S\"\n",
        ),
        (
            "padded-sk",
            "access_key_id = \"A\"\nsecret_access_key = \" S \"\n",
        ),
        (
            "ctrl-sk",
            "access_key_id = \"A\"\nsecret_access_key = \"S\\nX\"\n",
        ),
        (
            "ctrl-tok",
            "access_key_id = \"A\"\nsecret_access_key = \"S\"\nsession_token = \"T\\rX\"\n",
        ),
    ] {
        let path = write(name, text);
        let cfg = boot(
            &format!("{name}-boot"),
            &format!(
                "{LAKE}credentials_file = {:?}\n",
                path.display().to_string()
            ),
        );
        let err = cfg.resolve_s3_lake(&|_| None, None, &no_trust).unwrap_err();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID, "{name}");
    }
    let blank_tok = write(
        "blank-tok-creds",
        "access_key_id = \"AK\"\nsecret_access_key = \"SK\"\nsession_token = \"   \"\n",
    );
    let cfg = boot(
        "blank-tok-boot",
        &format!(
            "{LAKE}credentials_file = {:?}\n",
            blank_tok.display().to_string()
        ),
    );
    let resolved = cfg
        .resolve_s3_lake(&|_| None, None, &no_trust)
        .unwrap()
        .unwrap();
    assert!(resolved.credentials.session_token.is_none());
}

#[test]
fn the_environment_supplies_credentials_when_no_file_is_named() {
    let cfg = boot("env-creds", LAKE);
    let env = [
        ("GRDR_OBJECT_STORE_ACCESS_KEY", "AKIDENV"),
        ("AWS_SECRET_ACCESS_KEY", "envsecret"),
    ];
    let lake = cfg
        .resolve_s3_lake(&env_of(&env), None, &no_trust)
        .unwrap()
        .unwrap();
    assert_eq!(lake.credentials.access_key_id, "AKIDENV");
    assert_eq!(lake.credentials.secret_access_key.as_str(), "envsecret");
    assert!(lake.credentials.session_token.is_none());
}

#[test]
fn missing_or_partial_credentials_refuse_the_lake() {
    let cfg = boot("no-creds", LAKE);
    let err = cfg.resolve_s3_lake(&|_| None, None, &no_trust).unwrap_err();
    assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID);
    let partial = [("GRDR_OBJECT_STORE_ACCESS_KEY", "AKIDENV")];
    let err = cfg
        .resolve_s3_lake(&env_of(&partial), None, &no_trust)
        .unwrap_err();
    assert!(err.message.contains("both"), "{}", err.message);
}

#[test]
fn a_malformed_credentials_file_is_refused_without_echoing_its_content() {
    for (name, text) in [
        ("not-toml", "secret_access_key = hunter2 = x"),
        ("no-secret", "access_key_id = \"AKID\"\n"),
        (
            "unknown",
            "access_key_id = \"A\"\nsecret_access_key = \"S\"\nextra = \"x\"\n",
        ),
        (
            "wrong-type",
            "access_key_id = 7\nsecret_access_key = \"S\"\n",
        ),
    ] {
        let path = write(name, text);
        let cfg = boot(
            name,
            &format!(
                "{LAKE}credentials_file = {:?}\n",
                path.display().to_string()
            ),
        );
        let err = cfg.resolve_s3_lake(&|_| None, None, &no_trust).unwrap_err();
        assert_eq!(err.code, CODE_BOOT_CONFIG_INVALID, "{name}");
        assert!(!err.message.contains("hunter2"), "{}", err.message);
    }
}
