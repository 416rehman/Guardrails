// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde_json::{Value, json};

use super::*;

const ORIGIN: &str = "https://guardrails.example.test:8443";
const DIGEST_A: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const DIGEST_B: &str = "60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752";

fn artefact(name: &str, kind: &str, arch: &str, uri: &str, sha256: &str) -> Value {
    json!({
        "name": name, "kind": kind, "os": "any", "arch": arch, "uri": uri,
        "sha256": sha256, "size_bytes": 1, "platform_signature_present": false
    })
}

fn manifest(artefacts: Vec<Value>) -> String {
    json!({"bundle_version": "1.2.3", "avoid": false, "artefacts": artefacts}).to_string()
}

fn release() -> Vec<Value> {
    vec![
        artefact(
            "grdr-1.2.3.pkg",
            "macos-pkg",
            "multi",
            "https://dl.example.test/grdr-1.2.3.pkg",
            DIGEST_A,
        ),
        artefact(
            "grdr-1.2.3-x64.msi",
            "windows-msi",
            "x86_64",
            "https://dl.example.test/grdr-1.2.3-x64.msi",
            DIGEST_B,
        ),
        artefact(
            "grdr_1.2.3_amd64.deb",
            "deb",
            "x86_64",
            "https://dl.example.test/grdr_1.2.3_amd64.deb",
            DIGEST_A,
        ),
        artefact(
            "grdr-1.2.3.x86_64.rpm",
            "rpm",
            "x86_64",
            "https://dl.example.test/grdr-1.2.3.x86_64.rpm",
            DIGEST_B,
        ),
        artefact(
            "grdr-server_1.2.3_amd64.deb",
            "deb",
            "x86_64",
            "https://dl.example.test/server.deb",
            DIGEST_A,
        ),
        artefact(
            "grdr-1.2.3-linux-user.tar.zst",
            "user-archive",
            "x86_64",
            "https://dl.example.test/user.tar.zst",
            DIGEST_B,
        ),
    ]
}

fn rows(artefacts: Vec<Value>) -> Vec<InstallerSpec> {
    InstallerCatalog::from_json(&manifest(artefacts))
        .expect("manifest")
        .installers(ORIGIN)
        .expect("installers")
}

#[test]
fn every_endpoint_package_becomes_a_row_with_its_own_version_url_and_digest() {
    let rows = rows(release());
    let platforms: Vec<&str> = rows.iter().map(|row| row.platform.as_str()).collect();
    assert_eq!(platforms, ["macos", "windows", "linux", "linux"]);
    for row in &rows {
        assert_eq!(row.version, "1.2.3");
        assert!(row.command.contains("dl.example.test"), "{}", row.command);
        assert!(row.command.contains(&row.sha256), "{}", row.command);
    }
    assert_eq!(rows[0].sha256, DIGEST_A);
    assert_eq!(rows[1].sha256, DIGEST_B);
}

#[test]
fn every_command_joins_the_configured_origin() {
    let rows = rows(release());
    assert_eq!(rows.len(), 4);
    for row in &rows {
        assert!(row.command.contains(ORIGIN), "{}", row.command);
        assert!(row.command.contains("join"), "{}", row.command);
    }
    let elsewhere = InstallerCatalog::from_json(&manifest(release()))
        .expect("manifest")
        .installers("https://other.example.test")
        .expect("installers");
    assert!(elsewhere.iter().all(|row| !row.command.contains(ORIGIN)));
}

#[test]
fn server_packages_and_unlisted_kinds_are_not_endpoint_installers() {
    let rows = rows(release());
    assert!(rows.iter().all(|row| !row.command.contains("server")));
    assert!(rows.iter().all(|row| !row.command.contains("user.tar.zst")));
}

#[test]
fn a_manifest_without_endpoint_packages_lists_nothing() {
    let only_archive = vec![artefact(
        "a.tar.zst",
        "user-archive",
        "x86_64",
        "https://dl.example.test/a",
        DIGEST_A,
    )];
    assert!(rows(only_archive).is_empty());
    assert!(
        InstallerCatalog::default()
            .installers(ORIGIN)
            .expect("empty")
            .is_empty()
    );
}

#[test]
fn a_release_marked_to_avoid_lists_nothing() {
    let text =
        json!({"bundle_version": "1.2.3", "avoid": true, "artefacts": release()}).to_string();
    let catalog = InstallerCatalog::from_json(&text).expect("manifest");
    assert!(catalog.installers(ORIGIN).expect("installers").is_empty());
}

#[test]
fn a_package_that_cannot_be_quoted_safely_fails_the_whole_manifest() {
    for bad in [
        artefact(
            "../grdr.pkg",
            "macos-pkg",
            "multi",
            "https://dl.example.test/a",
            DIGEST_A,
        ),
        artefact(
            ".",
            "macos-pkg",
            "multi",
            "https://dl.example.test/a",
            DIGEST_A,
        ),
        artefact(
            "..",
            "macos-pkg",
            "multi",
            "https://dl.example.test/a",
            DIGEST_A,
        ),
        artefact(
            "-rf.pkg",
            "macos-pkg",
            "multi",
            "https://dl.example.test/a",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            "http://dl.example.test/a",
            DIGEST_A,
        ),
        artefact("grdr.pkg", "macos-pkg", "multi", "https:///a", DIGEST_A),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            r"https://dl.example.test\@evil.test/a",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            "https://user:pass@dl.example.test/a",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            "https://@dl.example.test/a",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            "https://dl.example.test/a b",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            "https://dl.example.test/a\nb",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            "https://dl.example.test/a'b",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            "https://dl.example.test/a\"b",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            "https://dl.example.test/$x",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            "https://dl.example.test/a;id",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            "https://dl.example.test/`id`",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "x86_64;id",
            "https://dl.example.test/a",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "x86_64\u{202e}",
            "https://dl.example.test/a",
            DIGEST_A,
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            "https://dl.example.test/a",
            &DIGEST_A.to_uppercase(),
        ),
        artefact(
            "grdr.pkg",
            "macos-pkg",
            "multi",
            "https://dl.example.test/a",
            "abc",
        ),
    ] {
        let err = InstallerCatalog::from_json(&manifest(vec![bad])).expect_err("rejected");
        assert_eq!(err.code, CODE_CONNECT_INVALID);
    }
}

#[test]
fn invalid_bundle_version_fails_the_whole_manifest() {
    for bad_version in ["", "1.2.3;id", "1.2.3\n", "1.2.3\u{202e}"] {
        let doc = json!({"bundle_version": bad_version, "avoid": false, "artefacts": release()})
            .to_string();
        let err = InstallerCatalog::from_json(&doc).expect_err("rejected");
        assert_eq!(err.code, CODE_CONNECT_INVALID);
    }
}

#[test]
fn powershell_expandable_escapes_dollar_backtick_and_double_quote() {
    assert_eq!(
        powershell_expandable(r#"C:\Apps\$env:PATH\`q""#),
        r#""C:\Apps\`$env:PATH\``q`"""#
    );
}

#[test]
fn install_commands_clean_up_downloaded_packages_on_exit() {
    let rows = rows(release());
    for row in &rows {
        if row.platform == "windows" {
            assert!(row.command.contains("try {"), "{}", row.command);
            assert!(
                row.command.contains(
                    "} finally { Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue }"
                ),
                "{}",
                row.command
            );
        } else {
            assert!(row.command.starts_with("( _f='"), "{}", row.command);
            assert!(
                row.command.contains(r#"trap 'rm -f -- "$_f"' EXIT;"#),
                "{}",
                row.command
            );
        }
    }
}

#[test]
fn a_document_that_is_not_a_manifest_is_rejected() {
    let err = InstallerCatalog::from_json("{\"artefacts\": 3}").expect_err("rejected");
    assert_eq!(err.code, CODE_CONNECT_INVALID);
}

#[test]
fn the_shipped_templates_fill_every_placeholder() {
    let kinds: Vec<String> = templates()
        .expect("templates")
        .into_iter()
        .map(|template| template.kind)
        .collect();
    assert_eq!(kinds, ["macos-pkg", "windows-msi", "deb", "rpm"]);
    for row in rows(release()) {
        assert!(!row.command.contains("{{") && !row.label.contains("{{"));
        assert!(!row.doctor_command.contains("{{"));
    }
}

#[test]
fn an_unknown_placeholder_is_a_template_error() {
    let err = fill("run {{nothing}}", &[]).expect_err("unknown");
    assert_eq!(err.code, CODE_CONNECT_INVALID);
}

#[test]
fn the_manifest_loads_from_a_trusted_file_and_a_missing_one_fails() {
    let dir = crate::boot_config::private_test_base_dir()
        .join(format!("grdr-installers-{}", uuid::Uuid::new_v4()));
    crate::boot_config::create_private_scratch_dir(&dir);
    let path = dir.join("release-manifest.json");
    std::fs::write(&path, manifest(release())).expect("write");
    let trust = |_: &std::fs::File, _: &Path, _: BootFileKind| Ok(());
    let catalog = InstallerCatalog::load(&path, &trust).expect("load");
    assert_eq!(catalog.installers(ORIGIN).expect("installers").len(), 4);
    assert!(InstallerCatalog::load(&dir.join("absent.json"), &trust).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

fn state_with(origin: Option<&str>, artefacts: Vec<Value>) -> crate::store::AppState {
    let mut state =
        crate::store::AppState::init(crate::store::StorageBackend::Memory, false).expect("state");
    state.device_endpoint.origin = origin.map(str::to_owned);
    state.device_endpoint.installers =
        InstallerCatalog::from_json(&manifest(artefacts)).expect("manifest");
    state
}

#[tokio::test]
async fn the_page_config_carries_the_configured_origin_and_the_published_installers() {
    let state = state_with(Some(ORIGIN), release());
    let config = state
        .connect_config(crate::auth::DEFAULT_TENANT)
        .await
        .expect("config");
    assert_eq!(config.server_origin, ORIGIN);
    assert_eq!(config.installers.len(), 4);
    assert!(
        config
            .installers
            .iter()
            .all(|row| row.command.contains(ORIGIN))
    );
}

#[tokio::test]
async fn without_an_origin_the_page_config_says_nothing_is_configured() {
    let state = state_with(None, release());
    let config = state
        .connect_config(crate::auth::DEFAULT_TENANT)
        .await
        .expect("config");
    assert!(config.server_origin.is_empty());
    assert!(config.installers.is_empty());
}

#[tokio::test]
async fn with_an_origin_and_no_manifest_the_page_config_lists_no_installers() {
    let state = state_with(Some(ORIGIN), Vec::new());
    let config = state
        .connect_config(crate::auth::DEFAULT_TENANT)
        .await
        .expect("config");
    assert_eq!(config.server_origin, ORIGIN);
    assert!(config.installers.is_empty());
}

#[test]
fn no_installer_version_or_checksum_is_written_in_the_server_sources() {
    let sources = [
        include_str!("connect.rs"),
        include_str!("connect_mdm.rs"),
        include_str!("connect_mdm_scripts.rs"),
        include_str!("connect_installers.rs"),
        include_str!("connect_installers.toml"),
    ];
    for text in sources {
        assert!(!text.contains("0.4.2"));
        assert!(!text.contains("e3b0c442"));
        assert!(!text.contains("guardrails.internal"));
    }
}
