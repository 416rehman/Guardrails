// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![allow(clippy::panic_in_result_fn)]

//! Packaging check: templates render cleanly for the default brand and a partner brand, every
//! rendered launchd and systemd socket path matches the endpoint resolver, and a rebranded render
//! contains none of the default brand's names, domains, or folders.

use std::error::Error;
use std::path::{Path, PathBuf};

use grdr_schema::brand::BrandManifest;
use grdr_wire::data_dirs::{DirEnv, resolve_data_dirs};
use grdr_wire::endpoint::{
    EndpointOverrides, PlatformKind, endpoint_service_from_slug, protected_unix_socket_path,
    protected_unix_socket_path_in, resolve_endpoint,
};
use grdr_wire::messages::EndpointServiceKind;
use grdr_wire::packaging_render::{TEMPLATE_ROOTS, render_template_file, render_templates};
use grdr_wire::peer_auth::Profile;
use grdr_wire::socket_units::{
    SocketTemplateError, USER_SERVICE_UNIT_TEMPLATE, UserServiceLayout, render_socket_template,
    render_user_service_template,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn repo_file(relative: &str) -> Result<String, Box<dyn Error>> {
    let path = repo_root().join(relative);
    let text =
        std::fs::read_to_string(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
    Ok(text.replace("\r\n", "\n"))
}

fn rebranded_manifest() -> Result<BrandManifest, Box<dyn Error>> {
    let embedded = grdr_schema::brand::embedded()?;
    let raw = repo_file(grdr_schema::brand::MANIFEST_PATH)?
        .replace(&embedded.identity.product_name, "Acme Sentinel")
        .replace(&embedded.identity.short_name, "Sentinel")
        .replace(&embedded.identity.publisher, "Acme")
        .replace(&embedded.identity.domain, "sentinel.acme.example")
        .replace(
            &format!(
                "windows_data_dir = \"{}\"",
                embedded.os_identity.windows_data_dir
            ),
            "windows_data_dir = \"acme-sentinel\"",
        )
        .replace(
            &format!(
                "linux_runtime_dir = \"{}\"",
                embedded.os_identity.linux_runtime_dir
            ),
            "linux_runtime_dir = \"acme-sentinel\"",
        )
        .replace(
            &embedded.os_identity.macos_bundle_id,
            "com.acme.sentinel.agent",
        );
    Ok(BrandManifest::parse(&raw)?)
}

fn socket_paths(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            line.strip_prefix("ListenStream=")
                .map(str::to_owned)
                .or_else(|| {
                    line.strip_prefix("<string>")
                        .and_then(|rest| rest.strip_suffix("</string>"))
                        .filter(|value| value.ends_with(".sock"))
                        .map(str::to_owned)
                })
        })
        .collect()
}

fn service_of(path: &str) -> Result<EndpointServiceKind, Box<dyn Error>> {
    let slug = path
        .rsplit('/')
        .next()
        .and_then(|leaf| leaf.strip_suffix(".sock"))
        .unwrap_or_default();
    endpoint_service_from_slug(slug)
        .ok_or_else(|| format!("unknown socket file name in {path}").into())
}

#[test]
fn rendered_units_match_the_resolver_for_default_brand() -> Result<(), Box<dyn Error>> {
    let brand = grdr_schema::brand::embedded()?;
    let rendered = render_templates(&repo_root(), brand, "0.1.0")?;
    assert!(!rendered.is_empty(), "expected packaging templates");
    let mut socket_unit_count = 0usize;
    for item in &rendered {
        let paths = socket_paths(&item.content);
        if paths.is_empty() {
            continue;
        }
        let platform = if item.path.contains("/launchd/") || item.path.contains("/macos-pkg/") {
            PlatformKind::MacOs
        } else {
            PlatformKind::Linux
        };
        assert_ne!(platform, PlatformKind::Windows);
        for path in paths {
            let expected = protected_unix_socket_path(service_of(&path)?, platform)
                .map(|p| p.to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/"));
            assert_eq!(Some(path.clone()), expected, "{} path {path}", item.path);
        }
        socket_unit_count = socket_unit_count.saturating_add(1);
    }
    assert!(
        socket_unit_count >= 3,
        "expected launchd and systemd socket units"
    );
    for platform in [
        PlatformKind::Linux,
        PlatformKind::MacOs,
        PlatformKind::Windows,
    ] {
        let overrides = EndpointOverrides {
            xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
            windows_user_sid: Some("S-1-5-21-1001".into()),
            ..EndpointOverrides::default()
        };
        for profile in [Profile::Protected, Profile::User] {
            let resolved =
                resolve_endpoint(EndpointServiceKind::Decide, profile, &overrides, platform)
                    .map_err(|err| format!("{err:?}"))?;
            assert_eq!(
                resolved.unix_path.is_some(),
                platform != PlatformKind::Windows
            );
        }
    }
    Ok(())
}

#[test]
fn rebranded_packaging_drops_every_default_brand_literal_and_matches_data_dirs()
-> Result<(), Box<dyn Error>> {
    let default_brand = grdr_schema::brand::embedded()?;
    let partner = rebranded_manifest()?;
    let rendered = render_templates(&repo_root(), &partner, "2.3.4")?;
    let forbidden = [
        default_brand.identity.product_name.as_str(),
        default_brand.identity.short_name.as_str(),
        default_brand.identity.publisher.as_str(),
        default_brand.identity.domain.as_str(),
        "com.guardrailshq",
        "GuardrailsADR",
    ];
    for item in &rendered {
        for needle in forbidden {
            assert!(
                !item.path.to_lowercase().contains(&needle.to_lowercase()),
                "rebranded output path `{}` leaked `{needle}`",
                item.path
            );
        }
        // Skip SPDX copyright headers in comments when scanning rendered body text.
        for (idx, line) in item.content.lines().enumerate() {
            if line.contains("SPDX-FileCopyrightText:") {
                continue;
            }
            for needle in forbidden {
                assert!(
                    !line.to_lowercase().contains(&needle.to_lowercase()),
                    "rebranded {}:{} leaked `{needle}`: {line}",
                    item.path,
                    idx.saturating_add(1)
                );
            }
        }
    }

    let services_json = rendered
        .iter()
        .find(|item| item.path == "deploy/packaging/windows/grdr-services.json")
        .ok_or("missing rendered grdr-services.json")?;
    let parsed_services: serde_json::Value = serde_json::from_str(&services_json.content)?;
    let expected_win = resolve_data_dirs(
        Profile::Protected,
        PlatformKind::Windows,
        &DirEnv::default(),
        &partner.data_dirs(),
    );
    assert_eq!(
        parsed_services["data_dir"].as_str(),
        Some(expected_win.data_dir.to_string_lossy().as_ref())
    );

    let decide_sock = rendered
        .iter()
        .find(|item| item.path == "deploy/packaging/systemd/grdr-decide.socket")
        .ok_or("missing rendered grdr-decide.socket")?;
    let expected_sock = protected_unix_socket_path_in(
        &partner.os_identity.linux_runtime_dir,
        EndpointServiceKind::Decide,
        PlatformKind::Linux,
    )
    .ok_or("expected linux socket path")?;
    assert!(decide_sock.content.contains(&format!(
            "ListenStream={}",
            expected_sock.to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/")
        )));

    let dist_xml = rendered
        .iter()
        .find(|item| item.path == "deploy/packaging/macos-pkg/distribution.xml")
        .ok_or("missing rendered distribution.xml")?;
    assert!(dist_xml.content.contains("version=\"2.3.4\""));
    assert!(
        dist_xml
            .content
            .contains("<organization>com.acme.sentinel</organization>")
    );
    assert!(
        TEMPLATE_ROOTS.contains(&"deploy/packaging") && TEMPLATE_ROOTS.contains(&"deploy/helm")
    );
    Ok(())
}

#[test]
fn a_template_naming_an_unknown_or_pipe_only_socket_does_not_render() {
    assert_eq!(
        render_socket_template(
            "guardrails",
            "ListenStream=@socket:nope@",
            PlatformKind::Linux
        ),
        Err(SocketTemplateError::UnknownService("nope".into()))
    );
    assert_eq!(
        render_socket_template("guardrails", "@socket:decide@", PlatformKind::Windows),
        Err(SocketTemplateError::NoUnixSocket("decide".into()))
    );
    assert_eq!(
        render_socket_template("guardrails", "@socket:decide", PlatformKind::Linux),
        Err(SocketTemplateError::Unterminated)
    );
}

#[test]
fn user_service_unit_renders_both_layouts_and_rejects_missing_tokens() -> Result<(), Box<dyn Error>>
{
    let brand = grdr_schema::brand::embedded()?;
    let template = repo_file(USER_SERVICE_UNIT_TEMPLATE)?;
    let system_rendered =
        render_user_service_template(&template, brand, UserServiceLayout::SystemPackage)?;
    assert!(
        system_rendered.contains("ExecStart=/usr/bin/env /usr/bin/grdr-daemon --profile user\n")
    );

    let user_rendered =
        render_user_service_template(&template, brand, UserServiceLayout::UserInstall)?;
    assert!(
        user_rendered.contains(
            "ExecStart=/usr/bin/env %h/.local/share/grdr/bin/grdr-daemon --profile user\n"
        )
    );

    let via_pkg = render_template_file(brand, "0.1.0", USER_SERVICE_UNIT_TEMPLATE, &template)?;
    assert_eq!(via_pkg.content, system_rendered);

    assert_eq!(
        render_user_service_template(
            "Description=@PRODUCT_NAME@\n",
            brand,
            UserServiceLayout::SystemPackage
        ),
        Err(SocketTemplateError::MissingToken("@DAEMON_BIN@"))
    );
    assert_eq!(
        render_user_service_template(
            "ExecStart=@DAEMON_BIN@\n",
            brand,
            UserServiceLayout::SystemPackage
        ),
        Err(SocketTemplateError::MissingToken("@PRODUCT_NAME@"))
    );
    Ok(())
}

#[test]
fn filename_token_rejects_path_traversal() -> Result<(), Box<dyn Error>> {
    let embedded = grdr_schema::brand::embedded()?;
    let raw = repo_file(grdr_schema::brand::MANIFEST_PATH)?.replace(
        &format!(
            "macos_daemon_label = \"{}\"",
            embedded.os_identity.macos_daemon_label
        ),
        "macos_daemon_label = \"../escape\"",
    );
    let bad = BrandManifest::parse(&raw)?;
    let err = render_template_file(
        &bad,
        "0.1.0",
        "deploy/packaging/launchd/{os_identity.macos_daemon_label}.plist.in",
        "<plist/>",
    )
    .expect_err("traversal filename must fail");
    assert!(err.to_string().contains("GRDR-WIRE-0044"), "{err}");
    Ok(())
}
