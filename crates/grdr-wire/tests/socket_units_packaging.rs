// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![allow(clippy::panic_in_result_fn)]

//! Packaging check: every generated launchd and systemd socket path equals the endpoint resolver.

use std::error::Error;
use std::path::{Path, PathBuf};

use grdr_wire::endpoint::{
    EndpointOverrides, PlatformKind, endpoint_service_from_slug, protected_unix_socket_path,
    resolve_endpoint,
};
use grdr_wire::messages::EndpointServiceKind;
use grdr_wire::peer_auth::Profile;
use grdr_wire::socket_units::{
    SOCKET_UNIT_TEMPLATES, SocketTemplateError, USER_SERVICE_UNIT_TEMPLATE, UserServiceLayout,
    render_socket_template, render_user_service_template,
};

fn repo_file(relative: &str) -> Result<String, Box<dyn Error>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative);
    let text =
        std::fs::read_to_string(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
    Ok(text.replace("\r\n", "\n"))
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
fn generated_units_are_current_and_match_the_resolver() -> Result<(), Box<dyn Error>> {
    for unit in SOCKET_UNIT_TEMPLATES {
        let rendered = render_socket_template(&repo_file(unit.template)?, unit.platform)?;
        assert_eq!(
            repo_file(unit.output)?,
            rendered,
            "{} is stale: run `cargo run -p grdr-wire --example render_socket_units -- --write`",
            unit.output
        );
        let paths = socket_paths(&rendered);
        assert!(!paths.is_empty(), "{} lists no socket", unit.output);
        for path in paths {
            let expected = protected_unix_socket_path(service_of(&path)?, unit.platform)
                .map(|p| p.to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/"));
            assert_eq!(Some(path.clone()), expected, "{} path {path}", unit.output);
        }
    }
    Ok(())
}

#[test]
fn launchd_plist_declares_decide_and_local_matching_resolved_endpoints()
-> Result<(), Box<dyn Error>> {
    let plist = repo_file("deploy/packaging/launchd/com.guardrailshq.grdr.daemon.plist")?;
    for (service, key) in [
        (EndpointServiceKind::Decide, "decide"),
        (EndpointServiceKind::Local, "local"),
    ] {
        let resolved = resolve_endpoint(
            service,
            Profile::Protected,
            &EndpointOverrides::default(),
            PlatformKind::MacOs,
        )
        .map_err(|err| format!("{err:?}"))?;
        let expected = resolved
            .unix_path
            .ok_or("missing macOS Protected unix socket path")?
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        let block = format!(
            "<key>{key}</key>\n    <dict>\n      <key>SockPathName</key>\n      <string>{expected}</string>"
        );
        assert!(
            plist.contains(&block),
            "launchd plist missing expected <key>{key}</key> SockPathName {expected}"
        );
    }
    Ok(())
}

#[test]
fn launchd_local_socket_is_group_only_for_the_admin_group() -> Result<(), Box<dyn Error>> {
    let plist = repo_file("deploy/packaging/launchd/com.guardrailshq.grdr.daemon.plist")?
        .replace("\r\n", "\n");
    let local = plist
        .split("<key>local</key>")
        .nth(1)
        .ok_or("launchd plist has no local socket")?;
    assert!(
        local.contains("<key>SockPathMode</key>\n      <integer>432</integer>"),
        "the local management socket must be 0660"
    );
    assert!(
        local.contains("<key>SockPathGroup</key>\n      <integer>80</integer>"),
        "the local management socket must belong to the macOS admin group"
    );
    Ok(())
}

#[test]
fn only_unix_platforms_have_socket_units_and_every_profile_resolves() -> Result<(), Box<dyn Error>>
{
    for platform in [
        PlatformKind::Linux,
        PlatformKind::MacOs,
        PlatformKind::Windows,
    ] {
        let has_unit = SOCKET_UNIT_TEMPLATES
            .iter()
            .any(|unit| unit.platform == platform);
        assert_eq!(has_unit, platform != PlatformKind::Windows);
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
fn a_template_naming_an_unknown_or_pipe_only_socket_does_not_render() {
    assert_eq!(
        render_socket_template("ListenStream=@socket:nope@", PlatformKind::Linux),
        Err(SocketTemplateError::UnknownService("nope".into()))
    );
    assert_eq!(
        render_socket_template("@socket:decide@", PlatformKind::Windows),
        Err(SocketTemplateError::NoUnixSocket("decide".into()))
    );
    assert_eq!(
        render_socket_template("@socket:decide", PlatformKind::Linux),
        Err(SocketTemplateError::Unterminated)
    );
}

#[test]
fn generated_user_service_unit_is_current_and_renders_both_layouts() -> Result<(), Box<dyn Error>> {
    let template = repo_file(USER_SERVICE_UNIT_TEMPLATE.template)?;
    let system_rendered =
        render_user_service_template(&template, UserServiceLayout::SystemPackage)?;
    assert_eq!(
        repo_file(USER_SERVICE_UNIT_TEMPLATE.output)?,
        system_rendered,
        "{} is stale: run `cargo run -p grdr-wire --example render_socket_units -- --write`",
        USER_SERVICE_UNIT_TEMPLATE.output
    );
    assert!(
        system_rendered.contains("ExecStart=/usr/bin/env /usr/bin/grdr-daemon --profile user\n")
    );

    let user_rendered = render_user_service_template(&template, UserServiceLayout::UserInstall)?;
    assert!(
        user_rendered.contains(
            "ExecStart=/usr/bin/env %h/.local/share/grdr/bin/grdr-daemon --profile user\n"
        )
    );

    assert_eq!(
        render_user_service_template(
            "Description=@PRODUCT_NAME@\n",
            UserServiceLayout::SystemPackage
        ),
        Err(SocketTemplateError::MissingToken("@DAEMON_BIN@"))
    );
    assert_eq!(
        render_user_service_template("ExecStart=@DAEMON_BIN@\n", UserServiceLayout::SystemPackage),
        Err(SocketTemplateError::MissingToken("@PRODUCT_NAME@"))
    );
    Ok(())
}
