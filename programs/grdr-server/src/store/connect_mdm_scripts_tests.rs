// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;

const ORIGIN: &str = "https://grdr.example.test:8443";
const FILE: &str = "version = 2\ntoken = \"\"\n";
const ALL_FORMATS: [MdmFormat; 7] = [
    MdmFormat::IntuneWin32,
    MdmFormat::JamfMobileconfig,
    MdmFormat::Hexnode,
    MdmFormat::Tanium,
    MdmFormat::ChromeEnterprise,
    MdmFormat::FirefoxGpo,
    MdmFormat::LinuxRepo,
];

fn material(key_in_file: bool) -> ScriptMaterial<'static> {
    ScriptMaterial {
        origin: ORIGIN,
        enrol_file: FILE,
        key_in_file,
    }
}

fn join<'a>(program: &'a str, enrol_file: &'a str) -> JoinCommand<'a> {
    JoinCommand {
        program,
        server_url: ORIGIN,
        enrol_file,
    }
}

#[test]
fn every_script_runs_the_join_command_with_the_installed_program() {
    let cli = InstalledCli::from_brand().expect("brand");
    let brand = load_embedded_brand_display().expect("brand");
    assert!(cli.linux.starts_with('/') && cli.linux.ends_with(&brand.namespace));
    assert!(cli.macos.starts_with('/'));
    assert!(cli.windows.contains(&brand.windows_program_dir));
    for format in ALL_FORMATS {
        let rendered = render_join_script(format, &material(false)).expect("render");
        let expected: Vec<String> = match format {
            MdmFormat::IntuneWin32 => vec![join(&cli.windows, "$enrolFile").powershell()],
            MdmFormat::JamfMobileconfig => vec![join(&cli.macos, ENROL_FILE_NAME).posix()],
            MdmFormat::LinuxRepo => vec![join(&cli.linux, ENROL_FILE_NAME).posix()],
            MdmFormat::Hexnode | MdmFormat::Tanium => vec![
                join(&cli.macos, ENROL_FILE_NAME).posix(),
                join(&cli.linux, ENROL_FILE_NAME).posix(),
            ],
            MdmFormat::ChromeEnterprise | MdmFormat::FirefoxGpo => {
                assert!(rendered.is_none(), "{format:?} joins nothing");
                continue;
            }
        };
        let script = rendered.expect("a script").payload;
        for line in expected {
            assert!(script.contains(&line), "{format:?} runs {line}");
        }
        assert!(
            script.contains(FILE.trim_end()),
            "{format:?} writes the enrolment file"
        );
        assert!(!script.contains("--key"), "{format:?}");
        assert!(!script.contains("enrollment_token"), "{format:?}");
    }
}

#[test]
fn each_mdm_supplies_the_key_through_its_own_secret_channel() {
    let script = |format| {
        render_join_script(format, &material(false))
            .expect("render")
            .expect("script")
            .payload
    };
    assert!(script(MdmFormat::JamfMobileconfig).contains("GRDR_ENROL_KEY=\"${4:?"));
    assert!(script(MdmFormat::Hexnode).contains("GRDR_ENROL_KEY=\"${1:?"));
    assert!(script(MdmFormat::Tanium).contains(": \"${GRDR_ENROL_KEY:?"));
    assert!(script(MdmFormat::LinuxRepo).contains(": \"${GRDR_ENROL_KEY:?"));
    assert!(script(MdmFormat::IntuneWin32).contains("if (-not $env:GRDR_ENROL_KEY)"));
    for format in [
        MdmFormat::JamfMobileconfig,
        MdmFormat::Tanium,
        MdmFormat::IntuneWin32,
    ] {
        let with_key = render_join_script(format, &material(true))
            .expect("render")
            .expect("script");
        assert!(!with_key.payload.contains(JOIN_KEY_ENV), "{format:?}");
        assert!(
            with_key
                .deployment_notes
                .iter()
                .any(|n| n.contains("revoke")),
            "{format:?}"
        );
    }
}

#[test]
fn the_intune_script_checks_the_installer_exit_code_with_the_system_msiexec() {
    let script = render_join_script(MdmFormat::IntuneWin32, &material(true))
        .expect("render")
        .expect("script")
        .payload;
    assert!(script.contains(r#""$env:SystemRoot\System32\msiexec.exe""#));
    assert!(script.contains("-Wait -PassThru"));
    assert!(script.contains("0, 3010 -notcontains $install.ExitCode"));
    assert!(script.contains("exit $code"));
    assert!(script.contains("Remove-Item -LiteralPath $work"));
}

#[test]
fn posix_scripts_remove_the_enrolment_file_and_keep_it_private() {
    let script = render_join_script(MdmFormat::LinuxRepo, &material(true))
        .expect("render")
        .expect("script")
        .payload;
    assert!(script.starts_with("#!/bin/sh\nset -eu\numask 077\n"));
    assert!(script.contains("trap 'rm -rf \"$work\"' EXIT"));
}
