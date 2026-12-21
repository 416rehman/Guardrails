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
        update_authority: UpdateAuthority::Managed,
        key_in_file,
    }
}

fn apply<'a>(program: &'a str, install_file: &'a str) -> InstallApplyCommand<'a> {
    InstallApplyCommand {
        program,
        install_file,
    }
}

/// The install settings file a rendered script writes: the text between its markers.
fn embedded_install_file(script: &str) -> String {
    let posix_start = format!("cat > {INSTALL_FILE_NAME} <<'GRDR_INSTALL_FILE'\n");
    if let Some((_, rest)) = script.split_once(&posix_start) {
        return rest
            .split_once("\nGRDR_INSTALL_FILE\n")
            .expect("closing marker")
            .0
            .to_owned();
    }
    let (_, rest) = script
        .split_once("WriteAllText($installFile, @'\n")
        .expect("the script writes an install file");
    rest.split_once("\n'@)")
        .expect("closing marker")
        .0
        .to_owned()
}

#[test]
fn every_script_runs_the_apply_command_with_the_installed_program() {
    let cli = InstalledCli::from_brand().expect("brand");
    let brand = grdr_schema::brand::embedded().expect("brand");
    assert!(cli.linux.starts_with('/') && cli.linux.ends_with(&brand.identity.namespace));
    assert!(cli.macos.starts_with('/'));
    assert!(cli.windows.contains(&brand.os_identity.windows_program_dir));
    for format in ALL_FORMATS {
        let rendered = render_join_script(format, &material(false)).expect("render");
        let expected: Vec<String> = match format {
            MdmFormat::IntuneWin32 => vec![apply(&cli.windows, "$installFile").powershell()],
            MdmFormat::JamfMobileconfig => vec![apply(&cli.macos, INSTALL_FILE_NAME).posix()],
            MdmFormat::LinuxRepo => vec![apply(&cli.linux, INSTALL_FILE_NAME).posix()],
            MdmFormat::Hexnode | MdmFormat::Tanium => vec![
                apply(&cli.macos, INSTALL_FILE_NAME).posix(),
                apply(&cli.linux, INSTALL_FILE_NAME).posix(),
            ],
            MdmFormat::ChromeEnterprise | MdmFormat::FirefoxGpo => {
                assert!(rendered.is_none(), "{format:?} enrols nothing");
                continue;
            }
        };
        let script = rendered.expect("a script").payload.clone();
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
fn every_script_writes_an_install_file_that_validates_against_the_shared_schema() {
    for format in ALL_FORMATS {
        let Some(rendered) = render_join_script(format, &material(true)).expect("render") else {
            continue;
        };
        let text = embedded_install_file(&rendered.payload);
        let file: InstallFile = toml::from_str(&text).expect("the install file parses strictly");
        file.validate().expect("the install file validates");
        assert_eq!(
            file.install.update_authority,
            Some(UpdateAuthority::Managed),
            "{format:?}"
        );
        assert_eq!(
            file.install.profile,
            Some(InstallProfile::Protected),
            "{format:?}"
        );
        let enrolment = file.enrolment.expect("enrolment section");
        assert_eq!(enrolment.server_origin, ORIGIN, "{format:?}");
        assert_eq!(
            enrolment.enrol_file,
            Some(PathBuf::from(ENROL_FILE_NAME)),
            "{format:?}"
        );
        assert!(
            !text.contains("key"),
            "{format:?} carries no key in the install file: {text}"
        );
    }
}

#[test]
fn the_requested_update_authority_reaches_the_install_file() {
    let rendered = render_join_script(
        MdmFormat::LinuxRepo,
        &ScriptMaterial {
            update_authority: UpdateAuthority::SelfManaged,
            ..material(true)
        },
    )
    .expect("render")
    .expect("script");
    let file: InstallFile =
        toml::from_str(&embedded_install_file(&rendered.payload)).expect("parses");
    assert_eq!(
        file.install.update_authority,
        Some(UpdateAuthority::SelfManaged)
    );
}

#[test]
fn each_mdm_supplies_the_key_through_its_own_secret_channel() {
    let script = |format| {
        render_join_script(format, &material(false))
            .expect("render")
            .expect("script")
            .payload
            .clone()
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
        .payload
        .clone();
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
        .payload
        .clone();
    assert!(script.starts_with("#!/bin/sh\nset -eu\numask 077\n"));
    assert!(script.contains("trap 'rm -rf \"$work\"' EXIT"));
}

/// The packages decide where the CLI lands, and a script that names another path runs nothing.
#[test]
fn the_scripts_name_the_path_every_package_installs_the_cli_at() {
    let cli = InstalledCli::from_brand().expect("brand");
    let brand = grdr_schema::brand::embedded().expect("brand");
    let packaging = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/packaging");
    let read = |file: &str| {
        let raw = std::fs::read_to_string(packaging.join(file)).expect(file);
        brand.render_template(&raw).expect(file)
    };
    for nfpm in ["deb/nfpm.yaml.in", "rpm/nfpm.yaml.in"] {
        assert!(
            read(nfpm).contains(&format!("dst: \"{}\"", cli.linux)),
            "{nfpm} does not install the CLI at {}",
            cli.linux
        );
    }
    let macos_bin = cli
        .macos
        .strip_suffix(&format!("/{}", brand.identity.namespace))
        .expect("macOS CLI path ends with the program");
    assert!(
        read("launchd/{os_identity.macos_daemon_label}.plist.in")
            .contains(&format!("{macos_bin}/{}-daemon", brand.identity.namespace)),
        "the macOS package installs its programs outside {macos_bin}"
    );
    let wix = read("wix/Package.wxs");
    let wix_gen = read("wix/generate-services-wxi.mjs");
    let win_services = read("windows/grdr-services.json.in");
    let cli_exe = format!("{}.exe", brand.identity.namespace);
    let bin_dir = format!("<Directory Id=\"BinDir\" Name=\"{PACKAGE_BIN_DIR}\"");
    assert!(
        wix.contains("<StandardDirectory Id=\"ProgramFiles64Folder\">")
            && wix.contains("<Directory Id=\"INSTALLDIR\" Name=\"$(var.WindowsProgramDir)\">")
            && (wix.contains(&format!("{bin_dir} />")) || wix.contains(&format!("{bin_dir}>")))
            && wix.contains(&format!(r"$(var.BinDir)\{cli_exe}"))
            && wix_gen.contains(r#"requireBrandField(osId, "os_identity", "windows_program_dir")"#)
            && wix_gen.contains(r#"wixDefine("WindowsProgramDir", windowsProgramDir)"#)
            && win_services.contains(&format!(
                r#""program_dir": "%ProgramFiles%\\{}""#,
                brand.os_identity.windows_program_dir
            )),
        "the MSI installs its programs outside {}",
        cli.windows
    );
}
