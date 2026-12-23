// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The deployment scripts the console renders for each MDM. Every script installs nothing it
//! cannot verify, writes the signed enrolment file and the install settings file ([`InstallFile`],
//! the one schema the packages read) to a private temporary folder, runs the one
//! `grdr install apply` command line ([`InstallApplyCommand`]) with the installed program's
//! absolute path, and removes the folder again. The enrolment key travels in the enrolment file
//! when the administrator supplied it, otherwise through the MDM's secret channel into
//! `GRDR_ENROL_KEY`; it is never an argument.

use std::path::PathBuf;

use grdr_model::enrolment_join::{InstallApplyCommand, JOIN_KEY_ENV};
use grdr_model::{CodedError, InstallProfile, MdmFormat, MdmRenderResponse, UpdateAuthority};
use grdr_wire::install_file::{EnrolmentSection, FirstRun, InstallFile, InstallSection};

use super::connect_mdm::CODE_CONNECT_INVALID;

/// Where the packages install the CLI (`deploy/packaging`, which a test holds these to): the deb
/// and rpm packages put it in `/usr/bin`, the macOS package under
/// `/Library/Application Support/<namespace>/bin`, and the MSI under
/// `%ProgramFiles%\<windows_program_dir>\bin`.
const LINUX_BIN_DIR: &str = "/usr/bin";
const MACOS_SUPPORT_DIR: &str = "/Library/Application Support";
const PACKAGE_BIN_DIR: &str = "bin";
/// The names every script gives the two files inside its private temporary folder.
pub(super) const ENROL_FILE_NAME: &str = "enrol.toml";
const INSTALL_FILE_NAME: &str = "install.toml";
/// MSI exit codes that mean the install succeeded (3010: a restart is required).
const MSI_SUCCESS_CODES: &str = "0, 3010";

/// What a script carries: the server it joins, the signed enrolment file and the update
/// authority the machine runs under.
pub(crate) struct ScriptMaterial<'a> {
    pub(crate) origin: &'a str,
    pub(crate) enrol_file: &'a str,
    pub(crate) update_authority: UpdateAuthority,
    /// The enrolment file holds the key; otherwise the MDM supplies it.
    pub(crate) key_in_file: bool,
}

/// The installed CLI and filename slug, named from the brand.
pub(super) struct InstalledCli {
    pub(super) linux: String,
    pub(super) macos: String,
    pub(super) windows: String,
    slug: String,
}

/// How a POSIX script obtains the key when the enrolment file does not carry it.
#[derive(Clone, Copy)]
enum PosixKeySource {
    /// A script parameter, the secret channel Jamf and Hexnode give custom scripts.
    Parameter(u8),
    /// The environment the deployment tool sets.
    Environment,
}

impl InstalledCli {
    pub(super) fn from_brand() -> Result<Self, CodedError> {
        let brand = grdr_schema::brand::embedded().map_err(|e| {
            CodedError::new(
                CODE_CONNECT_INVALID,
                format!("The brand manifest is unreadable: {e}"),
                "Rebuild the server from a release with a valid brand manifest.",
            )
        })?;
        let ns = &brand.identity.namespace;
        let slug = brand_file_slug(&brand.identity.short_name, ns);
        Ok(Self {
            linux: format!("{LINUX_BIN_DIR}/{ns}"),
            macos: format!("{MACOS_SUPPORT_DIR}/{ns}/{PACKAGE_BIN_DIR}/{ns}"),
            windows: format!(
                r"$env:ProgramFiles\{}\{PACKAGE_BIN_DIR}\{ns}.exe",
                brand.os_identity.windows_program_dir
            ),
            slug,
        })
    }
}

fn brand_file_slug(short_name: &str, fallback_namespace: &str) -> String {
    let mut slug = String::with_capacity(short_name.len());
    let mut prev_dash = false;
    for ch in short_name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !slug.is_empty() && !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        fallback_namespace.to_owned()
    } else {
        slug
    }
}

fn posix_key_line(source: PosixKeySource) -> String {
    match source {
        PosixKeySource::Parameter(n) => format!(
            "{JOIN_KEY_ENV}=\"${{{n}:?pass the enrolment key as script parameter {n}}}\"\nexport {JOIN_KEY_ENV}\n"
        ),
        PosixKeySource::Environment => format!(
            ": \"${{{JOIN_KEY_ENV}:?set {JOIN_KEY_ENV} to the enrolment key}}\"\nexport {JOIN_KEY_ENV}\n"
        ),
    }
}

/// The install settings file every script writes beside the enrolment file: a Protected,
/// protect-on-first-run machine under the requested update authority that joins `material.origin`.
fn install_file_text(material: &ScriptMaterial<'_>) -> Result<String, CodedError> {
    let file = InstallFile {
        install: InstallSection {
            profile: Some(InstallProfile::Protected),
            first_run: Some(FirstRun::Protect),
            update_authority: Some(material.update_authority),
            start: None,
        },
        enrolment: Some(EnrolmentSection {
            server_origin: material.origin.to_owned(),
            enrol_file: Some(PathBuf::from(ENROL_FILE_NAME)),
            key_file: None,
            server_fingerprint: None,
        }),
        ..InstallFile::default()
    };
    let invalid = |detail: String| {
        CodedError::new(
            CODE_CONNECT_INVALID,
            format!("The install settings file could not be rendered: {detail}"),
            "Check the server's public URL and try again.",
        )
    };
    file.validate().map_err(|e| invalid(e.to_string()))?;
    toml::to_string(&file).map_err(|e| invalid(e.to_string()))
}

/// A POSIX script that applies the install settings with the CLI at `programs` (one per
/// `uname -s`, the last a default).
fn posix_script(
    material: &ScriptMaterial<'_>,
    programs: &[(&str, &str)],
    key: PosixKeySource,
) -> Result<String, CodedError> {
    let apply = |program: &str| {
        InstallApplyCommand {
            program,
            install_file: INSTALL_FILE_NAME,
        }
        .posix()
    };
    let run = match programs {
        [(_, program)] => format!("{}\n", apply(program)),
        _ => {
            let mut arms = String::from("case \"$(uname -s)\" in\n");
            for (system, program) in programs {
                arms.push_str(&format!("  {system}) {} ;;\n", apply(program)));
            }
            arms.push_str("esac\n");
            arms
        }
    };
    let key_line = if material.key_in_file {
        String::new()
    } else {
        posix_key_line(key)
    };
    Ok(format!(
        "#!/bin/sh\nset -eu\numask 077\n{key_line}work=\"$(mktemp -d)\"\ntrap 'rm -rf \"$work\"' EXIT\ncd \"$work\"\ncat > {ENROL_FILE_NAME} <<'GRDR_ENROL_FILE'\n{}\nGRDR_ENROL_FILE\ncat > {INSTALL_FILE_NAME} <<'GRDR_INSTALL_FILE'\n{}\nGRDR_INSTALL_FILE\n{run}",
        material.enrol_file.trim_end(),
        install_file_text(material)?.trim_end(),
    ))
}

/// The Intune Win32 install script: installs the MSI packaged beside it with the system
/// `msiexec`, checks its exit code, then applies the install settings.
fn intune_script(material: &ScriptMaterial<'_>, cli: &InstalledCli) -> Result<String, CodedError> {
    let apply = InstallApplyCommand {
        program: &cli.windows,
        install_file: "$installFile",
    }
    .powershell();
    let key_check = if material.key_in_file {
        String::new()
    } else {
        format!(
            "if (-not $env:{JOIN_KEY_ENV}) {{ Write-Error 'Render the script with an enrolment key or set {JOIN_KEY_ENV}.'; exit 1 }}\n"
        )
    };
    Ok(format!(
        "$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\n{key_check}$msi = Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.msi' | Select-Object -First 1\nif (-not $msi) {{ Write-Error 'Package the installer MSI beside this script.'; exit 1 }}\n$install = Start-Process -FilePath \"$env:SystemRoot\\System32\\msiexec.exe\" -ArgumentList @('/i', \"`\"$($msi.FullName)`\"\", '/qn', '/norestart') -Wait -PassThru\nif ({MSI_SUCCESS_CODES} -notcontains $install.ExitCode) {{ exit $install.ExitCode }}\n$work = Join-Path $env:TEMP ([guid]::NewGuid().ToString())\nNew-Item -ItemType Directory -Path $work | Out-Null\n$enrolFile = Join-Path $work '{ENROL_FILE_NAME}'\n$installFile = Join-Path $work '{INSTALL_FILE_NAME}'\ntry {{\n  [IO.File]::WriteAllText($enrolFile, @'\n{}\n'@)\n  [IO.File]::WriteAllText($installFile, @'\n{}\n'@)\n  {apply}\n  $code = $LASTEXITCODE\n}} finally {{\n  Remove-Item -LiteralPath $work -Recurse -Force\n}}\nexit $code\n",
        material.enrol_file.trim_end(),
        install_file_text(material)?.trim_end(),
    ))
}

/// The note that says how the key reaches the script.
fn key_note(material: &ScriptMaterial<'_>, channel: &str) -> String {
    if material.key_in_file {
        "The script carries the enrolment key; give it a quota and expiry that match the wave and revoke it after the rollout.".into()
    } else {
        format!("The script carries no enrolment key: {channel}")
    }
}

/// Renders the enrolment script for one of the MDMs that runs scripts; `None` for browser
/// extension policies, which do not join a machine.
pub(crate) fn render_join_script(
    format: MdmFormat,
    material: &ScriptMaterial<'_>,
) -> Result<Option<MdmRenderResponse>, CodedError> {
    let cli = InstalledCli::from_brand()?;
    let response = |filename: &str, content_type: &str, payload: String, notes: Vec<String>| {
        MdmRenderResponse {
            format,
            filename: filename.into(),
            content_type: content_type.into(),
            payload,
            deployment_notes: notes,
        }
    };
    let prefix = &cli.slug;
    let intune_file = format!("{prefix}-intune-install.ps1");
    let jamf_file = format!("{prefix}-jamf-enrol.sh");
    let hexnode_file = format!("{prefix}-hexnode-enrol.sh");
    let tanium_file = format!("{prefix}-tanium-enrol.sh");
    let linux_file = format!("{prefix}-linux-enrol.sh");
    let rendered = match format {
        MdmFormat::IntuneWin32 => response(
            &intune_file,
            "text/plain",
            intune_script(material, &cli)?,
            vec![
                format!("Package this script with the installer MSI as one .intunewin; set the install command to `powershell.exe -ExecutionPolicy Bypass -File {intune_file}`."),
                key_note(material, "Intune Win32 apps have no secret parameter, so render the script with the enrolment key."),
            ],
        ),
        MdmFormat::JamfMobileconfig => response(
            &jamf_file,
            "text/x-shellscript",
            posix_script(material, &[("Darwin", &cli.macos)], PosixKeySource::Parameter(4))?,
            vec![
                "Add as a Jamf Pro policy script that runs after the package installs.".into(),
                key_note(material, "set it as script parameter 4 in the policy."),
            ],
        ),
        MdmFormat::Hexnode => response(
            &hexnode_file,
            "text/x-shellscript",
            posix_script(
                material,
                &[("Darwin", &cli.macos), ("*", &cli.linux)],
                PosixKeySource::Parameter(1),
            )?,
            vec![
                "Deploy as a Hexnode custom script after the package installs.".into(),
                key_note(material, "pass it as the script's first argument."),
            ],
        ),
        MdmFormat::Tanium => response(
            &tanium_file,
            "text/x-shellscript",
            posix_script(
                material,
                &[("Darwin", &cli.macos), ("*", &cli.linux)],
                PosixKeySource::Environment,
            )?,
            vec![
                "Attach to a Tanium Deploy package after the installer step.".into(),
                key_note(material, &format!("set {JOIN_KEY_ENV} in the package's secured parameters.")),
            ],
        ),
        MdmFormat::LinuxRepo => response(
            &linux_file,
            "text/x-shellscript",
            posix_script(material, &[("Linux", &cli.linux)], PosixKeySource::Environment)?,
            vec![
                "Run after installing the package from the apt or dnf repository, for example from Ansible or cloud-init.".into(),
                key_note(material, &format!("export {JOIN_KEY_ENV} from your secret store when the script runs.")),
            ],
        ),
        MdmFormat::ChromeEnterprise | MdmFormat::FirefoxGpo => return Ok(None),
    };
    Ok(Some(rendered))
}

#[cfg(test)]
#[path = "connect_mdm_scripts_tests.rs"]
mod tests;
