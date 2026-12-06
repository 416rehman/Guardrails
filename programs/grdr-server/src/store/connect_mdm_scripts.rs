// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The deployment scripts the console renders for each MDM. Every script installs nothing it
//! cannot verify, writes the signed enrolment file to a private temporary folder, runs the one
//! `grdr join` command line ([`JoinCommand`]) with the installed program's absolute path, and
//! removes the file again. The enrolment key travels in the file when the administrator supplied
//! it, otherwise through the MDM's secret channel into `GRDR_ENROL_KEY`; it is never an argument.

use grdr_model::enrolment_join::{JOIN_KEY_ENV, JoinCommand};
use grdr_model::{CodedError, MdmFormat, MdmRenderResponse};
use grdr_schema::brand::load_embedded_brand_display;

use super::connect_mdm::CODE_CONNECT_INVALID;

/// Where the packages install the CLI (`deploy/packaging`, which a test holds these to): the deb
/// and rpm packages put it in `/usr/bin`, the macOS package under
/// `/Library/Application Support/<namespace>/bin`, and the MSI under
/// `%ProgramFiles%\<windows_program_dir>\bin`.
const LINUX_BIN_DIR: &str = "/usr/bin";
const MACOS_SUPPORT_DIR: &str = "/Library/Application Support";
const PACKAGE_BIN_DIR: &str = "bin";
/// The name every script gives the enrolment file inside its private temporary folder.
const ENROL_FILE_NAME: &str = "enrol.toml";
/// MSI exit codes that mean the install succeeded (3010: a restart is required).
const MSI_SUCCESS_CODES: &str = "0, 3010";

/// What a script carries: the server it joins and the signed enrolment file.
pub(crate) struct ScriptMaterial<'a> {
    pub(crate) origin: &'a str,
    pub(crate) enrol_file: &'a str,
    /// The enrolment file holds the key; otherwise the MDM supplies it.
    pub(crate) key_in_file: bool,
}

/// The installed CLI, named from the brand.
struct InstalledCli {
    linux: String,
    macos: String,
    windows: String,
}

impl InstalledCli {
    fn from_brand() -> Result<Self, CodedError> {
        let brand = load_embedded_brand_display().map_err(|e| {
            CodedError::new(
                CODE_CONNECT_INVALID,
                format!("The brand manifest is unreadable: {e}"),
                "Rebuild the server from a release with a valid brand manifest.",
            )
        })?;
        let ns = brand.namespace;
        Ok(Self {
            linux: format!("{LINUX_BIN_DIR}/{ns}"),
            macos: format!("{MACOS_SUPPORT_DIR}/{ns}/{PACKAGE_BIN_DIR}/{ns}"),
            windows: format!(
                r"$env:ProgramFiles\{}\{PACKAGE_BIN_DIR}\{ns}.exe",
                brand.windows_program_dir
            ),
        })
    }
}

/// How a POSIX script obtains the key when the enrolment file does not carry it.
#[derive(Clone, Copy)]
enum PosixKeySource {
    /// A script parameter, the secret channel Jamf and Hexnode give custom scripts.
    Parameter(u8),
    /// The environment the deployment tool sets.
    Environment,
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

/// A POSIX script that joins with the CLI at `programs` (one per `uname -s`, the last a default).
fn posix_script(
    material: &ScriptMaterial<'_>,
    programs: &[(&str, &str)],
    key: PosixKeySource,
) -> String {
    let join = |program: &str| {
        JoinCommand {
            program,
            server_url: material.origin,
            enrol_file: ENROL_FILE_NAME,
        }
        .posix()
    };
    let run = match programs {
        [(_, program)] => format!("{}\n", join(program)),
        _ => {
            let mut arms = String::from("case \"$(uname -s)\" in\n");
            for (system, program) in programs {
                arms.push_str(&format!("  {system}) {} ;;\n", join(program)));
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
    format!(
        "#!/bin/sh\nset -eu\numask 077\n{key_line}work=\"$(mktemp -d)\"\ntrap 'rm -rf \"$work\"' EXIT\ncd \"$work\"\ncat > {ENROL_FILE_NAME} <<'GRDR_ENROL_FILE'\n{}\nGRDR_ENROL_FILE\n{run}",
        material.enrol_file.trim_end()
    )
}

/// The Intune Win32 install script: installs the MSI packaged beside it with the system
/// `msiexec`, checks its exit code, then joins.
fn intune_script(material: &ScriptMaterial<'_>, cli: &InstalledCli) -> String {
    let join = JoinCommand {
        program: &cli.windows,
        server_url: material.origin,
        enrol_file: "$enrolFile",
    }
    .powershell();
    let key_check = if material.key_in_file {
        String::new()
    } else {
        format!(
            "if (-not $env:{JOIN_KEY_ENV}) {{ Write-Error 'Render the script with an enrolment key or set {JOIN_KEY_ENV}.'; exit 1 }}\n"
        )
    };
    format!(
        "$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\n{key_check}$msi = Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.msi' | Select-Object -First 1\nif (-not $msi) {{ Write-Error 'Package the installer MSI beside this script.'; exit 1 }}\n$install = Start-Process -FilePath \"$env:SystemRoot\\System32\\msiexec.exe\" -ArgumentList @('/i', \"`\"$($msi.FullName)`\"\", '/qn', '/norestart') -Wait -PassThru\nif ({MSI_SUCCESS_CODES} -notcontains $install.ExitCode) {{ exit $install.ExitCode }}\n$work = Join-Path $env:TEMP ([guid]::NewGuid().ToString())\nNew-Item -ItemType Directory -Path $work | Out-Null\n$enrolFile = Join-Path $work '{ENROL_FILE_NAME}'\ntry {{\n  [IO.File]::WriteAllText($enrolFile, @'\n{}\n'@)\n  {join}\n  $code = $LASTEXITCODE\n}} finally {{\n  Remove-Item -LiteralPath $work -Recurse -Force\n}}\nexit $code\n",
        material.enrol_file.trim_end()
    )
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
    let rendered = match format {
        MdmFormat::IntuneWin32 => response(
            "guardrails-intune-install.ps1",
            "text/plain",
            intune_script(material, &cli),
            vec![
                "Package this script with the installer MSI as one .intunewin; set the install command to `powershell.exe -ExecutionPolicy Bypass -File guardrails-intune-install.ps1`.".into(),
                key_note(material, "Intune Win32 apps have no secret parameter, so render the script with the enrolment key."),
            ],
        ),
        MdmFormat::JamfMobileconfig => response(
            "guardrails-jamf-enrol.sh",
            "text/x-shellscript",
            posix_script(material, &[("Darwin", &cli.macos)], PosixKeySource::Parameter(4)),
            vec![
                "Add as a Jamf Pro policy script that runs after the package installs.".into(),
                key_note(material, "set it as script parameter 4 in the policy."),
            ],
        ),
        MdmFormat::Hexnode => response(
            "guardrails-hexnode-enrol.sh",
            "text/x-shellscript",
            posix_script(
                material,
                &[("Darwin", &cli.macos), ("*", &cli.linux)],
                PosixKeySource::Parameter(1),
            ),
            vec![
                "Deploy as a Hexnode custom script after the package installs.".into(),
                key_note(material, "pass it as the script's first argument."),
            ],
        ),
        MdmFormat::Tanium => response(
            "guardrails-tanium-enrol.sh",
            "text/x-shellscript",
            posix_script(
                material,
                &[("Darwin", &cli.macos), ("*", &cli.linux)],
                PosixKeySource::Environment,
            ),
            vec![
                "Attach to a Tanium Deploy package after the installer step.".into(),
                key_note(material, &format!("set {JOIN_KEY_ENV} in the package's secured parameters.")),
            ],
        ),
        MdmFormat::LinuxRepo => response(
            "guardrails-linux-enrol.sh",
            "text/x-shellscript",
            posix_script(material, &[("Linux", &cli.linux)], PosixKeySource::Environment),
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
