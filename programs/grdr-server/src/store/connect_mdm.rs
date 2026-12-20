// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{
    CodedError, InstallerSpec, MdmFormat, MdmRenderRequest, MdmRenderResponse, UpdateAuthority,
};

use super::connect_mdm_scripts::{ScriptMaterial, render_join_script};

pub(crate) const CODE_CONNECT_INVALID: &str = "GRDR-CONNECT-0001";

pub(crate) fn default_installers(origin: &str, default_profile: &str) -> Vec<InstallerSpec> {
    vec![
        InstallerSpec {
            platform: "macos".into(),
            label: "macOS pkg installer".into(),
            version: "0.4.2".into(),
            command: format!(
                "curl -fsSL {origin}/dl/guardrails-0.4.2.pkg -o /tmp/grdr.pkg && sudo installer -pkg /tmp/grdr.pkg -target /"
            ),
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            doctor_command: "grdr doctor net".into(),
            notes: "Universal arm64 + x86_64 signed package with system extension preflight."
                .into(),
        },
        InstallerSpec {
            platform: "windows".into(),
            label: "Windows MSI (/MT static)".into(),
            version: "0.4.2".into(),
            command: format!(
                "msiexec /i {origin}/dl/guardrails-0.4.2-x64.msi /qn INSTALL_PROFILE={default_profile}"
            ),
            sha256: "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4".into(),
            doctor_command: "grdr.exe doctor net".into(),
            notes: "Statically links MSVC CRT (/MT) with zero VC++ redistributable dependencies."
                .into(),
        },
        InstallerSpec {
            platform: "linux".into(),
            label: "Linux apt / dnf package".into(),
            version: "0.4.2".into(),
            command: format!(
                "curl -fsSL {origin}/dl/linux-install.sh | sudo sh -s -- --profile {default_profile}"
            ),
            sha256: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae".into(),
            doctor_command: "grdr doctor net".into(),
            notes:
                "Configures systemd unit and drops signed repository key under /etc/apt/keyrings."
                    .into(),
        },
    ]
}

/// What a rendered artifact joins: the server, its signed enrolment file and whether that file
/// carries the enrolment key.
pub(crate) struct JoinMaterial<'a> {
    pub(crate) origin: &'a str,
    pub(crate) enrol_file: &'a str,
    pub(crate) key_in_file: bool,
}

/// Renders the artifact for `req.format`: an enrolment script for MDMs that run scripts, or the
/// browser extension policy for Chrome and Firefox.
pub(crate) fn render_mdm_artifact(
    req: &MdmRenderRequest,
    join: &JoinMaterial<'_>,
) -> Result<MdmRenderResponse, CodedError> {
    let update_authority = match req.update_authority.as_str() {
        "managed" => UpdateAuthority::Managed,
        "self" => UpdateAuthority::SelfManaged,
        _ => {
            return Err(CodedError::new(
                CODE_CONNECT_INVALID,
                "Update authority must be `managed` or `self`.",
                "Pass `managed` for MDM-controlled upgrades or `self` for automatic agent updates.",
            ));
        }
    };
    let material = ScriptMaterial {
        origin: join.origin,
        enrol_file: join.enrol_file,
        update_authority,
        key_in_file: join.key_in_file,
    };
    if let Some(script) = render_join_script(req.format, &material)? {
        return Ok(script);
    }
    let origin = material.origin;
    let response = match req.format {
        MdmFormat::FirefoxGpo => MdmRenderResponse {
            format: MdmFormat::FirefoxGpo,
            filename: "guardrails-firefox-policies.json".into(),
            content_type: "application/json".into(),
            payload: format!(
                "{{
  \"policies\": {{
    \"ExtensionSettings\": {{
      \"adr@guardrails.dev\": {{
        \"installation_mode\": \"force_installed\",
        \"install_url\": \"{origin}/extensions/guardrails-firefox.xpi\"
      }}
    }}
  }}
}}
"
            ),
            deployment_notes: vec![
                "On Windows AD GPO, ensure mozilla.admx is imported prior to applying policy.".into(),
            ],
        },
        _ => MdmRenderResponse {
            format: MdmFormat::ChromeEnterprise,
            filename: "guardrails-chrome-forcelist.json".into(),
            content_type: "application/json".into(),
            payload: format!(
                "{{
  \"ExtensionInstallForcelist\": [
    \"grdrkjhmpfghijklmno;{origin}/extensions/chrome-update.xml\"
  ],
  \"ExtensionSettings\": {{
    \"grdrkjhmpfghijklmno\": {{
      \"installation_mode\": \"force_installed\",
      \"toolbar_pin\": \"force_pinned\"
    }}
  }}
}}
"
            ),
            deployment_notes: vec![
                "Append entry to existing ExtensionInstallForcelist rather than overwriting existing org extensions.".into(),
            ],
        },
    };
    Ok(response)
}
