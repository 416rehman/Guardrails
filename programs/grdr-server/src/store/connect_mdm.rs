// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{CodedError, MdmFormat, MdmRenderRequest, MdmRenderResponse};

use super::connect_mdm_scripts::{ScriptMaterial, render_join_script};

pub(crate) const CODE_CONNECT_INVALID: &str = "GRDR-CONNECT-0001";

/// Renders the artifact for `req.format`: an enrolment script for MDMs that run scripts, or the
/// browser extension policy for Chrome and Firefox.
pub(crate) fn render_mdm_artifact(
    req: &MdmRenderRequest,
    material: &ScriptMaterial<'_>,
) -> Result<MdmRenderResponse, CodedError> {
    if req.update_authority != "managed" && req.update_authority != "self" {
        return Err(CodedError::new(
            CODE_CONNECT_INVALID,
            "Update authority must be `managed` or `self`.",
            "Pass `managed` for MDM-controlled upgrades or `self` for automatic agent updates.",
        ));
    }
    if let Some(script) = render_join_script(req.format, material)? {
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
