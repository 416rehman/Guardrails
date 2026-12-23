// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Json;
use axum::extract::{Extension, State};
use grdr_model::enrolment_join::InstallApplyCommand;
use serde::{Deserialize, Serialize};

use crate::auth::AuthContext;

use super::enrol_json::{
    FleetProfileField, FleetScalar, MAX_FLEET_PROFILE_KEYS, MAX_FLEET_SCALAR_BYTES,
    MAX_MDM_ARTIFACT_BYTES, has_forbidden_control_bytes, parse_fleet_mdm_payload,
};
use super::runtime::{api_bad_request, api_conflict, console_caller};
use super::types::{FedError, FederationState};

const MAX_FLEET_FIELD_BYTES: usize = 256;
const MAX_FLEET_KEY_BYTES: usize = 128;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MdmTargetVendor {
    Intune,
    Jamf,
    Fleet,
    Nanomdm,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsSessionTopology {
    SingleSession,
    MultiSessionVdi,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GoldenImageResidualArtifact {
    DeviceKeys,
    LeaseCache,
    UserTokens,
}

#[derive(Debug, Deserialize)]
pub struct MdmValidateRequest {
    pub vendor: MdmTargetVendor,
    pub payload: String,
}

#[derive(Debug, Serialize)]
pub struct MdmValidateResponse {
    pub vendor: MdmTargetVendor,
    pub valid: bool,
    pub checks_passed: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Deserialize)]
pub struct GoldenImageCheckRequest {
    pub os: String,
    pub windows_topology: WindowsSessionTopology,
    #[serde(default)]
    pub residual_artifacts: Vec<GoldenImageResidualArtifact>,
}

#[derive(Debug, Serialize)]
pub struct GoldenImageCheckResponse {
    pub clone_ready: bool,
    pub clean_reasons: Vec<String>,
}

pub async fn validate_mdm_artifact(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<MdmValidateRequest>,
) -> Result<Json<MdmValidateResponse>, FedError> {
    st.ensure_healthy()?;
    let _ = console_caller(auth.as_deref())?;
    if req.payload.len() > MAX_MDM_ARTIFACT_BYTES {
        return Err(api_bad_request("MDM payload exceeds 64 KiB maximum size"));
    }
    let body = req.payload.trim();
    if body.is_empty() {
        return Err(api_bad_request("MDM payload cannot be empty"));
    }
    if has_forbidden_control_bytes(body) {
        return Err(api_bad_request(
            "MDM payload contains forbidden control bytes",
        ));
    }
    let checks = match req.vendor {
        MdmTargetVendor::Intune => validate_intune_script(body)?,
        MdmTargetVendor::Jamf => validate_xml_plist(body, "PayloadType", "jamf")?,
        MdmTargetVendor::Fleet => validate_fleet_json(body)?,
        MdmTargetVendor::Nanomdm => validate_xml_plist(body, "CommandUUID", "nanomdm")?,
    };
    Ok(Json(MdmValidateResponse {
        vendor: req.vendor,
        valid: true,
        checks_passed: checks,
        detail: "MDM artifact passed schema validation".to_string(),
    }))
}

pub async fn check_golden_image_prepare(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<GoldenImageCheckRequest>,
) -> Result<Json<GoldenImageCheckResponse>, FedError> {
    st.ensure_healthy()?;
    let _ = console_caller(auth.as_deref())?;
    if is_windows_os(&req.os) && req.windows_topology == WindowsSessionTopology::MultiSessionVdi {
        return Err(api_conflict(
            "Windows multi-session VDI hosts are refused for golden-image prepare (24-11)",
        ));
    }
    if !req.residual_artifacts.is_empty() {
        return Err(api_conflict(
            "golden image must strip device keys, broker leases, and user tokens before seal",
        ));
    }
    Ok(Json(GoldenImageCheckResponse {
        clone_ready: true,
        clean_reasons: vec![
            "zero_device_keys".to_string(),
            "zero_lease_cache".to_string(),
            "zero_user_tokens".to_string(),
        ],
    }))
}

/// An Intune script must apply the install settings with the one `grdr install apply` command
/// line the console renders ([`InstallApplyCommand::powershell`]) and must not carry the
/// enrolment key as an argument.
fn validate_intune_script(body: &str) -> Result<Vec<String>, FedError> {
    let lowered = body.to_ascii_lowercase();
    if lowered.contains("enrollment_token") || lowered.contains(" --key") {
        return Err(api_bad_request(
            "Intune script passes the enrolment key on a command line; carry it in the enrolment file",
        ));
    }
    let applies = body
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("& "))
        .filter_map(parse_powershell_apply)
        .count();
    if applies != 1 {
        return Err(api_bad_request(
            "Intune script must run exactly one `grdr install apply --install-file <file>` as the console renders it",
        ));
    }
    Ok(vec!["intune_install_apply_command".to_string()])
}

/// The apply command `line` names, when the line is exactly its PowerShell rendering.
fn parse_powershell_apply(line: &str) -> Option<()> {
    let words = powershell_words(line.strip_prefix("& ")?)?;
    let [program, install, apply, flag, install_file] = words.as_slice() else {
        return None;
    };
    if install != "install" || apply != "apply" || flag != InstallApplyCommand::INSTALL_FILE_FLAG {
        return None;
    }
    let rendered = InstallApplyCommand {
        program,
        install_file,
    }
    .powershell();
    (rendered == line).then_some(())
}

/// Splits PowerShell words quoted as `'literal'` (`''` escapes a quote) or `"expandable"`
/// (`` ` `` escapes the next character); any unquoted word is refused.
fn powershell_words(text: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.next_if(|c| *c == ' ').is_some() {}
        let Some(quote) = chars.next() else {
            return Some(words);
        };
        let mut word = String::new();
        match quote {
            '\'' => loop {
                match chars.next()? {
                    '\'' if chars.next_if_eq(&'\'').is_some() => word.push('\''),
                    '\'' => break,
                    c => word.push(c),
                }
            },
            '"' => loop {
                match chars.next()? {
                    '`' => word.push(chars.next()?),
                    '"' => break,
                    c => word.push(c),
                }
            },
            _ => return None,
        }
        words.push(word);
    }
}

fn validate_xml_plist(
    body: &str,
    required_key: &str,
    label: &str,
) -> Result<Vec<String>, FedError> {
    let lower = body.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err(api_bad_request(
            "XML DOCTYPE/ENTITY declarations are forbidden",
        ));
    }
    let plist_start = body
        .find("<plist")
        .ok_or_else(|| api_bad_request(&format!("{label} XML missing <plist root element")))?;
    let plist_end = body
        .rfind("</plist>")
        .ok_or_else(|| api_bad_request(&format!("{label} XML missing </plist> closing element")))?;
    if plist_end <= plist_start {
        return Err(api_bad_request(&format!("{label} malformed plist bounds")));
    }
    let inner = body
        .get(plist_start..plist_end)
        .ok_or_else(|| api_bad_request(&format!("{label} malformed plist bounds")))?;
    if !inner.contains("<dict>") || !inner.contains("</dict>") {
        return Err(api_bad_request(&format!(
            "{label} plist requires balanced <dict>"
        )));
    }
    let key_tag = format!("<key>{required_key}</key>");
    let key_idx = inner
        .find(&key_tag)
        .ok_or_else(|| api_bad_request(&format!("{label} plist missing {required_key}")))?;
    let after_key = inner
        .get(key_idx.saturating_add(key_tag.len())..)
        .map(str::trim_start)
        .unwrap_or_default();
    let extracted = after_key
        .strip_prefix("<string>")
        .and_then(|rest| rest.split_once("</string>"))
        .map(|(v, _)| v.trim())
        .filter(|v| !v.is_empty());
    if extracted.is_none() {
        return Err(api_bad_request(&format!(
            "{label} plist {required_key} must carry non-empty <string> value"
        )));
    }
    Ok(vec![
        format!("{label}_xml_plist"),
        format!("{label}_{}", required_key.to_ascii_lowercase()),
    ])
}

fn validate_fleet_json(body: &str) -> Result<Vec<String>, FedError> {
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MDM_ARTIFACT_BYTES {
        return Err(api_bad_request(
            "Fleet payload must be non-empty JSON within 64 KiB",
        ));
    }
    if has_forbidden_control_bytes(trimmed) {
        return Err(api_bad_request(
            "Fleet payload contains forbidden control bytes",
        ));
    }
    let parsed = parse_fleet_mdm_payload(trimmed)
        .map_err(|e| api_bad_request(&format!("Fleet payload must be valid JSON: {e}")))?;
    let has_team = match parsed.team_id.as_deref() {
        Some(team) => {
            if team.len() > MAX_FLEET_FIELD_BYTES || has_forbidden_control_bytes(team) {
                return Err(api_bad_request(
                    "Fleet team_id exceeds size limit or contains control bytes",
                ));
            }
            !team.trim().is_empty()
        }
        None => false,
    };
    let has_profile = match &parsed.profile {
        Some(FleetProfileField::Str(s)) => {
            if has_forbidden_control_bytes(s) {
                return Err(api_bad_request(
                    "Fleet profile contains forbidden control bytes",
                ));
            }
            !s.trim().is_empty()
        }
        Some(FleetProfileField::Map(map)) => {
            if map.len() > MAX_FLEET_PROFILE_KEYS {
                return Err(api_bad_request("Fleet profile exceeds 64 fields"));
            }
            for (key, val) in map {
                if key.trim().is_empty()
                    || key.len() > MAX_FLEET_KEY_BYTES
                    || has_forbidden_control_bytes(key)
                {
                    return Err(api_bad_request(
                        "Fleet profile key is invalid or exceeds size limit",
                    ));
                }
                match val {
                    FleetScalar::Str(s) => {
                        if s.len() > MAX_FLEET_SCALAR_BYTES || has_forbidden_control_bytes(s) {
                            return Err(api_bad_request(
                                "Fleet profile scalar string exceeds size limit or contains control bytes",
                            ));
                        }
                    }
                    FleetScalar::Bool | FleetScalar::Int => {}
                }
            }
            !map.is_empty()
        }
        None => false,
    };
    if !has_team && !has_profile {
        return Err(api_bad_request(
            "Fleet JSON requires non-empty team_id or profile",
        ));
    }
    Ok(vec!["fleet_json_schema".to_string()])
}

fn is_windows_os(os: &str) -> bool {
    let lower = os.trim().to_ascii_lowercase();
    lower == "windows"
        || lower.starts_with("windows")
        || lower.starts_with("win32")
        || lower.starts_with("win10")
        || lower.starts_with("win11")
}

#[cfg(test)]
mod tests {
    use grdr_model::{MdmFormat, UpdateAuthority};

    use super::validate_intune_script;
    use crate::store::connect_mdm_scripts::{ScriptMaterial, render_join_script};

    #[test]
    fn the_rendered_intune_script_validates_and_an_inline_key_does_not() {
        let material = ScriptMaterial {
            origin: "https://grdr.example.test",
            enrol_file: "version = 2
",
            update_authority: UpdateAuthority::Managed,
            key_in_file: true,
        };
        let script = render_join_script(MdmFormat::IntuneWin32, &material)
            .expect("render")
            .expect("script")
            .payload
            .clone();
        assert!(validate_intune_script(&script).is_ok());
        let inline = script.replace("'--install-file'", "'--key' 'secret'");
        assert!(validate_intune_script(&inline).is_err());
        let legacy = "$install_profile = \"standard\"
$enrollment_token = \"grdr_wk_x\"
";
        assert!(validate_intune_script(legacy).is_err());
        let doubled = format!(
            "{script}
{script}"
        );
        assert!(validate_intune_script(&doubled).is_err());
    }
}
