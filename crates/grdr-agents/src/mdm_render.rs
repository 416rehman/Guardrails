// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fmt::Write as _;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use grdr_core::policy::{CompiledRuleMeta, essentials_pack};
use grdr_crypto::sha256_hex;
use grdr_model::{CodedError, KillSwitchState, PolicyPack};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::catalogue::{AgentManifest, ManagedHookFormat};
use crate::managed_render::{
    ManagedHookOs, VendorFailClosedGate, compile_managed_hook_policy, render_managed_hook,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MdmTemplateFormat {
    Json,
    Toml,
    Plist,
    Reg,
    Intune,
    Jamf,
}

pub fn render_mdm_snippet(
    manifest: &AgentManifest,
    executable: &str,
    format: MdmTemplateFormat,
) -> Result<String, CodedError> {
    let packs = [essentials_pack()];
    let rules = compile_managed_hook_policy(&packs, &KillSwitchState::Inactive)?;
    let os = match format {
        MdmTemplateFormat::Plist | MdmTemplateFormat::Jamf => ManagedHookOs::Macos,
        MdmTemplateFormat::Reg | MdmTemplateFormat::Intune => ManagedHookOs::Windows,
        MdmTemplateFormat::Json | MdmTemplateFormat::Toml if !executable.starts_with('/') => {
            ManagedHookOs::Windows
        }
        MdmTemplateFormat::Json | MdmTemplateFormat::Toml => ManagedHookOs::Linux,
    };
    render_mdm_hook(
        manifest,
        executable,
        os,
        format,
        &packs,
        &rules,
        VendorFailClosedGate::DefaultOpen,
    )
}

pub fn render_mdm_hook(
    manifest: &AgentManifest,
    executable: &str,
    os: ManagedHookOs,
    format: MdmTemplateFormat,
    packs: &[PolicyPack],
    rules: &[CompiledRuleMeta],
    fail_closed: VendorFailClosedGate,
) -> Result<String, CodedError> {
    let document = render_managed_hook(manifest, executable, os, packs, rules, fail_closed)?;
    let managed_format = manifest.hook.managed_format;
    let content = document.contents;
    match (format, managed_format, os) {
        (MdmTemplateFormat::Toml, Some(ManagedHookFormat::RequirementsToml), _) => Ok(content),
        (
            MdmTemplateFormat::Json,
            Some(
                ManagedHookFormat::Json
                | ManagedHookFormat::JsonPowershell
                | ManagedHookFormat::PolicyJson
                | ManagedHookFormat::PolicyDropIn,
            ),
            _,
        ) => Ok(content),
        (
            delivery @ (MdmTemplateFormat::Plist | MdmTemplateFormat::Jamf),
            Some(managed),
            ManagedHookOs::Macos,
        ) => {
            let fields = match managed {
                ManagedHookFormat::PolicyJson => serde_json::from_str::<Value>(&content)
                    .map_err(|_| mdm_error("invalid managed JSON settings"))?,
                ManagedHookFormat::RequirementsToml => {
                    json!({"requirements_toml_base64": STANDARD.encode(content)})
                }
                _ => {
                    return Err(mdm_error(
                        "agent requires file-based deployment for this platform",
                    ));
                }
            };
            let domain = manifest
                .hook
                .mdm_ids
                .plist_domain
                .as_deref()
                .filter(|value| valid_plist_domain(value))
                .ok_or_else(|| mdm_error("invalid managed preferences domain"))?;
            if delivery == MdmTemplateFormat::Plist {
                render_plist(domain, &fields)
            } else {
                render_mobileconfig(domain, fields)
            }
        }
        (
            delivery @ (MdmTemplateFormat::Reg | MdmTemplateFormat::Intune),
            Some(managed),
            ManagedHookOs::Windows,
        ) => {
            let subkey = manifest
                .hook
                .mdm_ids
                .registry_subkey
                .as_deref()
                .filter(|value| valid_registry_subkey(value))
                .ok_or_else(|| mdm_error("invalid managed policy registry subkey"))?;
            let name = match managed {
                ManagedHookFormat::PolicyJson => "Settings",
                ManagedHookFormat::PolicyDropIn => "Policy",
                _ => {
                    return Err(mdm_error(
                        "agent requires file-based deployment for this platform",
                    ));
                }
            };
            let compact = compact_json_settings(&content)?;
            if delivery == MdmTemplateFormat::Intune {
                let encoded = STANDARD.encode(compact.as_bytes());
                return Ok(format!(
                    "$ErrorActionPreference = 'Stop'\r\n$path = 'HKLM:\\{subkey}'\r\n$settings = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}'))\r\nNew-Item -Path $path -Force | Out-Null\r\nNew-ItemProperty -Path $path -Name '{name}' -Value $settings -PropertyType String -Force | Out-Null\r\n"
                ));
            }
            Ok(format_for_registry(subkey, name, &compact))
        }
        _ => Err(mdm_error(
            "managed settings do not support the requested delivery format",
        )),
    }
}

fn valid_plist_domain(value: &str) -> bool {
    value.contains('.')
        && !value.contains("--")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        && value
            .split('.')
            .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'))
}

fn valid_registry_subkey(value: &str) -> bool {
    value.starts_with(r"Software\Policies\")
        && value.len() > r"Software\Policies\".len()
        && value.split('\\').all(|segment| {
            !segment.is_empty()
                && !matches!(segment, "." | "..")
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'-' | b'_'))
        })
}

fn compact_json_settings(content: &str) -> Result<String, CodedError> {
    let value = serde_json::from_str::<Value>(content)
        .map_err(|_| mdm_error("invalid managed JSON settings"))?;
    serde_json::to_string(&value)
        .map_err(|_| mdm_error("cannot serialize managed registry settings"))
}

fn format_for_registry(subkey: &str, name: &str, compact: &str) -> String {
    let escaped = compact.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\{subkey}]\r\n\"{name}\"=\"{escaped}\"\r\n"
    )
}

fn render_mobileconfig(domain: &str, fields: Value) -> Result<String, CodedError> {
    let Value::Object(mut payload_fields) = fields else {
        return Err(mdm_error(
            "managed preferences payload must be a JSON object",
        ));
    };
    let brand = grdr_schema::brand::embedded().map_err(|err| mdm_error(&err.to_string()))?;
    let brand_name = brand.identity.short_name.as_str();
    let brand_slug = brand_name.to_ascii_lowercase();
    payload_fields.insert(
        "PayloadDisplayName".to_owned(),
        json!(format!("{brand_name} Managed Settings ({domain})")),
    );
    payload_fields.insert(
        "PayloadIdentifier".to_owned(),
        json!(format!("{domain}.{brand_slug}.managed.payload")),
    );
    payload_fields.insert("PayloadType".to_owned(), json!(domain));
    payload_fields.insert(
        "PayloadUUID".to_owned(),
        json!(deterministic_uuid(&format!("payload:{domain}"))),
    );
    payload_fields.insert("PayloadVersion".to_owned(), json!(1));

    let profile = json!({
        "PayloadContent": [Value::Object(payload_fields)],
        "PayloadDisplayName": format!("{brand_name} Managed Settings ({domain})"),
        "PayloadIdentifier": format!("{domain}.{brand_slug}.managed"),
        "PayloadScope": "System",
        "PayloadType": "Configuration",
        "PayloadUUID": deterministic_uuid(&format!("profile:{domain}")),
        "PayloadVersion": 1,
    });
    render_plist_document(&profile, None)
}

fn render_plist(domain: &str, fields: &Value) -> Result<String, CodedError> {
    render_plist_document(fields, Some(domain))
}

fn render_plist_document(
    value: &Value,
    comment_domain: Option<&str>,
) -> Result<String, CodedError> {
    let mut output = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    );
    if let Some(domain) = comment_domain {
        writeln!(output, "<!-- {domain} -->")
            .map_err(|_| mdm_error("cannot serialize managed preferences"))?;
    }
    output.push_str("<plist version=\"1.0\">\n");
    plist_value(&mut output, value)?;
    output.push_str("</plist>\n");
    Ok(output)
}

fn deterministic_uuid(seed: &str) -> String {
    let digest = sha256_hex(seed.as_bytes()).to_ascii_uppercase();
    let p1 = digest.get(0..8).unwrap_or("00000000");
    let p2 = digest.get(8..12).unwrap_or("0000");
    let p3 = digest.get(12..16).unwrap_or("0000");
    let p4 = digest.get(16..20).unwrap_or("0000");
    let p5 = digest.get(20..32).unwrap_or("000000000000");
    format!("{p1}-{p2}-{p3}-{p4}-{p5}")
}

fn plist_value(output: &mut String, value: &Value) -> Result<(), CodedError> {
    let result = match value {
        Value::Bool(true) => writeln!(output, "<true/>"),
        Value::Bool(false) => writeln!(output, "<false/>"),
        Value::Number(value) if value.is_f64() => writeln!(output, "<real>{value}</real>"),
        Value::Number(value) => writeln!(output, "<integer>{value}</integer>"),
        Value::String(value) => writeln!(output, "<string>{}</string>", escape_xml(value)),
        Value::Array(items) => {
            output.push_str("<array>\n");
            for item in items {
                plist_value(output, item)?;
            }
            writeln!(output, "</array>")
        }
        Value::Object(fields) => plist_fields(output, fields),
        Value::Null => return Err(mdm_error("managed preferences cannot contain null values")),
    };
    result.map_err(|_| mdm_error("cannot serialize managed preferences"))
}

fn plist_fields(output: &mut String, fields: &Map<String, Value>) -> std::fmt::Result {
    writeln!(output, "<dict>")?;
    for (key, value) in fields {
        writeln!(output, "<key>{}</key>", escape_xml(key))?;
        plist_value(output, value).map_err(|_| std::fmt::Error)?;
    }
    writeln!(output, "</dict>")
}

fn escape_xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn mdm_error(message: &str) -> CodedError {
    CodedError::new(
        "GRDR-AGENTS-0006",
        message,
        "Use a vendor-supported managed settings format and an absolute hook executable path.",
    )
}
