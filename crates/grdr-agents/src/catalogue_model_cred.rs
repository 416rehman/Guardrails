// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The `model_credential` block of a catalogue agent entry: how Guardrails hands an agent its
//! model credential.

use std::collections::BTreeMap;

use grdr_discover::yaml::YamlValue;
use grdr_model::CodedError;

use crate::catalogue::{ModelCredentialHandoff, VendorLoginHandoff};
use crate::catalogue_parse::{cat_err, clean_str_list};

pub(crate) const MODEL_CREDENTIAL_KEYS: [&str; 1] = ["vendor_login"];
pub(crate) const VENDOR_LOGIN_KEYS: [&str; 2] = ["env", "flags"];
const FORBIDDEN_VENDOR_LOGIN_ENV: [&str; 6] = [
    "GRDR_MODEL_CRED_MODE",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "MISTRAL_API_KEY",
];

pub(crate) fn parse_model_credential(
    m: &BTreeMap<String, YamlValue>,
    id: &str,
) -> Result<ModelCredentialHandoff, CodedError> {
    let Some(raw_block) = m.get("model_credential") else {
        return Ok(ModelCredentialHandoff::default());
    };
    let block = raw_block.as_map().ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}`: `model_credential` must be a YAML map"),
        )
    })?;
    let Some(raw_login) = block.get("vendor_login") else {
        return Ok(ModelCredentialHandoff::default());
    };
    let login = raw_login.as_map().ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}`: `model_credential.vendor_login` must be a YAML map"),
        )
    })?;
    Ok(ModelCredentialHandoff {
        vendor_login: VendorLoginHandoff {
            env: parse_handoff_env(login, id)?,
            flags: clean_str_list(login, "flags", "GRDR-AGENTS-0004")?,
        },
    })
}

fn parse_handoff_env(
    login: &BTreeMap<String, YamlValue>,
    id: &str,
) -> Result<BTreeMap<String, String>, CodedError> {
    let Some(env) = login.get("env") else {
        return Ok(BTreeMap::new());
    };
    let map = env.as_map().ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("agent `{id}`: `model_credential.vendor_login.env` must be a YAML map"),
        )
    })?;
    let mut out = BTreeMap::new();
    for (name, value) in map {
        if !is_env_name(name) {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` names invalid vendor login environment variable `{name}`"),
            ));
        }
        if FORBIDDEN_VENDOR_LOGIN_ENV.contains(&name.as_str()) {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}` cannot override reserved environment variable `{name}`"),
            ));
        }
        let text = match value {
            YamlValue::Str(s) => s.clone(),
            YamlValue::Int(n) => n.to_string(),
            YamlValue::Bool(b) => b.to_string(),
            _ => {
                return Err(cat_err(
                    "GRDR-AGENTS-0004",
                    format!("agent `{id}`: vendor login variable `{name}` must be a scalar"),
                ));
            }
        };
        if text.chars().any(char::is_control) {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("agent `{id}`: vendor login variable `{name}` holds a control character"),
            ));
        }
        out.insert(name.clone(), text);
    }
    Ok(out)
}

fn is_env_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}
