// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Every registered health code has its language tokens, in every shipped language.

use std::collections::BTreeSet;

use grdr_schema::health::{ALL, HealthText, SensorReasonCode, token_id};

use crate::model::{GenError, InterfaceBundle};

const HEALTH_NAMESPACE_FILE: &str = "contracts/interface/strings/src/health.mf2.toml";
const SOURCE_LOCALE: &str = "en-US";

fn registered_codes() -> BTreeSet<&'static str> {
    let conditions = ALL.iter().map(|entry| entry.code().as_str());
    let reasons = SensorReasonCode::ALL.iter().map(|reason| reason.as_str());
    conditions.chain(reasons).collect()
}

fn missing(file: &str, detail: String) -> GenError {
    GenError::Validation {
        file: file.to_owned(),
        detail,
    }
}

pub fn validate_health_tokens(bundle: &InterfaceBundle) -> Result<(), GenError> {
    let codes = registered_codes();
    let source_ids: BTreeSet<&str> = bundle.messages.iter().map(|msg| msg.id.as_str()).collect();

    for id in &source_ids {
        let Some(code) = id
            .strip_prefix("health.")
            .and_then(|rest| rest.rsplit_once('.'))
            .map(|(code, _)| code)
        else {
            continue;
        };
        if !codes.contains(code) {
            return Err(missing(
                HEALTH_NAMESPACE_FILE,
                format!(
                    "token '{id}' names health code '{code}', which schema/health.toml does not register"
                ),
            ));
        }
    }

    for code in &codes {
        for part in HealthText::ALL {
            let id = token_id(code, part);
            if !source_ids.contains(id.as_str()) {
                return Err(missing(
                    HEALTH_NAMESPACE_FILE,
                    format!("health code '{code}' has no language token '{id}'"),
                ));
            }
            for locale in bundle
                .locales
                .iter()
                .filter(|loc| loc.tier == "shipped" && loc.tag != SOURCE_LOCALE)
            {
                let translated = bundle
                    .translations
                    .iter()
                    .find(|catalog| catalog.locale_tag == locale.tag)
                    .is_some_and(|catalog| catalog.entries.contains_key(&id));
                if !translated {
                    return Err(missing(
                        &format!("contracts/interface/strings/tr/{}", locale.tag),
                        format!("language token '{id}' has no translation"),
                    ));
                }
            }
        }
    }
    Ok(())
}
