// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The brand values ARCH-009 looks for in source code (docs/design/03, design/36 section 2). The
//! key classes are declared here once; `grdr-interface-gen` writes the list to
//! `contracts/interface/generated/brand-literals.json` for the scan to read.

use serde::Serialize;
use toml::Value;

use super::error::BrandError;
use super::manifest::BrandManifest;

/// Keys and tables whose values are not names: the schema id, the Class A wire namespace, the
/// licence id, repository paths of images and design tokens.
const NOT_NAMES: &[&str] = &[
    "schema",
    "identity.namespace",
    "legal.licence",
    "assets",
    "tokens",
];

/// One value the scan looks for, with the manifest key it came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BrandLiteral {
    pub value: String,
    pub key: String,
}

impl BrandManifest {
    /// The domain, the domain reversed, and every Class B and C value a person reads, longest
    /// first. A lowercase machine name off the domain (`grdr-daemon`, `wsl-guest`) is built from
    /// the Class A namespace or from generic words, so it is left out; so are numbers.
    pub fn literals(&self) -> Result<Vec<BrandLiteral>, BrandError> {
        let domain = &self.identity.domain;
        let reversed = domain.split('.').rev().collect::<Vec<_>>().join(".");
        let mut out = vec![
            BrandLiteral {
                value: domain.clone(),
                key: "identity.domain".to_owned(),
            },
            BrandLiteral {
                value: reversed.clone(),
                key: "identity.domain (reversed)".to_owned(),
            },
        ];
        let tree = Value::try_from(self).map_err(|err| BrandError::Malformed {
            detail: err.to_string(),
        })?;
        let mut values = Vec::new();
        collect_strings(&tree, "", &mut values);
        for (key, raw) in values {
            let value = raw.trim();
            let on_domain = value.contains(domain.as_str()) || value.contains(reversed.as_str());
            if value.is_empty()
                || value.bytes().all(|b| b.is_ascii_digit())
                || (is_machine_token(value) && !on_domain)
                || out.iter().any(|lit| lit.value == value)
            {
                continue;
            }
            out.push(BrandLiteral {
                value: value.to_owned(),
                key,
            });
        }
        out.sort_by(|a, b| {
            b.value
                .len()
                .cmp(&a.value.len())
                .then(a.value.cmp(&b.value))
        });
        Ok(out)
    }
}

fn collect_strings(value: &Value, key: &str, out: &mut Vec<(String, String)>) {
    if NOT_NAMES.contains(&key) {
        return;
    }
    match value {
        Value::String(text) => out.push((key.to_owned(), text.clone())),
        Value::Table(table) => {
            for (name, child) in table {
                // A `{ value, on_domain }` pair is reported under its own key.
                let child_key = match (key.is_empty(), name.as_str()) {
                    (true, _) => name.clone(),
                    (false, "value") => key.to_owned(),
                    (false, _) => format!("{key}.{name}"),
                };
                collect_strings(child, &child_key, out);
            }
        }
        _ => {}
    }
}

fn is_machine_token(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'/' | b'-')
        })
}
