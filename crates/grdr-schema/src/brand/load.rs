// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The one parser of `brand.toml`: TOML into [`BrandManifest`], then the checks of
//! design/36 section 2 (schema id, non-empty values, wire namespace, domain-bound values).

use std::sync::OnceLock;

use toml::Value;

use super::error::BrandError;
use super::manifest::BrandManifest;

pub const BRAND_SCHEMA: &str = "grdr.brand.v1alpha1";

/// Repository-relative path of the manifest, for build scripts and lints that read the file.
pub const MANIFEST_PATH: &str = "contracts/interface/brand/brand.toml";

pub(super) const EMBEDDED_RAW: &str =
    include_str!("../../../../contracts/interface/brand/brand.toml");

static EMBEDDED: OnceLock<Result<BrandManifest, BrandError>> = OnceLock::new();

/// The manifest built into this binary.
pub fn embedded() -> Result<&'static BrandManifest, BrandError> {
    EMBEDDED
        .get_or_init(|| BrandManifest::parse_source(EMBEDDED_RAW))
        .as_ref()
        .map_err(Clone::clone)
}

impl BrandManifest {
    /// Parses a manifest that stands in for the built-in one (a rebuilt or runtime brand). Its
    /// Class A namespace must equal the built-in wire namespace (design/36 `LBC-3`).
    pub fn parse(raw: &str) -> Result<Self, BrandError> {
        let manifest = Self::parse_source(raw)?;
        let wire = &embedded()?.identity.namespace;
        if &manifest.identity.namespace != wire {
            return Err(BrandError::NamespaceChanged {
                found: manifest.identity.namespace,
                expected: wire.clone(),
            });
        }
        Ok(manifest)
    }

    /// Parses the repository's own manifest, the file this build embeds: build scripts and
    /// lints read it as source, so its namespace is the wire namespace by definition.
    pub fn parse_source(raw: &str) -> Result<Self, BrandError> {
        let manifest: Self = toml::from_str(raw).map_err(|err| BrandError::Malformed {
            detail: err.message().to_owned(),
        })?;
        manifest.validate()?;
        Ok(manifest)
    }

    fn validate(&self) -> Result<(), BrandError> {
        if self.schema != BRAND_SCHEMA {
            return Err(BrandError::Schema {
                found: self.schema.clone(),
                expected: BRAND_SCHEMA,
            });
        }
        let tree = Value::try_from(self).map_err(|err| BrandError::Malformed {
            detail: err.to_string(),
        })?;
        check_values(&tree, "", &self.identity.domain)?;
        if !is_valid_brand_namespace(&self.identity.namespace) {
            return Err(BrandError::Namespace {
                found: self.identity.namespace.clone(),
            });
        }
        if !is_valid_brand_domain(&self.identity.domain) {
            return Err(BrandError::Domain {
                found: self.identity.domain.clone(),
            });
        }
        if !is_safe_path_segment(&self.os_identity.linux_runtime_dir) {
            return Err(BrandError::UnsafePathSegment {
                key: "os_identity.linux_runtime_dir".to_owned(),
                found: self.os_identity.linux_runtime_dir.clone(),
            });
        }
        Ok(())
    }
}

/// True when `segment` is a single relative path component containing only safe ASCII characters.
pub fn is_safe_path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
}

/// The Windows services a client probes to find the installed product. A caller that cannot read
/// them treats the machine as protected (design/36 section 2: no brand, no trust downgrade).
pub fn windows_service_names() -> Result<Vec<String>, BrandError> {
    embedded().map(BrandManifest::windows_scm_services)
}

/// `https://<brand domain>/schemas/v1`, the `$id` base of every published JSON schema.
pub fn schema_base_uri() -> String {
    let domain = embedded().map_or("localhost", |brand| brand.identity.domain.as_str());
    format!("https://{domain}/schemas/v1")
}

pub fn is_valid_brand_namespace(ns: &str) -> bool {
    let mut chars = ns.chars();
    matches!(chars.next(), Some('a'..='z'))
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'))
}

pub fn is_valid_brand_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if domain == "localhost" {
        return true;
    }
    domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        })
}

/// Every string is non-empty, and every `{ value, on_domain = true }` sits under the domain.
fn check_values(value: &Value, key: &str, domain: &str) -> Result<(), BrandError> {
    match value {
        Value::String(text) if text.trim().is_empty() => Err(BrandError::Empty {
            key: key.to_owned(),
        }),
        Value::Table(table) => {
            if let (Some(Value::String(bound)), Some(Value::Boolean(true))) =
                (table.get("value"), table.get("on_domain"))
                && !is_under_domain(bound, domain)
            {
                return Err(BrandError::OffDomain {
                    key: key.to_owned(),
                    value: bound.clone(),
                    domain: domain.to_owned(),
                });
            }
            for (name, child) in table {
                let child_key = if key.is_empty() {
                    name.clone()
                } else {
                    format!("{key}.{name}")
                };
                check_values(child, &child_key, domain)?;
            }
            Ok(())
        }
        Value::Array(items) => items
            .iter()
            .try_for_each(|item| check_values(item, key, domain)),
        _ => Ok(()),
    }
}

fn is_under_domain(value: &str, domain: &str) -> bool {
    value == domain
        || value
            .strip_suffix(domain)
            .is_some_and(|head| head.ends_with('.') || head.ends_with('@'))
}
