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
        if !is_safe_path_segment_len(&self.os_identity.linux_runtime_dir, 64) {
            return Err(BrandError::UnsafePathSegment {
                key: "os_identity.linux_runtime_dir".to_owned(),
                found: self.os_identity.linux_runtime_dir.clone(),
            });
        }
        if !is_safe_path_segment_len(&self.os_identity.windows_data_dir, 128) {
            return Err(BrandError::UnsafePathSegment {
                key: "os_identity.windows_data_dir".to_owned(),
                found: self.os_identity.windows_data_dir.clone(),
            });
        }
        for (key, value) in [
            (
                "os_identity.windows_program_dir",
                self.os_identity.windows_program_dir.as_str(),
            ),
            (
                "os_identity.app_bundle_name",
                self.os_identity.app_bundle_name.as_str(),
            ),
        ] {
            if !is_safe_display_dir_name(value, 128) {
                return Err(BrandError::UnsafePathSegment {
                    key: key.to_owned(),
                    found: value.to_owned(),
                });
            }
        }
        for (key, value) in [
            (
                "os_identity.macos_bundle_id",
                self.os_identity.macos_bundle_id.as_str(),
            ),
            (
                "os_identity.macos_daemon_label",
                self.os_identity.macos_daemon_label.as_str(),
            ),
            (
                "os_identity.macos_agent_label",
                self.os_identity.macos_agent_label.as_str(),
            ),
            (
                "os_identity.macos_server_label",
                self.os_identity.macos_server_label.as_str(),
            ),
            (
                "os_identity.macos_netext_bundle_id",
                self.os_identity.macos_netext_bundle_id.as_str(),
            ),
            (
                "os_identity.macos_esext_bundle_id",
                self.os_identity.macos_esext_bundle_id.as_str(),
            ),
        ] {
            if !is_valid_rdns(value) {
                return Err(invalid_field(
                    key,
                    value,
                    "must be a reverse-DNS identifier with dot-separated [A-Za-z0-9-] labels",
                ));
            }
        }
        for (key, value) in [
            ("addresses.security", self.addresses.security.value.as_str()),
            ("addresses.conduct", self.addresses.conduct.value.as_str()),
            ("addresses.privacy", self.addresses.privacy.value.as_str()),
            ("addresses.support", self.addresses.support.value.as_str()),
            ("addresses.legal", self.addresses.legal.value.as_str()),
        ] {
            if !is_valid_email(value) {
                return Err(invalid_field(
                    key,
                    value,
                    "must be a valid email address with no whitespace, quotes, or control chars",
                ));
            }
        }
        for (key, value) in [
            ("links.homepage", self.links.homepage.as_str()),
            ("links.docs", self.links.docs.as_str()),
            ("links.status", self.links.status.as_str()),
        ] {
            if !is_valid_https_url(value) {
                return Err(invalid_field(
                    key,
                    value,
                    "must be an https:// URL with no whitespace, quotes, or control chars",
                ));
            }
        }
        Ok(())
    }
}

fn invalid_field(key: &str, value: &str, reason: &str) -> BrandError {
    BrandError::InvalidField {
        key: key.to_owned(),
        value: value.to_owned(),
        reason: reason.to_owned(),
    }
}

fn is_windows_reserved_stem(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// True when `segment` is a safe single ASCII path segment (`<= 128` bytes, no Windows reserved
/// stems, no leading `.` or `-`, no trailing `.`).
pub fn is_safe_path_segment(segment: &str) -> bool {
    is_safe_path_segment_len(segment, 128)
}

/// [`is_safe_path_segment`] with an explicit byte length limit.
pub fn is_safe_path_segment_len(segment: &str, max_len: usize) -> bool {
    !segment.is_empty()
        && segment.len() <= max_len
        && !segment.starts_with(['.', '-'])
        && !segment.ends_with('.')
        && !is_windows_reserved_stem(segment)
        && segment
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
}

/// True when `name` is a single directory or bundle name allowing internal spaces (for example
/// `Program Files` folders or `.app` bundles) without path separators, control chars, or reserved
/// Windows device stems.
pub fn is_safe_display_dir_name(name: &str, max_len: usize) -> bool {
    !name.is_empty()
        && name.len() <= max_len
        && !name.starts_with(['.', '-', ' '])
        && !name.ends_with(['.', ' '])
        && !name.contains("..")
        && !is_windows_reserved_stem(name)
        && name.bytes().all(|b| {
            (0x20..0x7f).contains(&b)
                && !matches!(
                    b,
                    b'/' | b'\\' | b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|'
                )
        })
}

/// True when `value` is a dot-separated reverse-DNS identifier with at least two labels.
pub fn is_valid_rdns(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    let mut labels = value.split('.');
    let mut count = 0usize;
    for label in labels.by_ref() {
        count = count.saturating_add(1);
        let bytes = label.as_bytes();
        let Some(first) = bytes.first() else {
            return false;
        };
        if !first.is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            || label.ends_with('-')
        {
            return false;
        }
    }
    count >= 2
}

/// True when `value` is a strict SemVer version (`MAJOR.MINOR.PATCH[-pre][+build]`).
pub fn is_valid_semver(value: &str) -> bool {
    if value.is_empty() || value.len() > 128 {
        return false;
    }
    let (without_build, build) = match value.split_once('+') {
        Some((head, tail)) => (head, Some(tail)),
        None => (value, None),
    };
    let (core, pre) = match without_build.split_once('-') {
        Some((head, tail)) => (head, Some(tail)),
        None => (without_build, None),
    };
    let mut core_parts = core.split('.');
    let valid_num = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'))
    };
    let core_ok = core_parts.next().is_some_and(valid_num)
        && core_parts.next().is_some_and(valid_num)
        && core_parts.next().is_some_and(valid_num)
        && core_parts.next().is_none();
    if !core_ok {
        return false;
    }
    if let Some(pre) = pre
        && (pre.is_empty()
            || !pre.split('.').all(|id| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
    {
        return false;
    }
    if let Some(build) = build
        && (build.is_empty()
            || !build.split('.').all(|id| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
    {
        return false;
    }
    true
}

fn is_valid_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !value.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(b, b'"' | b'\'' | b'<' | b'>' | b';' | b'\\' | b'{' | b'}')
        })
        && is_valid_brand_domain(domain)
}

fn is_valid_https_url(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.split(':').next().unwrap_or_default();
    !host.is_empty()
        && !value.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'{' | b'}')
        })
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
        Value::String(text) if text.bytes().any(|b| b < 0x20 || b == 0x7f) => Err(invalid_field(
            key,
            text,
            "control characters including CR and LF are forbidden",
        )),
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
