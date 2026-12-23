// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where a `targets` update source serves a release target: the URL template of `dist.toml`
//! `[[updates.sources]]` (`GRDR-CFG-0008`, docs/design/22 section 6.4).

use grdr_model::CodedError;

use crate::dist::DistUpdateSource;

pub const CODE_CFG_TARGET_TEMPLATE: &str = "GRDR-CFG-0008";

const TOKENS: [&str; 7] = [
    "namespace",
    "version",
    "os",
    "arch",
    "component",
    "sha256",
    "file",
];

const RESERVED_WINDOWS_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// The facts of one release target that a source's `target_template` can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetFile<'a> {
    pub namespace: &'a str,
    pub version: &'a str,
    pub os: &'a str,
    pub arch: &'a str,
    pub component: &'a str,
    pub sha256: &'a str,
    pub file: &'a str,
}

impl TargetFile<'_> {
    fn value(&self, token: &str) -> Option<&str> {
        Some(match token {
            "namespace" => self.namespace,
            "version" => self.version,
            "os" => self.os,
            "arch" => self.arch,
            "component" => self.component,
            "sha256" => self.sha256,
            "file" => self.file,
            _ => return None,
        })
    }
}

impl DistUpdateSource {
    /// The URL under which this source serves `target`: its `uri`, a slash and the rendered
    /// `target_template`. `None` when the source declares no template.
    pub fn target_url(&self, target: &TargetFile<'_>) -> Result<Option<String>, CodedError> {
        let Some(template) = self.target_template.as_deref() else {
            return Ok(None);
        };
        let path = render(template, target)?;
        Ok(Some(format!("{}/{path}", self.uri.trim_end_matches('/'))))
    }
}

/// Refuses a template with an unknown token, an unclosed brace or an absolute or escaping path.
pub(crate) fn validate_target_template(template: &str) -> Result<(), CodedError> {
    let probe = TargetFile {
        namespace: "n",
        version: "v",
        os: "o",
        arch: "a",
        component: "c",
        sha256: "s",
        file: "f",
    };
    render(template, &probe).map(|_| ())
}

fn render(template: &str, target: &TargetFile<'_>) -> Result<String, CodedError> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find(['{', '}']) {
        let (literal, tail) = rest.split_at(open);
        validate_template_literal(template, literal)?;
        out.push_str(literal);
        let Some(after) = tail.strip_prefix('{') else {
            return Err(template_err(template, "an unmatched `}`"));
        };
        let Some((token, remainder)) = after.split_once('}') else {
            return Err(template_err(template, "an unclosed `{`"));
        };
        let value = target
            .value(token)
            .ok_or_else(|| template_err(template, &format!("the unknown token `{{{token}}}`")))?;
        if !is_plain_segment(value) {
            return Err(CodedError::new(
                CODE_CFG_TARGET_TEMPLATE,
                format!("target value for `{{{token}}}` is not a plain path segment: `{value}`"),
                "Release target names hold letters, digits, dots, dashes, underscores and plus signs only.",
            ));
        }
        out.push_str(value);
        rest = remainder;
    }
    validate_template_literal(template, rest)?;
    out.push_str(rest);
    if out.is_empty() || out.split('/').any(|seg| !is_plain_segment(seg)) {
        return Err(template_err(
            template,
            "a path that is empty, absolute or has an invalid segment",
        ));
    }
    Ok(out)
}

fn validate_template_literal(template: &str, literal: &str) -> Result<(), CodedError> {
    if literal
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b'/'))
    {
        return Ok(());
    }
    Err(template_err(
        template,
        "a literal with characters outside letters, digits, `.`, `-`, `_`, `+` and `/`",
    ))
}

/// True when `value` is a single safe path segment across Unix and Windows filesystems.
pub fn is_plain_segment(value: &str) -> bool {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.ends_with('.')
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return false;
    }
    let stem = value.split('.').next().unwrap_or(value);
    !RESERVED_WINDOWS_NAMES
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
}

fn template_err(template: &str, problem: &str) -> CodedError {
    CodedError::new(
        CODE_CFG_TARGET_TEMPLATE,
        format!("dist.toml target_template `{template}` has {problem}"),
        format!(
            "Write the template from literal text and the tokens {}.",
            TOKENS.map(|t| format!("`{{{t}}}`")).join(", ")
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dist::DistSourceRole;

    fn source(template: Option<&str>) -> DistUpdateSource {
        DistUpdateSource {
            id: "releases".into(),
            role: DistSourceRole::Targets,
            uri: "https://releases.example/download/".into(),
            priority: 20,
            immutable_cache: true,
            target_template: template.map(str::to_owned),
        }
    }

    fn target() -> TargetFile<'static> {
        TargetFile {
            namespace: "grdr",
            version: "1.2.3",
            os: "linux",
            arch: "x86_64",
            component: "grdr-endpoint",
            sha256: "ab",
            file: "grdr-1.2.3-x86_64-unknown-linux-musl-user.tar.zst",
        }
    }

    #[test]
    fn a_template_maps_a_layout_path_to_a_flat_asset_url() {
        let url = source(Some("{namespace}-v{version}/{file}"))
            .target_url(&target())
            .unwrap();
        assert_eq!(
            url.as_deref(),
            Some(
                "https://releases.example/download/grdr-v1.2.3/grdr-1.2.3-x86_64-unknown-linux-musl-user.tar.zst"
            )
        );
        assert_eq!(source(None).target_url(&target()).unwrap(), None);
    }

    #[test]
    fn the_embedded_distribution_serves_targets_from_the_release_assets() {
        let manifest = crate::dist::load_embedded_dist_manifest().unwrap();
        let sources: Vec<_> = manifest
            .updates
            .sources
            .iter()
            .filter(|s| s.role == DistSourceRole::Targets)
            .collect();
        assert_eq!(sources.len(), 1);
        let url = sources[0].target_url(&target()).unwrap().unwrap();
        assert!(url.starts_with(&sources[0].uri), "{url}");
        assert!(url.ends_with("/grdr-v1.2.3/grdr-1.2.3-x86_64-unknown-linux-musl-user.tar.zst"));
        assert!(
            manifest
                .updates
                .sources
                .iter()
                .filter(|s| s.role != DistSourceRole::Targets)
                .all(|s| s.target_template.is_none())
        );
    }

    #[test]
    fn a_bad_template_or_target_value_is_refused_with_its_code() {
        for bad in [
            "{unknown}/{file}",
            "{file",
            "file}",
            "",
            "/{file}",
            "../{file}",
            "./{file}",
            "dir./{file}",
            "con/{file}",
            "a?b/{file}",
            "{version}//{file}",
        ] {
            let err = validate_target_template(bad).unwrap_err();
            assert_eq!(err.code, CODE_CFG_TARGET_TEMPLATE, "{bad}");
        }
        validate_target_template("{namespace}-v{version}/{file}").unwrap();

        for hostile in [
            "a/b", ".", "..", "foo.", "CON", "nul.txt", "com1", "LPT9.zip", "", "a b", "a?b",
            "a%2fb",
        ] {
            let mut evil = target();
            evil.file = hostile;
            assert!(
                source(Some("{version}/{file}")).target_url(&evil).is_err(),
                "{hostile}"
            );
        }
    }
}
