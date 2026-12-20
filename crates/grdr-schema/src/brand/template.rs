// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Packaging templates: a file naming a brand value writes `@brand:<table>.<key>@`, and the
//! renderer swaps in that value from the manifest so installers, packages, and units never keep
//! duplicate copies. Filters after `|` transform values: `lower`, `compact` (ASCII alphanumerics
//! only), `parent` (reverse-DNS id without its last segment), `slug` (lowercase hyphenated), or
//! `xml` (XML attribute/text escaping).

use toml::Value;

use super::error::BrandError;
use super::manifest::BrandManifest;

const TOKEN_OPEN: &str = "@brand:";
const TOKEN_CLOSE: char = '@';
const FILTER_SEPARATOR: char = '|';

impl BrandManifest {
    /// Returns `template` with every `@brand:<path>[|filter...]@` token replaced by its value.
    /// Unknown keys, non-scalar values, unknown filters, or unterminated tokens fail closed.
    pub fn render_template(&self, template: &str) -> Result<String, BrandError> {
        let tree = Value::try_from(self).map_err(|err| BrandError::Malformed {
            detail: err.to_string(),
        })?;
        let mut out = String::with_capacity(template.len());
        let mut rest = template;
        while let Some(start) = rest.find(TOKEN_OPEN) {
            let (before, token) = rest.split_at(start);
            out.push_str(before);
            let body = token.get(TOKEN_OPEN.len()..).unwrap_or_default();
            let end = body
                .find(TOKEN_CLOSE)
                .ok_or_else(|| template_error(body, "the token has no closing `@`"))?;
            let (spec, tail) = body.split_at(end);
            out.push_str(&resolve(&tree, spec)?);
            rest = tail.get(TOKEN_CLOSE.len_utf8()..).unwrap_or_default();
        }
        out.push_str(rest);
        Ok(out)
    }
}

fn template_error(token: &str, reason: &str) -> BrandError {
    BrandError::Template {
        token: token.to_owned(),
        reason: reason.to_owned(),
    }
}

fn resolve(tree: &Value, spec: &str) -> Result<String, BrandError> {
    let mut parts = spec.split(FILTER_SEPARATOR);
    let path = parts.next().unwrap_or_default();
    let mut value = lookup(tree, path)
        .ok_or_else(|| template_error(spec, "no such string or number in the manifest"))?;
    for filter in parts {
        value = apply_filter(filter, &value).ok_or_else(|| {
            template_error(spec, &format!("`{filter}` is not a filter or has no input"))
        })?;
    }
    Ok(value)
}

fn lookup(tree: &Value, path: &str) -> Option<String> {
    let found = path
        .split('.')
        .try_fold(tree, |node, key| node.as_table()?.get(key))?;
    match found {
        Value::String(text) => Some(text.clone()),
        Value::Integer(number) => Some(number.to_string()),
        Value::Table(table) => match table.get("value") {
            Some(Value::String(text)) => Some(text.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn apply_filter(filter: &str, value: &str) -> Option<String> {
    match filter {
        "lower" => Some(value.to_lowercase()),
        "compact" => Some(value.chars().filter(char::is_ascii_alphanumeric).collect()),
        "parent" => value.rsplit_once('.').map(|(head, _)| head.to_owned()),
        "slug" => {
            let mut out = String::with_capacity(value.len());
            let mut dash = false;
            for ch in value.chars() {
                if ch.is_ascii_alphanumeric() {
                    out.push(ch.to_ascii_lowercase());
                    dash = false;
                } else if !out.is_empty() && !dash {
                    out.push('-');
                    dash = true;
                }
            }
            if out.ends_with('-') {
                out.pop();
            }
            (!out.is_empty()).then_some(out)
        }
        "xml" => Some(
            value
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&apos;"),
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::embedded;
    use super::*;

    #[test]
    fn tokens_resolve_from_the_manifest_with_filters() {
        let brand = embedded().expect("embedded manifest");
        let out = brand
            .render_template(
                "@brand:identity.product_name@|@brand:identity.product_name|compact@|@brand:identity.product_name|slug@|@brand:os_identity.macos_bundle_id|parent@|@brand:addresses.support@|@brand:addresses.support.value@",
            )
            .expect("render");
        let compact: String = brand
            .identity
            .product_name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        let parent = brand
            .os_identity
            .macos_bundle_id
            .rsplit_once('.')
            .map(|(head, _)| head.to_owned())
            .expect("dotted bundle id");
        assert_eq!(
            out,
            format!(
                "{}|{compact}|{}|{parent}|{}|{}",
                brand.identity.product_name,
                brand.identity.product_name.to_lowercase().replace(' ', "-"),
                brand.addresses.support.value,
                brand.addresses.support.value
            )
        );
    }

    #[test]
    fn a_bad_token_is_an_error_not_text() {
        let brand = embedded().expect("embedded manifest");
        for bad in [
            "@brand:identity.nothing@",
            "@brand:identity@",
            "@brand:identity.product_name|shout@",
            "@brand:identity.namespace|parent@",
            "@brand:identity.product_name",
        ] {
            assert!(
                matches!(brand.render_template(bad), Err(BrandError::Template { .. })),
                "{bad}"
            );
        }
    }

    #[test]
    fn text_without_tokens_is_unchanged() {
        let brand = embedded().expect("embedded manifest");
        let text = "mail me @ home, 100% sure\n";
        assert_eq!(brand.render_template(text).as_deref(), Ok(text));
    }

    #[test]
    fn xml_filter_escapes_markup_characters() {
        assert_eq!(
            apply_filter("xml", "A & B <C> \"D\" 'E'").as_deref(),
            Some("A &amp; B &lt;C&gt; &quot;D&quot; &apos;E&apos;")
        );
    }
}
