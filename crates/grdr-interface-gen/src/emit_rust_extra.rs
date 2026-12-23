// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::emit_brand::generated_header;
use crate::emit_rust::{rust_str, write_match_some_arm};
use crate::model::InterfaceBundle;

/// Renders `crates/grdr-messages/src/generated.rs` from contract manifests.
#[must_use]
pub fn render_grdr_messages(bundle: &InterfaceBundle) -> String {
    let mut out = generated_header(bundle, "contracts/interface/");
    out.push_str(
        "use grdr_strings::{Locale, PRESENTATIONS, english_by_id, format_for_locale};\n\n",
    );
    let _ = writeln!(
        out,
        "pub const GENERATED_BRAND_NAME: &str = {};\n",
        rust_str(&bundle.vocabulary.brand_name)
    );
    out.push_str("#[derive(Clone, Debug, PartialEq, Eq)]\n");
    out.push_str("pub struct PresentedValue {\n");
    out.push_str("    pub label: String,\n");
    out.push_str("    pub description: Option<String>,\n");
    out.push_str("    pub icon_key: &'static str,\n");
    out.push_str("    pub tone: &'static str,\n");
    out.push_str("}\n\n");

    let mut needed_keys = BTreeSet::new();
    for entry in &bundle.presentations {
        needed_keys.insert(entry.label.as_str());
        if let Some(desc) = &entry.description {
            needed_keys.insert(desc.as_str());
        }
    }
    out.push_str("fn translated_presentation_text(locale: Locale, token_id: &str) -> Option<&'static str> {\n");
    out.push_str("    match locale {\n");
    for tr in &bundle.translations {
        if let Some(loc) = bundle.locales.iter().find(|l| l.tag == tr.locale_tag) {
            let matching: Vec<(&String, &String)> = tr
                .entries
                .iter()
                .filter(|(k, _)| needed_keys.contains(k.as_str()))
                .collect();
            if matching.is_empty() {
                continue;
            }
            let _ = writeln!(
                out,
                "        Locale::{} => match token_id {{",
                loc.rust_variant
            );
            for (k, v) in matching {
                write_match_some_arm(&mut out, k, v, "            ");
            }
            out.push_str("            _ => None,\n        },\n");
        }
    }
    out.push_str("        _ => None,\n    }\n}\n\n");

    out.push_str("/// Looks up a presentation-registry entry by enum name and serialized value.\n");
    out.push_str("#[must_use]\n");
    out.push_str(
        "pub fn present_enum(enum_name: &str, value: &str, locale: Locale) -> Option<PresentedValue> {\n",
    );
    out.push_str("    let entry = PRESENTATIONS\n");
    out.push_str("        .iter()\n");
    out.push_str("        .find(|item| item.enum_name == enum_name && item.value == value)?;\n");
    out.push_str("    let label = match translated_presentation_text(locale, entry.label_key) {\n");
    out.push_str("        Some(text) => text.to_owned(),\n");
    out.push_str("        None => format_for_locale(locale, english_by_id(entry.label_key)?),\n");
    out.push_str("    };\n");
    out.push_str("    let description = entry.description_key.and_then(|key| {\n");
    out.push_str("        translated_presentation_text(locale, key)\n");
    out.push_str("            .map(str::to_owned)\n");
    out.push_str(
        "            .or_else(|| english_by_id(key).map(|base| format_for_locale(locale, base)))\n",
    );
    out.push_str("    });\n");
    out.push_str("    Some(PresentedValue {\n");
    out.push_str("        label,\n");
    out.push_str("        description,\n");
    out.push_str("        icon_key: entry.icon_key,\n");
    out.push_str("        tone: entry.tone,\n");
    out.push_str("    })\n");
    out.push_str("}\n");

    out
}

pub(crate) fn write_mf2_lookup_runtime(out: &mut String, bundle: &InterfaceBundle) {
    out.push_str(
        r#"fn plural_category(locale: Locale, n: i64) -> &'static str {
    let abs = n.unsigned_abs();
    match locale {
        Locale::Ar | Locale::ArXb => {
            let mod100 = abs.checked_rem(100).unwrap_or_default();
            if abs == 0 {
                "zero"
            } else if abs == 1 {
                "one"
            } else if abs == 2 {
                "two"
            } else if (3..=10).contains(&mod100) {
                "few"
            } else if (11..=99).contains(&mod100) {
                "many"
            } else {
                "other"
            }
        }
        Locale::JaJp | Locale::JaXc => "other",
        Locale::FrFr => {
            if abs <= 1 {
                "one"
            } else {
                "other"
            }
        }
        Locale::EnUs | Locale::EnXa | Locale::DeDe | Locale::EsEs => {
            if n == 1 {
                "one"
            } else {
                "other"
            }
        }
    }
}

fn parse_mf2_variant_line(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    let open_idx = trimmed.find("{{")?;
    let prefix = trimmed.get(..open_idx)?.trim();
    let rest = trimmed.get(open_idx..)?;
    let body = rest.strip_prefix("{{")?.strip_suffix("}}")?;
    if prefix.is_empty() {
        None
    } else {
        Some((prefix, body))
    }
}

/// Evaluates MessageFormat 2 `.input`/`.match` templates and `{var}` placeholders.
#[must_use]
pub fn resolve_mf2_template(template: &str, count: Option<i64>, locale: Locale) -> String {
    let trimmed = template.trim();
    let mut selected = trimmed;
    let mut count_var = "count";
    let mut lines = trimmed.lines();
    if let (Some(line0), Some(line1)) = (lines.next(), lines.next()) {
        let t0 = line0.trim();
        let t1 = line1.trim();
        if t0.starts_with(".input ") && t1.starts_with(".match $") {
            if let Some(var) = t1.strip_prefix(".match $")
                && let Some(first_word) = var.split_whitespace().next()
            {
                count_var = first_word;
            }
            let exact = count.map(|n| n.to_string());
            let category = count.map(|n| plural_category(locale, n));
            let mut matched: Option<&str> = None;
            let mut wildcard: Option<&str> = None;
            for line in lines {
                if let Some((selector, variant_body)) = parse_mf2_variant_line(line) {
                    if let (Some(ex), Some(cat)) = (exact.as_deref(), category)
                        && (selector == ex || selector == cat)
                    {
                        matched = Some(variant_body);
                        break;
                    }
                    if selector == "*" && wildcard.is_none() {
                        wildcard = Some(variant_body);
                    }
                }
            }
            if let Some(chosen) = matched.or(wildcard) {
                selected = chosen;
            }
        }
    }

    let mut out = String::with_capacity(selected.len());
    let mut rest = selected;
    while let Some(start) = rest.find("{$") {
        if let Some(prefix) = rest.get(..start) {
            out.push_str(prefix);
        }
        let Some(after_open) = rest.get(start..) else {
            break;
        };
        let Some(end) = after_open.find('}') else {
            out.push_str(after_open);
            rest = "";
            break;
        };
        let var_name = after_open
            .get(2..end)
            .and_then(|tok| tok.split_whitespace().next())
            .unwrap_or_default();
        if let Some(n) = count
            && (var_name == count_var || var_name == "count")
        {
            out.push_str(&n.to_string());
        } else {
            out.push('{');
            out.push_str(var_name);
            out.push('}');
        }
        rest = end
            .checked_add(1)
            .and_then(|idx| after_open.get(idx..))
            .unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// Renders a language token cleanly for the requested locale.
#[must_use]
pub fn lookup(locale: Locale, key: MessageKey) -> String {
    if let Some(tr) = translated_by_id(locale, key.token_id()) {
        return resolve_mf2_template(tr, None, locale);
    }
    let resolved = resolve_mf2_template(key.english(), None, locale);
    format_for_locale(locale, &resolved)
}

/// Renders a countable language token using MF2 plural rules for the requested locale.
#[allow(dead_code)]
#[must_use]
pub fn lookup_with_count(locale: Locale, key: MessageKey, count: i64) -> String {
    if let Some(tr) = translated_by_id(locale, key.token_id()) {
        return resolve_mf2_template(tr, Some(count), locale);
    }
    let resolved = resolve_mf2_template(key.english(), Some(count), locale);
    format_for_locale(locale, &resolved)
}

/// Renders a language token by its identifier for a registered code. `None` when no token has that identifier.
#[must_use]
pub fn lookup_by_id(locale: Locale, token_id: &str) -> Option<String> {
    if let Some(tr) = translated_by_id(locale, token_id) {
        return Some(resolve_mf2_template(tr, None, locale));
    }
    let resolved = resolve_mf2_template(english_by_id(token_id)?, None, locale);
    Some(format_for_locale(locale, &resolved))
}

"#,
    );

    out.push_str("/// Formats an arbitrary base English string under the active locale.\n");
    out.push_str("#[must_use]\n");
    out.push_str("pub fn format_for_locale(locale: Locale, base: &str) -> String {\n");
    out.push_str("    match locale {\n");
    for loc in &bundle.locales {
        match loc.tag.as_str() {
            "en-XA" => {
                let _ = writeln!(
                    out,
                    "        Locale::{} => format!(\"[{{base}} ~~~]\"),",
                    loc.rust_variant
                );
            }
            "ar-XB" => {
                let _ = writeln!(
                    out,
                    "        Locale::{} => format!(\"\\u{{2066}}{{base}}\\u{{2069}}\"),",
                    loc.rust_variant
                );
            }
            "ja-XC" => {
                let _ = writeln!(
                    out,
                    "        Locale::{} => format!(\"「{{base}}」\"),",
                    loc.rust_variant
                );
            }
            _ => {
                let _ = writeln!(
                    out,
                    "        Locale::{} => base.to_owned(),",
                    loc.rust_variant
                );
            }
        }
    }
    out.push_str("    }\n}\n");
}
