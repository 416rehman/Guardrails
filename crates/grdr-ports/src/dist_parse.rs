// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Strict zero-dependency TOML parser for `deploy/release/dist.toml`.

use std::collections::BTreeSet;

use grdr_model::CodedError;

use crate::dist::{DistManifest, DistUpdateSource, cfg_err};
use crate::dist_signing::SigningFields;
use crate::dist_target::validate_target_template;
use crate::dist_toml::{
    array_brackets_balanced, parse_bool, parse_str, parse_str_array, parse_u32, strip_comment,
};
use crate::dist_trust::TrustFields;

#[derive(Clone, Copy)]
enum Section {
    Root,
    Endpoints,
    Registries,
    Trust,
    Updates,
    UpdateSource,
    Signing,
    Links,
    Adapters,
}

#[derive(Clone, Copy)]
enum FieldKind {
    Str,
    Bool,
    U32,
    StrArray,
}

#[derive(Default)]
struct DistUpdateSourceDraft {
    id: Option<String>,
    role: Option<String>,
    uri: Option<String>,
    priority: Option<u32>,
    immutable_cache: Option<bool>,
    target_template: Option<String>,
}

impl Section {
    fn tag(self) -> &'static str {
        match self {
            Self::Root => "",
            Self::Endpoints => "endpoints",
            Self::Registries => "registries",
            Self::Trust => "trust",
            Self::Updates => "updates",
            Self::UpdateSource => "updates.sources",
            Self::Signing => "signing",
            Self::Links => "links",
            Self::Adapters => "adapters",
        }
    }
}

impl DistUpdateSourceDraft {
    fn set(&mut self, field: &str, val: &str, line_no: usize) -> Result<(), CodedError> {
        match field {
            "id" => self.id = Some(parse_str(val, line_no)?),
            "role" => self.role = Some(parse_str(val, line_no)?),
            "uri" => self.uri = Some(parse_str(val, line_no)?),
            "priority" => self.priority = Some(parse_u32(val, line_no)?),
            "immutable_cache" => self.immutable_cache = Some(parse_bool(val, line_no)?),
            "target_template" => {
                let template = parse_str(val, line_no)?;
                validate_target_template(&template)?;
                self.target_template = Some(template);
            }
            _ => {}
        }
        Ok(())
    }

    fn finish(self, line_no: usize) -> Result<DistUpdateSource, CodedError> {
        Ok(DistUpdateSource {
            id: req(self.id, &format!("updates.sources[{line_no}].id"))?,
            role: req(self.role, &format!("updates.sources[{line_no}].role"))?,
            uri: req(self.uri, &format!("updates.sources[{line_no}].uri"))?,
            priority: self.priority.unwrap_or(100),
            immutable_cache: self.immutable_cache.unwrap_or(false),
            target_template: self.target_template,
        })
    }
}

pub(crate) fn parse_dist_manifest_toml(raw: &str) -> Result<DistManifest, CodedError> {
    let mut section = Section::Root;
    let mut seen_sections: BTreeSet<&'static str> = BTreeSet::new();
    let mut section_keys: BTreeSet<String> = BTreeSet::new();

    let mut schema: Option<String> = None;
    let mut brand_manifest: Option<String> = None;
    let mut channel_default: Option<String> = None;
    let mut phone_home: Option<bool> = None;
    let mut release_manifest_schema: Option<String> = None;
    let mut compatibility_matrix: Option<String> = None;
    let mut tier1_adapters: Option<Vec<String>> = None;
    let mut contrib_adapters: Option<Vec<String>> = None;
    let mut trust = TrustFields::default();
    let mut signing = SigningFields::default();
    let mut update_sources: Vec<DistUpdateSource> = Vec::new();
    let mut current_source: Option<DistUpdateSourceDraft> = None;
    let mut last_line_no: usize = 0;

    let mut lines = raw.lines().enumerate().peekable();
    while let Some((idx, raw_line)) = lines.next() {
        let line_no = idx.saturating_add(1);
        last_line_no = line_no;
        let clean = strip_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }
        if clean.starts_with('[') {
            if let Some(draft) = current_source.take() {
                update_sources.push(draft.finish(line_no)?);
            }
            section = parse_section(clean, line_no, &mut seen_sections)?;
            if matches!(section, Section::UpdateSource) {
                current_source = Some(DistUpdateSourceDraft::default());
            }
            section_keys.clear();
            continue;
        }
        let Some((k_raw, v_raw)) = clean.split_once('=') else {
            return Err(cfg_err(format!(
                "dist.toml line {line_no}: expected `key = value` statement"
            )));
        };
        let key = k_raw.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(cfg_err(format!(
                "dist.toml line {line_no}: invalid key `{key}`"
            )));
        }
        if !section_keys.insert(key.to_owned()) {
            return Err(cfg_err(format!(
                "dist.toml line {line_no}: duplicate key `{key}` in section `{}`",
                section.tag()
            )));
        }

        let mut val_buf = v_raw.trim().to_owned();
        if val_buf.starts_with('[') && !array_brackets_balanced(&val_buf) {
            for (next_idx, next_raw) in lines.by_ref() {
                last_line_no = next_idx.saturating_add(1);
                let next_clean = strip_comment(next_raw).trim();
                if next_clean.is_empty() {
                    continue;
                }
                val_buf.push(' ');
                val_buf.push_str(next_clean);
                if array_brackets_balanced(&val_buf) {
                    break;
                }
            }
            if !array_brackets_balanced(&val_buf) {
                return Err(cfg_err(format!(
                    "dist.toml line {line_no}: unterminated array value for `{key}`"
                )));
            }
        }

        match (section, key) {
            (Section::Root, "schema") => schema = Some(parse_str(&val_buf, line_no)?),
            (Section::Root, "brand_manifest") => {
                brand_manifest = Some(parse_str(&val_buf, line_no)?)
            }
            (Section::Root, "channel_default") => {
                channel_default = Some(parse_str(&val_buf, line_no)?)
            }
            (Section::Root, "phone_home") => phone_home = Some(parse_bool(&val_buf, line_no)?),
            (Section::Links, "release_manifest_schema") => {
                release_manifest_schema = Some(parse_str(&val_buf, line_no)?)
            }
            (Section::Links, "compatibility_matrix") => {
                compatibility_matrix = Some(parse_str(&val_buf, line_no)?)
            }
            (Section::Adapters, "tier1") => {
                tier1_adapters = Some(parse_str_array(&val_buf, line_no)?)
            }
            (Section::Adapters, "contrib") => {
                contrib_adapters = Some(parse_str_array(&val_buf, line_no)?)
            }
            (Section::Trust, field) if TrustFields::accepts(field) => {
                trust.set(field, &val_buf, line_no)?
            }
            (Section::Signing, field) if SigningFields::accepts(field) => {
                signing.set(field, parse_str(&val_buf, line_no)?)
            }
            (Section::UpdateSource, field) => {
                validate_known_dist_field(section, key, &val_buf, line_no)?;
                if let Some(draft) = current_source.as_mut() {
                    draft.set(field, &val_buf, line_no)?;
                }
            }
            _ => validate_known_dist_field(section, key, &val_buf, line_no)?,
        }
    }
    if let Some(draft) = current_source.take() {
        update_sources.push(draft.finish(last_line_no)?);
    }

    Ok(DistManifest {
        schema: req(schema, "schema")?,
        brand_manifest: req(brand_manifest, "brand_manifest")?,
        channel_default: req(channel_default, "channel_default")?,
        phone_home: req(phone_home, "phone_home")?,
        release_manifest_schema: req(release_manifest_schema, "links.release_manifest_schema")?,
        compatibility_matrix: req(compatibility_matrix, "links.compatibility_matrix")?,
        tier1_adapters: req(tier1_adapters, "adapters.tier1")?,
        contrib_adapters: contrib_adapters.unwrap_or_default(),
        trust: trust.finish()?,
        signing: signing.finish()?,
        update_sources,
    })
}

fn parse_section(
    clean: &str,
    line_no: usize,
    seen_sections: &mut BTreeSet<&'static str>,
) -> Result<Section, CodedError> {
    if clean.starts_with("[[") {
        let Some(name) = clean
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
            .map(str::trim)
        else {
            return Err(cfg_err(format!(
                "dist.toml line {line_no}: malformed table array `{clean}`"
            )));
        };
        return match name {
            "updates.sources" => Ok(Section::UpdateSource),
            _ => Err(cfg_err(format!(
                "dist.toml line {line_no}: unknown table array `[[{name}]]`"
            ))),
        };
    }
    let Some(hdr) = clean
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
    else {
        return Err(cfg_err(format!(
            "dist.toml line {line_no}: malformed section `{clean}`"
        )));
    };
    let next = match hdr {
        "endpoints" => Section::Endpoints,
        "registries" => Section::Registries,
        "trust" => Section::Trust,
        "updates" => Section::Updates,
        "signing" => Section::Signing,
        "links" => Section::Links,
        "adapters" => Section::Adapters,
        _ => {
            return Err(cfg_err(format!(
                "dist.toml line {line_no}: unknown section `[{hdr}]`"
            )));
        }
    };
    if !seen_sections.insert(next.tag()) {
        return Err(cfg_err(format!(
            "dist.toml line {line_no}: duplicate section `[{hdr}]`"
        )));
    }
    Ok(next)
}

fn validate_known_dist_field(
    section: Section,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), CodedError> {
    let kind = match (section, key) {
        (
            Section::Endpoints,
            "release_origin"
            | "tuf_metadata_origin"
            | "mirror_cdn_origin"
            | "docs_origin"
            | "status_origin"
            | "enrol_origin"
            | "telemetry_origin",
        )
        | (
            Section::Registries,
            "container" | "helm_oci" | "crate" | "apt" | "rpm" | "winget" | "homebrew_tap",
        )
        | (Section::Trust, "mode" | "initial_root_path" | "trusted_root_path")
        | (Section::Updates, "default_authority" | "default_policy")
        | (Section::UpdateSource, "id" | "role" | "uri" | "target_template")
        | (Section::Links, "limits")
        | (Section::Adapters, "contrib_policy") => FieldKind::Str,
        (Section::Trust, "require_slsa_provenance" | "post_quantum_hybrid_ready")
        | (Section::UpdateSource, "immutable_cache")
        | (Section::Links, "airgap_supported") => FieldKind::Bool,
        (Section::Updates, "mirror_lag_hours" | "timestamp_max_stale_s")
        | (Section::UpdateSource, "priority") => FieldKind::U32,
        (Section::Trust, "signature_algorithms") | (Section::Updates, "authorities") => {
            FieldKind::StrArray
        }
        _ => {
            return Err(cfg_err(format!(
                "dist.toml line {line_no}: unknown key `{key}` in section `{}`",
                section.tag()
            )));
        }
    };
    match kind {
        FieldKind::Str => {
            let _ = parse_str(val, line_no)?;
        }
        FieldKind::Bool => {
            let _ = parse_bool(val, line_no)?;
        }
        FieldKind::U32 => {
            let _ = parse_u32(val, line_no)?;
        }
        FieldKind::StrArray => {
            let _ = parse_str_array(val, line_no)?;
        }
    }
    Ok(())
}

fn req<T>(opt: Option<T>, field: &str) -> Result<T, CodedError> {
    opt.ok_or_else(|| cfg_err(format!("missing required dist.toml field `{field}`")))
}
