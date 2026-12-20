// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Embedded starting defaults (`contracts/defaults.toml`) and layered override resolution.

use std::collections::{BTreeMap, BTreeSet};

use crate::capture::CaptureLevel;
use crate::defaults_parse::{
    DefaultsSections, full_key, parse_defaults_sections, parse_toml_bool, parse_toml_string,
    parse_toml_string_array, parse_toml_u32,
};
pub use crate::defaults_types::*;

pub const EMBEDDED_DEFAULTS_TOML: &str = include_str!("../../../contracts/defaults.toml");
const SHIPPED_SOURCE_LABEL: &str = "contracts/defaults.toml";

/// Parses and validates the compiled-in `contracts/defaults.toml`.
pub fn load_embedded_defaults() -> Result<ResolvedDefaults, DefaultsError> {
    resolve_defaults(EMBEDDED_DEFAULTS_TOML, &[])
}

/// Validates and merges shipped defaults with ordered override layers
/// (`distribution < organisation < install`), recording each key's winning `ValueSource`.
pub fn resolve_defaults(
    shipped_src: &str,
    layers: &[DefaultsLayerInput<'_>],
) -> Result<ResolvedDefaults, DefaultsError> {
    let mut merged = parse_defaults_sections(shipped_src, SHIPPED_SOURCE_LABEL, false)?;
    let schema = req_string(&merged, "", "schema")?;
    if schema != DEFAULTS_SCHEMA_V1ALPHA1 {
        return Err(DefaultsError::UnsupportedSchema { found: schema });
    }

    let mut sources: BTreeMap<String, ValueSource> = BTreeMap::new();
    for (section, kv) in &merged {
        for key in kv.keys() {
            sources.insert(full_key(section, key), ValueSource::Shipped);
        }
    }

    for layer in layers {
        let parsed = parse_defaults_sections(layer.src, layer.label, layer.allow_install_extras)?;
        let own_schema = if layer.allow_install_extras {
            INSTALL_SCHEMA_V1ALPHA1
        } else {
            DEFAULTS_SCHEMA_V1ALPHA1
        };
        if let Some(layer_schema) = opt_string(&parsed, "", "schema")?
            && layer_schema != DEFAULTS_SCHEMA_V1ALPHA1
            && layer_schema != own_schema
        {
            return Err(DefaultsError::UnsupportedSchema {
                found: layer_schema,
            });
        }
        let source = layer.kind.source();
        for (section, kv) in parsed {
            if section.is_empty() && kv.contains_key("schema") && kv.len() == 1 {
                continue;
            }
            let target = merged.entry(section.clone()).or_default();
            for (key, pair) in kv {
                if section.is_empty() && key == "schema" {
                    continue;
                }
                sources.insert(full_key(&section, &key), source);
                target.insert(key, pair);
            }
        }
    }

    let config = build_config(&merged)?;
    validate_defaults_config(&config)?;
    Ok(ResolvedDefaults { config, sources })
}

fn build_config(sections: &DefaultsSections) -> Result<DefaultsConfig, DefaultsError> {
    let schema = req_string(sections, "", "schema")?;
    let options = OptionsCatalog {
        install_profiles: parse_option_group(sections, "options.install_profiles")?,
        capture_levels: parse_option_group(sections, "options.capture_levels")?,
        operator_capture_levels: parse_option_group(sections, "options.operator_capture_levels")?,
        privacy_profiles: parse_option_group(sections, "options.privacy_profiles")?,
        retention_presets: parse_option_group(sections, "options.retention_presets")?,
        release_channels: parse_option_group(sections, "options.release_channels")?,
        residency_zones: parse_option_group(sections, "options.residency_zones")?,
        deployment_key_profiles: parse_option_group(sections, "options.deployment_key_profiles")?,
    };
    Ok(DefaultsConfig {
        schema,
        install: InstallDefaults {
            profile: req_string(sections, "install", "profile")?,
            recommended_profile: req_string(sections, "install", "recommended_profile")?,
            first_run: req_string(sections, "install", "first_run")?,
            local_org_id: req_string(sections, "install", "local_org_id")?,
            default_org_id: req_string(sections, "install", "default_org_id")?,
            default_residency_zone: req_string(sections, "install", "default_residency_zone")?,
        },
        capture: CaptureDefaults {
            endpoint_level: req_capture_level(sections, "endpoint_level")?,
            level: req_capture_level(sections, "level")?,
            operator_ceiling: req_capture_level(sections, "operator_ceiling")?,
        },
        retention: RetentionDefaults {
            preset: req_string(sections, "retention", "preset")?,
            content_days: req_u32(sections, "retention", "content_days")?,
            activity_days: req_u32(sections, "retention", "activity_days")?,
            decision_days: req_u32(sections, "retention", "decision_days")?,
            audit_days: req_u32(sections, "retention", "audit_days")?,
            hot_days: req_u32(sections, "retention", "hot_days")?,
            backup_days_max: req_u32(sections, "retention", "backup_days_max")?,
        },
        privacy: PrivacyDefaults {
            profile: req_string(sections, "privacy", "profile")?,
            identity_mode: req_string(sections, "privacy", "identity_mode")?,
            otlp_enabled: req_bool(sections, "privacy", "otlp_enabled")?,
        },
        network: NetworkDefaults {
            mode: req_string(sections, "network", "mode")?,
            updates_enabled: req_bool(sections, "network", "updates_enabled")?,
            update_authority: req_string(sections, "network", "update_authority")?,
        },
        baseline: BaselineDefaults {
            pack_mode: req_string(sections, "baseline", "pack_mode")?,
            detect_mode: req_string(sections, "baseline", "detect_mode")?,
            protected_detect_mode: req_string(sections, "baseline", "protected_detect_mode")?,
            release_channel: req_string(sections, "baseline", "release_channel")?,
        },
        deployment_key: DeploymentKeyDefaults {
            default_profile: req_string(sections, "deployment_key", "default_profile")?,
            default_wave: req_string(sections, "deployment_key", "default_wave")?,
            default_max_uses: req_u32(sections, "deployment_key", "default_max_uses")?,
            default_ttl_days: req_u32(sections, "deployment_key", "default_ttl_days")?,
            max_uses_limit: req_u32(sections, "deployment_key", "max_uses_limit")?,
            max_ttl_days_limit: req_u32(sections, "deployment_key", "max_ttl_days_limit")?,
        },
        options,
    })
}

fn parse_option_group(
    sections: &DefaultsSections,
    section: &str,
) -> Result<Vec<SelectOptionSpec>, DefaultsError> {
    let sec = sections
        .get(section)
        .ok_or_else(|| DefaultsError::MissingKey {
            key: format!("{section}.order"),
        })?;
    let (raw_order, _) = sec.get("order").ok_or_else(|| DefaultsError::MissingKey {
        key: format!("{section}.order"),
    })?;
    let order = parse_toml_string_array(raw_order, &format!("{section}.order"))?;
    if order.is_empty() {
        return Err(DefaultsError::InvalidValue {
            key: format!("{section}.order"),
            reason: "option list must not be empty".into(),
        });
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(order.len());
    for value in order {
        if value.trim().is_empty() || !seen.insert(value.clone()) {
            return Err(DefaultsError::InvalidValue {
                key: format!("{section}.order"),
                reason: format!("empty or duplicate option `{value}`"),
            });
        }
        let key_path = format!("{section}.{value}");
        let (raw_label, _) = sec.get(&value).ok_or_else(|| DefaultsError::MissingKey {
            key: key_path.clone(),
        })?;
        let label = parse_toml_string(raw_label, &key_path)?;
        if label.trim().is_empty() {
            return Err(DefaultsError::InvalidValue {
                key: key_path,
                reason: "option label must not be empty".into(),
            });
        }
        out.push(SelectOptionSpec { value, label });
    }
    Ok(out)
}

fn validate_defaults_config(cfg: &DefaultsConfig) -> Result<(), DefaultsError> {
    if cfg.schema != DEFAULTS_SCHEMA_V1ALPHA1 {
        return Err(DefaultsError::UnsupportedSchema {
            found: cfg.schema.clone(),
        });
    }
    ensure_in_options(
        "install.profile",
        &cfg.install.profile,
        &cfg.options.install_profiles,
    )?;
    ensure_in_options(
        "install.recommended_profile",
        &cfg.install.recommended_profile,
        &cfg.options.install_profiles,
    )?;
    ensure_enum(
        "install.first_run",
        &cfg.install.first_run,
        &["prompt", "protect", "user"],
    )?;
    ensure_non_empty("install.local_org_id", &cfg.install.local_org_id)?;
    ensure_non_empty("install.default_org_id", &cfg.install.default_org_id)?;
    ensure_in_options(
        "install.default_residency_zone",
        &cfg.install.default_residency_zone,
        &cfg.options.residency_zones,
    )?;
    ensure_in_options(
        "capture.level",
        cfg.capture.level.as_str(),
        &cfg.options.capture_levels,
    )?;
    ensure_in_options(
        "capture.operator_ceiling",
        cfg.capture.operator_ceiling.as_str(),
        &cfg.options.operator_capture_levels,
    )?;
    for (key, group) in [
        ("options.capture_levels", &cfg.options.capture_levels),
        (
            "options.operator_capture_levels",
            &cfg.options.operator_capture_levels,
        ),
    ] {
        for option in group {
            ensure_capture_level(key, &option.value)?;
        }
    }
    ensure_in_options(
        "retention.preset",
        &cfg.retention.preset,
        &cfg.options.retention_presets,
    )?;
    validate_retention(&cfg.retention)?;
    ensure_in_options(
        "privacy.profile",
        &cfg.privacy.profile,
        &cfg.options.privacy_profiles,
    )?;
    ensure_enum(
        "privacy.identity_mode",
        &cfg.privacy.identity_mode,
        &["named", "pseudonymous"],
    )?;
    ensure_enum("network.mode", &cfg.network.mode, &["standard", "isolated"])?;
    ensure_enum(
        "network.update_authority",
        &cfg.network.update_authority,
        &["self", "managed", "image"],
    )?;
    ensure_non_empty("baseline.pack_mode", &cfg.baseline.pack_mode)?;
    ensure_enum(
        "baseline.detect_mode",
        &cfg.baseline.detect_mode,
        &["off", "watch", "ask", "block"],
    )?;
    ensure_enum(
        "baseline.protected_detect_mode",
        &cfg.baseline.protected_detect_mode,
        &["off", "watch", "ask", "block"],
    )?;
    ensure_in_options(
        "baseline.release_channel",
        &cfg.baseline.release_channel,
        &cfg.options.release_channels,
    )?;
    validate_deployment_key(cfg)?;
    Ok(())
}

fn validate_retention(r: &RetentionDefaults) -> Result<(), DefaultsError> {
    if r.hot_days == 0 || r.activity_days == 0 || r.decision_days == 0 || r.backup_days_max == 0 {
        return Err(DefaultsError::InvalidValue {
            key: "retention".into(),
            reason: "hot_days, activity_days, decision_days, and backup_days_max must be > 0"
                .into(),
        });
    }
    if r.hot_days > r.activity_days {
        return Err(DefaultsError::InvalidValue {
            key: "retention.hot_days".into(),
            reason: format!(
                "hot_days ({}) cannot exceed activity_days ({})",
                r.hot_days, r.activity_days
            ),
        });
    }
    if r.activity_days > r.decision_days {
        return Err(DefaultsError::InvalidValue {
            key: "retention.activity_days".into(),
            reason: format!(
                "activity_days ({}) cannot exceed decision_days ({})",
                r.activity_days, r.decision_days
            ),
        });
    }
    if r.content_days > r.activity_days {
        return Err(DefaultsError::InvalidValue {
            key: "retention.content_days".into(),
            reason: format!(
                "content_days ({}) cannot exceed activity_days ({})",
                r.content_days, r.activity_days
            ),
        });
    }
    Ok(())
}

fn validate_deployment_key(cfg: &DefaultsConfig) -> Result<(), DefaultsError> {
    let dk = &cfg.deployment_key;
    ensure_in_options(
        "deployment_key.default_profile",
        &dk.default_profile,
        &cfg.options.deployment_key_profiles,
    )?;
    ensure_non_empty("deployment_key.default_wave", &dk.default_wave)?;
    if dk.max_uses_limit == 0 || dk.default_max_uses == 0 || dk.default_max_uses > dk.max_uses_limit
    {
        return Err(DefaultsError::InvalidValue {
            key: "deployment_key.default_max_uses".into(),
            reason: "default_max_uses must be in 1..=max_uses_limit".into(),
        });
    }
    if dk.max_ttl_days_limit == 0
        || dk.default_ttl_days == 0
        || dk.default_ttl_days > dk.max_ttl_days_limit
    {
        return Err(DefaultsError::InvalidValue {
            key: "deployment_key.default_ttl_days".into(),
            reason: "default_ttl_days must be in 1..=max_ttl_days_limit".into(),
        });
    }
    Ok(())
}

fn ensure_in_options(
    key: &str,
    val: &str,
    options: &[SelectOptionSpec],
) -> Result<(), DefaultsError> {
    if options.iter().any(|opt| opt.value == val) {
        Ok(())
    } else {
        Err(DefaultsError::InvalidValue {
            key: key.to_owned(),
            reason: format!("`{val}` is not present in declared schema options"),
        })
    }
}

fn ensure_enum(key: &str, val: &str, allowed: &[&str]) -> Result<(), DefaultsError> {
    if allowed.contains(&val) {
        Ok(())
    } else {
        Err(DefaultsError::InvalidValue {
            key: key.to_owned(),
            reason: format!("unsupported value `{val}` (expected one of {allowed:?})"),
        })
    }
}

fn ensure_capture_level(key: &str, val: &str) -> Result<(), DefaultsError> {
    parse_capture_level(key, val).map(|_| ())
}

fn parse_capture_level(key: &str, val: &str) -> Result<CaptureLevel, DefaultsError> {
    CaptureLevel::from_name(val).ok_or_else(|| DefaultsError::InvalidValue {
        key: key.to_owned(),
        reason: format!("`{val}` is not a capture level of capture.toml"),
    })
}

fn req_capture_level(
    sections: &DefaultsSections,
    key: &str,
) -> Result<CaptureLevel, DefaultsError> {
    let raw = req_string(sections, "capture", key)?;
    parse_capture_level(&full_key("capture", key), &raw)
}

fn ensure_non_empty(key: &str, val: &str) -> Result<(), DefaultsError> {
    if val.trim().is_empty() {
        Err(DefaultsError::InvalidValue {
            key: key.to_owned(),
            reason: "must not be empty".into(),
        })
    } else {
        Ok(())
    }
}

fn req_raw<'a>(
    sections: &'a DefaultsSections,
    section: &str,
    key: &str,
) -> Result<&'a str, DefaultsError> {
    sections
        .get(section)
        .and_then(|sec| sec.get(key))
        .map(|(v, _)| v.as_str())
        .ok_or_else(|| DefaultsError::MissingKey {
            key: full_key(section, key),
        })
}

fn opt_string(
    sections: &DefaultsSections,
    section: &str,
    key: &str,
) -> Result<Option<String>, DefaultsError> {
    match sections.get(section).and_then(|sec| sec.get(key)) {
        Some((raw, _)) => parse_toml_string(raw, &full_key(section, key)).map(Some),
        None => Ok(None),
    }
}

fn req_string(
    sections: &DefaultsSections,
    section: &str,
    key: &str,
) -> Result<String, DefaultsError> {
    let raw = req_raw(sections, section, key)?;
    parse_toml_string(raw, &full_key(section, key))
}

fn req_bool(sections: &DefaultsSections, section: &str, key: &str) -> Result<bool, DefaultsError> {
    let raw = req_raw(sections, section, key)?;
    parse_toml_bool(raw, &full_key(section, key))
}

fn req_u32(sections: &DefaultsSections, section: &str, key: &str) -> Result<u32, DefaultsError> {
    let raw = req_raw(sections, section, key)?;
    parse_toml_u32(raw, &full_key(section, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_defaults_parse_and_validate() {
        let resolved = load_embedded_defaults().expect("embedded defaults.toml must validate");
        assert_eq!(resolved.config.install.profile, "user");
        assert_eq!(resolved.config.install.recommended_profile, "protected");
        assert_eq!(resolved.config.retention.decision_days, 396);
        assert_eq!(resolved.config.retention.activity_days, 90);
        assert_eq!(resolved.config.retention.hot_days, 30);
        assert_eq!(
            resolved.source_of("retention.decision_days"),
            ValueSource::Shipped
        );
        assert_eq!(resolved.config.options.retention_presets.len(), 7);
    }

    #[test]
    fn the_install_layer_accepts_its_own_schema_and_no_other_layer_does() {
        let install = "schema = \"grdr.install.v1alpha1\"\n[install]\nprofile = \"protected\"\n";
        let layer = |kind, allow_install_extras| DefaultsLayerInput {
            kind,
            label: "layer.toml",
            src: install,
            allow_install_extras,
        };
        let resolved = resolve_defaults(
            EMBEDDED_DEFAULTS_TOML,
            &[layer(DefaultLayerKind::Install, true)],
        )
        .expect("the install layer names the install schema");
        assert_eq!(resolved.config.install.profile, "protected");
        let refused = resolve_defaults(
            EMBEDDED_DEFAULTS_TOML,
            &[layer(DefaultLayerKind::Organisation, false)],
        );
        assert!(matches!(
            refused,
            Err(DefaultsError::UnsupportedSchema { .. })
        ));
    }

    #[test]
    fn layer_precedence_tracks_winning_sources_across_shipped_dist_org_install() {
        let dist = "[privacy]\nprofile = \"works-council\"\n[retention]\npreset = \"eu-ai-act-deployer\"\n";
        let org = "[retention]\ndecision_days = 730\n";
        let install = "origin = \"https://example.invalid\"\ninstall_profile = \"protected\"\n[network]\nmode = \"isolated\"\n";

        let resolved = resolve_defaults(
            EMBEDDED_DEFAULTS_TOML,
            &[
                DefaultsLayerInput {
                    kind: DefaultLayerKind::Distribution,
                    label: "dist.toml",
                    src: dist,
                    allow_install_extras: false,
                },
                DefaultsLayerInput {
                    kind: DefaultLayerKind::Organisation,
                    label: "org.toml",
                    src: org,
                    allow_install_extras: false,
                },
                DefaultsLayerInput {
                    kind: DefaultLayerKind::Install,
                    label: "install.toml",
                    src: install,
                    allow_install_extras: true,
                },
            ],
        )
        .expect("layered resolution succeeds");

        assert_eq!(resolved.config.privacy.profile, "works-council");
        assert_eq!(
            resolved.source_of("privacy.profile"),
            ValueSource::Distribution
        );
        assert_eq!(resolved.config.retention.preset, "eu-ai-act-deployer");
        assert_eq!(
            resolved.source_of("retention.preset"),
            ValueSource::Distribution
        );
        assert_eq!(resolved.config.retention.decision_days, 730);
        assert_eq!(
            resolved.source_of("retention.decision_days"),
            ValueSource::Organisation
        );
        assert_eq!(resolved.config.install.profile, "protected");
        assert_eq!(resolved.source_of("install.profile"), ValueSource::Install);
        assert_eq!(resolved.config.network.mode, "isolated");
        assert_eq!(resolved.source_of("network.mode"), ValueSource::Install);
        assert_eq!(resolved.source_of("capture.level"), ValueSource::Shipped);
    }

    #[test]
    fn rejects_invalid_schema_missing_keys_and_bad_bounds() {
        assert!(matches!(
            resolve_defaults(
                &EMBEDDED_DEFAULTS_TOML.replace("grdr.defaults.v1alpha1", "grdr.defaults.v999"),
                &[]
            ),
            Err(DefaultsError::UnsupportedSchema { .. })
        ));
        assert!(matches!(
            resolve_defaults(
                &EMBEDDED_DEFAULTS_TOML.replace("decision_days = 396", ""),
                &[]
            ),
            Err(DefaultsError::MissingKey { .. })
        ));
        let bad_layer = DefaultsLayerInput {
            kind: DefaultLayerKind::Install,
            label: "bad.toml",
            src: "[retention]\nhot_days = 999\nactivity_days = 30\n",
            allow_install_extras: false,
        };
        assert!(matches!(
            resolve_defaults(EMBEDDED_DEFAULTS_TOML, &[bad_layer]),
            Err(DefaultsError::InvalidValue { .. })
        ));
        let unknown_key_layer = DefaultsLayerInput {
            kind: DefaultLayerKind::Organisation,
            label: "typo.toml",
            src: "[retention]\nhot_dayz = 10\n",
            allow_install_extras: false,
        };
        assert!(matches!(
            resolve_defaults(EMBEDDED_DEFAULTS_TOML, &[unknown_key_layer]),
            Err(DefaultsError::Parse { .. })
        ));
    }

    #[test]
    fn capture_defaults_name_levels_of_the_capture_file_only() {
        let shipped = load_embedded_defaults().expect("shipped defaults");
        assert_eq!(shipped.config.capture.level, CaptureLevel::Metadata);
        assert_eq!(
            shipped.config.capture.operator_ceiling,
            CaptureLevel::FullContent
        );
        for stale in ["structural", "metadata-only", "content-grant-only"] {
            let bad = EMBEDDED_DEFAULTS_TOML.replace(
                "endpoint_level = \"metadata\"",
                &format!("endpoint_level = \"{stale}\""),
            );
            assert!(
                matches!(
                    resolve_defaults(&bad, &[]),
                    Err(DefaultsError::InvalidValue { ref key, .. }) if key == "capture.endpoint_level"
                ),
                "{stale}"
            );
        }
        let off_list = DefaultsLayerInput {
            kind: DefaultLayerKind::Organisation,
            label: "org.toml",
            src: "[capture]\nlevel = \"full_content\"\n",
            allow_install_extras: false,
        };
        assert!(matches!(
            resolve_defaults(EMBEDDED_DEFAULTS_TOML, &[off_list]),
            Err(DefaultsError::InvalidValue { .. })
        ));
    }

    fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    fn non_test_prefix(src: &str) -> &str {
        src.split("\n#[cfg(test)]").next().unwrap_or(src)
    }

    #[test]
    fn invariant_single_retention_parser_and_no_program_retention_literals() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root");

        let mut program_rs = Vec::new();
        collect_rs_files(&root.join("programs"), &mut program_rs);
        let forbidden = [
            concat!("hot_days: ", "30"),
            concat!("activity_days: ", "184"),
            concat!("decision_days: ", "396"),
            concat!("activity_days: ", "90"),
        ];
        for path in &program_rs {
            let name = path.to_string_lossy();
            if name.contains("test") {
                continue;
            }
            let raw = std::fs::read_to_string(path).expect("read rs");
            let live = non_test_prefix(&raw);
            for needle in forbidden {
                assert!(
                    !live.contains(needle),
                    "forbidden hardcoded retention literal `{needle}` in non-test code: {name}"
                );
            }
        }

        let mut all_rs = Vec::new();
        collect_rs_files(&root.join("crates"), &mut all_rs);
        all_rs.extend(program_rs);
        let mut parser_defs = Vec::new();
        for path in all_rs {
            let raw = std::fs::read_to_string(&path).expect("read rs");
            let live = non_test_prefix(&raw);
            if live.contains("fn parse_op_preset") || live.contains("fn parse_retention_preset") {
                parser_defs.push(path.to_string_lossy().into_owned());
            }
        }
        assert_eq!(
            parser_defs.len(),
            1,
            "expected exactly one retention preset parser, found: {parser_defs:?}"
        );
        assert!(
            parser_defs[0]
                .replace('\\', "/")
                .ends_with("crates/grdr-comply/src/retention_names.rs"),
            "unexpected parser location: {parser_defs:?}"
        );
    }
}
