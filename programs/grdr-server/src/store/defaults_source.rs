// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Server defaults loading, option catalogue mapping, and source provenance tracking.

use std::collections::BTreeMap;
use std::sync::Arc;

use grdr_comply::{
    PrivacyCeilingProfile, RetentionPreset, parse_privacy_profile, parse_retention_preset,
    retention_preset_str,
};
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_model::{CodedError, IdentityMode};
use grdr_proto::api::surfaces::RetentionStateSummary;
use grdr_proto::common::{ConfigOption, ConfigSchemaOptions, SettingValueSource};
use grdr_wire::defaults::{
    OptionsCatalog, ResolvedDefaults, SelectOptionSpec, ValueSource, load_effective_defaults,
    load_embedded_defaults,
};

use super::surfaces_comply_helpers::comply_to_coded;
use super::surfaces_types::{ComplianceGovernanceState, OperatorConfigSnapshot};

pub(crate) fn load_server_defaults() -> Result<ResolvedDefaults, CodedError> {
    load_effective_defaults().map_err(|err| {
        CodedError::new(
            err.code(),
            err.to_string(),
            "Fix contracts/defaults.toml or the configured defaults override file.",
        )
    })
}

pub(crate) fn default_store_defaults() -> Arc<ResolvedDefaults> {
    Arc::new(load_embedded_defaults().unwrap_or_default())
}

pub(crate) fn option_list_to_proto(options: &[SelectOptionSpec]) -> Vec<ConfigOption> {
    options
        .iter()
        .map(|opt| ConfigOption {
            value: opt.value.clone(),
            label: opt.label.clone(),
            ..Default::default()
        })
        .collect()
}

pub(crate) fn config_options_to_proto(options: &OptionsCatalog) -> ConfigSchemaOptions {
    ConfigSchemaOptions {
        install_profiles: option_list_to_proto(&options.install_profiles),
        capture_levels: option_list_to_proto(&options.capture_levels),
        operator_capture_levels: option_list_to_proto(&options.operator_capture_levels),
        privacy_profiles: option_list_to_proto(&options.privacy_profiles),
        retention_presets: option_list_to_proto(&options.retention_presets),
        release_channels: option_list_to_proto(&options.release_channels),
        residency_zones: option_list_to_proto(&options.residency_zones),
        deployment_key_profiles: option_list_to_proto(&options.deployment_key_profiles),
        ..Default::default()
    }
}

pub(crate) fn validate_option_value(
    allowed: &[SelectOptionSpec],
    raw: &str,
    field: &str,
) -> Result<String, CodedError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if allowed.iter().any(|opt| opt.value == normalized) {
        return Ok(normalized);
    }
    let choices: Vec<&str> = allowed.iter().map(|opt| opt.value.as_str()).collect();
    Err(CodedError::new(
        CODE_INVALID_INPUT,
        format!("Unsupported {field} `{raw}`."),
        format!("Select one of: {}.", choices.join(", ")),
    ))
}

pub(crate) fn parse_preset_list(
    raw: &[String],
    defaults: &ResolvedDefaults,
) -> Result<Vec<RetentionPreset>, CodedError> {
    if raw.is_empty() {
        return Ok(vec![retention_preset_from_defaults(defaults)]);
    }
    raw.iter()
        .map(|item| parse_retention_preset(item).map_err(comply_to_coded))
        .collect()
}

pub(crate) fn identity_mode_from_defaults(defaults: &ResolvedDefaults) -> IdentityMode {
    if defaults
        .config
        .privacy
        .identity_mode
        .trim()
        .eq_ignore_ascii_case("pseudonymous")
        || privacy_profile_from_defaults(defaults) == PrivacyCeilingProfile::WorksCouncil
    {
        IdentityMode::Pseudonymous
    } else {
        IdentityMode::Named
    }
}

pub(crate) fn privacy_profile_from_defaults(defaults: &ResolvedDefaults) -> PrivacyCeilingProfile {
    parse_privacy_profile(&defaults.config.privacy.profile)
        .unwrap_or(PrivacyCeilingProfile::Standard)
}

pub(crate) fn retention_preset_from_defaults(defaults: &ResolvedDefaults) -> RetentionPreset {
    parse_retention_preset(&defaults.config.retention.preset).unwrap_or(RetentionPreset::Default)
}

pub(crate) fn seeded_compliance_sources(
    defaults: &ResolvedDefaults,
) -> BTreeMap<String, ValueSource> {
    let mut map = BTreeMap::new();
    map.insert(
        "privacy.profile".to_owned(),
        defaults.source_of("privacy.profile"),
    );
    map.insert(
        "retention.preset".to_owned(),
        defaults.source_of("retention.preset"),
    );
    map.insert(
        "capture.level".to_owned(),
        defaults.source_of("capture.level"),
    );
    map
}

pub(crate) fn record_compliance_policy_sources(
    comp: &mut ComplianceGovernanceState,
    prev_profile: PrivacyCeilingProfile,
    prev_presets: &[RetentionPreset],
    prev_capture: &str,
) {
    if comp.privacy_profile != prev_profile {
        comp.field_sources
            .insert("privacy.profile".to_owned(), ValueSource::Organisation);
    }
    if comp.presets != prev_presets {
        comp.field_sources
            .insert("retention.preset".to_owned(), ValueSource::Organisation);
    }
    if comp.capture_level != prev_capture
        || comp
            .pending_capture_change
            .as_ref()
            .is_some_and(|p| p.target_capture_level != prev_capture)
    {
        comp.field_sources
            .insert("capture.level".to_owned(), ValueSource::Organisation);
    }
}

pub(crate) fn compliance_setting_sources_proto(
    comp: &ComplianceGovernanceState,
    defaults: &ResolvedDefaults,
    summary: &RetentionStateSummary,
) -> Vec<SettingValueSource> {
    let profile_src = comp
        .field_sources
        .get("privacy.profile")
        .copied()
        .unwrap_or_else(|| defaults.source_of("privacy.profile"));
    let preset_src = comp
        .field_sources
        .get("retention.preset")
        .copied()
        .unwrap_or_else(|| defaults.source_of("retention.preset"));
    let capture_src = comp
        .field_sources
        .get("capture.level")
        .copied()
        .unwrap_or_else(|| defaults.source_of("capture.level"));
    let active_preset = summary.presets.first().cloned().unwrap_or_else(|| {
        retention_preset_str(retention_preset_from_defaults(defaults)).to_owned()
    });
    let ret_window_source = |key: &str| -> ValueSource {
        if preset_src == ValueSource::Organisation
            || active_preset != defaults.config.retention.preset
        {
            ValueSource::Organisation
        } else {
            defaults.source_of(key)
        }
    };

    vec![
        SettingValueSource {
            key: "privacy.profile".to_owned(),
            value: summary.privacy_profile.clone(),
            source: profile_src.as_str().to_owned(),
            ..Default::default()
        },
        SettingValueSource {
            key: "retention.preset".to_owned(),
            value: active_preset.clone(),
            source: preset_src.as_str().to_owned(),
            ..Default::default()
        },
        SettingValueSource {
            key: "capture.level".to_owned(),
            value: summary.capture_level.clone(),
            source: capture_src.as_str().to_owned(),
            ..Default::default()
        },
        SettingValueSource {
            key: "retention.content_days".to_owned(),
            value: summary.content_days.to_string(),
            source: ret_window_source("retention.content_days")
                .as_str()
                .to_owned(),
            ..Default::default()
        },
        SettingValueSource {
            key: "retention.activity_days".to_owned(),
            value: summary.activity_days.to_string(),
            source: ret_window_source("retention.activity_days")
                .as_str()
                .to_owned(),
            ..Default::default()
        },
        SettingValueSource {
            key: "retention.decision_days".to_owned(),
            value: summary.decision_days.to_string(),
            source: ret_window_source("retention.decision_days")
                .as_str()
                .to_owned(),
            ..Default::default()
        },
        SettingValueSource {
            key: "retention.audit_days".to_owned(),
            value: summary.audit_days.to_string(),
            source: ret_window_source("retention.audit_days")
                .as_str()
                .to_owned(),
            ..Default::default()
        },
        SettingValueSource {
            key: "retention.hot_days".to_owned(),
            value: summary.hot_days.to_string(),
            source: ret_window_source("retention.hot_days").as_str().to_owned(),
            ..Default::default()
        },
    ]
}

pub(crate) fn operator_setting_sources_proto(
    op: &OperatorConfigSnapshot,
    defaults: &ResolvedDefaults,
) -> Vec<SettingValueSource> {
    let pick = |key: &str, changed: bool, value: String| {
        let src = if changed {
            ValueSource::Organisation
        } else {
            defaults.source_of(key)
        };
        SettingValueSource {
            key: key.to_owned(),
            value,
            source: src.as_str().to_owned(),
            ..Default::default()
        }
    };
    let revised = op.version > 1;
    vec![
        pick(
            "capture.operator_ceiling",
            revised && op.capture_level != defaults.config.capture.operator_ceiling,
            op.capture_level.clone(),
        ),
        pick(
            "privacy.profile",
            revised && op.privacy_profile != defaults.config.privacy.profile,
            op.privacy_profile.clone(),
        ),
        pick(
            "retention.preset",
            revised && op.retention_preset != defaults.config.retention.preset,
            op.retention_preset.clone(),
        ),
        pick(
            "privacy.otlp_enabled",
            revised && op.otlp_enabled != defaults.config.privacy.otlp_enabled,
            op.otlp_enabled.to_string(),
        ),
        pick(
            "baseline.release_channel",
            revised && op.release_channel != defaults.config.baseline.release_channel,
            op.release_channel.clone(),
        ),
        pick(
            "install.default_residency_zone",
            false,
            defaults.config.install.default_residency_zone.clone(),
        ),
    ]
}

pub(crate) fn coded_store_io(op: &str) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("{op} requires disk-backed EmbeddedStorage."),
        "Initialize server with StorageBackend::Disk.",
    )
}

pub(crate) fn collect_recorded_bases_and_resolve(
    presets: &[RetentionPreset],
    profile: PrivacyCeilingProfile,
    tenant_id: &str,
    caller_basis: Option<&str>,
    defaults: &ResolvedDefaults,
) -> Result<
    (
        BTreeMap<RetentionPreset, String>,
        grdr_comply::RetentionPolicy,
    ),
    CodedError,
> {
    let mut basis_map = BTreeMap::new();
    let mut recorded_updates = BTreeMap::new();
    for p in presets {
        let spec = grdr_comply::preset_spec(*p).map_err(comply_to_coded)?;
        if spec.requires_recorded_basis {
            let Some(basis) = caller_basis else {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    format!(
                        "Preset `{:?}` ({}) requires an explicit recorded legal basis.",
                        spec.preset, spec.clause_id
                    ),
                    "Provide override_legal_basis before enabling this regulated preset.",
                ));
            };
            recorded_updates.insert(*p, basis.to_owned());
            basis_map.insert(*p, basis.to_owned());
        } else {
            let basis = caller_basis.map(str::to_owned).unwrap_or_else(|| {
                super::surfaces_comply_helpers::clean_customer_basis(&spec.legal_basis)
            });
            basis_map.insert(*p, basis);
        }
    }
    let resolved = grdr_comply::resolve_retention_policy_with_defaults(
        &grdr_comply::RetentionProposal {
            organisation: tenant_id.to_owned(),
            presets: presets.to_vec(),
            ceiling_profile: profile,
            legal_basis: basis_map,
            override_legal_basis: caller_basis.map(str::to_owned),
            content_days: None,
            activity_days: None,
            decision_days: None,
            audit_days: None,
            hot_days: None,
        },
        &defaults.config.retention,
    )
    .map_err(comply_to_coded)?;
    Ok((recorded_updates, resolved))
}

impl super::AppState {
    pub async fn compliance_setting_sources(&self, tenant_id: &str) -> Vec<SettingValueSource> {
        let guard = self.inner.read().await;
        match guard.effective_compliance_for(tenant_id) {
            Some(comp) => {
                let summary = super::surfaces_comply_helpers::build_retention_summary(
                    &comp,
                    tenant_id,
                    &guard.defaults.config.retention,
                );
                compliance_setting_sources_proto(&comp, &guard.defaults, &summary)
            }
            None => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use grdr_ports::ProfileKind;
    use grdr_proto::api::surfaces::UpdateCompliancePolicyRequest;
    use grdr_wire::defaults::{DefaultsLoadPaths, load_effective_defaults_from};

    use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
    use crate::store::{AppState, SeedMode, StorageBackend, surfaces_operator::OperatorView};

    struct TempDefaultsDir(PathBuf);

    impl TempDefaultsDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "grdr-server-defaults-{}",
                uuid::Uuid::now_v7().simple()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("mkdir");
            Self(dir)
        }
    }

    impl Drop for TempDefaultsDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn override_file_changes_fresh_server_defaults_and_tracks_sources() {
        let dir = TempDefaultsDir::new();
        let dist_override = dir.0.join("dist-defaults.toml");
        std::fs::write(
            &dist_override,
            concat!(
                "[retention]\npreset = \"eu-ai-act-deployer\"\n",
                "[privacy]\notlp_enabled = false\n",
            ),
        )
        .expect("write dist override");
        let org_override = dir.0.join("org-defaults.toml");
        std::fs::write(
            &org_override,
            concat!(
                "[install]\ndefault_residency_zone = \"uk-london\"\n",
                "[capture]\nlevel = \"metadata-only\"\noperator_ceiling = \"metadata-and-signals\"\n",
                "[baseline]\nrelease_channel = \"canary\"\n",
                "[deployment_key]\ndefault_profile = \"enforced\"\ndefault_wave = \"wave-canary\"\ndefault_max_uses = 25\ndefault_ttl_days = 14\n",
            ),
        )
        .expect("write org override");

        let resolved = load_effective_defaults_from(
            &|_| None,
            &DefaultsLoadPaths {
                distribution_file: Some(&dist_override),
                organisation_file: Some(&org_override),
                install_file: None,
                state_dir: None,
                discover_system: false,
            },
        )
        .expect("load overrides");

        let state = AppState::init_with_boot_defaults(
            ProfileKind::Embedded,
            StorageBackend::Memory,
            SeedMode::Empty,
            Default::default(),
            Some(resolved),
        )
        .expect("server boots with override defaults");

        let (op_state, _) = state
            .get_operator_state(OperatorView::Configuration, "org-default")
            .await
            .expect("operator state");
        let rt = op_state.runtime_config.expect("runtime config");
        assert_eq!(rt.capture_level, "metadata-and-signals");
        assert_eq!(rt.privacy_profile, "standard");
        assert_eq!(rt.retention_preset, "eu-ai-act-deployer");
        assert!(!rt.otlp_enabled);
        assert_eq!(rt.release_channel, "canary");
        assert_eq!(op_state.default_residency_zone, "uk-london");
        assert!(op_state.config_options.is_set());

        let ws = state.get_compliance_workspace("org-default").await;
        let ret = ws.retention.into_option().expect("retention");
        assert_eq!(ret.privacy_profile, "standard");
        assert_eq!(ret.presets, vec!["eu-ai-act-deployer"]);
        assert_eq!(ret.capture_level, "metadata-only");
        let preset_src = ws
            .setting_sources
            .iter()
            .find(|s| s.key == "retention.preset")
            .expect("preset source");
        assert_eq!(preset_src.source, "distribution");
        assert!(ws.config_options.is_set());

        let connect = state
            .connect_config(crate::auth::DEFAULT_TENANT)
            .await
            .expect("connect config");
        assert_eq!(connect.default_key_profile, "enforced");
        assert_eq!(connect.default_key_wave, "wave-canary");
        assert_eq!(connect.default_key_max_uses, 25);
        assert_eq!(connect.default_key_ttl_days, 14);
        assert!(!connect.deployment_key_profile_options.is_empty());

        let auth = AuthContext {
            tenant_id: "org-default".into(),
            principal_id: "dpo@acme.test".into(),
            plane: AuthPlane::Console,
            kind: PrincipalKind::Person,
            roles: vec!["privacy-officer".into()],
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::StepUpVerified,
        };
        let _ = state
            .update_compliance_policy(
                UpdateCompliancePolicyRequest {
                    privacy_profile: "standard".into(),
                    presets: vec!["hipaa".into()],
                    override_legal_basis: Some("45 CFR 164".into()),
                    capture_level: None,
                    ..Default::default()
                },
                &auth,
            )
            .await
            .expect("update compliance preset");
        let sources_after = state.compliance_setting_sources("org-default").await;
        let updated_preset_src = sources_after
            .iter()
            .find(|s| s.key == "retention.preset")
            .expect("updated preset source");
        assert_eq!(updated_preset_src.value, "hipaa");
        assert_eq!(updated_preset_src.source, "organisation");
    }
}
