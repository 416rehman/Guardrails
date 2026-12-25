// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The organisation's setup checklist. The steps come from `contracts/interface/setup.toml`;
//! each is done only when a stored record shows its fact, never by default.

use std::sync::OnceLock;

use grdr_model::{Device, InstallProfile};
use grdr_schema::setup::{FactReading, SetupFact, SetupLists, SetupPersona};

use super::AppState;

/// One resolved step, shaped for the overview and first-run responses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SetupStepView {
    pub id: String,
    pub label: String,
    pub done: bool,
    pub detail: String,
    pub action: String,
}

/// What the stored records say about one organisation.
pub(crate) struct OrgSetupInputs<'a> {
    pub devices: &'a [Device],
    pub target_profile: Option<InstallProfile>,
    pub mode_confirmed: bool,
    pub enabled_rules: usize,
    pub approval_method: FactReading,
}

fn lists() -> Option<&'static SetupLists> {
    static LISTS: OnceLock<Option<SetupLists>> = OnceLock::new();
    LISTS
        .get_or_init(|| match SetupLists::embedded() {
            Ok(lists) => Some(lists),
            Err(err) => {
                tracing::error!(error = %err, "The setup list could not be read");
                None
            }
        })
        .as_ref()
}

fn reading(met: bool) -> FactReading {
    if met {
        FactReading::Met
    } else {
        FactReading::Unmet
    }
}

fn read_fact(inputs: &OrgSetupInputs<'_>, fact: SetupFact) -> FactReading {
    let reported = !inputs.devices.is_empty();
    match fact {
        SetupFact::DeviceInventoryReported => reading(reported),
        SetupFact::PolicyReachedDevice => reading(reported && inputs.enabled_rules > 0),
        SetupFact::TargetModeConfirmed => reading(inputs.mode_confirmed),
        SetupFact::DevicesRunTargetMode => match inputs.target_profile {
            None => FactReading::NotChecked,
            Some(target) => reading(
                inputs.mode_confirmed
                    && reported
                    && inputs.devices.iter().all(|d| d.install_profile == target),
            ),
        },
        SetupFact::HookCanaryFired => reading(inputs.devices.iter().any(|d| d.hook_effective)),
        SetupFact::ApprovalMethodEnrolled => inputs.approval_method,
    }
}

fn text(token: &str) -> String {
    grdr_strings::english_by_id(token)
        .unwrap_or(token)
        .to_owned()
}

pub(crate) fn organisation_steps(inputs: &OrgSetupInputs<'_>) -> Vec<SetupStepView> {
    let Some(lists) = lists() else {
        return Vec::new();
    };
    lists
        .resolve(SetupPersona::Organisation, |fact| read_fact(inputs, fact))
        .into_iter()
        .map(|step| SetupStepView {
            id: step.decl.id.clone(),
            label: text(&step.decl.title),
            done: step.reading == FactReading::Met,
            detail: text(step.detail_token()),
            action: step.decl.action.clone().unwrap_or_default(),
        })
        .collect()
}

impl AppState {
    /// Whether anyone in the organisation has enrolled a passkey to approve with.
    pub(crate) fn approval_method_reading(&self, org_id: &str) -> FactReading {
        crate::bff::passkeys::tenant_passkey_reading(&self.kv, org_id)
    }
}

#[cfg(test)]
mod tests {
    use grdr_model::InstallProfile;
    use grdr_proto::api::surfaces::CompleteFirstRunRequest;
    use grdr_schema::setup::{SetupLists, SetupPersona};
    use jiff::Timestamp;

    use super::*;
    use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
    use crate::store::StorageBackend;

    const ROUTES_JSON: &str = include_str!("../../../../contracts/interface/generated/routes.json");

    fn device(profile: InstallProfile, hook: bool) -> Device {
        Device {
            id: "dev-1".into(),
            hostname: "host-1".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            install_profile: profile,
            daemon_version: "0.1.0".into(),
            online: true,
            hook_effective: hook,
            agents: vec![],
            mcp_servers: vec![],
            artifacts: vec![],
            user_id: None,
            user_display: None,
            last_seen: Timestamp::now(),
            public_key: None,
            last_refusal: None,
        }
    }

    fn inputs(devices: &[Device]) -> OrgSetupInputs<'_> {
        OrgSetupInputs {
            devices,
            target_profile: Some(InstallProfile::Protected),
            mode_confirmed: false,
            enabled_rules: 3,
            approval_method: FactReading::Unmet,
        }
    }

    fn done_ids(steps: &[SetupStepView]) -> Vec<&str> {
        steps
            .iter()
            .filter(|s| s.done)
            .map(|s| s.id.as_str())
            .collect()
    }

    fn auth() -> AuthContext {
        AuthContext {
            principal_id: "owner".to_owned(),
            tenant_id: "org-default".to_owned(),
            plane: AuthPlane::Console,
            kind: PrincipalKind::Person,
            roles: vec!["owner".to_owned()],
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::StepUpVerified,
        }
    }

    #[test]
    fn no_step_is_done_with_no_devices_even_when_rules_exist() {
        let steps = organisation_steps(&inputs(&[]));
        assert!(!steps.is_empty());
        assert!(done_ids(&steps).is_empty());
    }

    #[test]
    fn a_step_turns_done_only_with_its_own_fact() {
        let devices = [device(InstallProfile::User, false)];
        let steps = organisation_steps(&inputs(&devices));
        assert_eq!(done_ids(&steps), ["enrol-devices", "policy-reached"]);
    }

    #[test]
    fn devices_must_report_the_confirmed_mode_before_that_step_is_done() {
        let mut ready = inputs(&[]);
        let behind = [device(InstallProfile::User, true)];
        ready.devices = &behind;
        ready.mode_confirmed = true;
        let steps = organisation_steps(&ready);
        assert!(done_ids(&steps).contains(&"confirm-mode"));
        assert!(!done_ids(&steps).contains(&"devices-run-mode"));

        let running = [device(InstallProfile::Protected, true)];
        ready.devices = &running;
        let steps = organisation_steps(&ready);
        assert!(done_ids(&steps).contains(&"devices-run-mode"));
        assert!(done_ids(&steps).contains(&"prove-hook"));
    }

    #[test]
    fn an_unreadable_approval_store_is_never_drawn_as_done() {
        let mut unread = inputs(&[]);
        unread.approval_method = FactReading::NotChecked;
        assert!(!done_ids(&organisation_steps(&unread)).contains(&"approval-method"));
        unread.approval_method = FactReading::Met;
        assert!(done_ids(&organisation_steps(&unread)).contains(&"approval-method"));
    }

    #[test]
    fn server_steps_use_the_declared_ids_and_real_text() {
        let steps = organisation_steps(&inputs(&[]));
        let lists = SetupLists::embedded().expect("setup list");
        let declared: Vec<&str> = lists
            .steps(SetupPersona::Organisation)
            .iter()
            .map(|s| s.id.as_str())
            .collect();
        let served: Vec<&str> = steps.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(served, declared);
        for step in &steps {
            assert!(!step.label.contains('.'), "{} shows a bare token", step.id);
            assert!(!step.detail.contains("common.setup"), "{}", step.id);
            assert!(!step.detail.contains("cargo run"), "{}", step.id);
        }
    }

    #[test]
    fn every_declared_action_is_a_console_route() {
        let routes: serde_json::Value = serde_json::from_str(ROUTES_JSON).expect("routes json");
        let ids: Vec<&str> = routes
            .as_array()
            .expect("route list")
            .iter()
            .filter(|r| r["realm"] == "console")
            .filter_map(|r| r["id"].as_str())
            .collect();
        let lists = SetupLists::embedded().expect("setup list");
        for step in lists.steps(SetupPersona::Organisation) {
            let action = step.action.as_deref().expect("organisation steps act");
            assert!(ids.contains(&action), "{action} is not a console route");
        }
    }

    #[tokio::test]
    async fn a_fresh_server_reports_no_completed_step_anywhere() {
        let state = AppState::init(StorageBackend::Memory, false).expect("state");
        let overview = state.overview("org-default").await.expect("overview");
        assert!(!overview.setup_steps.is_empty());
        assert!(overview.setup_steps.iter().all(|s| !s.done));
        let workspace = state.get_compliance_workspace("org-default").await;
        let first_run = workspace.first_run.expect("first run");
        assert!(first_run.steps.iter().all(|s| !s.done));
        let ids = |steps: &[grdr_proto::api::overview::SetupStep]| {
            steps.iter().map(|s| s.id.clone()).collect::<Vec<_>>()
        };
        let overview_ids: Vec<String> = overview.setup_steps.iter().map(|s| s.id.clone()).collect();
        assert_eq!(overview_ids, ids(&first_run.steps));
    }

    #[tokio::test]
    async fn a_fresh_server_shows_no_machines_not_a_coverage_figure() {
        let state = AppState::init(StorageBackend::Memory, false).expect("state");
        let overview = state.overview("org-default").await.expect("overview");
        let tile = overview
            .tiles
            .iter()
            .find(|t| t.id == "tile-coverage")
            .expect("coverage tile");
        assert!(tile.metric.is_empty());
        assert!(tile.headline.starts_with("No machines yet"));
    }

    #[tokio::test]
    async fn confirming_protection_leaves_every_device_record_unchanged() {
        let state = AppState::init(StorageBackend::Memory, false).expect("state");
        let before = {
            let mut guard = state.inner.write().await;
            guard.devices = vec![device(InstallProfile::User, false)];
            guard.devices.clone()
        };
        let request = CompleteFirstRunRequest {
            profile: "protected".into(),
            confirm_protection: true,
            step_up_enabled: false,
            ..Default::default()
        };
        let out = state
            .complete_first_run(request, &auth())
            .await
            .expect("first run");
        assert!(out.confirmed);
        assert_eq!(state.inner.read().await.devices, before);
        let step = |id: &str| out.steps.iter().find(|s| s.id == id).map(|s| s.done);
        assert_eq!(step("confirm-mode"), Some(true));
        assert_eq!(step("devices-run-mode"), Some(false));
    }
}
