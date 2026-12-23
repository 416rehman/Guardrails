// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::post;
use tower::ServiceExt as _;

use super::TargetLayers;
use super::declaration::{ListenerRole, TargetTable, Task, Tier};
use super::selection::{Selection, TargetChoice};

const EVALUATE: &str = "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate";
const EVALUATE_BROWSER: &str = "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateBrowser";
const EVALUATE_OTHER: &str = "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateOther";
const INGEST: &str = "/grdr.api.verdict.v1alpha1.VerdictService/IngestBatch";
const ENROL: &str = "/grdr.api.inventory.v1alpha1.InventoryService/EnrolDevice";
const DECIDE_APPROVAL: &str = "/grdr.api.response.v1alpha1.ResponseService/DecideApproval";
const LIST_FINDINGS: &str = "/grdr.api.response.v1alpha1.ResponseService/ListFindings";
const SESSIONS: &str = "/grdr.api.activity.v1alpha1.SessionService/ListSessions";
const OVERVIEW: &str = "/grdr.api.overview.v1alpha1.OverviewService/GetOverview";

fn table() -> TargetTable {
    TargetTable::embedded().expect("the shipped declarations are valid")
}

fn owner(listener: ListenerRole, path: &str) -> String {
    table()
        .owner_of(listener, path)
        .map(|target| target.name.clone())
        .unwrap_or_default()
}

fn choose(name: &str) -> Selection {
    Selection::resolve(&TargetChoice::parse(name).expect("a declared target"), &[])
        .expect("a declared target resolves")
}

#[test]
fn target_table_declares_every_target_of_the_composition_root() {
    for name in [
        "decide", "approve", "ingest", "control", "store", "query", "api", "operator", "router",
    ] {
        assert!(table().find(name).is_some(), "{name} is not declared");
        assert!(
            TargetChoice::parse(name).is_ok(),
            "--target={name} is refused"
        );
    }
    assert_eq!(TargetChoice::parse("all"), Ok(TargetChoice::All));
}

#[test]
fn target_choice_names_the_declared_targets_when_the_value_is_unknown() {
    let refusal = TargetChoice::parse("decied").expect_err("a misspelt target is refused");
    assert!(refusal.contains("decied") && refusal.contains("decide") && refusal.contains("all"));
}

#[test]
fn target_owner_is_the_longest_path_prefix_on_the_listener() {
    use ListenerRole::{Api, Operator};
    assert_eq!(owner(Api, EVALUATE), "decide");
    assert_eq!(owner(Api, EVALUATE_BROWSER), "decide");
    assert_eq!(owner(Api, EVALUATE_OTHER), "api");
    assert_eq!(owner(Api, INGEST), "ingest");
    assert_eq!(owner(Api, ENROL), "control");
    assert_eq!(owner(Api, DECIDE_APPROVAL), "approve");
    assert_eq!(owner(Api, LIST_FINDINGS), "control");
    assert_eq!(owner(Api, SESSIONS), "query");
    assert_eq!(owner(Api, OVERVIEW), "api");
    assert_eq!(owner(Api, "/bff/session"), "api");
    assert_eq!(
        owner(Operator, "/grdr.operator.v1alpha1.OperatorService/Anything"),
        "operator"
    );
    assert_eq!(owner(ListenerRole::Router, "/anything"), "router");
}

#[test]
fn target_tiers_follow_the_design() {
    let table = table();
    let tier = |name: &str| table.find(name).map(|target| target.tier);
    assert_eq!(tier("decide"), Some(Tier::Zero));
    assert_eq!(tier("approve"), Some(Tier::Zero));
    assert_eq!(tier("ingest"), Some(Tier::One));
    assert_eq!(tier("operator"), Some(Tier::One));
    assert_eq!(tier("query"), Some(Tier::Two));
    assert_eq!(tier("api"), Some(Tier::Two));
}

#[test]
fn target_table_refuses_declarations_that_would_start_nothing_or_start_twice() {
    let valid = |extra: &str| {
        format!(
            "{}\n{extra}",
            r#"
[[server_target]]
name = "a"
tier = 0
listener = "api"
paths = ["/a"]
tasks = ["pollers", "gitops_sweep", "storage_schema_monitor", "outbox_delivery", "operator_bootstrap", "operator_session_expiry", "operator_ceiling_sync", "operator_apply_reaper", "support_retention", "silent_device_sweep", "server_certificate_gate", "console_session_expiry", "federation_prune"]
"#
        )
    };
    assert!(TargetTable::from_toml(&valid("")).is_ok());
    let duplicate_name = valid(
        "[[server_target]]\nname = \"a\"\ntier = 1\nlistener = \"api\"\npaths = [\"/b\"]\ntasks = []\n",
    );
    let reserved = valid(
        "[[server_target]]\nname = \"all\"\ntier = 1\nlistener = \"api\"\npaths = [\"/b\"]\ntasks = []\n",
    );
    let idle = valid(
        "[[server_target]]\nname = \"idle\"\ntier = 1\nlistener = \"none\"\npaths = []\ntasks = []\n",
    );
    let pathless = valid(
        "[[server_target]]\nname = \"b\"\ntier = 1\nlistener = \"api\"\npaths = []\ntasks = []\n",
    );
    let repeated_path = valid(
        "[[server_target]]\nname = \"b\"\ntier = 1\nlistener = \"api\"\npaths = [\"/a\"]\ntasks = []\n",
    );
    let double_task = valid(
        "[[server_target]]\nname = \"b\"\ntier = 1\nlistener = \"none\"\npaths = []\ntasks = [\"pollers\"]\n",
    );
    let bad_tier = valid(
        "[[server_target]]\nname = \"b\"\ntier = 3\nlistener = \"api\"\npaths = [\"/b\"]\ntasks = []\n",
    );
    for (broken, why) in [
        (duplicate_name, "a name declared twice"),
        (reserved, "the reserved name all"),
        (idle, "a target that serves nothing"),
        (pathless, "a listener without paths"),
        (repeated_path, "a path claimed twice on one listener"),
        (double_task, "a task with two owners"),
        (bad_tier, "a tier that does not exist"),
    ] {
        assert!(
            TargetTable::from_toml(&broken).is_err(),
            "{why} was accepted"
        );
    }
    let unowned_task = r#"
[[server_target]]
name = "a"
tier = 0
listener = "api"
paths = ["/a"]
tasks = ["pollers"]
"#;
    assert!(
        TargetTable::from_toml(unowned_task).is_err(),
        "unowned tasks were accepted"
    );
}

#[test]
fn target_selection_runs_only_what_the_chosen_target_owns() {
    let decide = choose("decide");
    assert!(decide.runs_listener(ListenerRole::Api));
    assert!(!decide.runs_listener(ListenerRole::Operator));
    assert!(!decide.runs_listener(ListenerRole::Router));
    assert!(!decide.runs_task(Task::OutboxDelivery));
    assert!(!decide.isolates_tiers());

    let operator = choose("operator");
    assert!(operator.runs_listener(ListenerRole::Operator));
    assert!(!operator.runs_listener(ListenerRole::Api));
    assert!(operator.runs_task(Task::OperatorBootstrap));
    assert!(!operator.runs_task(Task::ConsoleSessionExpiry));

    let notify = choose("notify");
    assert!(notify.runs_task(Task::OutboxDelivery));
    assert!(!notify.runs_listener(ListenerRole::Api));

    assert!(choose("router").router_only());
    assert!(!choose("api").router_only());
}

#[test]
fn target_all_runs_every_task_and_the_router_only_when_configured() {
    let all = Selection::resolve(&TargetChoice::All, &[]).expect("all resolves");
    assert!(all.isolates_tiers());
    for task in Task::ALL {
        assert!(all.runs_task(task), "{task:?} does not run in all");
        assert!(all.task_tier(task).is_some());
    }
    assert!(all.runs_listener(ListenerRole::Api) && all.runs_listener(ListenerRole::Operator));
    assert!(!all.runs_listener(ListenerRole::Router));
    let with_router = Selection::resolve(&TargetChoice::All, &["router"]).expect("all resolves");
    assert!(with_router.runs_listener(ListenerRole::Router));
}

fn echo_router() -> Router {
    Router::new().fallback(post(|| async { "served" }))
}

async fn status_of(router: &Router, path: &str) -> (StatusCode, String) {
    let request = Request::post(path).body(Body::empty()).expect("request");
    let response = router.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn target_layer_refuses_a_method_another_target_owns() {
    let layers = TargetLayers::new(Arc::new(choose("decide")), None);
    let router = layers.wrap(echo_router(), ListenerRole::Api);
    assert_eq!(
        status_of(&router, EVALUATE).await,
        (StatusCode::OK, "served".to_owned())
    );
    assert_eq!(
        status_of(&router, EVALUATE_BROWSER).await,
        (StatusCode::OK, "served".to_owned())
    );
    for path in [ENROL, INGEST, DECIDE_APPROVAL, OVERVIEW, EVALUATE_OTHER] {
        let (status, body) = status_of(&router, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(body.contains("GRDR-TARGET-0001"), "{path}: {body}");
    }
}

#[tokio::test]
async fn target_layer_serves_everything_when_every_target_runs_here() {
    let all = Selection::resolve(&TargetChoice::All, &[]).expect("all resolves");
    let router = TargetLayers::new(Arc::new(all), None).wrap(echo_router(), ListenerRole::Api);
    for path in [EVALUATE, ENROL, INGEST, DECIDE_APPROVAL, SESSIONS, OVERVIEW] {
        assert_eq!(status_of(&router, path).await.0, StatusCode::OK, "{path}");
    }
}
