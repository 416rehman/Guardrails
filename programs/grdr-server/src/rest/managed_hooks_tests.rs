// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use grdr_agents::{
    AgentCatalogue, ManagedHookOs, VendorFailClosedGate, compile_managed_hook_policy,
    render_managed_hook,
};
use grdr_model::{
    ActionClass, ApprovalGrade, KillSwitchState, Mode, PolicyPack, PolicyRule, RuleMatch,
};
use grdr_proto::common::CollectionKind;
use serde_json::Value;
use tower::ServiceExt as _;

use crate::aip::pagination::PageBounds;
use crate::auth::ServerSecurityConfig;
use crate::routes;
use crate::store::{AppState, StorageBackend};

use super::openapi::build_openapi_document;

fn custom_locked_pack() -> PolicyPack {
    PolicyPack {
        id: "org-locked-rest".into(),
        name: "Org Locked REST".into(),
        description: "Org locked pack for server MDM parity test".into(),
        version: "2.0.0".into(),
        channel: "org".into(),
        rules: vec![PolicyRule {
            id: "org-deny-vault".into(),
            title: "Block corporate vault reads".into(),
            description: "Blocks reading corporate vault paths".into(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G3,
            enabled: true,
            locked: true,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::FileRead],
                target_prefixes: vec!["/etc/corp-vault/".into()],
                target_contains: vec![],
                agents: vec![],
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "Blocked by org vault policy".into(),
            cedar: None,
        }],
        declared_reads: Default::default(),
        key_id: None,
        signature: None,
    }
}

fn app_with_state(state: AppState) -> axum::Router {
    routes::build_console_router_with_security(
        state,
        None,
        ServerSecurityConfig {
            api_token: Some("rest-tok".into()),
            operator_token: Some("op-tok".into()),
            ..Default::default()
        },
    )
}

#[tokio::test]
async fn managed_hook_endpoint_enforces_auth_validation_and_headers() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let app = app_with_state(state);

    let unauth = app
        .clone()
        .oneshot(
            Request::get(
                "/v1/agents/claude-code/managed-hook?os=linux&format=json&executable=%2Fusr%2Fbin%2Fgrdr-hook",
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let unknown = app
        .clone()
        .oneshot(
            Request::get(
                "/v1/agents/does-not-exist/managed-hook?os=linux&format=json&executable=%2Fusr%2Fbin%2Fgrdr-hook",
            )
            .header(header::AUTHORIZATION, "Bearer rest-tok")
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    let unknown_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(unknown.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(unknown_body["code"], "not_found");

    let huge_exe = format!("/{}/grdr-hook", "a".repeat(600));
    let invalid_queries = [
        "os=windows&format=intune&executable=C%3A%5CUsers%5CPublic%5Cevil.exe".to_owned(),
        "os=linux&format=json&executable=%2Fusr%2Flocal%2F..%2Fbin%2Fgrdr-hook".to_owned(),
        "os=windows&format=reg&executable=C%3A%5CProgram%20Files%5CGuardrails%5C".to_owned(),
        "os=linux&format=json&executable=%2Fusr%2Fbin%2Fgrdr-hook%3Bid".to_owned(),
        format!(
            "os=linux&format=json&executable={}",
            huge_exe.replace('/', "%2F")
        ),
    ];
    for query in &invalid_queries {
        let resp = app
            .clone()
            .oneshot(
                Request::get(format!("/v1/agents/claude-code/managed-hook?{query}"))
                    .header(header::AUTHORIZATION, "Bearer rest-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "query must be rejected with 400: {query}"
        );
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["code"], "invalid_argument");
    }

    let ok_resp = app
        .clone()
        .oneshot(
            Request::get(
                "/v1/agents/claude-code/managed-hook?os=macos&format=jamf&executable=%2Fusr%2Flocal%2Fbin%2Fgrdr-hook",
            )
            .header(header::AUTHORIZATION, "Bearer rest-tok")
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(
        ok_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        ok_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        ok_resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    let mobileconfig = String::from_utf8(
        axum::body::to_bytes(ok_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(mobileconfig.contains("<key>PayloadType</key>\n<string>Configuration</string>"));
    assert!(mobileconfig.contains("<key>PayloadContent</key>"));
    assert!(mobileconfig.contains("com.anthropic.claudecode"));

    let copilot_reg = app
        .clone()
        .oneshot(
            Request::get(
                "/v1/agents/github-copilot/managed-hook?os=windows&format=reg&executable=C%3A%5CProgram%20Files%5CGuardrails%20ADR%5Cbin%5Cgrdr-hook.exe",
            )
            .header(header::AUTHORIZATION, "Bearer rest-tok")
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(copilot_reg.status(), StatusCode::OK);
    let reg_text = String::from_utf8(
        axum::body::to_bytes(copilot_reg.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(reg_text.contains(r"[HKEY_LOCAL_MACHINE\Software\Policies\GitHub\Copilot]"));
    assert!(!reg_text.contains(r"Copilot\Guardrails"));
    assert!(reg_text.contains("\"Policy\"="));
}

#[tokio::test]
async fn managed_hook_endpoint_matches_local_renderer_for_custom_locked_org_pack() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let pack = custom_locked_pack();
    {
        let mut guard = state.inner.write().await;
        guard.packs = vec![pack.clone()];
        guard.kill_switch = KillSwitchState::Inactive;
    }
    state.bump_revision(CollectionKind::Packs);
    let app = app_with_state(state);

    let resp = app
        .oneshot(
            Request::get(
                "/v1/agents/claude-code/managed-hook?os=linux&format=json&executable=%2Fusr%2Flocal%2Fbin%2Fgrdr-hook",
            )
            .header(header::AUTHORIZATION, "Bearer rest-tok")
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let server_bytes = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();

    let catalogue = AgentCatalogue::embedded().unwrap();
    let claude = catalogue.resolve("claude-code").unwrap();
    let packs = [pack];
    let rules = compile_managed_hook_policy(&packs, &KillSwitchState::Inactive).unwrap();
    let local_doc = render_managed_hook(
        claude,
        "/usr/local/bin/grdr-hook",
        ManagedHookOs::Linux,
        &packs,
        &rules,
        VendorFailClosedGate::DefaultOpen,
    )
    .unwrap();
    assert!(
        server_bytes.contains("Read(/etc/corp-vault/*)"),
        "custom locked rule must compile into server MDM Claude Code settings: {server_bytes}"
    );
    assert_eq!(
        server_bytes, local_doc.contents,
        "server MDM download and local machine renderer must be byte-identical for custom locked packs"
    );
}

#[tokio::test]
async fn managed_hook_policy_cache_isolates_orgs_and_invalidates_on_revision_bump() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let (org_a_packs, _) = super::managed_hooks::cached_compiled_policy(&state, "org-alpha")
        .await
        .unwrap();
    assert_eq!(org_a_packs[0].id, grdr_core::policy::essentials_pack().id);

    let custom = custom_locked_pack();
    {
        let mut guard = state.inner.write().await;
        guard
            .packs_by_org
            .insert("org-beta".to_owned(), vec![custom.clone()]);
    }
    state.bump_revision(CollectionKind::Packs);

    let (org_b_packs, _) = super::managed_hooks::cached_compiled_policy(&state, "org-beta")
        .await
        .unwrap();
    assert_eq!(org_b_packs.len(), 1);
    assert_eq!(org_b_packs[0].id, custom.id);

    let (org_a_again, _) = super::managed_hooks::cached_compiled_policy(&state, "org-alpha")
        .await
        .unwrap();
    assert_eq!(org_a_again[0].id, grdr_core::policy::essentials_pack().id);

    let mut updated = custom;
    updated.version = "3.0.0".into();
    {
        let mut guard = state.inner.write().await;
        guard
            .packs_by_org
            .insert("org-beta".to_owned(), vec![updated]);
    }
    state.bump_revision(CollectionKind::Packs);
    let (org_b_updated, _) = super::managed_hooks::cached_compiled_policy(&state, "org-beta")
        .await
        .unwrap();
    assert_eq!(org_b_updated[0].version, "3.0.0");
}

#[test]
fn openapi_declares_managed_hook_query_params_and_text_plain_response() {
    let limits = grdr_schema::limits::load_embedded_limits().unwrap();
    let doc = build_openapi_document(PageBounds::from_limits(&limits.server.rest)).unwrap();
    let op = &doc["paths"]["/agents/{id}/managed-hook"]["get"];
    assert!(
        op["responses"]["200"]["content"]["text/plain"].is_object(),
        "render_managed_hook must declare text/plain response in OpenAPI"
    );
    let params = op["parameters"].as_array().unwrap();
    for required in ["os", "format", "executable"] {
        assert!(
            params
                .iter()
                .any(|p| p["name"] == required && p["in"] == "query" && p["required"] == true),
            "missing required query param {required} in OpenAPI"
        );
    }
}
