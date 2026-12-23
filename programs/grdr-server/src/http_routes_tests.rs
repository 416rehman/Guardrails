// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use grdr_crypto::approver_test_keys::generate_rsa_test_x509_pem;
use grdr_integrations::manifest::SecretRef;
use grdr_model::OnFailure;
use saml_rs::{
    CertificatePem, Credentials, EntityId, IdpConfig, IdpValidationPolicy, PrivateKeyPem, Saml,
    SsoEndpoint,
};
use serde_json::Value;
use tower::ServiceExt as _;

use super::*;
use crate::auth::{
    AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalIdentity, PrincipalKind,
    ServerSecurityConfig,
};
use crate::bff::Bff;
use crate::chat::ChatCallbackSpec;
use crate::console_launch::{ConsoleLaunch, LaunchCode};
use crate::federation::FederationState;
use crate::routes;
use crate::store::{AppState, StorageBackend};
use crate::vpa::{VpaInstanceSpec, VpaVendor};

const CONSOLE_ORIGIN: &str = "http://localhost:18920";
const LOOPBACK_IP_ORIGIN: &str = "http://127.0.0.1:18920";
const OPERATOR_ORIGIN: &str = "https://operator.example.test";
const CONSOLE_SOCKET: &str = "127.0.0.1:18920";

struct TempHarness {
    dir: PathBuf,
    idp_metadata: PathBuf,
}

impl TempHarness {
    fn create() -> Self {
        let dir = crate::boot_config::private_test_base_dir().join(format!(
            "grdr-http-routes-{}",
            uuid::Uuid::now_v7().simple()
        ));
        crate::boot_config::create_private_scratch_dir(&dir);

        let (key_pem, cert_pem) = generate_rsa_test_x509_pem("idp.example.test").unwrap();
        let idp = Saml::idp(
            IdpConfig::builder(EntityId::try_new("https://idp.example.test/metadata").unwrap())
                .sso_endpoint(
                    SsoEndpoint::redirect("https://idp.example.test/sso/redirect").unwrap(),
                )
                .credentials(Credentials {
                    signing_key: Some(PrivateKeyPem::new(&key_pem)),
                    signing_certificate: Some(CertificatePem::new(&cert_pem)),
                    ..Credentials::default()
                })
                .validation(IdpValidationPolicy::recommended())
                .build()
                .unwrap(),
        )
        .unwrap();
        let idp_metadata = dir.join("idp-metadata.xml");
        std::fs::write(&idp_metadata, idp.metadata_xml()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&idp_metadata, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        Self { dir, idp_metadata }
    }
}

impl Drop for TempHarness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn secret(key: &str) -> SecretRef {
    SecretRef {
        key: key.to_owned(),
        store: "keystore".to_owned(),
    }
}

fn seed_vendor_instances(state: &AppState) {
    state
        .start_vpa_hooks(vec![
            VpaInstanceSpec {
                organisation_id: DEFAULT_TENANT.into(),
                instance_id: "anthro".into(),
                vendor: VpaVendor::AnthropicInferenceHooks {
                    signing_secret: secret("anthro-signing"),
                },
                pseudonym_key: secret("anthro-pseudonym"),
                vendor_on_failure: OnFailure::Closed,
                shadow_mode: false,
                callouts: Vec::new(),
            },
            VpaInstanceSpec {
                organisation_id: DEFAULT_TENANT.into(),
                instance_id: "copilot".into(),
                vendor: VpaVendor::CopilotStudio {
                    allowed_issuers: BTreeSet::from(["https://sts.windows.net/test/".into()]),
                    allowed_audiences: BTreeSet::from(["api://vpa".into()]),
                    allowed_appids: BTreeSet::from(["app-copilot".into()]),
                    jwks_url: "https://login.microsoftonline.com/common/discovery/v2.0/keys".into(),
                    jwks_ttl_secs: 300,
                    jwks_min_refetch_secs: 60,
                },
                pseudonym_key: secret("copilot-pseudonym"),
                vendor_on_failure: OnFailure::Closed,
                shadow_mode: false,
                callouts: Vec::new(),
            },
        ])
        .unwrap();
    state
        .start_chat_callbacks(vec![ChatCallbackSpec {
            organisation_id: DEFAULT_TENANT.into(),
            instance_id: "chat-inst".into(),
            signing_secret: secret("chat-signing"),
            chat_users: BTreeMap::from([("U1".into(), "acc_chat".into())]),
        }])
        .unwrap();
}

fn concrete_path(entry: &HttpRouteSpec) -> String {
    let instance = match entry.id.as_str() {
        "vpa.anthropic.inference_hook" => "anthro",
        "vpa.copilot_studio.validate" | "vpa.copilot_studio.analyze_tool_execution" => "copilot",
        "chat.callback" => "chat-inst",
        _ => "probe-instance",
    };
    entry
        .path
        .replace("{id}", "probe-id")
        .replace("{instance}", instance)
}

fn to_axum_method(method: HttpMethod) -> Method {
    match method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Post => Method::POST,
        HttpMethod::Patch => Method::PATCH,
        HttpMethod::Delete => Method::DELETE,
        HttpMethod::Put => Method::PUT,
    }
}

async fn send_probe(router: &Router, method: HttpMethod, path: &str) -> StatusCode {
    let mut builder = Request::builder().method(to_axum_method(method)).uri(path);
    let body = match method {
        HttpMethod::Post | HttpMethod::Patch | HttpMethod::Put => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from("{}")
        }
        HttpMethod::Get | HttpMethod::Delete => Body::empty(),
    };
    router
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap()
        .status()
}

fn build_console_router(state: &AppState, bff: Option<Arc<Bff>>, with_launch: bool) -> Router {
    let console_launch = if with_launch {
        let addr: SocketAddr = CONSOLE_SOCKET.parse().unwrap();
        let code = LaunchCode::new(&state.limits.server.rest).unwrap();
        bff.as_ref()
            .and_then(|b| ConsoleLaunch::new(addr, code, None, b.clone()))
            .map(|(launch, _)| Arc::new(launch))
    } else {
        None
    };
    let mut principal_tokens = BTreeMap::new();
    principal_tokens.insert(
        "no-roles-token".into(),
        PrincipalIdentity {
            principal_id: "usr_no_roles".into(),
            tenant_id: DEFAULT_TENANT.into(),
            plane: AuthPlane::Console,
            kind: PrincipalKind::ServiceAccount,
            roles: Vec::new(),
            assurance: ConfirmAssertion::None,
        },
    );
    let security = ServerSecurityConfig {
        api_token: Some("test-console-token".into()),
        operator_token: Some("test-operator-token".into()),
        bff,
        console_launch,
        principal_tokens,
        ..Default::default()
    };
    let fed_state = FederationState::from_app(state.clone());
    routes::build_console_router_with_federation(state.clone(), None, security, fed_state)
}

async fn send_authed_probe(
    router: &Router,
    method: HttpMethod,
    path: &str,
    token: &str,
    extra_headers: &[(&str, &str)],
) -> StatusCode {
    let mut builder = Request::builder()
        .method(to_axum_method(method))
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    for &(name, value) in extra_headers {
        builder = builder.header(name, value);
    }
    let body = match method {
        HttpMethod::Post | HttpMethod::Patch | HttpMethod::Put => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from("{}")
        }
        HttpMethod::Get | HttpMethod::Delete => Body::empty(),
    };
    router
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap()
        .status()
}

fn build_operator_router(state: &AppState, bff: Option<Arc<Bff>>) -> Router {
    let security = ServerSecurityConfig {
        api_token: Some("test-console-token".into()),
        operator_token: Some("test-operator-token".into()),
        bff,
        ..Default::default()
    };
    routes::build_operator_router_with_security(state.clone(), None, security)
}

#[test]
fn boot_table_validates_against_all_owning_module_handlers() {
    let manifest = validate_boot_routes().expect("route table must validate");
    assert_eq!(manifest.routes().len(), 54);

    let mut owners_seen = BTreeSet::new();
    for entry in manifest.routes() {
        owners_seen.insert(entry.owner);
        if entry.reason == RouteReason::Standard {
            assert!(
                entry
                    .standard
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty()),
                "route `{}` missing standard",
                entry.id
            );
        }
        let has_handler = match entry.owner {
            OwnerModule::Federation => crate::federation::binding_for(&entry.handler).is_some(),
            OwnerModule::Bff => crate::bff::binding_for(&entry.handler).is_some(),
            OwnerModule::Oidc => crate::bff::oidc::binding_for(&entry.handler).is_some(),
            OwnerModule::Saml => crate::bff::saml::binding_for(&entry.handler).is_some(),
            OwnerModule::Passkeys => crate::bff::passkeys::binding_for(&entry.handler).is_some(),
            OwnerModule::Bootstrap => crate::bff::bootstrap::binding_for(&entry.handler).is_some(),
            OwnerModule::McpServer => {
                crate::routes::mcp_server::binding_for(&entry.handler).is_some()
            }
            OwnerModule::Vpa => crate::vpa::binding_for(&entry.handler).is_some(),
            OwnerModule::Chat => crate::chat::binding_for(&entry.handler).is_some(),
            OwnerModule::ConsoleLaunch => {
                crate::console_launch::binding_for(&entry.handler).is_some()
            }
            OwnerModule::Listeners => crate::listeners::binding_for(&entry.handler).is_some(),
            OwnerModule::Metrics => crate::metrics::binding_for(&entry.handler).is_some(),
        };
        assert!(has_handler, "binding_for failed for `{}`", entry.id);
    }
    assert_eq!(owners_seen.len(), OwnerModule::ALL.len());
    assert!(crate::startup::preflight_contracts().is_ok());

    // Negative: removing any entry fails boot with GRDR-API-0023 (orphan handler).
    let truncated = EMBEDDED_ROUTES_TOML
        .rsplit_once("[[route]]")
        .expect("multiple route entries")
        .0;
    let err_missing = validate_manifest_with_catalog(truncated, live_catalog).unwrap_err();
    assert!(err_missing.to_string().contains(CODE_API_ROUTE_TABLE));

    // Negative: referencing a nonexistent handler fails with GRDR-API-0023.
    let bad_handler =
        EMBEDDED_ROUTES_TOML.replacen("handler = \"jwks\"", "handler = \"missing_fn\"", 1);
    let err_handler = validate_manifest_with_catalog(&bad_handler, live_catalog).unwrap_err();
    assert!(err_handler.to_string().contains(CODE_API_ROUTE_TABLE));

    // Negative: method mismatch fails with GRDR-API-0023.
    let bad_method = EMBEDDED_ROUTES_TOML.replacen(
        "id = \"federation.jwks\"\npath = \"/.well-known/jwks.json\"\nmethods = [\"GET\"]",
        "id = \"federation.jwks\"\npath = \"/.well-known/jwks.json\"\nmethods = [\"POST\"]",
        1,
    );
    let err_method = validate_manifest_with_catalog(&bad_method, live_catalog).unwrap_err();
    assert!(err_method.to_string().contains(CODE_API_ROUTE_TABLE));

    // Negative: non-probe on management fails with GRDR-API-0023.
    let bad_mgmt = EMBEDDED_ROUTES_TOML.replacen(
        "id = \"federation.jwks\"\npath = \"/.well-known/jwks.json\"\nmethods = [\"GET\"]\nlistener = \"api\"",
        "id = \"federation.jwks\"\npath = \"/.well-known/jwks.json\"\nmethods = [\"GET\"]\nlistener = \"management\"",
        1,
    );
    let err_mgmt = validate_manifest_with_catalog(&bad_mgmt, live_catalog).unwrap_err();
    assert!(err_mgmt.to_string().contains(CODE_API_ROUTE_TABLE));

    // Negative: management listener route must declare plane = "both".
    let bad_mgmt_plane = EMBEDDED_ROUTES_TOML.replacen(
        "id = \"listeners.livez\"\npath = \"/livez\"\nmethods = [\"GET\"]\nlistener = \"management\"\nplane = \"both\"",
        "id = \"listeners.livez\"\npath = \"/livez\"\nmethods = [\"GET\"]\nlistener = \"management\"\nplane = \"console\"",
        1,
    );
    let err_mgmt_plane = validate_manifest_with_catalog(&bad_mgmt_plane, live_catalog).unwrap_err();
    assert!(err_mgmt_plane.to_string().contains(CODE_API_ROUTE_TABLE));

    // Negative: operator listener on console plane fails with GRDR-API-0023.
    let bad_plane = EMBEDDED_ROUTES_TOML.replacen(
        "id = \"bootstrap.operator.enroll_start\"\npath = \"/auth/operator/bootstrap/start\"\nmethods = [\"POST\"]\nlistener = \"operator\"\nplane = \"operator\"",
        "id = \"bootstrap.operator.enroll_start\"\npath = \"/auth/operator/bootstrap/start\"\nmethods = [\"POST\"]\nlistener = \"operator\"\nplane = \"console\"",
        1,
    );
    let err_plane = validate_manifest_with_catalog(&bad_plane, live_catalog).unwrap_err();
    assert!(err_plane.to_string().contains(CODE_API_ROUTE_TABLE));

    // Negative: (api, both) path colliding with (operator, operator) fails on Operator target router.
    let bad_op_collision = EMBEDDED_ROUTES_TOML.replacen(
        "id = \"bootstrap.operator.enroll_start\"\npath = \"/auth/operator/bootstrap/start\"",
        "id = \"bootstrap.operator.enroll_start\"\npath = \"/bff/auth-methods\"",
        1,
    );
    let err_op_collision =
        validate_manifest_with_catalog(&bad_op_collision, live_catalog).unwrap_err();
    assert!(err_op_collision.to_string().contains(CODE_API_ROUTE_TABLE));
    assert!(err_op_collision.to_string().contains("Operator"));

    // Negative: parameter-only path difference collides on target router.
    let bad_param_collision = EMBEDDED_ROUTES_TOML.replacen(
        "id = \"scim.agents.collection\"\npath = \"/scim/v2/Agents\"",
        "id = \"scim.agents.collection\"\npath = \"/scim/v2/Users/{user_id}\"",
        1,
    );
    let err_param_collision =
        validate_manifest_with_catalog(&bad_param_collision, live_catalog).unwrap_err();
    assert!(
        err_param_collision
            .to_string()
            .contains(CODE_API_ROUTE_TABLE)
    );

    // Negative: serves_plane(RoutePlane::Both) matches only RoutePlane::Both entries.
    let console_spec = manifest
        .routes()
        .iter()
        .find(|r| r.plane == RoutePlane::Console)
        .unwrap();
    let operator_spec = manifest
        .routes()
        .iter()
        .find(|r| r.plane == RoutePlane::Operator)
        .unwrap();
    let shared_spec = manifest
        .routes()
        .iter()
        .find(|r| r.plane == RoutePlane::Both)
        .unwrap();
    assert!(!console_spec.serves_plane(RoutePlane::Both));
    assert!(!operator_spec.serves_plane(RoutePlane::Both));
    assert!(shared_spec.serves_plane(RoutePlane::Both));

    // Negative: unknown route id returns RouteTableError, never empty string.
    let missing_path_err = try_path_for("missing.route").unwrap_err();
    assert!(missing_path_err.to_string().contains(CODE_API_ROUTE_TABLE));

    // Negative: duplicate HTTP method in RouteBinding fails catalog collection.
    let err_dup_method = validate::collect_methods(["dup"], |_| {
        Some(RouteBinding::<()>::post(|| async {}).and_post(|| async {}))
    })
    .unwrap_err();
    assert!(err_dup_method.to_string().contains(CODE_API_ROUTE_TABLE));

    // Negative: missing handler in mount_owner_routes_from propagates Err (no merged .fallback panics).
    let mount_err = mount_owner_routes_from::<(), _, _>(
        manifest,
        OwnerModule::Listeners,
        ListenerKind::Management,
        RoutePlane::Both,
        |_| true,
        |_| None,
    )
    .unwrap_err();
    assert!(mount_err.to_string().contains(CODE_API_ROUTE_TABLE));
}

#[tokio::test]
async fn all_conditions_enabled_coverage_and_realm_isolation() {
    let harness = TempHarness::create();
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    seed_vendor_instances(&state);

    let mut console_bff = Bff::new(
        state.clone(),
        AuthPlane::Console,
        CONSOLE_ORIGIN.parse().unwrap(),
    )
    .unwrap();
    console_bff.enable_test_conditions(harness.idp_metadata.clone(), None);
    let console_router = build_console_router(&state, Some(Arc::new(console_bff)), true);

    let mut operator_bff = Bff::new(
        state.clone(),
        AuthPlane::Operator,
        OPERATOR_ORIGIN.parse().unwrap(),
    )
    .unwrap();
    operator_bff.enable_test_conditions(harness.idp_metadata.clone(), Some(harness.dir.clone()));
    let operator_router = build_operator_router(&state, Some(Arc::new(operator_bff)));

    let mgmt_router = crate::listeners::management_router(state.clone());
    let metrics_router = crate::metrics::metrics_router(state.clone());

    let manifest = validate_boot_routes().unwrap();
    for entry in manifest.routes() {
        let path = concrete_path(entry);
        for &method in &entry.methods {
            match entry.listener {
                ListenerKind::Management => {
                    assert_eq!(entry.reason, RouteReason::Probe);
                    let mgmt_status = send_probe(&mgmt_router, method, &path).await;
                    assert!(
                        mgmt_status != StatusCode::NOT_FOUND
                            && mgmt_status != StatusCode::METHOD_NOT_ALLOWED,
                        "management probe {} {} returned {mgmt_status}",
                        method.as_str(),
                        entry.path
                    );
                    assert_eq!(
                        send_probe(&console_router, method, &path).await,
                        StatusCode::NOT_FOUND,
                        "management route {} reached console router",
                        entry.path
                    );
                    assert_eq!(
                        send_probe(&operator_router, method, &path).await,
                        StatusCode::NOT_FOUND,
                        "management route {} reached operator router",
                        entry.path
                    );
                }
                ListenerKind::Metrics => {
                    assert_eq!(entry.reason, RouteReason::Probe);
                    let scrape = send_probe(&metrics_router, method, &path).await;
                    assert!(
                        scrape != StatusCode::NOT_FOUND && scrape != StatusCode::METHOD_NOT_ALLOWED,
                        "metrics route {} {} returned {scrape}",
                        method.as_str(),
                        entry.path
                    );
                    for (name, other) in [
                        ("console", &console_router),
                        ("operator", &operator_router),
                        ("management", &mgmt_router),
                    ] {
                        assert_eq!(
                            send_probe(other, method, &path).await,
                            StatusCode::NOT_FOUND,
                            "metrics route {} reached the {name} router",
                            entry.path
                        );
                    }
                }
                ListenerKind::Operator => {
                    assert_eq!(entry.plane, RoutePlane::Operator);
                    let op_status = send_probe(&operator_router, method, &path).await;
                    assert!(
                        op_status != StatusCode::NOT_FOUND
                            && op_status != StatusCode::METHOD_NOT_ALLOWED,
                        "operator route {} {} returned {op_status}",
                        method.as_str(),
                        entry.path
                    );
                    assert_eq!(
                        send_probe(&console_router, method, &path).await,
                        StatusCode::NOT_FOUND,
                        "operator-only route {} {} leaked onto console router",
                        method.as_str(),
                        entry.path
                    );
                    assert_eq!(
                        send_probe(&mgmt_router, method, &path).await,
                        StatusCode::NOT_FOUND,
                        "operator route {} reached management router",
                        entry.path
                    );
                }
                ListenerKind::Api => {
                    assert_eq!(
                        send_probe(&mgmt_router, method, &path).await,
                        StatusCode::NOT_FOUND,
                        "api route {} reached management router",
                        entry.path
                    );
                    match entry.plane {
                        RoutePlane::Console => {
                            let c_status = send_probe(&console_router, method, &path).await;
                            assert!(
                                c_status != StatusCode::NOT_FOUND
                                    && c_status != StatusCode::METHOD_NOT_ALLOWED,
                                "console route {} {} returned {c_status}",
                                method.as_str(),
                                entry.path
                            );
                            assert_eq!(
                                send_probe(&operator_router, method, &path).await,
                                StatusCode::NOT_FOUND,
                                "console-only route {} {} leaked onto operator router",
                                method.as_str(),
                                entry.path
                            );
                        }
                        RoutePlane::Both => {
                            let c_status = send_probe(&console_router, method, &path).await;
                            assert!(
                                c_status != StatusCode::NOT_FOUND
                                    && c_status != StatusCode::METHOD_NOT_ALLOWED,
                                "shared route {} {} missing on console ({c_status})",
                                method.as_str(),
                                entry.path
                            );
                            let o_status = send_probe(&operator_router, method, &path).await;
                            assert!(
                                o_status != StatusCode::NOT_FOUND
                                    && o_status != StatusCode::METHOD_NOT_ALLOWED,
                                "shared route {} {} missing on operator ({o_status})",
                                method.as_str(),
                                entry.path
                            );
                        }
                        RoutePlane::Operator => panic!("validated api plane != operator"),
                    }
                }
            }
        }
    }

    // Independent realm-boundary pins catching accidental `plane` flips in contracts/http-routes.toml.
    for console_only in [
        (HttpMethod::Get, "/bff/live"),
        (HttpMethod::Get, "/.well-known/openid-configuration"),
        (HttpMethod::Get, "/scim/v2/Users"),
        (HttpMethod::Post, "/mcp"),
        (HttpMethod::Get, "/_grdr/console/launch"),
    ] {
        assert_eq!(
            send_probe(&operator_router, console_only.0, console_only.1).await,
            StatusCode::NOT_FOUND,
            "console-only endpoint {} leaked onto operator router",
            console_only.1
        );
    }
    for operator_only in [
        (HttpMethod::Post, "/auth/operator/bootstrap/start"),
        (HttpMethod::Post, "/auth/operator/bootstrap/finish"),
        (HttpMethod::Post, "/auth/webauthn/login/start"),
        (HttpMethod::Post, "/auth/webauthn/login/finish"),
    ] {
        assert_eq!(
            send_probe(&console_router, operator_only.0, operator_only.1).await,
            StatusCode::NOT_FOUND,
            "operator-only endpoint {} leaked onto console router",
            operator_only.1
        );
    }

    // Negative auth, permission, and confirmation probes on fed_protected routes.
    for (method, path) in [
        (HttpMethod::Post, "/oauth2/device_authorize"),
        (HttpMethod::Get, "/oauth2/status-list"),
        (HttpMethod::Get, "/scim/v2/Users"),
    ] {
        assert_eq!(
            send_probe(&console_router, method, path).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send_authed_probe(&console_router, method, path, "test-operator-token", &[]).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send_authed_probe(&console_router, method, path, "no-roles-token", &[]).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send_authed_probe(&operator_router, method, path, "test-operator-token", &[]).await,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        send_authed_probe(
            &console_router,
            HttpMethod::Post,
            "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
            "test-console-token",
            &[("x-grdr-confirm-preview", "true")],
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send_authed_probe(
            &console_router,
            HttpMethod::Post,
            "/oauth2/device_authorize",
            "test-console-token",
            &[],
        )
        .await,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Top-level fail_closed_router answers 500 HTTP_ROUTE_TABLE_INVALID without Axum fallback panics.
    let closed_resp = fail_closed_router(RouteTableError::new("simulated boot mismatch"))
        .oneshot(Request::get("/livez").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(closed_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let closed_bytes = axum::body::to_bytes(closed_resp.into_body(), 4096)
        .await
        .unwrap();
    let closed_json: Value = serde_json::from_slice(&closed_bytes).unwrap();
    assert_eq!(closed_json["reason"], "HTTP_ROUTE_TABLE_INVALID");
}

#[tokio::test]
async fn disabled_conditions_return_404() {
    let harness = TempHarness::create();
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let manifest = validate_boot_routes().unwrap();

    // Condition::Bff disabled (console + operator)
    let no_bff_console = build_console_router(&state, None, false);
    let no_bff_operator = build_operator_router(&state, None);
    for entry in manifest.routes().iter().filter(|r| r.condition.is_some()) {
        let path = concrete_path(entry);
        for &method in &entry.methods {
            if entry.serves_plane(RoutePlane::Console) {
                assert_eq!(
                    send_probe(&no_bff_console, method, &path).await,
                    StatusCode::NOT_FOUND,
                    "console route {} answered when condition {:?} disabled",
                    entry.path,
                    entry.condition
                );
            }
            if entry.serves_plane(RoutePlane::Operator) {
                assert_eq!(
                    send_probe(&no_bff_operator, method, &path).await,
                    StatusCode::NOT_FOUND,
                    "operator route {} answered when condition {:?} disabled",
                    entry.path,
                    entry.condition
                );
            }
        }
    }

    // Condition::Passkeys disabled (IP literal origin has no domain)
    let mut ip_console_bff = Bff::new(
        state.clone(),
        AuthPlane::Console,
        LOOPBACK_IP_ORIGIN.parse().unwrap(),
    )
    .unwrap();
    ip_console_bff.enable_test_conditions(harness.idp_metadata.clone(), None);
    let no_passkeys_console = build_console_router(&state, Some(Arc::new(ip_console_bff)), false);

    let mut ip_operator_bff = Bff::new(
        state.clone(),
        AuthPlane::Operator,
        "https://127.0.0.1:18921".parse().unwrap(),
    )
    .unwrap();
    ip_operator_bff.enable_test_conditions(harness.idp_metadata.clone(), Some(harness.dir.clone()));
    let no_passkeys_operator = build_operator_router(&state, Some(Arc::new(ip_operator_bff)));

    for entry in manifest
        .routes()
        .iter()
        .filter(|r| r.condition == Some(RouteCondition::Passkeys))
    {
        let path = concrete_path(entry);
        for &method in &entry.methods {
            assert_eq!(
                send_probe(&no_passkeys_console, method, &path).await,
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                send_probe(&no_passkeys_operator, method, &path).await,
                StatusCode::NOT_FOUND
            );
        }
    }

    // Condition::Oidc, Condition::Saml, Condition::OperatorBootstrap, Condition::ConsoleLaunch disabled individually
    let bare_console_bff = Arc::new(
        Bff::new(
            state.clone(),
            AuthPlane::Console,
            CONSOLE_ORIGIN.parse().unwrap(),
        )
        .unwrap(),
    );
    let bare_operator_bff = Arc::new(
        Bff::new(
            state.clone(),
            AuthPlane::Operator,
            OPERATOR_ORIGIN.parse().unwrap(),
        )
        .unwrap(),
    );
    let bare_console = build_console_router(&state, Some(bare_console_bff), false);
    let bare_operator = build_operator_router(&state, Some(bare_operator_bff));

    for cond in [
        RouteCondition::Oidc,
        RouteCondition::Saml,
        RouteCondition::OperatorBootstrap,
        RouteCondition::ConsoleLaunch,
    ] {
        for entry in manifest
            .routes()
            .iter()
            .filter(|r| r.condition == Some(cond))
        {
            let path = concrete_path(entry);
            for &method in &entry.methods {
                if entry.serves_plane(RoutePlane::Console) {
                    assert_eq!(
                        send_probe(&bare_console, method, &path).await,
                        StatusCode::NOT_FOUND,
                        "console route {} answered with {cond:?} disabled",
                        entry.path
                    );
                }
                if entry.serves_plane(RoutePlane::Operator) {
                    assert_eq!(
                        send_probe(&bare_operator, method, &path).await,
                        StatusCode::NOT_FOUND,
                        "operator route {} answered with {cond:?} disabled",
                        entry.path
                    );
                }
            }
        }
    }
}

#[test]
fn non_test_sources_declare_no_unlisted_routes() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");
    let wire_dir = manifest_dir.join("../../crates/grdr-wire/src");
    let rest_manifest_exists = src_dir.join("rest/endpoints.json").exists();

    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    files.sort();

    let mut wire_consts = BTreeMap::new();
    for wire_file in ["device_request.rs", "enrolment_file.rs"] {
        let p = wire_dir.join(wire_file);
        if let Ok(text) = std::fs::read_to_string(&p) {
            extract_str_consts(&strip_comments_and_tests(&text), &mut wire_consts);
        }
    }

    let mut non_test_sources = Vec::new();
    for path in &files {
        let rel = path
            .strip_prefix(&src_dir)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if is_test_source_path(&rel) {
            continue;
        }
        let text = std::fs::read_to_string(path).unwrap();
        let stripped = strip_comments_and_tests(&text);
        let mut file_consts = wire_consts.clone();
        extract_str_consts(&stripped, &mut file_consts);
        non_test_sources.push((rel, stripped, file_consts));
    }

    let mut violations = Vec::new();
    for (rel, stripped, file_consts) in &non_test_sources {
        if rel == "http_routes.rs" {
            continue;
        }
        if rest_manifest_exists && rel.starts_with("rest/") {
            continue;
        }
        violations.extend(find_unlisted_route_calls(rel, stripped, file_consts));
    }
    assert!(
        violations.is_empty(),
        "unlisted Axum route registrations found in non-test sources:\n{}",
        violations.join("\n")
    );

    // Self-test: verify planted unlisted calls and cross-file const leakage are caught.
    let mut file_a_consts = wire_consts.clone();
    extract_str_consts(
        r#"const RPC_PATH: &str = "/grdr.a.Svc/Call";"#,
        &mut file_a_consts,
    );
    assert!(
        find_unlisted_route_calls(
            "a.rs",
            r#"fn r() -> Router { Router::new().route(RPC_PATH, post(h)) }"#,
            &file_a_consts
        )
        .is_empty()
    );
    let file_b_src = r#"const RPC_PATH: &str = "/rogue/path"; fn r() -> Router { Router::new().route(RPC_PATH, post(h)) }"#;
    let mut file_b_consts = wire_consts.clone();
    extract_str_consts(file_b_src, &mut file_b_consts);
    assert_eq!(
        find_unlisted_route_calls("b.rs", file_b_src, &file_b_consts).len(),
        1
    );
    assert_eq!(
        find_unlisted_route_calls(
            "c.rs",
            r#"fn r() -> Router { Router::new().route(RPC_PATH, post(h)) }"#,
            &wire_consts
        )
        .len(),
        1
    );
    let rogue_literal = r#"fn r() -> Router { Router::new().route("/x", get(h)) }"#;
    assert_eq!(
        find_unlisted_route_calls("rogue.rs", rogue_literal, &wire_consts).len(),
        1
    );
    let rogue_nest = r#"fn r() -> Router { Router::new().nest("/x", sub()) }"#;
    assert_eq!(
        find_unlisted_route_calls("rogue.rs", rogue_nest, &wire_consts).len(),
        1
    );
    let rogue_service = r#"fn r() -> Router { Router::new().route_service("/x", svc) }"#;
    assert_eq!(
        find_unlisted_route_calls("rogue.rs", rogue_service, &wire_consts).len(),
        1
    );
}

#[test]
fn openapi_documents_match_http_routes_table() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = validate_boot_routes().unwrap();

    for (group, rel_path) in [
        (
            OpenApiGroup::Scim,
            "../../contracts/openapi/scim.openapi.json",
        ),
        (
            OpenApiGroup::OauthOidc,
            "../../contracts/openapi/oauth-oidc.openapi.json",
        ),
    ] {
        let raw = std::fs::read_to_string(manifest_dir.join(rel_path)).unwrap();
        let doc: Value = serde_json::from_str(&raw).expect("valid OpenAPI JSON");
        let version = doc
            .get("openapi")
            .and_then(Value::as_str)
            .expect("openapi version field");
        assert!(
            version.starts_with("3.1."),
            "{rel_path} must be OpenAPI 3.1.x, got {version}"
        );

        let mut doc_ops: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let paths = doc
            .get("paths")
            .and_then(Value::as_object)
            .expect("paths object");
        for (path, item) in paths {
            let item_obj = item.as_object().expect("path item object");
            let mut methods = BTreeSet::new();
            for key in item_obj.keys() {
                let lower = key.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "get" | "post" | "put" | "patch" | "delete" | "options" | "head"
                ) {
                    methods.insert(lower.to_ascii_uppercase());
                }
            }
            assert!(
                !methods.is_empty(),
                "{rel_path} path `{path}` has no methods"
            );
            doc_ops.insert(path.clone(), methods);
        }

        let mut table_ops: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for entry in manifest
            .routes()
            .iter()
            .filter(|r| r.openapi == Some(group))
        {
            let set = table_ops.entry(entry.path.clone()).or_default();
            for &method in &entry.methods {
                set.insert(method.as_str().to_owned());
            }
        }
        assert_eq!(
            doc_ops, table_ops,
            "{rel_path} path/method set disagrees with contracts/http-routes.toml"
        );
        verify_openapi_refs(&doc, rel_path);
    }

    // Schema specifics matching handler types in scim_wire.rs / scim_protocol.rs / oauth_token.rs
    let scim: Value = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir.join("../../contracts/openapi/scim.openapi.json"))
            .unwrap(),
    )
    .unwrap();
    assert!(scim["components"]["securitySchemes"]["bearerAuth"].is_object());
    for required in [
        "ScimUserWriteInput",
        "ScimUser",
        "ScimPatchRequest",
        "ScimGroupWriteInput",
        "ScimGroup",
        "ScimAgentResource",
        "ScimUserListResponse",
        "ScimServiceProviderConfig",
        "ScimResourceType",
        "ScimSchema",
        "Error",
    ] {
        assert!(
            scim["components"]["schemas"][required].is_object(),
            "missing SCIM schema {required}"
        );
    }

    for entry in manifest.routes() {
        if entry.path.starts_with("/oauth2/") {
            assert_eq!(
                entry.openapi,
                Some(OpenApiGroup::OauthOidc),
                "OAuth route `{}` must declare openapi = \"oauth-oidc\"",
                entry.id
            );
        } else if entry.path.starts_with("/scim/") {
            assert_eq!(
                entry.openapi,
                Some(OpenApiGroup::Scim),
                "SCIM route `{}` must declare openapi = \"scim\"",
                entry.id
            );
        }
    }

    let oauth: Value = serde_json::from_str(
        &std::fs::read_to_string(
            manifest_dir.join("../../contracts/openapi/oauth-oidc.openapi.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(oauth["paths"]["/oauth2/device_authorize"]["post"].is_object());
    assert!(oauth["paths"]["/oauth2/token"]["post"]["responses"]["404"].is_object());
    for required in [
        "DeviceAuthorizeConfirmRequest",
        "DeviceAuthorizeConfirmResponse",
    ] {
        assert!(
            oauth["components"]["schemas"][required].is_object(),
            "missing OAuth/OIDC schema {required}"
        );
    }
    let grants =
        oauth["components"]["schemas"]["OAuthTokenRequest"]["properties"]["grant_type"]["enum"]
            .as_array()
            .expect("grant_type enum");
    let grant_set: BTreeSet<&str> = grants.iter().filter_map(Value::as_str).collect();
    assert_eq!(
        grant_set,
        BTreeSet::from([
            "urn:ietf:params:oauth:grant-type:device_code",
            "urn:ietf:params:oauth:grant-type:token-exchange",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
        ])
    );
}

fn verify_openapi_refs(doc: &Value, file_label: &str) {
    let mut stack = vec![doc];
    while let Some(node) = stack.pop() {
        match node {
            Value::Object(map) => {
                if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
                    let target = reference
                        .strip_prefix("#/components/schemas/")
                        .expect("schema $ref prefix");
                    assert!(
                        doc["components"]["schemas"][target].is_object(),
                        "{file_label}: dangling schema ref `{reference}`"
                    );
                }
                stack.extend(map.values());
            }
            Value::Array(arr) => stack.extend(arr.iter()),
            _ => {}
        }
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn is_test_source_path(rel: &str) -> bool {
    rel == "tests.rs"
        || rel.ends_with("_tests.rs")
        || rel.ends_with("/tests.rs")
        || rel.contains("/tests/")
        || rel.starts_with("tests/")
}

fn strip_comments_and_tests(src: &str) -> String {
    let no_comments = mask_rust_comments(src);
    strip_cfg_test_items(&no_comments)
}

fn mask_rust_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'r') {
            let mut j = i.saturating_add(1);
            while bytes.get(j) == Some(&b'#') {
                j = j.saturating_add(1);
            }
            if bytes.get(j) == Some(&b'"') {
                let hashes = j.saturating_sub(i.saturating_add(1));
                if let Some(prefix) = src.get(i..=j) {
                    out.push_str(prefix);
                }
                i = j.saturating_add(1);
                while let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) {
                    out.push(ch);
                    i = i.saturating_add(ch.len_utf8());
                    if ch == '"'
                        && let Some(slice) = bytes.get(i..i.saturating_add(hashes))
                        && slice.iter().all(|b| *b == b'#')
                    {
                        for _ in 0..hashes {
                            out.push('#');
                        }
                        i = i.saturating_add(hashes);
                        break;
                    }
                }
                continue;
            }
        }
        if bytes.get(i..i.saturating_add(2)) == Some(b"//".as_slice()) {
            while i < bytes.len() && bytes.get(i) != Some(&b'\n') {
                out.push(' ');
                i = i.saturating_add(1);
            }
            continue;
        }
        if bytes.get(i..i.saturating_add(2)) == Some(b"/*".as_slice()) {
            let mut depth = 1usize;
            out.push_str("  ");
            i = i.saturating_add(2);
            while i < bytes.len() && depth > 0 {
                if bytes.get(i..i.saturating_add(2)) == Some(b"/*".as_slice()) {
                    depth = depth.saturating_add(1);
                    out.push_str("  ");
                    i = i.saturating_add(2);
                } else if bytes.get(i..i.saturating_add(2)) == Some(b"*/".as_slice()) {
                    depth = depth.saturating_sub(1);
                    out.push_str("  ");
                    i = i.saturating_add(2);
                } else if let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) {
                    out.push(if ch == '\n' { '\n' } else { ' ' });
                    i = i.saturating_add(ch.len_utf8());
                } else {
                    break;
                }
            }
            continue;
        }
        if bytes.get(i) == Some(&b'"') {
            out.push('"');
            i = i.saturating_add(1);
            while let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) {
                out.push(ch);
                i = i.saturating_add(ch.len_utf8());
                if ch == '\\'
                    && let Some(esc) = src.get(i..).and_then(|s| s.chars().next())
                {
                    out.push(esc);
                    i = i.saturating_add(esc.len_utf8());
                } else if ch == '"' {
                    break;
                }
            }
            continue;
        }
        let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(ch);
        i = i.saturating_add(ch.len_utf8());
    }
    out
}

fn strip_cfg_test_items(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut cursor = 0;
    while let Some(rel_idx) = src.get(cursor..).and_then(|s| s.find("#[")) {
        let attr_start = cursor.saturating_add(rel_idx);
        if let Some(prefix) = src.get(cursor..attr_start) {
            out.push_str(prefix);
        }
        let Some(rel_end) = src.get(attr_start..).and_then(|s| s.find(']')) else {
            if let Some(rest) = src.get(attr_start..) {
                out.push_str(rest);
            }
            return out;
        };
        let attr_end = attr_start.saturating_add(rel_end).saturating_add(1);
        let attr = src.get(attr_start..attr_end).unwrap_or_default();
        let compact: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
        if compact != "#[cfg(test)]" {
            out.push_str(attr);
            cursor = attr_end;
            continue;
        }
        let mut body_pos = attr_end;
        loop {
            while src
                .as_bytes()
                .get(body_pos)
                .is_some_and(u8::is_ascii_whitespace)
            {
                body_pos = body_pos.saturating_add(1);
            }
            if src.get(body_pos..).is_some_and(|s| s.starts_with("#["))
                && let Some(next_end) = src.get(body_pos..).and_then(|s| s.find(']'))
            {
                body_pos = body_pos.saturating_add(next_end).saturating_add(1);
                continue;
            }
            break;
        }
        let mut depth = 0usize;
        let mut in_str = false;
        let bytes = src.as_bytes();
        let mut j = body_pos;
        while let Some(&b) = bytes.get(j) {
            if in_str {
                if b == b'\\' {
                    j = j.saturating_add(2).min(bytes.len());
                    continue;
                }
                if b == b'"' {
                    in_str = false;
                }
                j = j.saturating_add(1);
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'{' => depth = depth.saturating_add(1),
                b'}' => {
                    if depth <= 1 {
                        j = j.saturating_add(1);
                        break;
                    }
                    depth = depth.saturating_sub(1);
                }
                b';' if depth == 0 => {
                    j = j.saturating_add(1);
                    break;
                }
                _ => {}
            }
            j = j.saturating_add(1);
        }
        cursor = j;
    }
    if let Some(tail) = src.get(cursor..) {
        out.push_str(tail);
    }
    out
}

fn extract_str_consts(src: &str, out: &mut BTreeMap<String, String>) {
    let mut stmt = String::new();
    let mut in_str = false;
    let mut i = 0;
    while let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) {
        i = i.saturating_add(ch.len_utf8());
        if in_str {
            stmt.push(ch);
            if ch == '\\'
                && let Some(esc) = src.get(i..).and_then(|s| s.chars().next())
            {
                stmt.push(esc);
                i = i.saturating_add(esc.len_utf8());
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
            stmt.push('"');
            continue;
        }
        if ch == ';' {
            let trimmed = stmt.trim();
            if let Some(rest) = trimmed
                .strip_prefix("pub const ")
                .or_else(|| trimmed.strip_prefix("pub(crate) const "))
                .or_else(|| trimmed.strip_prefix("const "))
                && let Some((name, after_colon)) = rest.split_once(':')
                && let Some((_, value_side)) = after_colon.split_once('=')
                && let Some(lit) = unquote_str_literal(value_side.trim())
            {
                out.insert(name.trim().to_owned(), lit);
            }
            stmt.clear();
            continue;
        }
        if ch == '{' || ch == '}' {
            stmt.clear();
            continue;
        }
        stmt.push(ch);
    }
}

fn unquote_str_literal(expr: &str) -> Option<String> {
    let inner = expr.strip_prefix('"')?.strip_suffix('"')?;
    Some(inner.to_owned())
}

fn find_unlisted_route_calls(
    rel: &str,
    src: &str,
    consts: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut violations = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    while let Some(&b) = bytes.get(i) {
        if in_str {
            if b == b'\\' {
                i = i.saturating_add(2).min(bytes.len());
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        if b == b'"' {
            in_str = true;
            i = i.saturating_add(1);
            continue;
        }
        if b == b'.'
            && let Some(after_dot) = src.get(i.saturating_add(1)..).map(str::trim_start)
        {
            for call in ["route(", "route_service(", "nest("] {
                if let Some(rest) = after_dot.strip_prefix(call) {
                    let arg = first_call_arg(rest);
                    if !is_allowed_route_arg(rel, call, &arg, consts) {
                        violations.push(format!("{rel}: .{call}{arg}, ...)"));
                    }
                    break;
                }
            }
        }
        i = i.saturating_add(1);
    }
    violations
}

fn first_call_arg(after_open_paren: &str) -> String {
    let mut depth = 1usize;
    let mut in_str = false;
    let bytes = after_open_paren.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if in_str {
            if b == b'\\' {
                i = i.saturating_add(2).min(bytes.len());
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => depth = depth.saturating_add(1),
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return after_open_paren
                        .get(..i)
                        .unwrap_or_default()
                        .trim()
                        .to_owned();
                }
            }
            b',' if depth == 1 => {
                return after_open_paren
                    .get(..i)
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
            }
            _ => {}
        }
        i = i.saturating_add(1);
    }
    after_open_paren.trim().to_owned()
}

fn is_allowed_route_arg(
    rel: &str,
    call: &str,
    arg: &str,
    consts: &BTreeMap<String, String>,
) -> bool {
    if call != "route(" {
        return false;
    }
    let expr = arg.trim();
    if let Some(lit) = unquote_str_literal(expr) {
        return lit.starts_with("/grdr.");
    }
    if let Some(fmt_inner) = expr
        .strip_prefix("&format!(")
        .or_else(|| expr.strip_prefix("format!("))
        .and_then(|s| s.strip_suffix(')'))
        && let Some(template) = unquote_str_literal(first_call_arg(fmt_inner).as_str())
        && let Some(const_name) = template.strip_prefix('{').and_then(|s| s.split('}').next())
    {
        return consts
            .get(const_name)
            .is_some_and(|val| val.starts_with("/grdr."));
    }
    if rel == "routes.rs" && expr == "ENROLMENT_VERIFY_PATH" {
        // Temporary exception for legacy device enrolment verification until #383/#947/#954 replaces it with Connect RPC.
        return consts
            .get(expr)
            .is_some_and(|val| val == "/v1/enrolment/verify");
    }
    consts
        .get(expr)
        .is_some_and(|val| val.starts_with("/grdr."))
}
