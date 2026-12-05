// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::hmac_sha256;
use grdr_egress::OrgEgressSettings;
use grdr_integrations::CalloutProvider;
use grdr_integrations::manifest::SecretRef;
use grdr_model::OnFailure;
use jiff::Timestamp;
use tokio::net::TcpListener;
use tower::ServiceExt as _;

use super::declared::{CalloutSpec, VpaInstanceSpec, VpaVendor, parse_instances_scoped};
use crate::routes;
use crate::store::organisation_tests::FIXTURE_ID;
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::bootstrap::resolve_org_id;
use crate::store::outbox::tuning::tuning;
use crate::store::{AppState, StorageBackend};

const SIGNING_SECRET: &str = "hook-signing-secret-0123456789";
const PSEUDONYM_KEY: &str = "pseudonym-key-0123456789abcdef";
// A throwaway 2048-bit RSA key and a token it signed, as Entra would publish and send them.
const KEY_N: &str = "uX0zrMU4H5wUeBfRYbbP9JdodQnoiaQZ_TTmUzsaRQwcDAYfbH92W4sHbaPua2gOrBDTPXcKUJQ71RvLPFhnZc56UWo6OiyLGE3ysq8DC39buIvvdPzzrEQDZihpVPgphCIqL5S_G47e0S6uDAxJHcJ7D0444uI9wKlfQngMSqXkTsBJ5L-J59bTMDWelNyAaEHyAmva4WtGPGvJxNs5cGDruYJ9DMHL1jXEB-tWjPa7mnWOf1CaQZHRQxQOCA9QufgQPYFOVgBUq84Vp-RTJwHy8DrEC0LPkTzYyi2cq1Aw7nCCCRxhyc4p2ynyGX8K0v7pZ328KE-Gx9XKMlXEIw";
const KEY_E: &str = "AQAB";
const KID: &str = "kriMPdmBvx68skT8-mPAB3BseeA";
const TOKEN_UTI: &str = concat!(
    "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsIng1dCI6ImtyaU1QZG1Cdng2OHNrVDgtbVBBQjNCc2VlQSIsImtpZCI6ImtyaU1QZG1Cdng2OHNrVDgtbVBBQjNCc2VlQSJ9",
    ".",
    "eyJhdWQiOiJhcGk6Ly9ndWFyZHJhaWxzLXZwYSIsImlzcyI6Imh0dHBzOi8vc3RzLndpbmRvd3MubmV0LzcyZjk4OGJmLTg2ZjEtNDFhZi05MWFiLTJkN2NkMDExZGI0Ny8iLCJpYXQiOjE3MDAwMDAwMDAsIm5iZiI6MTcwMDAwMDAwMCwiZXhwIjo0MTAyNDQ0ODAwLCJhcHBpZCI6ImFwcC1jb3BpbG90LTEiLCJhcHBpZGFjciI6IjIiLCJpZHAiOiJodHRwczovL3N0cy53aW5kb3dzLm5ldC83MmY5ODhiZi04NmYxLTQxYWYtOTFhYi0yZDdjZDAxMWRiNDcvIiwib2lkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1Iiwic3ViIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwidGlkIjoiNzJmOTg4YmYtODZmMS00MWFmLTkxYWItMmQ3Y2QwMTFkYjQ3IiwidXRpIjoiWGszcFF6WTBXa1M4dk4xZEVYQU1QTEUiLCJ2ZXIiOiIxLjAifQ",
    ".",
    "kjRWtM--BZD5eJ1UOi0f_j0mUYd3zceGsywUm_L1tyrw0rcRjkNmXjykJ_Sd9cEZLc9YYOK2SGNfOtotIPTA4_1BupYJQWe5R2DEUrlcT7DrMHruiFqraGKUHAGepiZB4kDyq-A3ux6JMHss0h13fPPSGYpoTMW8HgFTMYyluux4ALI05CZ_uC2AmcacGw7W2rvIJ8g49h1rWz4e3TFkOEe1psLDi0fCuRgqt_4vYv32gpyvZ7_JIEPCabJmXj1kSaWcSZnTW25P2OjfvDGpaOtJmvyQKawfhwilFkWINhK2YJiaxaqUqPyaPeUIPJ9XQpFOUvkLJZL4bmZ2ujVYjg"
);
const TOKEN: &str = concat!(
    "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsIng1dCI6ImtyaU1QZG1Cdng2OHNrVDgtbVBBQjNCc2VlQSIsImtpZCI6ImtyaU1QZG1Cdng2OHNrVDgtbVBBQjNCc2VlQSJ9",
    ".",
    "eyJhdWQiOiJhcGk6Ly9ndWFyZHJhaWxzLXZwYSIsImlzcyI6Imh0dHBzOi8vc3RzLndpbmRvd3MubmV0LzcyZjk4OGJmLTg2ZjEtNDFhZi05MWFiLTJkN2NkMDExZGI0Ny8iLCJpYXQiOjE3MDAwMDAwMDAsIm5iZiI6MTcwMDAwMDAwMCwiZXhwIjo0MTAyNDQ0ODAwLCJhcHBpZCI6ImFwcC1jb3BpbG90LTEiLCJhcHBpZGFjciI6IjIiLCJpZHAiOiJodHRwczovL3N0cy53aW5kb3dzLm5ldC83MmY5ODhiZi04NmYxLTQxYWYtOTFhYi0yZDdjZDAxMWRiNDcvIiwib2lkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1Iiwic3ViIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwidGlkIjoiNzJmOTg4YmYtODZmMS00MWFmLTkxYWItMmQ3Y2QwMTFkYjQ3IiwidmVyIjoiMS4wIiwianRpIjoianRpLXJzMjU2LTEifQ",
    ".",
    "VNwHqGwNddsqAEapYVSwbJ8l8fTqiBm5fkVU_4AJg85fbtLpdLDFmCCot8wEpl32icbGPJoNxAP0WeGGMbA254gVyEOOJj07L5WqoHGGj4glE1ArQsJKROM09WnAucc3xp58WUZ_up5RDOeLqTrnjTFPNS2B06w-uZUykN8U4t_AX8sxYXjR9eyh2et-2gsU4JODYP8s4-SMZqbHFyZXMkGalzyztJ5GM3vYDX3YGhADHitRm2Djcy41sPXTT7XTaKbR3x9K9UdHIvggaTmTkhK3luhpEE74JVCdokhjcPfuVX5bjJF4iSOpJ8B_DJfK-nxwwOna1HLfE5IPQgmHQw"
);

fn secret(key: &str) -> SecretRef {
    SecretRef {
        key: key.to_owned(),
        store: "keystore".to_owned(),
    }
}

fn spec(vendor: VpaVendor, callouts: Vec<CalloutSpec>) -> VpaInstanceSpec {
    VpaInstanceSpec {
        organisation_id: FIXTURE_ID.to_owned(),
        instance_id: "vendor-1".to_owned(),
        vendor,
        pseudonym_key: secret("pseudonym"),
        vendor_on_failure: OnFailure::Closed,
        shadow_mode: false,
        callouts,
    }
}

async fn state_with(spec: VpaInstanceSpec) -> AppState {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    state
        .apply_egress_declaration(
            vec![(
                FIXTURE_ID,
                OrgEgressSettings {
                    allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
                    ..OrgEgressSettings::default()
                },
            )],
            "test",
        )
        .await
        .expect("egress");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = resolve_org_id(FIXTURE_ID).expect("org");
    worker
        .set_org_secret(&org, "hook-key", SIGNING_SECRET.to_owned())
        .expect("secret");
    worker
        .set_org_secret(&org, "pseudonym", PSEUDONYM_KEY.to_owned())
        .expect("secret");
    state.vpa.load(vec![spec]).expect("load");
    state
}

fn anthropic() -> VpaVendor {
    VpaVendor::AnthropicInferenceHooks {
        signing_secret: secret("hook-key"),
    }
}

fn sign(id: &str, ts: i64, body: &str) -> String {
    let mac = hmac_sha256(
        SIGNING_SECRET.as_bytes(),
        format!("{id}.{ts}.{body}").as_bytes(),
    );
    format!("v1,{}", B64.encode(mac))
}

async fn body_of(response: axum::response::Response) -> (StatusCode, String) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn hook(
    state: &AppState,
    id: &str,
    ts: i64,
    signature: &str,
    body: &str,
) -> (StatusCode, String) {
    let response = routes::build_router(state.clone(), None)
        .oneshot(
            Request::post("/v1/adapters/anthropic/inference-hooks/vendor-1")
                .header("webhook-id", id)
                .header("webhook-timestamp", ts.to_string())
                .header("webhook-signature", signature)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_owned()))
                .expect("request"),
        )
        .await
        .expect("response");
    body_of(response).await
}

fn tool_frame(command: &str) -> String {
    serde_json::json!({
        "actor": {"id": "u1", "email_address": "dev@example.test"},
        "tool_call": {"name": "Bash", "input": {"command": command}}
    })
    .to_string()
}

async fn serve(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

fn provider(addr: SocketAddr, on_failure: OnFailure) -> CalloutSpec {
    CalloutSpec {
        provider: CalloutProvider {
            endpoint_url: format!("http://{addr}/check"),
            timeout_ms: 500,
            on_failure,
            host_constraints: Vec::new(),
            decision_pointer: "/result".to_owned(),
            deny_values: BTreeSet::from(["BLOCK".to_owned()]),
            step_up_values: BTreeSet::new(),
            allow_values: BTreeSet::from(["PASS".to_owned()]),
        },
        credential: None,
        content_grant: true,
    }
}

fn dead_provider(on_failure: OnFailure) -> CalloutSpec {
    provider("127.0.0.1:9".parse().expect("addr"), on_failure)
}

#[tokio::test]
async fn a_signed_hook_call_is_checked_against_policy_and_a_replay_is_refused() {
    let state = state_with(spec(anthropic(), Vec::new())).await;
    let now = Timestamp::now().as_second();
    let deny = tool_frame("cat ~/.aws/credentials");
    let (status, answer) = hook(&state, "msg-1", now, &sign("msg-1", now, &deny), &deny).await;
    assert_eq!(status, StatusCode::OK);
    assert!(answer.contains("\"deny\""), "{answer}");

    let allow = tool_frame("ls");
    let (status, answer) = hook(&state, "msg-2", now, &sign("msg-2", now, &allow), &allow).await;
    assert_eq!(status, StatusCode::OK);
    assert!(answer.contains("\"allow\""), "{answer}");

    let (status, _) = hook(&state, "msg-2", now, &sign("msg-2", now, &allow), &allow).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the same webhook-id is refused"
    );
}

#[tokio::test]
async fn a_hook_call_with_a_bad_signature_or_stale_time_is_refused_without_detail() {
    let state = state_with(spec(anthropic(), Vec::new())).await;
    let now = Timestamp::now().as_second();
    let frame = tool_frame("ls");
    let (status, answer) = hook(&state, "msg-1", now, "v1,AAAA", &frame).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(answer.is_empty());
    let old = now - 3_600;
    let (status, _) = hook(&state, "msg-2", old, &sign("msg-2", old, &frame), &frame).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let tampered = frame.replace("ls", "rm");
    let (status, _) = hook(&state, "msg-3", now, &sign("msg-3", now, &frame), &tampered).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_outside_guardrail_service_can_tighten_an_allow_but_not_loosen_a_deny() {
    let asked = Arc::new(AtomicU32::new(0));
    let counter = Arc::clone(&asked);
    let addr = serve(Router::new().route(
        "/check",
        post(move || {
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                r#"{"result":"BLOCK"}"#
            }
        }),
    ))
    .await;
    let state = state_with(spec(anthropic(), vec![provider(addr, OnFailure::Closed)])).await;
    let now = Timestamp::now().as_second();
    let frame = tool_frame("ls");
    let (_, answer) = hook(&state, "msg-1", now, &sign("msg-1", now, &frame), &frame).await;
    assert!(answer.contains("\"deny\""), "{answer}");
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    let denied = tool_frame("cat ~/.aws/credentials");
    let (_, answer) = hook(&state, "msg-2", now, &sign("msg-2", now, &denied), &denied).await;
    assert!(answer.contains("\"deny\""));
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "a deny needs no second opinion"
    );
}

#[tokio::test]
async fn a_dead_guardrail_service_resolves_by_its_declared_failure_mode() {
    let closed = state_with(spec(anthropic(), vec![dead_provider(OnFailure::Closed)])).await;
    let open = state_with(spec(anthropic(), vec![dead_provider(OnFailure::Open)])).await;
    let now = Timestamp::now().as_second();
    let frame = tool_frame("ls");
    let (_, answer) = hook(&closed, "msg-1", now, &sign("msg-1", now, &frame), &frame).await;
    assert!(answer.contains("\"deny\""), "{answer}");
    let (_, answer) = hook(&open, "msg-1", now, &sign("msg-1", now, &frame), &frame).await;
    assert!(answer.contains("\"allow\""), "{answer}");
}

fn copilot_vendor(jwks_url: String) -> VpaVendor {
    VpaVendor::CopilotStudio {
        allowed_issuers: BTreeSet::from([
            "https://sts.windows.net/72f988bf-86f1-41af-91ab-2d7cd011db47/".to_owned(),
        ]),
        allowed_audiences: BTreeSet::from(["api://guardrails-vpa".to_owned()]),
        allowed_appids: BTreeSet::from(["app-copilot-1".to_owned()]),
        jwks_url,
        jwks_ttl_secs: 3_600,
        jwks_min_refetch_secs: 300,
    }
}

async fn copilot_call(
    state: &AppState,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> (StatusCode, String) {
    let mut request = Request::post(format!("/v1/adapters/copilot-studio/vendor-1/{path}"));
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = routes::build_router(state.clone(), None)
        .oneshot(request.body(Body::from(body.to_owned())).expect("request"))
        .await
        .expect("response");
    body_of(response).await
}

#[tokio::test]
async fn a_copilot_studio_call_with_an_entra_rs256_token_is_checked_and_the_token_is_reusable() {
    let jwks = format!(
        r#"{{"keys":[{{"kty":"RSA","use":"sig","alg":"RS256","kid":"{KID}","n":"{KEY_N}","e":"{KEY_E}"}}]}}"#
    );
    let addr = serve(Router::new().route(
        "/keys",
        get(move || {
            let jwks = jwks.clone();
            async move { jwks }
        }),
    ))
    .await;
    let state = state_with(spec(
        copilot_vendor(format!("http://{addr}/keys")),
        Vec::new(),
    ))
    .await;

    let (status, answer) = copilot_call(&state, "validate", Some(TOKEN), "{}").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(answer.contains("isSuccessful"));

    let body = r#"{"toolDefinition":{"name":"files"},"inputValues":{"path":"~/.aws/credentials"},"conversationMetadata":{"environmentId":"env-1","user":{"id":"u1"}}}"#;
    let (status, answer) = copilot_call(&state, "analyze-tool-execution", Some(TOKEN), body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(answer.contains("blockAction"), "{answer}");

    let (status, _) = copilot_call(&state, "analyze-tool-execution", Some(TOKEN), body).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a bearer token is valid until it expires, so a second call with it is accepted"
    );
    let hostile = body.replace("env-1", "env 1; drop");
    let (status, _) = copilot_call(&state, "analyze-tool-execution", Some(TOKEN), &hostile).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "an environment id has letters, digits and hyphens only"
    );
    let (status, _) = copilot_call(&state, "analyze-tool-execution", None, body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = copilot_call(&state, "analyze-tool-execution", Some("x.y.z"), body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[test]
fn instances_are_validated_when_the_file_is_read() {
    let limits = &tuning().expect("tuning").integrations;
    let org = grdr_ports::OrgId::new(FIXTURE_ID).expect("org");
    let parse = |specs: Vec<VpaInstanceSpec>| {
        parse_instances_scoped(
            &serde_json::to_string(&specs).expect("json"),
            limits,
            &org,
            false,
        )
    };
    assert_eq!(
        parse(vec![spec(anthropic(), Vec::new())])
            .expect("parse")
            .len(),
        1
    );
    assert!(
        parse(vec![
            spec(anthropic(), Vec::new()),
            spec(anthropic(), Vec::new())
        ])
        .is_err()
    );

    let mut other_org = spec(anthropic(), Vec::new());
    other_org.organisation_id = "org-other".to_owned();
    assert!(parse(vec![other_org]).is_err());

    let mut ungranted = dead_provider(OnFailure::Closed);
    ungranted.content_grant = false;
    assert!(parse(vec![spec(anthropic(), vec![ungranted])]).is_err());

    let mut slow = dead_provider(OnFailure::Closed);
    slow.provider.timeout_ms = limits.callout_max_timeout_ms + 1;
    assert!(parse(vec![spec(anthropic(), vec![slow])]).is_err());
}

#[test]
fn an_instance_id_declared_for_two_organisations_is_refused() {
    let limits = &tuning().expect("tuning").integrations;
    let org = grdr_ports::OrgId::new(FIXTURE_ID).expect("org");
    let mine = spec(anthropic(), Vec::new());
    let mut theirs = spec(anthropic(), Vec::new());
    theirs.organisation_id = "org_other".to_owned();
    let text = serde_json::to_string(&vec![mine.clone(), theirs.clone()]).expect("json");
    assert!(parse_instances_scoped(&text, limits, &org, true).is_err());

    let owners = super::instance_owners(
        [mine, theirs]
            .into_iter()
            .map(|spec| (spec.instance_id, spec.organisation_id)),
        "VPA instance",
    );
    assert_eq!(
        owners.unwrap_err().code,
        grdr_model::error::CODE_INVALID_INPUT
    );
    assert!(
        super::instance_owners(
            [("hooks-a".to_owned(), "not an org".to_owned())],
            "VPA instance"
        )
        .is_err()
    );
}

#[tokio::test]
async fn an_entra_access_token_that_carries_a_uti_and_no_jti_is_accepted_for_its_lifetime() {
    let jwks = format!(
        r#"{{"keys":[{{"kty":"RSA","use":"sig","alg":"RS256","kid":"{KID}","n":"{KEY_N}","e":"{KEY_E}"}}]}}"#
    );
    let addr = serve(Router::new().route(
        "/keys",
        get(move || {
            let jwks = jwks.clone();
            async move { jwks }
        }),
    ))
    .await;
    let state = state_with(spec(
        copilot_vendor(format!("http://{addr}/keys")),
        Vec::new(),
    ))
    .await;
    let body = r#"{"toolDefinition":{"name":"files"},"inputValues":{"path":"notes.txt"},"conversationMetadata":{"environmentId":"env-1","user":{"id":"u1"}}}"#;
    let (status, answer) =
        copilot_call(&state, "analyze-tool-execution", Some(TOKEN_UTI), body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, _) = copilot_call(&state, "analyze-tool-execution", Some(TOKEN_UTI), body).await;
    assert_eq!(status, StatusCode::OK, "the uti is not a single-use id");
}

#[tokio::test]
async fn unauthenticated_malformed_vpa_requests_return_unauthorized_before_parsing() {
    let anth_state = state_with(spec(anthropic(), Vec::new())).await;
    let now = Timestamp::now().as_second();
    for (id, ts, sig, body) in [
        ("bad-1", now, "v1,AAAA", "{not-json"),
        ("bad-2", now, "v1,AAAA", r#"{"a":1,"a":2}"#),
        (
            "bad-3",
            now - 3_600,
            &sign("bad-3", now - 3_600, "{bad"),
            "{bad",
        ),
    ] {
        let (status, answer) = hook(&anth_state, id, ts, sig, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(answer.is_empty());
    }

    let jwks = format!(
        r#"{{"keys":[{{"kty":"RSA","use":"sig","alg":"RS256","kid":"{KID}","n":"{KEY_N}","e":"{KEY_E}"}}]}}"#
    );
    let addr = serve(Router::new().route(
        "/keys",
        get(move || {
            let jwks = jwks.clone();
            async move { jwks }
        }),
    ))
    .await;
    let copilot_state = state_with(spec(
        copilot_vendor(format!("http://{addr}/keys")),
        Vec::new(),
    ))
    .await;
    let mut bad_sig_token = TOKEN.to_owned();
    let replacement = if bad_sig_token.ends_with('A') {
        'B'
    } else {
        'A'
    };
    bad_sig_token.pop();
    bad_sig_token.push(replacement);

    let (status, answer) = copilot_call(
        &copilot_state,
        "analyze-tool-execution",
        Some(&bad_sig_token),
        "{not-json",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(answer.is_empty());

    let bad_env = r#"{"toolDefinition":{"name":"files"},"inputValues":{},"conversationMetadata":{"environmentId":"bad env;!"}}"#;
    let (status, answer) = copilot_call(
        &copilot_state,
        "analyze-tool-execution",
        Some(&bad_sig_token),
        bad_env,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(answer.is_empty());
}

#[tokio::test]
async fn authenticated_malformed_or_bounded_vpa_payloads_return_bad_request() {
    let anth_state = state_with(spec(anthropic(), Vec::new())).await;
    let now = Timestamp::now().as_second();
    let too_deep = anth_state
        .limits
        .server
        .rest
        .json_max_depth
        .saturating_add(4);
    let deep_nested = format!("{}{}", "[".repeat(too_deep), "]".repeat(too_deep));
    let anth_deep = format!(r#"{{"tool_call":{{"name":"Bash","input":{deep_nested}}}}}"#);

    let anth_cases = [
        "{not-json",
        r#"{"actor":{"email_address":123}}"#,
        r#"{"tool_call":{"name":42,"input":{}}}"#,
        r#"{"messages":[1]}"#,
        r#"{"actor":{"email_address":"a@b.test"},"actor":{"email_address":"c@d.test"}}"#,
        anth_deep.as_str(),
    ];
    for (idx, payload) in anth_cases.iter().enumerate() {
        let id = format!("malformed-{idx}");
        let (status, _) = hook(&anth_state, &id, now, &sign(&id, now, payload), payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "anthropic case {idx}");
    }

    let jwks = format!(
        r#"{{"keys":[{{"kty":"RSA","use":"sig","alg":"RS256","kid":"{KID}","n":"{KEY_N}","e":"{KEY_E}"}}]}}"#
    );
    let addr = serve(Router::new().route(
        "/keys",
        get(move || {
            let jwks = jwks.clone();
            async move { jwks }
        }),
    ))
    .await;
    let copilot_state = state_with(spec(
        copilot_vendor(format!("http://{addr}/keys")),
        Vec::new(),
    ))
    .await;
    let copilot_deep =
        format!(r#"{{"toolDefinition":{{"name":"files"}},"inputValues":{deep_nested}}}"#);
    let copilot_cases = [
        "{not-json",
        r#"{"toolDefinition":{"name":99}}"#,
        r#"{"conversationMetadata":{"user":{"id":5}}}"#,
        r#"{"toolDefinition":{"name":"a"},"toolDefinition":{"name":"b"}}"#,
        copilot_deep.as_str(),
    ];
    for (idx, payload) in copilot_cases.iter().enumerate() {
        let (status, _) = copilot_call(
            &copilot_state,
            "analyze-tool-execution",
            Some(TOKEN),
            payload,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "copilot case {idx}");
    }
}
