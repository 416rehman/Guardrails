// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use grdr_crypto::SigningKeypair;
use grdr_identity::jwt_keys::TokenKeyRing;
use grdr_model::{
    CreateDeploymentKeyRequest, DeviceCheckinRequest, IdentityMode, InstallProfile,
    SigningKeypairExt as _,
};
use grdr_schema::scim::scim_contract;
use jiff::Timestamp;
use tower::ServiceExt as _;

use crate::auth::{AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig};
use crate::routes;
use crate::store::{AppState, StorageBackend};

fn scim_security_config() -> ServerSecurityConfig {
    let mut sec = ServerSecurityConfig {
        api_token: Some("console-secret".into()),
        operator_token: Some("operator-secret".into()),
        ..Default::default()
    };
    for (token, principal, tenant, roles) in [
        ("scim-reader", "usr_reader", "org-default", ["auditor"]),
        ("acme-admin", "usr_acme", "org-acme", ["owner"]),
    ] {
        sec.principal_tokens.insert(
            token.into(),
            PrincipalIdentity {
                principal_id: principal.into(),
                tenant_id: tenant.into(),
                plane: AuthPlane::Console,
                kind: crate::auth::PrincipalKind::ServiceAccount,
                roles: roles.iter().map(|r| (*r).into()).collect(),
                assurance: ConfirmAssertion::None,
            },
        );
    }
    sec
}

async fn send_scim(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    content_type: Option<&str>,
    raw_body: Option<Vec<u8>>,
) -> (StatusCode, HeaderMap, serde_json::Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(ct) = content_type {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    let body = raw_body.map(Body::from).unwrap_or_else(Body::empty);
    let req = builder.body(body).expect("request");
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, headers, json)
}

async fn send_scim_json(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    payload: Option<serde_json::Value>,
) -> (StatusCode, HeaderMap, serde_json::Value) {
    let media_type = if path.starts_with("/scim/") {
        "application/scim+json"
    } else {
        "application/json"
    };
    let (ct, body) = match payload {
        Some(v) => (
            Some(media_type),
            Some(serde_json::to_vec(&v).expect("json")),
        ),
        None => (None, None),
    };
    send_scim(app, method, path, token, ct, body).await
}

fn assert_scim_content_type(headers: &HeaderMap) {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .expect("Content-Type header");
    assert!(
        ct.starts_with("application/scim+json"),
        "expected application/scim+json, got {ct}"
    );
}

fn assert_scim_error(
    status: StatusCode,
    headers: &HeaderMap,
    body: &serde_json::Value,
    expected_status: StatusCode,
    expected_scim_type: Option<&str>,
) {
    assert_eq!(status, expected_status, "body={body}");
    assert_scim_content_type(headers);
    assert_eq!(
        body["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:Error"
    );
    assert_eq!(body["status"], expected_status.as_u16().to_string());
    if let Some(scim_type) = expected_scim_type {
        assert_eq!(body["scimType"], scim_type, "body={body}");
    }
}

#[test]
fn scim_contract_endpoints_match_the_http_route_table() {
    use std::collections::BTreeMap;

    use crate::http_routes::{OpenApiGroup, validate_boot_routes};

    let contract = scim_contract().expect("contract");
    let from_contract: BTreeMap<String, Vec<String>> = contract
        .endpoints
        .iter()
        .map(|ep| {
            let mut methods = ep.methods.clone();
            methods.sort();
            (ep.path.clone(), methods)
        })
        .collect();
    let from_table: BTreeMap<String, Vec<String>> = validate_boot_routes()
        .expect("route table")
        .routes()
        .iter()
        .filter(|route| route.openapi == Some(OpenApiGroup::Scim))
        .map(|route| {
            let mut methods: Vec<String> = route
                .methods
                .iter()
                .map(|m| m.as_str().to_owned())
                .collect();
            methods.sort();
            (route.path.clone(), methods)
        })
        .collect();
    assert_eq!(from_contract, from_table);
}

#[tokio::test]
async fn okta_and_entra_conformance_sequences_work_end_to_end() {
    let state = AppState::init(StorageBackend::Memory, true).expect("init");
    let app = routes::build_router_with_security(state.clone(), None, scim_security_config());
    let tok = Some("console-secret");

    // 1. Discovery parity check against contracts/scim/schema.json
    let (st_spc, h_spc, spc) =
        send_scim_json(&app, "GET", "/scim/v2/ServiceProviderConfig", tok, None).await;
    assert_eq!(st_spc, StatusCode::OK);
    assert_scim_content_type(&h_spc);
    let contract = scim_contract().expect("contract");
    assert_eq!(
        serde_json::to_value(&contract.service_provider_config).expect("spc"),
        spc
    );
    assert_eq!(spc["patch"]["supported"], true);
    assert_eq!(spc["filter"]["supported"], true);
    assert_eq!(spc["filter"]["maxResults"], 200);

    // 2. Okta pre-create filter lookup returns zero
    let (st_lookup, h_lookup, lookup) = send_scim_json(
        &app,
        "GET",
        "/scim/v2/Users?filter=userName%20eq%20%22okta.alice%40acme.example%22",
        tok,
        None,
    )
    .await;
    assert_eq!(st_lookup, StatusCode::OK);
    assert_scim_content_type(&h_lookup);
    assert_eq!(lookup["totalResults"], 0);

    // 3. Okta POST /Users -> 201 Created, server-minted id != externalId, Location header
    let (st_alice, h_alice, alice) = send_scim_json(
        &app,
        "POST",
        "/scim/v2/Users",
        tok,
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "id": "client-ignored-id",
            "externalId": "00uOktaAlice",
            "userName": "okta.alice@acme.example",
            "displayName": "Alice Okta",
            "name": {"givenName": "Alice", "familyName": "Okta"},
            "emails": [{"value": "okta.alice@acme.example", "type": "work", "primary": true}],
            "active": true
        })),
    )
    .await;
    assert_eq!(st_alice, StatusCode::CREATED);
    assert_scim_content_type(&h_alice);
    let alice_id = alice["id"].as_str().expect("alice id").to_owned();
    assert!(alice_id.starts_with("usr_"));
    assert_ne!(alice_id, "00uOktaAlice");
    assert_ne!(alice_id, "client-ignored-id");
    assert_eq!(alice["externalId"], "00uOktaAlice");
    assert_eq!(
        h_alice.get(header::LOCATION).and_then(|v| v.to_str().ok()),
        Some(format!("/scim/v2/Users/{alice_id}").as_str())
    );

    // 4. Create second user & test eq, co, sw, pr, and, case-exactness, schema-prefix filters
    let (st_bob, _, bob) = send_scim_json(
        &app,
        "POST",
        "/scim/v2/Users",
        tok,
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "entra-bob-99",
            "userName": "bob.entra@acme.example",
            "displayName": "Bob Entra",
            "emails": [{"value": "bob.entra@acme.example", "type": "work", "primary": true}],
            "active": true
        })),
    )
    .await;
    assert_eq!(st_bob, StatusCode::CREATED);
    let bob_id = bob["id"].as_str().expect("bob id").to_owned();

    // Case-insensitive userName eq & sw & co, case-exact externalId eq, and combinator
    for (query, expected_total) in [
        ("userName%20eq%20%22OKTA.ALICE%40ACME.EXAMPLE%22", 1),
        (
            "urn%3Aietf%3Aparams%3Ascim%3Aschemas%3Acore%3A2.0%3AUser%3AuserName%20sw%20%22okta.%22",
            1,
        ),
        ("displayName%20co%20%22entra%22", 1),
        ("externalId%20eq%20%2200uOktaAlice%22", 1),
        ("externalId%20eq%20%2200uoktaalice%22", 0),
        ("externalId%20pr%20and%20displayName%20co%20%22Okta%22", 1),
        ("(userName%20sw%20%22bob%22)%20and%20(externalId%20pr)", 1),
    ] {
        let (st_f, h_f, f_res) = send_scim_json(
            &app,
            "GET",
            &format!("/scim/v2/Users?filter={query}"),
            tok,
            None,
        )
        .await;
        assert_eq!(st_f, StatusCode::OK);
        assert_scim_content_type(&h_f);
        assert_eq!(
            f_res["totalResults"], expected_total,
            "query={query} res={f_res}"
        );
    }

    // 5. PUT /Users/{id} full replace & immutable id check
    let (st_put_id, h_put_id, put_id_err) = send_scim_json(
        &app,
        "PUT",
        &format!("/scim/v2/Users/{alice_id}"),
        tok,
        Some(serde_json::json!({
            "id": "usr_tampered",
            "userName": "okta.alice@acme.example"
        })),
    )
    .await;
    assert_scim_error(
        st_put_id,
        &h_put_id,
        &put_id_err,
        StatusCode::BAD_REQUEST,
        Some("mutability"),
    );

    let (st_put_ok, h_put_ok, put_ok) = send_scim_json(
        &app,
        "PUT",
        &format!("/scim/v2/Users/{alice_id}"),
        tok,
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "00uOktaAlice",
            "userName": "okta.alice@acme.example",
            "displayName": "Alice Updated",
            "emails": [{"value": "alice.new@acme.example", "type": "work", "primary": true}],
            "active": true
        })),
    )
    .await;
    assert_eq!(st_put_ok, StatusCode::OK);
    assert_scim_content_type(&h_put_ok);
    assert_eq!(put_ok["displayName"], "Alice Updated");
    assert_eq!(put_ok["emails"][0]["value"], "alice.new@acme.example");

    // 6. Entra PATCH on emails[type eq "work"].value + PascalCase Replace
    let (st_patch_email, h_pe, pe) = send_scim_json(
        &app,
        "PATCH",
        &format!("/scim/v2/Users/{bob_id}"),
        tok,
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "Replace", "path": "emails[type eq \"work\"].value", "value": "bob.updated@acme.example"},
                {"op": "Replace", "value": {"displayName": "Bob Entra Updated"}}
            ]
        })),
    )
    .await;
    assert_eq!(st_patch_email, StatusCode::OK);
    assert_scim_content_type(&h_pe);
    assert_eq!(pe["emails"][0]["value"], "bob.updated@acme.example");
    assert_eq!(pe["displayName"], "Bob Entra Updated");

    // 6b. Okta deactivates with a root object, Entra with a path and a string boolean
    let (st_off, _, off) = send_scim_json(
        &app,
        "PATCH",
        &format!("/scim/v2/Users/{alice_id}"),
        tok,
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "value": {"active": false}}]
        })),
    )
    .await;
    assert_eq!(st_off, StatusCode::OK);
    assert_eq!(off["active"], false);
    let (st_on, _, on) = send_scim_json(
        &app,
        "PATCH",
        &format!("/scim/v2/Users/{alice_id}"),
        tok,
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "Replace", "path": "active", "value": "True"}]
        })),
    )
    .await;
    assert_eq!(st_on, StatusCode::OK);
    assert_eq!(on["active"], true);
    let (st_bad, h_bad, bad) = send_scim_json(
        &app,
        "PATCH",
        &format!("/scim/v2/Users/{alice_id}"),
        tok,
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": "maybe"}]
        })),
    )
    .await;
    assert_scim_error(
        st_bad,
        &h_bad,
        &bad,
        StatusCode::BAD_REQUEST,
        Some("invalidValue"),
    );

    // 7. Groups: POST 201, RFC 7643 members, filter, GET, PUT, PATCH (Okta & Entra member add/remove), DELETE
    let (st_grp, h_grp, grp) = send_scim_json(
        &app,
        "POST",
        "/scim/v2/Groups",
        tok,
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "grp-eng-ext",
            "displayName": "Engineering",
            "members": [{"value": alice_id}]
        })),
    )
    .await;
    assert_eq!(st_grp, StatusCode::CREATED);
    assert_scim_content_type(&h_grp);
    let grp_id = grp["id"].as_str().expect("grp id").to_owned();
    assert!(grp_id.starts_with("grp_"));
    assert_eq!(grp["members"][0]["value"], alice_id);
    assert_eq!(grp["members"][0]["display"], "Alice Updated");
    assert_eq!(grp["members"][0]["type"], "User");

    let (st_gf, _, gf) = send_scim_json(
        &app,
        "GET",
        "/scim/v2/Groups?filter=displayName%20sw%20%22eng%22%20and%20externalId%20pr",
        tok,
        None,
    )
    .await;
    assert_eq!(st_gf, StatusCode::OK);
    assert_eq!(gf["totalResults"], 1);

    // Okta PATCH add Bob and remove Alice via valuePath filter
    let (st_gp1, h_gp1, gp1) = send_scim_json(
        &app,
        "PATCH",
        &format!("/scim/v2/Groups/{grp_id}"),
        tok,
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "add", "path": "members", "value": [{"value": bob_id}]},
                {"op": "remove", "path": format!("members[value eq \"{alice_id}\"]")}
            ]
        })),
    )
    .await;
    assert_eq!(st_gp1, StatusCode::OK);
    assert_scim_content_type(&h_gp1);
    assert_eq!(gp1["members"].as_array().expect("m").len(), 1);
    assert_eq!(gp1["members"][0]["value"], bob_id);

    // Entra PATCH remove Bob via path:"members" + value:[{value: bob_id}]
    let (st_gp2, _, gp2) = send_scim_json(
        &app,
        "PATCH",
        &format!("/scim/v2/Groups/{grp_id}"),
        tok,
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "Remove", "path": "members", "value": [{"value": bob_id}]},
                {"op": "Add", "path": "members", "value": [{"value": alice_id}]}
            ]
        })),
    )
    .await;
    assert_eq!(st_gp2, StatusCode::OK);
    assert_eq!(gp2["members"].as_array().expect("m").len(), 1);
    assert_eq!(gp2["members"][0]["value"], alice_id);

    // PUT /Groups/{id}
    let (st_gput, h_gput, gput) = send_scim_json(
        &app,
        "PUT",
        &format!("/scim/v2/Groups/{grp_id}"),
        tok,
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "grp-eng-ext",
            "displayName": "Platform Engineering",
            "members": [{"value": alice_id}, {"value": bob_id}]
        })),
    )
    .await;
    assert_eq!(st_gput, StatusCode::OK);
    assert_scim_content_type(&h_gput);
    assert_eq!(gput["displayName"], "Platform Engineering");
    assert_eq!(gput["members"].as_array().expect("m").len(), 2);

    // 8. Pseudonymous filter safety & member display masking
    {
        state.inner.write().await.privacy.identity_mode = IdentityMode::Pseudonymous;
    }
    let (st_p_leak, _, p_leak) = send_scim_json(
        &app,
        "GET",
        "/scim/v2/Users?filter=userName%20co%20%22alice%22",
        Some("scim-reader"),
        None,
    )
    .await;
    assert_eq!(st_p_leak, StatusCode::OK);
    assert_eq!(p_leak["totalResults"], 0);
    let (st_p_ext, _, p_ext) = send_scim_json(
        &app,
        "GET",
        "/scim/v2/Users?filter=externalId%20eq%20%2200uOktaAlice%22",
        Some("scim-reader"),
        None,
    )
    .await;
    assert_eq!(st_p_ext, StatusCode::OK);
    assert_eq!(p_ext["totalResults"], 1);
    let (st_p_grp, _, p_grp) = send_scim_json(
        &app,
        "GET",
        &format!("/scim/v2/Groups/{grp_id}"),
        Some("scim-reader"),
        None,
    )
    .await;
    assert_eq!(st_p_grp, StatusCode::OK);
    assert!(
        p_grp["members"][0]["display"]
            .as_str()
            .expect("masked display")
            .starts_with("prn_")
    );
    {
        state.inner.write().await.privacy.identity_mode = IdentityMode::Named;
    }

    // 9. DELETE User removes group membership and returns 204; DELETE Group returns 204
    let (st_del_u, _, _) = send_scim_json(
        &app,
        "DELETE",
        &format!("/scim/v2/Users/{bob_id}"),
        tok,
        None,
    )
    .await;
    assert_eq!(st_del_u, StatusCode::NO_CONTENT);
    let (st_grp_after_del, _, grp_after_del) =
        send_scim_json(&app, "GET", &format!("/scim/v2/Groups/{grp_id}"), tok, None).await;
    assert_eq!(st_grp_after_del, StatusCode::OK);
    assert_eq!(grp_after_del["members"].as_array().expect("m").len(), 1);
    assert_eq!(grp_after_del["members"][0]["value"], alice_id);

    let (st_del_g, _, _) = send_scim_json(
        &app,
        "DELETE",
        &format!("/scim/v2/Groups/{grp_id}"),
        tok,
        None,
    )
    .await;
    assert_eq!(st_del_g, StatusCode::NO_CONTENT);
    let (st_get_g_404, h_g404, g404) =
        send_scim_json(&app, "GET", &format!("/scim/v2/Groups/{grp_id}"), tok, None).await;
    assert_scim_error(st_get_g_404, &h_g404, &g404, StatusCode::NOT_FOUND, None);
}

#[tokio::test]
async fn per_device_assurance_level_rejects_tenant_bleed_and_profile_spoofing() {
    let state = AppState::init(StorageBackend::Memory, true).expect("init");
    let app = routes::build_router_with_security(state.clone(), None, scim_security_config());
    let tok = Some("console-secret");

    // Create active SCIM sponsor
    let (st_u, _, u) = send_scim_json(
        &app,
        "POST",
        "/scim/v2/Users",
        tok,
        Some(serde_json::json!({
            "userName": "sponsor@acme.example",
            "displayName": "Sponsor"
        })),
    )
    .await;
    assert_eq!(st_u, StatusCode::CREATED);
    let sponsor_id = u["id"].as_str().expect("id").to_owned();

    // Create Protected deployment key + User deployment key
    let prot_key = state
        .create_deployment_key(
            state.org_id().as_str(),
            CreateDeploymentKeyRequest {
                label: "Prot".into(),
                wave: "w1".into(),
                install_profile: "protected".into(),
                max_uses: 2,
                ttl_days: 7,
                requires_approval: false,
                readers: Vec::new(),
            },
        )
        .await
        .expect("prot key");
    let user_key = state
        .create_deployment_key(
            state.org_id().as_str(),
            CreateDeploymentKeyRequest {
                label: "User".into(),
                wave: "w1".into(),
                install_profile: "user".into(),
                max_uses: 1,
                ttl_days: 7,
                requires_approval: false,
                readers: Vec::new(),
            },
        )
        .await
        .expect("user key");

    let kp_prot = SigningKeypair::generate().expect("kp_prot");
    let kp_prot_nohook = SigningKeypair::generate().expect("kp_prot_nohook");
    let kp_user = SigningKeypair::generate().expect("kp_user");
    let kp_other_tenant = SigningKeypair::generate().expect("kp_other");

    for (dk, dev_id, kp) in [
        (&prot_key.key.id, "dev_prot_ok", &kp_prot),
        (&prot_key.key.id, "dev_prot_nohook", &kp_prot_nohook),
        (&user_key.key.id, "dev_user_spoof", &kp_user),
    ] {
        let (st, _, body) = send_scim_json(
            &app,
            "POST",
            "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
            tok,
            Some(serde_json::json!({
                "deployment_key_id": dk,
                "device_id": dev_id,
                "hostname": format!("h-{dev_id}"),
                "boot_id": format!("b-{dev_id}"),
                "public_key_b64": kp.public_key_b64(),
                "approve_admission": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "admit {dev_id}: {body}");
    }

    // Enroll a Protected device in another tenant (org-acme) on its own isolated router;
    // org-acme credentials are rejected on org-default's router.
    let acme_state =
        crate::store::organisation_tests::tenant_with_id("Acme", "usr_acme", "org-acme");
    let acme_app = routes::build_router_with_security(acme_state, None, scim_security_config());
    let hw_ca_kp = SigningKeypair::generate().expect("hw ca");
    let hw_ring = TokenKeyRing::from_active(Arc::new(hw_ca_kp.clone()));
    let (st_cross_anchor, _, _) = send_scim_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        Some("acme-admin"),
        Some(serde_json::json!({
            "kind": "hardware_ca",
            "hardware_vendor": "tpm2",
            "jwk": hw_ring.active_jwk()
        })),
    )
    .await;
    assert_eq!(st_cross_anchor, StatusCode::FORBIDDEN);
    let (st_anchor, _, _) = send_scim_json(
        &acme_app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        Some("acme-admin"),
        Some(serde_json::json!({
            "kind": "hardware_ca",
            "hardware_vendor": "tpm2",
            "jwk": hw_ring.active_jwk()
        })),
    )
    .await;
    assert_eq!(st_anchor, StatusCode::OK);
    let now_sec = Timestamp::now().as_second();
    let hw_payload = serde_json::json!({
        "device_id": "dev_acme_prot",
        "boot_id": "b-acme",
        "hardware_vendor": "tpm2",
        "device_pubkey_b64": kp_other_tenant.public_key_b64(),
        "nonce": "nonce_acme_1",
        "iat": now_sec,
        "exp": now_sec + 300
    })
    .to_string();
    let hw_sig = hw_ca_kp.sign_bytes("grdr.enrol.hardware.v1", hw_payload.as_bytes());
    let (st_acme_dev, _, _) = send_scim_json(
        &acme_app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware",
        Some("acme-admin"),
        Some(serde_json::json!({
            "device_id": "dev_acme_prot",
            "hostname": "h-acme",
            "boot_id": "b-acme",
            "hardware_vendor": "tpm2",
            "attestation_signature_b64": hw_sig,
            "attestation_payload": hw_payload
        })),
    )
    .await;
    assert_eq!(st_acme_dev, StatusCode::OK);

    // Check in dev_prot_ok with hook_effective = true
    let ep_prot = crate::device_auth_tests::TestEndpoint::with_key(
        &state,
        kp_prot.clone(),
        "dev_prot_ok".to_owned(),
    );
    let req_prot = DeviceCheckinRequest {
        device_id: Some("dev_prot_ok".into()),
        hostname: "h-dev_prot_ok".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        install_profile: InstallProfile::Protected,
        daemon_version: "0.1.0".into(),
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: None,
        user_display: None,
        device_public_key: Some(kp_prot.public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED)),
        last_refusal: None,
        server_tls: None,
        leaving: false,
    };
    let (st_c1, _) = crate::device_auth_tests::post(
        &app,
        ep_prot.request(grdr_wire::device_request::CHECKIN_PATH, &req_prot, None),
    )
    .await;
    assert_eq!(st_c1, StatusCode::OK);

    // Check in dev_user_spoof with hook_effective = true AND spoofed install_profile = Protected
    let ep_user = crate::device_auth_tests::TestEndpoint::with_key(
        &state,
        kp_user.clone(),
        "dev_user_spoof".to_owned(),
    );
    let req_user = DeviceCheckinRequest {
        device_id: Some("dev_user_spoof".into()),
        hostname: "h-dev_user_spoof".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        install_profile: InstallProfile::Protected,
        daemon_version: "0.1.0".into(),
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: None,
        user_display: None,
        device_public_key: Some(kp_user.public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED)),
        last_refusal: None,
        server_tls: None,
        leaving: false,
    };
    let (st_c2, _) = crate::device_auth_tests::post(
        &app,
        ep_user.request(grdr_wire::device_request::CHECKIN_PATH, &req_user, None),
    )
    .await;
    assert_eq!(st_c2, StatusCode::OK);

    // Cannot bind cross-tenant device_id
    let (st_cross_dev, _, _) = send_scim_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        tok,
        Some(serde_json::json!({
            "local_agi_id": "agi_cross_dev",
            "org_id": "org-default",
            "sponsor_id": sponsor_id,
            "device_id": "dev_acme_prot"
        })),
    )
    .await;
    assert_eq!(st_cross_dev, StatusCode::FORBIDDEN);

    for (agi_id, dev_id) in [
        ("agi_prot", Some("dev_prot_ok")),
        ("agi_user", Some("dev_user_spoof")),
        ("agi_nohook", Some("dev_prot_nohook")),
        ("agi_unbound", None),
    ] {
        let mut body = serde_json::json!({
            "local_agi_id": agi_id,
            "org_id": "org-default",
            "aid_id": format!("aid_{agi_id}"),
            "sponsor_id": sponsor_id,
        });
        if let Some(d) = dev_id {
            body["device_id"] = serde_json::json!(d);
        }
        let (st, _, _) = send_scim_json(
            &app,
            "POST",
            "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
            tok,
            Some(body),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    let (st_ag, h_ag, ag) = send_scim_json(&app, "GET", "/scim/v2/Agents", tok, None).await;
    assert_eq!(st_ag, StatusCode::OK);
    assert_scim_content_type(&h_ag);
    let ext_key = "urn:ietf:params:scim:schemas:extension:agent:2.0:Agent";
    let find_al = |agi: &str| -> String {
        ag["Resources"]
            .as_array()
            .expect("arr")
            .iter()
            .find(|r| r["id"] == agi)
            .expect("agent")[ext_key]["assurance_level"]
            .as_str()
            .expect("al")
            .to_owned()
    };
    assert_eq!(find_al("agi_prot"), "AL3");
    assert_eq!(find_al("agi_user"), "AL2");
    assert_eq!(find_al("agi_nohook"), "AL1");
    assert_eq!(find_al("agi_unbound"), "AL1");

    // Agent filter works on externalId & userName
    let (st_af, _, af) = send_scim_json(
        &app,
        "GET",
        "/scim/v2/Agents?filter=externalId%20eq%20%22aid_agi_user%22%20and%20userName%20co%20%22agi_user%22",
        tok,
        None,
    )
    .await;
    assert_eq!(st_af, StatusCode::OK);
    assert_eq!(af["totalResults"], 1);
    assert_eq!(af["Resources"][0]["id"], "agi_user");

    // Revoking dev_prot_ok drops agi_prot to AL1 immediately while keeping agi_user at AL2
    state
        .revoke_endpoint(state.org_id().as_str(), "dev_prot_ok")
        .await
        .expect("revoke");
    let (st_ag2, _, ag2) = send_scim_json(&app, "GET", "/scim/v2/Agents", tok, None).await;
    assert_eq!(st_ag2, StatusCode::OK);
    let find_al2 = |agi: &str| -> String {
        ag2["Resources"]
            .as_array()
            .expect("arr")
            .iter()
            .find(|r| r["id"] == agi)
            .expect("agent")[ext_key]["assurance_level"]
            .as_str()
            .expect("al")
            .to_owned()
    };
    assert_eq!(find_al2("agi_prot"), "AL1");
    assert_eq!(find_al2("agi_user"), "AL2");
}

#[tokio::test]
async fn discovery_contract_parity_and_scim_error_schemas_hold() {
    let state = AppState::init(StorageBackend::Memory, true).expect("init");
    let app = routes::build_router_with_security(state, None, scim_security_config());
    let tok = Some("console-secret");
    let contract = scim_contract().expect("contract");

    // Unauthenticated requests get 401 RFC 7644 error with application/scim+json
    let (st_u, h_u, e_u) =
        send_scim_json(&app, "GET", "/scim/v2/ServiceProviderConfig", None, None).await;
    assert_scim_error(st_u, &h_u, &e_u, StatusCode::UNAUTHORIZED, None);

    // Wrong scope gets 403 RFC 7644 error
    let (st_f, h_f, e_f) = send_scim_json(
        &app,
        "POST",
        "/scim/v2/Users",
        Some("scim-reader"),
        Some(serde_json::json!({"userName": "blocked@acme.example"})),
    )
    .await;
    assert_scim_error(st_f, &h_f, &e_f, StatusCode::FORBIDDEN, None);

    // Unsupported Content-Type gets 415 RFC 7644 error
    let (st_ct, h_ct, e_ct) = send_scim(
        &app,
        "POST",
        "/scim/v2/Users",
        tok,
        Some("text/plain"),
        Some(b"{}".to_vec()),
    )
    .await;
    assert_scim_error(
        st_ct,
        &h_ct,
        &e_ct,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        None,
    );

    // Malformed JSON gets 400 invalidSyntax
    let (st_syn, h_syn, e_syn) = send_scim(
        &app,
        "POST",
        "/scim/v2/Users",
        tok,
        Some("application/scim+json"),
        Some(b"{not json".to_vec()),
    )
    .await;
    assert_scim_error(
        st_syn,
        &h_syn,
        &e_syn,
        StatusCode::BAD_REQUEST,
        Some("invalidSyntax"),
    );

    // Unsupported filters return 400 invalidFilter
    for bad in [
        "",
        "userName%20or%20displayName",
        "userName%20eq%20%22a%22%20or%20userName%20eq%20%22b%22",
        "userName%20ne%20%22a%22",
        "emails.value%20eq%20%22a%40b.c%22",
        "userName%20pr%20%22extra%22",
        "(userName%20eq%20%22a%22",
    ] {
        let (st, h, body) = send_scim_json(
            &app,
            "GET",
            &format!("/scim/v2/Users?filter={bad}"),
            tok,
            None,
        )
        .await;
        assert_scim_error(
            st,
            &h,
            &body,
            StatusCode::BAD_REQUEST,
            Some("invalidFilter"),
        );
    }

    // Schemas and ResourceTypes discovery endpoints match contract
    let (st_rts, _, rts) = send_scim_json(&app, "GET", "/scim/v2/ResourceTypes", tok, None).await;
    assert_eq!(st_rts, StatusCode::OK);
    assert_eq!(rts["totalResults"], contract.resource_types.len());
    for rt in &contract.resource_types {
        let (st_rt, h_rt, rt_body) = send_scim_json(
            &app,
            "GET",
            &format!("/scim/v2/ResourceTypes/{}", rt.id),
            tok,
            None,
        )
        .await;
        assert_eq!(st_rt, StatusCode::OK);
        assert_scim_content_type(&h_rt);
        assert_eq!(serde_json::to_value(rt).expect("rt"), rt_body);
    }

    let (st_schs, _, schs) = send_scim_json(&app, "GET", "/scim/v2/Schemas", tok, None).await;
    assert_eq!(st_schs, StatusCode::OK);
    assert_eq!(schs["totalResults"], contract.schemas.len());
    for schema in &contract.schemas {
        let (st_s, h_s, s_body) = send_scim_json(
            &app,
            "GET",
            &format!("/scim/v2/Schemas/{}", schema.id),
            tok,
            None,
        )
        .await;
        assert_eq!(st_s, StatusCode::OK);
        assert_scim_content_type(&h_s);
        assert_eq!(serde_json::to_value(schema).expect("schema"), s_body);
    }

    // Create sample user and group to test every endpoint + method pair in contract.endpoints
    let (_, _, user_created) = send_scim_json(
        &app,
        "POST",
        "/scim/v2/Users",
        tok,
        Some(serde_json::json!({"userName": "parity@acme.example"})),
    )
    .await;
    let uid = user_created["id"].as_str().expect("uid").to_owned();
    let (_, _, grp_created) = send_scim_json(
        &app,
        "POST",
        "/scim/v2/Groups",
        tok,
        Some(serde_json::json!({"displayName": "ParityGroup"})),
    )
    .await;
    let gid = grp_created["id"].as_str().expect("gid").to_owned();

    for ep in &contract.endpoints {
        let concrete_path = if ep.path.contains("/ResourceTypes/{id}") {
            ep.path.replace("{id}", "User")
        } else if ep.path.contains("/Schemas/{id}") {
            ep.path
                .replace("{id}", &contract.protocol.schemas.core_user)
        } else if ep.path.contains("/Users/{id}") {
            ep.path.replace("{id}", &uid)
        } else if ep.path.contains("/Groups/{id}") {
            ep.path.replace("{id}", &gid)
        } else {
            ep.path.clone()
        };

        for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
            let allowed = ep.methods.iter().any(|m| m == method);
            if !allowed {
                let (st_m, h_m, e_m) =
                    send_scim_json(&app, method, &concrete_path, tok, None).await;
                assert_scim_error(st_m, &h_m, &e_m, StatusCode::METHOD_NOT_ALLOWED, None);
            } else if method == "GET" {
                let (st_m, h_m, _) = send_scim_json(&app, method, &concrete_path, tok, None).await;
                assert_eq!(st_m, StatusCode::OK, "path={concrete_path}");
                assert_scim_content_type(&h_m);
            }
        }
    }
}

#[tokio::test]
async fn negative_atomicity_bounds_realm_isolation_and_reenrolment_hold() {
    let state = AppState::init(StorageBackend::Memory, true).expect("init");
    let app = routes::build_router_with_security(state.clone(), None, scim_security_config());
    let tok = Some("console-secret");
    let contract = scim_contract().expect("contract");

    // 1. Operator-plane token is rejected on Console SCIM routes with 401/403 application/scim+json
    let (st_op, h_op, e_op) =
        send_scim_json(&app, "GET", "/scim/v2/Users", Some("operator-secret"), None).await;
    assert!(st_op == StatusCode::UNAUTHORIZED || st_op == StatusCode::FORBIDDEN);
    assert_scim_error(st_op, &h_op, &e_op, st_op, None);

    // 2. Create User & Group, verify Group uniqueness 409 and PATCH id mutability 400 mutability
    let (_, _, u1) = send_scim_json(
        &app,
        "POST",
        "/scim/v2/Users",
        tok,
        Some(serde_json::json!({
            "userName": "atomic.user@acme.example",
            "displayName": "BeforeRollback",
            "externalId": "ext-atomic"
        })),
    )
    .await;
    let uid = u1["id"].as_str().expect("uid").to_owned();

    let (st_patch_id, h_pid, e_pid) = send_scim_json(
        &app,
        "PATCH",
        &format!("/scim/v2/Users/{uid}"),
        tok,
        Some(serde_json::json!({
            "schemas": [contract.protocol.schemas.patch_op],
            "Operations": [{"op": "replace", "path": "id", "value": "usr_tamper"}]
        })),
    )
    .await;
    assert_scim_error(
        st_patch_id,
        &h_pid,
        &e_pid,
        StatusCode::BAD_REQUEST,
        Some("mutability"),
    );

    // 3. PATCH atomicity: op #1 modifies displayName, op #2 fails invalidPath -> op #1 must roll back
    let (st_atomic, h_atomic, e_atomic) = send_scim_json(
        &app,
        "PATCH",
        &format!("/scim/v2/Users/{uid}"),
        tok,
        Some(serde_json::json!({
            "schemas": [contract.protocol.schemas.patch_op],
            "Operations": [
                {"op": "replace", "path": "displayName", "value": "ShouldNotPersist"},
                {"op": "replace", "path": "unknownAttribute", "value": "boom"}
            ]
        })),
    )
    .await;
    assert_scim_error(
        st_atomic,
        &h_atomic,
        &e_atomic,
        StatusCode::BAD_REQUEST,
        Some("invalidPath"),
    );
    let (_, _, after_fail) =
        send_scim_json(&app, "GET", &format!("/scim/v2/Users/{uid}"), tok, None).await;
    assert_eq!(after_fail["displayName"], "BeforeRollback");

    // 4. Group 409 uniqueness on duplicate displayName & count=0 omits nextCursor
    let (st_g1, _, g1) = send_scim_json(
        &app,
        "POST",
        "/scim/v2/Groups",
        tok,
        Some(serde_json::json!({"displayName": "SecurityTeam"})),
    )
    .await;
    assert_eq!(st_g1, StatusCode::CREATED);
    let gid = g1["id"].as_str().expect("gid").to_owned();
    let (st_gdup, h_gdup, e_gdup) = send_scim_json(
        &app,
        "POST",
        "/scim/v2/Groups",
        tok,
        Some(serde_json::json!({"displayName": "securityteam"})),
    )
    .await;
    assert_scim_error(
        st_gdup,
        &h_gdup,
        &e_gdup,
        StatusCode::CONFLICT,
        Some("uniqueness"),
    );
    let (st_c0, _, c0) = send_scim_json(&app, "GET", "/scim/v2/Users?count=0", tok, None).await;
    assert_eq!(st_c0, StatusCode::OK);
    assert_eq!(c0["totalResults"], 1);
    assert_eq!(c0["itemsPerPage"], 0);
    assert!(c0.get("nextCursor").is_none());

    // 5. Filter bounds (maxFilterLength, maxFilterTerms, maxFilterDepth) & maxPatchOperations
    let long_filter = format!(
        "userName%20eq%20%22{}%22",
        "a".repeat(contract.protocol.max_filter_length)
    );
    let (st_len, h_len, e_len) = send_scim_json(
        &app,
        "GET",
        &format!("/scim/v2/Users?filter={long_filter}"),
        tok,
        None,
    )
    .await;
    assert_scim_error(
        st_len,
        &h_len,
        &e_len,
        StatusCode::BAD_REQUEST,
        Some("invalidFilter"),
    );

    let many_terms =
        vec![r#"userName eq "a""#; contract.protocol.max_filter_terms + 1].join(" and ");
    let (st_terms, h_terms, e_terms) = send_scim_json(
        &app,
        "GET",
        &format!(
            "/scim/v2/Users?filter={}",
            many_terms.replace(' ', "%20").replace('"', "%22")
        ),
        tok,
        None,
    )
    .await;
    assert_scim_error(
        st_terms,
        &h_terms,
        &e_terms,
        StatusCode::BAD_REQUEST,
        Some("invalidFilter"),
    );

    let deep_parens = format!(
        "{}userName%20pr{}",
        "(".repeat(contract.protocol.max_filter_depth + 1),
        ")".repeat(contract.protocol.max_filter_depth + 1)
    );
    let (st_depth, h_depth, e_depth) = send_scim_json(
        &app,
        "GET",
        &format!("/scim/v2/Users?filter={deep_parens}"),
        tok,
        None,
    )
    .await;
    assert_scim_error(
        st_depth,
        &h_depth,
        &e_depth,
        StatusCode::BAD_REQUEST,
        Some("invalidFilter"),
    );

    let too_many_ops: Vec<_> = (0..=contract.protocol.max_patch_operations)
        .map(|i| serde_json::json!({"op": "replace", "path": "displayName", "value": format!("N{i}")}))
        .collect();
    let (st_ops, h_ops, e_ops) = send_scim_json(
        &app,
        "PATCH",
        &format!("/scim/v2/Users/{uid}"),
        tok,
        Some(serde_json::json!({
            "schemas": [contract.protocol.schemas.patch_op],
            "Operations": too_many_ops
        })),
    )
    .await;
    assert_scim_error(
        st_ops,
        &h_ops,
        &e_ops,
        StatusCode::BAD_REQUEST,
        Some("invalidValue"),
    );

    // 6. A device id enrolled in this tenant is trusted only through this tenant's credential
    let prot_key = state
        .create_deployment_key(
            state.org_id().as_str(),
            CreateDeploymentKeyRequest {
                label: "ProtSec".into(),
                wave: "w1".into(),
                install_profile: "protected".into(),
                max_uses: 1,
                ttl_days: 7,
                requires_approval: false,
                readers: Vec::new(),
            },
        )
        .await
        .expect("prot key");
    let kp_def = SigningKeypair::generate().expect("kp_def");
    let (st_def_admit, _, _) = send_scim_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
        tok,
        Some(serde_json::json!({
            "deployment_key_id": prot_key.key.id,
            "device_id": "dev_collision_guard",
            "hostname": "h-def",
            "boot_id": "b-def",
            "public_key_b64": kp_def.public_key_b64(),
            "approve_admission": true
        })),
    )
    .await;
    assert_eq!(st_def_admit, StatusCode::OK);

    let acme_state =
        crate::store::organisation_tests::tenant_with_id("Acme", "usr_acme", "org-acme");
    let acme_app = routes::build_router_with_security(acme_state, None, scim_security_config());
    let acme_ca = SigningKeypair::generate().expect("acme_ca");
    let acme_ring = TokenKeyRing::from_active(Arc::new(acme_ca.clone()));
    let (st_cross_anchor, _, _) = send_scim_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        Some("acme-admin"),
        Some(serde_json::json!({
            "kind": "hardware_ca",
            "hardware_vendor": "tpm2",
            "jwk": acme_ring.active_jwk()
        })),
    )
    .await;
    assert_eq!(st_cross_anchor, StatusCode::FORBIDDEN);
    let (st_acme_anchor, _, _) = send_scim_json(
        &acme_app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        Some("acme-admin"),
        Some(serde_json::json!({
            "kind": "hardware_ca",
            "hardware_vendor": "tpm2",
            "jwk": acme_ring.active_jwk()
        })),
    )
    .await;
    assert_eq!(st_acme_anchor, StatusCode::OK);
    let now_sec = Timestamp::now().as_second();
    let collide_payload = serde_json::json!({
        "device_id": "dev_collision_guard",
        "boot_id": "b-acme",
        "hardware_vendor": "tpm2",
        "device_pubkey_b64": kp_def.public_key_b64(),
        "nonce": "nonce_collide_1",
        "iat": now_sec,
        "exp": now_sec + 300
    })
    .to_string();
    let collide_sig = acme_ca.sign_bytes("grdr.enrol.hardware.v1", collide_payload.as_bytes());
    let (st_collide, _, _) = send_scim_json(
        &acme_app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware",
        Some("acme-admin"),
        Some(serde_json::json!({
            "device_id": "dev_collision_guard",
            "hostname": "h-acme",
            "boot_id": "b-acme",
            "hardware_vendor": "tpm2",
            "attestation_signature_b64": collide_sig,
            "attestation_payload": collide_payload
        })),
    )
    .await;
    assert_eq!(st_collide, StatusCode::OK);

    // 7. ReenrolmentAllowed drops AL3 -> AL1, and Pseudonymous masks Agent.sponsor_id & includes meta
    let ep_def = crate::device_auth_tests::TestEndpoint::with_key(
        &state,
        kp_def.clone(),
        "dev_collision_guard".to_owned(),
    );
    let req_def = DeviceCheckinRequest {
        device_id: Some("dev_collision_guard".into()),
        hostname: "h-def".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        install_profile: InstallProfile::Protected,
        daemon_version: "0.1.0".into(),
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: None,
        user_display: None,
        device_public_key: Some(kp_def.public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED)),
        last_refusal: None,
        server_tls: None,
        leaving: false,
    };
    let (st_chk, _) = crate::device_auth_tests::post(
        &app,
        ep_def.request(grdr_wire::device_request::CHECKIN_PATH, &req_def, None),
    )
    .await;
    assert_eq!(st_chk, StatusCode::OK);
    let (st_acme_sponsor, _, _) = send_scim_json(
        &acme_app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        Some("acme-admin"),
        Some(serde_json::json!({
            "local_agi_id": "agi_acme_collision",
            "org_id": "org-acme",
            "sponsor_id": "acme.sponsor@acme.example",
            "device_id": "dev_collision_guard"
        })),
    )
    .await;
    assert_eq!(st_acme_sponsor, StatusCode::OK);
    let (st_acme_ag, _, acme_ag) = send_scim_json(
        &acme_app,
        "GET",
        "/scim/v2/Agents",
        Some("acme-admin"),
        None,
    )
    .await;
    assert_eq!(st_acme_ag, StatusCode::OK);
    assert_eq!(
        acme_ag["Resources"][0]["urn:ietf:params:scim:schemas:extension:agent:2.0:Agent"]["assurance_level"],
        "AL1"
    );
    let (st_reg_ag, _, _) = send_scim_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        tok,
        Some(serde_json::json!({
            "local_agi_id": "agi_reenrol_test",
            "org_id": "org-default",
            "sponsor_id": "atomic.user@acme.example",
            "device_id": "dev_collision_guard"
        })),
    )
    .await;
    assert_eq!(st_reg_ag, StatusCode::OK);
    let replacement_kp = SigningKeypair::generate().expect("repl");
    state
        .revoke_endpoint(state.org_id().as_str(), "dev_collision_guard")
        .await
        .expect("revoke");
    state
        .allow_endpoint_reenrolment(
            state.org_id().as_str(),
            "dev_collision_guard",
            &replacement_kp.public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED),
        )
        .await
        .expect("allow reenrolment");

    {
        state.inner.write().await.privacy.identity_mode = IdentityMode::Pseudonymous;
    }
    let (st_ag_reenrol, _, ag_reenrol) =
        send_scim_json(&app, "GET", "/scim/v2/Agents", Some("scim-reader"), None).await;
    assert_eq!(st_ag_reenrol, StatusCode::OK);
    let ext_key = "urn:ietf:params:scim:schemas:extension:agent:2.0:Agent";
    assert_eq!(
        ag_reenrol["Resources"][0][ext_key]["assurance_level"],
        "AL1"
    );
    assert!(
        ag_reenrol["Resources"][0][ext_key]["sponsor_id"]
            .as_str()
            .expect("sponsor")
            .starts_with("prn_")
    );
    assert_eq!(ag_reenrol["Resources"][0]["meta"]["resourceType"], "Agent");
    {
        state.inner.write().await.privacy.identity_mode = IdentityMode::Named;
    }

    // Cleanup group check (id still present cleanly)
    let (st_del_g, _, _) =
        send_scim_json(&app, "DELETE", &format!("/scim/v2/Groups/{gid}"), tok, None).await;
    assert_eq!(st_del_g, StatusCode::NO_CONTENT);
}
