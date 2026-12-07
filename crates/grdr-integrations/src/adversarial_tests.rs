// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::http::HeaderMap;
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use grdr_crypto::{SigningKeypair, hmac_sha256, sha256_hex};
use grdr_egress::HttpRequest;
use grdr_model::{
    ActionClass, ApprovalGrade, FindingClass, Mode, OnFailure, PolicyPack, PolicyRule, RuleMatch,
    SigningKeypairExt,
};
use grdr_schema::brand::DataClass;
use jiff::Timestamp;
use serde_json::json;
use tokio::net::TcpListener;

use crate::test_support::{loopback_policy, strict_policy};
use crate::*;

fn make_leb_u32(mut v: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = u8::try_from(v & 0x7f).unwrap_or(0);
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
    out
}

fn build_core_wasm_with_import(module: &str, field: &str) -> Vec<u8> {
    let mut sec = vec![1_u8]; // 1 import entry
    sec.extend(make_leb_u32(module.len()));
    sec.extend_from_slice(module.as_bytes());
    sec.extend(make_leb_u32(field.len()));
    sec.extend_from_slice(field.as_bytes());
    sec.push(0x00); // func import
    sec.push(0x00); // typeidx 0
    let mut out = b"\x00asm\x01\x00\x00\x00".to_vec();
    out.push(0x02); // section id 2 = Import
    out.extend(make_leb_u32(sec.len()));
    out.extend(sec);
    out
}

#[test]
fn ssrf_ipv6_transition_and_imds_targets_are_rejected() {
    let blocked_urls = [
        "https://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
        "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/hook",
        "https://[2002:a9fe:a9fe::1]/hook",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://[fec0::1]/hook",
        "https://169.254.170.2/v2/credentials",
        "https://100.100.100.200/latest/meta-data/",
        "https://[::169.254.169.254]/",
        "https://hooks.slack.com/services/T1\r\nHost:evil",
    ];
    for url in blocked_urls {
        assert!(
            grdr_egress::validate_url(url, &strict_policy()).is_err(),
            "expected SSRF guard to deny {url}"
        );
    }
    let ip_v4: std::net::SocketAddr = "100.100.100.200:443".parse().expect("ip");
    assert!(grdr_egress::check_resolved(&[ip_v4], &strict_policy()).is_err());
    let ip_v6_nat64: std::net::SocketAddr = "[64:ff9b::169.254.169.254]:443".parse().expect("v6");
    assert!(grdr_egress::check_resolved(&[ip_v6_nat64], &strict_policy()).is_err());
}

#[tokio::test]
async fn mailer_rejects_plaintext_auth_crlf_and_html_injection() {
    let tmpl_res = compile_email_template(&EmailTemplateRequest {
        token_key: "email.test".to_owned(),
        locale: "en-US".to_owned(),
        direction: TextDirection::Ltr,
        args: vec![
            EmailTemplateArg {
                name: "a".to_owned(),
                value: "{b}".to_owned(),
                data_class: DataClass::Identifier,
            },
            EmailTemplateArg {
                name: "b".to_owned(),
                value: "SHOULD_NOT_APPEAR".to_owned(),
                data_class: DataClass::Identifier,
            },
        ],
        subject_pattern: "Sub {a}".to_owned(),
        body_pattern: "Hello {a}".to_owned(),
        inline_logo_cid: None,
        inline_logo_png_b64: None,
    })
    .expect("single pass render");
    assert!(tmpl_res.text_body.contains("{b}"));
    assert!(!tmpl_res.text_body.contains("SHOULD_NOT_APPEAR"));

    let bad_html = compile_email_template(&EmailTemplateRequest {
        token_key: "email.test".to_owned(),
        locale: "en-US".to_owned(),
        direction: TextDirection::Ltr,
        args: vec![EmailTemplateArg {
            name: "link".to_owned(),
            value: "JaVaScRiPt:alert(1)".to_owned(),
            data_class: DataClass::Identifier,
        }],
        subject_pattern: "Sub".to_owned(),
        body_pattern: "<A HREF=\"{link}\">go</A>".to_owned(),
        inline_logo_cid: None,
        inline_logo_png_b64: None,
    });
    assert!(bad_html.is_err());

    let bad_mailer = SmtpSmartHostMailer {
        config: SmtpSmartHostConfig {
            host: "127.0.0.1".to_owned(),
            port: 2525,
            ehlo_domain: "grdr.local".to_owned(),
            tls: SmtpTlsMode::None {
                allow_plaintext: true,
            },
            auth: SmtpAuthMode::Plain {
                username: "smtp_user".to_owned(),
                secret_ref: SecretRef {
                    key: "smtp_pass".to_owned(),
                    store: "env".to_owned(),
                },
            },
            dkim_signing_enabled: false,
        },
        secrets: BTreeMap::from([("smtp_pass".to_owned(), "p".to_owned())]),
        ledger: Arc::new(AddressSuppressionLedger::default()),
        custom_tls_config: None,
        egress: strict_policy(),
    };
    let msg = MailMessage {
        message_id: "m1".to_owned(),
        from_addr: "noreply@guardrailshq.com".to_owned(),
        to_addrs: vec!["secops@example.com".to_owned()],
        rendered: tmpl_res,
        created_at: Timestamp::UNIX_EPOCH,
    };
    assert!(bad_mailer.send_mail(&msg).await.is_err());

    let mut bad_from = msg.clone();
    bad_from.from_addr = "a@b.com>\r\nRCPT TO:<evil@b.com".to_owned();
    let ssrf_mailer = SmtpSmartHostMailer {
        config: SmtpSmartHostConfig {
            host: "127.0.0.1".to_owned(),
            port: 2525,
            ehlo_domain: "grdr.local".to_owned(),
            tls: SmtpTlsMode::None {
                allow_plaintext: true,
            },
            auth: SmtpAuthMode::None,
            dkim_signing_enabled: false,
        },
        secrets: BTreeMap::new(),
        ledger: Arc::new(AddressSuppressionLedger::default()),
        custom_tls_config: None,
        egress: strict_policy(),
    };
    assert!(ssrf_mailer.send_mail(&msg).await.is_err());
    assert!(ssrf_mailer.send_mail(&bad_from).await.is_err());
}

#[test]
fn chat_callbacks_reject_empty_secret_self_approval_mismatch_and_replay() {
    let alert = NotificationAlert {
        alert_id: "al-g0-99".to_owned(),
        finding_class: FindingClass::PolicyViolation,
        severity_label: "low".to_owned(),
        title: "Need approve".to_owned(),
        untrusted_summary: "detail".to_owned(),
        console_url: "javascript:alert(1)".to_owned(),
        rule_id: "<@here>`bad`".to_owned(),
        rule_min_grade: ApprovalGrade::G0,
        author_principal_id: "Alice@Example.com".to_owned(),
        created_at: Timestamp::UNIX_EPOCH,
    };
    let slack = build_slack_or_mattermost_payload(
        &alert,
        &ChatButtonPolicy {
            buttons_enabled: true,
        },
        "Guardrails",
    );
    let slack_str = slack.to_string();
    assert!(!slack_str.contains("javascript:alert(1)"));
    assert!(!slack_str.contains("<@here>"));

    let ts = 1_700_000_000_i64;
    let body = br#"{"alert_id":"al-g0-99","action":"approve"}"#;
    let secret = b"cb-signing-secret";
    let mut base = format!("v0:{ts}:").into_bytes();
    base.extend_from_slice(body);
    let sig = format!(
        "v0={}",
        grdr_crypto::encode_lower_hex(&hmac_sha256(secret, &base))
    );

    assert!(
        verify_chat_callback_action(&alert, ts, ts + 5, &sig, b"", body, "bob@example.com")
            .is_err()
    );
    assert!(
        verify_chat_callback_action(
            &alert,
            ts,
            ts + 5,
            &sig,
            secret,
            body,
            " alice@example.com "
        )
        .is_err()
    );
    let wrong_body = br#"{"alert_id":"al-other"}"#;
    let mut w_base = format!("v0:{ts}:").into_bytes();
    w_base.extend_from_slice(wrong_body);
    let w_sig = format!(
        "v0={}",
        grdr_crypto::encode_lower_hex(&hmac_sha256(secret, &w_base))
    );
    assert!(
        verify_chat_callback_action(
            &alert,
            ts,
            ts + 5,
            &w_sig,
            secret,
            wrong_body,
            "bob@example.com"
        )
        .is_err()
    );

    assert!(
        verify_chat_callback_action(&alert, ts, ts + 5, &sig, secret, body, "bob@example.com")
            .is_ok()
    );
    assert!(
        verify_chat_callback_action(&alert, ts, ts + 6, &sig, secret, body, "bob@example.com")
            .is_err()
    );
}

#[tokio::test]
async fn wasm_adversarial_import_lifecycle_and_host_intersection_work() {
    let ok_module = build_core_wasm_with_import("grdr:integration@0.1.0", "send");
    let mut ok_manifest = WasmComponentManifest {
        world: "grdr:integration@0.1.0".to_owned(),
        wasm_sha256: sha256_hex(&ok_module),
        grants: BTreeSet::from([WasmGrant::Egress, WasmGrant::Sign]),
        allowed_hosts: vec!["127.0.0.1".to_owned()],
        allowed_secret_refs: BTreeSet::from(["api_tok".to_owned()]),
        exported_entry: WasmExportKind::Deliver,
    };
    let mut ok_valid_manifest = ok_manifest.clone();
    ok_valid_manifest.allowed_hosts = vec!["hooks.slack.com".to_owned()];
    assert!(
        validate_wasm_component_bytes(
            &ok_module,
            &ok_valid_manifest,
            &WasmComponentLimits::default()
        )
        .is_ok()
    );

    let mut wrong_sha = ok_valid_manifest.clone();
    wrong_sha.wasm_sha256 = "0".repeat(64);
    assert!(
        validate_wasm_component_bytes(&ok_module, &wrong_sha, &WasmComponentLimits::default())
            .is_err()
    );

    let bad_wasi = build_core_wasm_with_import("wasi:filesystem/types", "open-at");
    let mut bad_wasi_manifest = ok_valid_manifest.clone();
    bad_wasi_manifest.wasm_sha256 = sha256_hex(&bad_wasi);
    assert!(
        validate_wasm_component_bytes(
            &bad_wasi,
            &bad_wasi_manifest,
            &WasmComponentLimits::default()
        )
        .is_err()
    );

    ok_manifest.allowed_hosts = vec!["good.example.com".to_owned()];
    let mut rt = WasmComponentRuntime::new(
        ok_manifest,
        WasmComponentLimits {
            max_send_calls: 1,
            ..WasmComponentLimits::default()
        },
        BTreeMap::from([("api_tok".to_owned(), "real-secret".to_owned())]),
        SigningKeypair::generate().expect("kp"),
    );

    let app = Router::new().route(
        "/hook",
        post(|headers: HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert_eq!(auth, "Bearer real-secret");
            assert_eq!(headers.get_all("authorization").iter().count(), 1);
            "ok"
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Disjoint host constraints between transport_policy and manifest fail closed.
    let disjoint_policy =
        loopback_policy().with_host_constraints(vec!["other.example.com".to_owned()]);
    let req = HttpRequest {
        method: "POST".to_owned(),
        url: format!("http://{addr}/hook"),
        content_type: "application/json".to_owned(),
        headers: BTreeMap::from([("Authorization".to_owned(), "Bearer spoof".to_owned())]),
        body: b"{}".to_vec(),
    };
    let sref = SecretRef {
        key: "api_tok".to_owned(),
        store: "env".to_owned(),
    };
    assert!(
        rt.host_send(&req, Some(&sref), &disjoint_policy)
            .await
            .is_err()
    );

    // Pause lifecycle enforces active check on all host methods (host_sign included).
    rt.lifecycle = ComponentLifecycle::PausedWideningGrant;
    assert!(rt.host_sign(&sref, b"payload").is_err());

    let reg = PluginRegistration {
        plugin_id: "p1".to_owned(),
        unix_socket_path: "/run/p1.sock".to_owned(),
        binary_sha256: "zz".repeat(32),
        signing_identity: "signer".to_owned(),
        credential_kind: PluginCredentialKind::OAuthAccessToken,
        allowed_egress_hosts: vec![],
    };
    let root = PluginRootCredential::OAuthClientCredentials {
        token_endpoint: "https://idp.example.com/oauth/token".to_owned(),
        client_id: "cid".to_owned(),
        client_secret: zeroize::Zeroizing::new("root-secret".to_owned()),
        scope: None,
    };
    let policy = strict_policy();
    let exchange_err =
        exchange_short_lived_plugin_credential(&reg, &root, 120, &policy, Timestamp::UNIX_EPOCH)
            .await
            .unwrap_err();
    assert!(exchange_err.to_string().contains("GRDR-INTEG-0002"));

    let bundle = TenantIntegrationBundle {
        organisation_id: "org-1".to_owned(),
        exported_at: Timestamp::UNIX_EPOCH,
        members: vec![PortableIntegrationMember {
            instance_id: "i1".to_owned(),
            integration_ref: "grdr_ephem_leaked".to_owned(),
            secret_ref_names: vec![],
            capture_ceiling: "metadata".to_owned(),
            cursors: vec![],
        }],
    };
    let err = verify_bundle_secret_free(&bundle, &["grdr_ephem_".to_owned()]).unwrap_err();
    assert!(!err.to_string().contains("grdr_ephem_"));
}

#[test]
fn vpa_jwt_checks_importers_and_extender_scrubbing_hold() {
    let secret = b"whsec-test";
    let body = "{}";
    let ts = 1_700_000_000_i64;
    let kp = SigningKeypair::generate().expect("kp");
    let mut pack = grdr_model::eval::essentials_pack();
    kp.sign_pack(&mut pack).expect("sign");
    let tracker = VpaReplayAndEnvTracker::default();
    let bad_req = AnthropicHookRequest {
        instance_id: "i1".to_owned(),
        webhook_id: "".to_owned(),
        webhook_timestamp_secs: ts,
        webhook_signature: "v1,bad".to_owned(),
        actor_email: None,
        tool_name: None,
        target_or_prompt: "hi".to_owned(),
        is_prompt: true,
    };
    assert!(
        handle_anthropic_inference_hook(
            &bad_req,
            body,
            secret,
            b"0123456789abcdef",
            &[pack.clone()],
            &[kp.public_info()],
            false,
            OnFailure::Closed,
            &tracker,
            Timestamp::from_second(ts).expect("ts")
        )
        .is_err()
    );

    // Unsigned Copilot alg:none JWT rejected.
    let policy = CopilotEnvPolicy {
        allowed_issuers: BTreeSet::from(["https://iss.example".to_owned()]),
        allowed_audiences: BTreeSet::from(["aud".to_owned()]),
        allowed_appids: BTreeSet::from(["app".to_owned()]),
        trusted_jwt_ed25519_keys: BTreeMap::new(),
        trusted_jwt_hs256_keys: BTreeMap::from([("k1".to_owned(), b"0123456789abcdef".to_vec())]),
        trusted_jwt_rs256_keys: BTreeMap::new(),
        pseudonym_key: b"0123456789abcdef".to_vec(),
        trusted_pack_keys: vec![kp.public_info()],
        vendor_on_failure: OnFailure::Closed,
        shadow_mode: false,
    };
    let none_jwt = format!(
        "{}.{}.",
        B64_URL.encode(br#"{"alg":"none","kid":"k1"}"#),
        B64_URL.encode(
            json!({"iss":"https://iss.example","aud":"aud","appid":"app","exp":ts+100,"jti":"j1"})
                .to_string()
                .as_bytes()
        )
    );
    let cp_req = CopilotStudioRequest {
        instance_id: "c1".to_owned(),
        environment_id: "e1".to_owned(),
        bearer_jwt: none_jwt,
        user_id: None,
        tool_definition_name: "tool".to_owned(),
        input_values: "x".to_owned(),
    };
    assert!(
        handle_copilot_studio_webhook(
            &cp_req,
            &policy,
            &[pack],
            Timestamp::from_second(ts).expect("ts")
        )
        .is_err()
    );

    // Nested hostile YAML rejected; D-12 agent-scoped rule skipped cleanly.
    let nested_yaml = "integration: x\npublisher: com.example\nversion: 1.0.0\nkind: sink\nextra:\n  command: /bin/sh\n";
    assert!(parse_integration_yaml_manifest(nested_yaml).is_err());

    let scoped_pack = PolicyPack {
        id: "p1".to_owned(),
        name: "P".to_owned(),
        description: "d".to_owned(),
        version: "1".to_owned(),
        channel: "org".to_owned(),
        rules: vec![PolicyRule {
            id: "agent-scoped".to_owned(),
            title: "t".to_owned(),
            description: "d".to_owned(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G2,
            enabled: true,
            locked: true,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::FileRead],
                target_prefixes: vec!["/etc/passwd".to_owned()],
                target_contains: vec![],
                agents: vec!["Claude".to_owned()],
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "no".to_owned(),
            cedar: None,
        }],
        key_id: None,
        signature: None,
    };
    let compiled = compile_down_to_target(&[scoped_pack], CompileTargetKind::NumbatRule);
    assert!(compiled.compiled_rule_ids.is_empty());
    assert!(
        compiled
            .skipped_rule_ids
            .iter()
            .any(|(id, _)| id == "agent-scoped")
    );

    // Extender SDK scrubs URL userinfo and case-insensitive tokens beyond 240 chars.
    let markers = grdr_export::default_secret_markers().expect("markers");
    let gitlab = format!("glpat-{}", "A1b2C3d4".repeat(3));
    let long_prefix = "x".repeat(300);
    let cassette = HttpCassette {
        integration_id: "s".to_owned(),
        recorded_at_secs: 1_700_000_000,
        interactions: vec![CassetteInteraction {
            method: "GET".to_owned(),
            path: "/".to_owned(),
            request_headers: BTreeMap::from([(
                "authorization".to_owned(),
                "Bearer tok".to_owned(),
            )]),
            request_body: format!("{long_prefix} https://alice:hunter2@evil.example/ {gitlab}"),
            http_status: 200,
            response_headers: BTreeMap::new(),
            response_body: "ok".to_owned(),
        }],
    };
    let scrubbed = record_and_scrub_cassette(cassette, markers);
    assert!(!scrubbed.interactions[0].request_body.contains("hunter2"));
    assert!(!scrubbed.interactions[0].request_body.contains(&gitlab));
    assert_eq!(plan_falcon_time_windows(0, 100_000_000, 1).len(), 10_000);
}

fn build_component_wasm(
    imports: &[(&str, &[u8])],
    include_type_sec7: bool,
    nested_component: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = b"\x00asm\x0d\x00\x01\x00".to_vec();
    if include_type_sec7 {
        out.push(0x07);
        out.extend(make_leb_u32(2));
        out.extend_from_slice(&[0x01, 0x73]);
    }
    if let Some(nested) = nested_component {
        out.push(0x04);
        out.extend(make_leb_u32(nested.len()));
        out.extend_from_slice(nested);
    }
    if !imports.is_empty() {
        let mut sec10 = make_leb_u32(imports.len());
        for (name, ext_desc) in imports {
            sec10.push(0x00);
            sec10.extend(make_leb_u32(name.len()));
            sec10.extend_from_slice(name.as_bytes());
            sec10.extend_from_slice(ext_desc);
        }
        out.push(0x0a);
        out.extend(make_leb_u32(sec10.len()));
        out.extend(sec10);
    }
    out
}

#[tokio::test]
async fn wasm_component_section10_nested_and_empty_allowed_hosts_enforced() {
    let ok_comp = build_component_wasm(
        &[
            ("grdr:integration@0.1.0", &[0x00, 0x11, 0x00]),
            ("wasi:clocks/wall-clock", &[0x03, 0x01]),
            ("grdr:host", &[0x01, 0x00]),
        ],
        true,
        None,
    );
    let mut manifest = WasmComponentManifest {
        world: "grdr:integration@0.1.0".to_owned(),
        wasm_sha256: sha256_hex(&ok_comp),
        grants: BTreeSet::from([WasmGrant::Egress]),
        allowed_hosts: vec!["hooks.slack.com".to_owned()],
        allowed_secret_refs: BTreeSet::new(),
        exported_entry: WasmExportKind::Deliver,
    };
    assert!(
        validate_wasm_component_bytes(&ok_comp, &manifest, &WasmComponentLimits::default()).is_ok()
    );

    // Multi-import after 0x00 0x11 <idx> and 0x03 0x01 catches disallowed section 10 import.
    let bad_sec10 = build_component_wasm(
        &[
            ("grdr:integration@0.1.0", &[0x00, 0x11, 0x00]),
            ("wasi:clocks/wall-clock", &[0x03, 0x01]),
            ("evil:host/backdoor", &[0x01, 0x00]),
        ],
        true,
        None,
    );
    manifest.wasm_sha256 = sha256_hex(&bad_sec10);
    assert!(
        validate_wasm_component_bytes(&bad_sec10, &manifest, &WasmComponentLimits::default())
            .is_err()
    );

    // Nested component (section 4) with disallowed section 10 import is rejected.
    let nested_bad = build_component_wasm(&[("evil:nested/leak", &[0x01, 0x00])], false, None);
    let outer = build_component_wasm(&[], false, Some(&nested_bad));
    manifest.wasm_sha256 = sha256_hex(&outer);
    assert!(
        validate_wasm_component_bytes(&outer, &manifest, &WasmComponentLimits::default()).is_err()
    );

    // Empty allowed_hosts with WasmGrant::Egress must fail closed even on permissive transport.
    let empty_hosts_manifest = WasmComponentManifest {
        allowed_hosts: Vec::new(),
        wasm_sha256: sha256_hex(&ok_comp),
        ..manifest.clone()
    };
    let mut rt_empty = WasmComponentRuntime::new(
        empty_hosts_manifest,
        WasmComponentLimits::default(),
        BTreeMap::new(),
        SigningKeypair::generate().expect("kp"),
    );
    let req = HttpRequest {
        method: "POST".to_owned(),
        url: "https://hooks.slack.com/services/T1".to_owned(),
        content_type: "application/json".to_owned(),
        headers: BTreeMap::new(),
        body: b"{}".to_vec(),
    };
    let permissive = loopback_policy();
    assert!(rt_empty.host_send(&req, None, &permissive).await.is_err());

    // Clearing non-empty allowed_hosts to empty is treated as manifest widening -> PausedWideningGrant.
    let mut rt_narrow = WasmComponentRuntime::new(
        manifest.clone(),
        WasmComponentLimits::default(),
        BTreeMap::new(),
        SigningKeypair::generate().expect("kp"),
    );
    let mut cleared = manifest;
    cleared.allowed_hosts.clear();
    assert!(detect_manifest_widening(&rt_narrow.manifest, &cleared));
    assert_eq!(
        rt_narrow.upgrade_manifest(cleared),
        ComponentLifecycle::PausedWideningGrant
    );
}

#[test]
fn chat_callback_json_enforces_bounds_and_rejects_duplicate_keys_and_excess_depth() {
    let limits = grdr_schema::limits::load_embedded_limits().expect("embedded limits");
    let max_bytes = limits.server.rest.max_body_bytes;
    let too_deep = limits.server.rest.json_max_depth.saturating_add(4);

    assert!(chat_callback_json(br#"{"alert_id":"al-1"}"#).is_some());
    assert!(chat_callback_json(b"payload=%7B%22alert_id%22%3A%22al-1%22%7D").is_some());

    assert!(chat_callback_json(br#"{"alert_id":"a","alert_id":"b"}"#).is_none());
    let dup_form = format!(
        "payload={}",
        url::form_urlencoded::byte_serialize(br#"{"alert_id":"a","alert_id":"b"}"#)
            .collect::<String>()
    );
    assert!(chat_callback_json(dup_form.as_bytes()).is_none());

    let deep = format!(
        r#"{{"a":{}{}}}"#,
        "[".repeat(too_deep),
        "]".repeat(too_deep)
    );
    assert!(chat_callback_json(deep.as_bytes()).is_none());
    let deep_form = format!(
        "payload={}",
        url::form_urlencoded::byte_serialize(deep.as_bytes()).collect::<String>()
    );
    assert!(chat_callback_json(deep_form.as_bytes()).is_none());

    let mut oversized_json = Vec::with_capacity(max_bytes.saturating_add(64));
    oversized_json.extend_from_slice(br#"{"pad":""#);
    oversized_json.resize(max_bytes.saturating_add(16), b'x');
    oversized_json.extend_from_slice(br#""}"#);
    assert!(chat_callback_json(&oversized_json).is_none());

    let mut oversized_form = Vec::with_capacity(max_bytes.saturating_add(64));
    oversized_form.extend_from_slice(b"extra=");
    oversized_form.resize(max_bytes.saturating_add(16), b'a');
    oversized_form.extend_from_slice(b"&payload=%7B%22alert_id%22%3A%22al-1%22%7D");
    assert!(chat_callback_json(&oversized_form).is_none());
}

#[test]
fn jwt_key_id_trims_bearer_whitespace_and_enforces_header_bounds() {
    let valid_hdr = B64_URL.encode(br#"{"alg":"RS256","kid":"kid-1"}"#);
    assert_eq!(
        jwt_key_id(&format!("Bearer   {valid_hdr}.e30.sig")),
        Some("kid-1".to_owned())
    );
    assert_eq!(
        jwt_key_id(&format!("  bearer  {valid_hdr}.e30.sig  ")),
        Some("kid-1".to_owned())
    );

    let dup_hdr = B64_URL.encode(br#"{"alg":"RS256","kid":"k1","kid":"k2"}"#);
    assert_eq!(jwt_key_id(&format!("Bearer {dup_hdr}.e30.sig")), None);

    let deep_hdr = B64_URL.encode(br#"{"alg":"RS256","kid":"k1","x":[[[[[1]]]]]}"#);
    assert_eq!(jwt_key_id(&format!("Bearer {deep_hdr}.e30.sig")), None);

    let huge_pad = "a".repeat(7_000);
    let huge_hdr = B64_URL.encode(format!(r#"{{"alg":"RS256","kid":"k1","p":"{huge_pad}"}}"#));
    assert!(huge_hdr.len() > 8_192);
    assert_eq!(jwt_key_id(&format!("Bearer {huge_hdr}.e30.sig")), None);
}
