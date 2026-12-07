// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL};
use grdr_crypto::{SigningKeypair, hmac_sha256, sha256_hex};
use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, AssuranceLevel, ControlPoint, FindingClass, Mode,
    OnFailure, PolicyPack, PolicyRule, RuleMatch, SigningKeypairExt, Verdict,
};
use grdr_schema::brand::DataClass;
use jiff::Timestamp;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use crate::test_support::loopback_policy;
use crate::*;

#[tokio::test]
async fn mailer_smtp_port_sends_without_mx_and_blocks_bounces() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind smtp");
    let addr = listener.local_addr().expect("addr");
    let smtp_srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        w.write_all(b"220 mock-relay ESMTP\r\n").await.expect("220");
        let mut line = String::new();
        let mut saw_data = false;
        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
            let trimmed = line.trim();
            if saw_data {
                if trimmed == "." {
                    w.write_all(b"250 2.0.0 queued\r\n").await.expect("250");
                    saw_data = false;
                }
            } else if trimmed.starts_with("EHLO")
                || trimmed.starts_with("MAIL")
                || trimmed.starts_with("RCPT")
            {
                w.write_all(b"250 OK\r\n").await.expect("250");
            } else if trimmed == "DATA" {
                w.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await
                    .expect("354");
                saw_data = true;
            } else if trimmed == "QUIT" {
                w.write_all(b"221 Bye\r\n").await.expect("221");
                break;
            }
            line.clear();
        }
    });

    let bad_tmpl = EmailTemplateRequest {
        token_key: "email.alert".to_owned(),
        locale: "en-US".to_owned(),
        direction: TextDirection::Ltr,
        args: vec![EmailTemplateArg {
            name: "prompt".to_owned(),
            value: "secret".to_owned(),
            data_class: DataClass::Content,
        }],
        subject_pattern: "Alert".to_owned(),
        body_pattern: "{prompt}".to_owned(),
        inline_logo_cid: None,
        inline_logo_png_b64: None,
    };
    assert!(compile_email_template(&bad_tmpl).is_err());

    let ok_tmpl = EmailTemplateRequest {
        token_key: "email.approval".to_owned(),
        locale: "en-US".to_owned(),
        direction: TextDirection::Ltr,
        args: vec![EmailTemplateArg {
            name: "rule_id".to_owned(),
            value: "essentials.egress".to_owned(),
            data_class: DataClass::Identifier,
        }],
        subject_pattern: "Approval {rule_id}".to_owned(),
        body_pattern: "Review {rule_id}".to_owned(),
        inline_logo_cid: Some("brand-logo".to_owned()),
        inline_logo_png_b64: Some("AAAA".to_owned()),
    };
    let rendered = compile_email_template(&ok_tmpl).expect("render");
    assert!(rendered.html_body.contains("cid:brand-logo"));

    let ledger = Arc::new(AddressSuppressionLedger::default());
    let mailer = SmtpSmartHostMailer {
        config: SmtpSmartHostConfig {
            host: "127.0.0.1".to_owned(),
            port: addr.port(),
            ehlo_domain: "grdr.local".to_owned(),
            tls: SmtpTlsMode::None {
                allow_plaintext: true,
            },
            auth: SmtpAuthMode::None,
            dkim_signing_enabled: false,
        },
        secrets: BTreeMap::new(),
        ledger: Arc::clone(&ledger),
        custom_tls_config: None,
        egress: loopback_policy(),
    };
    let msg = MailMessage {
        message_id: "msg-1".to_owned(),
        from_addr: "noreply@guardrailshq.com".to_owned(),
        to_addrs: vec!["secops@example.com".to_owned()],
        rendered,
        created_at: Timestamp::UNIX_EPOCH,
    };
    let rcpt = mailer.send_mail(&msg).await.expect("send mail");
    assert_eq!(rcpt.mx_lookups_performed, 0);
    assert!(rcpt.downgrade_reported);
    smtp_srv.await.expect("smtp server");

    ledger.record_receipt(MailDeliveryReceipt {
        message_id: "msg-bounce".to_owned(),
        recipient: "secops@example.com".to_owned(),
        delivery_status: EmailDeliveryStatus::Bounced,
        smtp_code: 550,
        downgrade_reported: false,
        mx_lookups_performed: 0,
        detail: "550 unknown user".to_owned(),
    });
    assert!(mailer.send_mail(&msg).await.is_err());
    ledger.reverify_address("secops@example.com");
    assert!(!ledger.is_suppressed("secops@example.com"));
}

#[test]
fn notifications_paging_filter_inertness_buttons_and_ticketing_work() {
    let policy_alert = NotificationAlert {
        alert_id: "al-1".to_owned(),
        finding_class: FindingClass::PolicyViolation,
        severity_label: "medium".to_owned(),
        title: "Drift".to_owned(),
        untrusted_summary: "<script>alert(1)</script> @channel".to_owned(),
        console_url: "https://app.guardrailshq.com/findings/al-1".to_owned(),
        rule_id: "det.1".to_owned(),
        rule_min_grade: ApprovalGrade::G1,
        author_principal_id: "usr-author".to_owned(),
        created_at: Timestamp::UNIX_EPOCH,
    };
    let quiet = QuietHoursPolicy {
        enabled: true,
        start_hour_utc: 22,
        end_hour_utc: 6,
        bypass_for_tamper: true,
    };
    assert_eq!(
        evaluate_paging_route(
            &policy_alert,
            NotificationChannelKind::PagerDuty,
            &quiet,
            12
        ),
        PagingDecision::SuppressedNonPagingClass
    );
    let slack_no_btns = build_slack_or_mattermost_payload(
        &policy_alert,
        &ChatButtonPolicy {
            buttons_enabled: false,
        },
        "Guardrails ADR",
    );
    assert!(!slack_no_btns.to_string().contains("grdr_g0_approve"));
    let escaped = escape_inert_slack_text("<@here> test");
    assert!(!escaped.contains("<@here>"));

    let mut link = TicketLinkRecord {
        incident_id: "inc-1".to_owned(),
        vendor: TicketVendor::ConnectWisePsa,
        external_ticket_id: "CW-42".to_owned(),
        provider_scoped: true,
        org_company_map: BTreeMap::from([("org-a".to_owned(), "COMP-A".to_owned())]),
        local_state: "open".to_owned(),
        external_state: "open".to_owned(),
        last_synced_digest: String::new(),
    };
    assert!(
        apply_ticket_sync(&mut link, SyncOrigin::Guardrails, "triaging", "org-a").expect("sync")
    );
    assert!(
        !apply_ticket_sync(&mut link, SyncOrigin::ExternalVendor, "triaging", "org-a")
            .expect("no echo")
    );
    let soar = generate_soar_artifacts("1.0", "Guardrails ADR", "grdr");
    assert_eq!(soar.shuffle_app_json["license"], "Apache-2.0");
}

#[tokio::test]
async fn importers_live_pollers_and_compile_targets_work() {
    let claude = import_claude_code_settings(
        r#"{"permissions":{"deny":["~/.ssh/*","Bash(rm -rf *)"]},"hooks":{"PreToolUse":[{"cmd":"echo hi"}]}}"#,
    )
    .expect("claude");
    assert_eq!(claude.draft_pack.rules[0].mode, Mode::Watch);
    assert_eq!(claude.foreign_hooks.len(), 1);

    let codex = import_codex_requirements("mcp_deny = \"evil-mcp\"\nunknown_setting = \"keep\"")
        .expect("codex");
    assert_eq!(codex.draft_pack.rules.len(), 1);
    assert!(codex.unknown_fields.contains_key("unknown_setting"));

    let openshell =
        parse_openshell_yaml("deny_hosts:\n  - \"evil.example.com\"\ncustom_extra: true\n")
            .expect("openshell");
    assert_eq!(openshell.draft_pack.rules.len(), 1);
    assert_eq!(
        openshell.unknown_fields.get("custom_extra"),
        Some(&json!(true))
    );

    let locked_block = PolicyPack {
        id: "pack-1".to_owned(),
        name: "Locked".to_owned(),
        description: "test".to_owned(),
        version: "1.0.0".to_owned(),
        channel: "org".to_owned(),
        rules: vec![PolicyRule {
            id: "r1".to_owned(),
            title: "Block ssh".to_owned(),
            description: "d".to_owned(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G2,
            enabled: true,
            locked: true,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::FileRead],
                target_prefixes: vec!["~/.ssh".to_owned()],
                target_contains: Vec::new(),
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "blocked".to_owned(),
            cedar: None,
        }],
        key_id: None,
        signature: None,
    };
    let compiled = compile_down_to_target(&[locked_block], CompileTargetKind::NumbatRule);
    assert_eq!(compiled.compiled_rule_ids, vec!["r1".to_owned()]);
    assert_eq!(plan_falcon_time_windows(0, 2500, 1000).len(), 3);

    let app = Router::new()
        .route(
            "/v0.1/servers",
            get(|| async {
                r#"{"servers":[{"server":{"name":"mcp-fs","version":"1.0","description":"fs"}}],"metadata":{}}"#
            }),
        )
        .route(
            "/v1/compliance/activities",
            get(|| async {
                r#"{"data":[{"id":"act_1","type":"prompt","created_at":"2026-11-10T00:00:00Z","actor":{"type":"user","id":"u1"}}],"has_more":false}"#
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let policy = loopback_policy();
    let servers = poll_mcp_registry_all(&format!("http://{addr}"), &policy, 2)
        .await
        .expect("mcp poll");
    assert_eq!(servers.len(), 1);

    let mut budget = RateBudgetTracker::new(600, 60, Timestamp::UNIX_EPOCH);
    let endpoint = format!("http://{addr}/v1/compliance/activities");
    let page = poll_anthropic_compliance_live(
        &CompliancePollRequest {
            endpoint_url: &endpoint,
            credential: "sk-ant-test",
            cursor_param: "after_id",
            after_id: None,
            default_device_id: "anthropic-api",
            default_device_name: "Claude Enterprise",
        },
        &policy,
        &mut budget,
        Timestamp::UNIX_EPOCH,
    )
    .await
    .expect("anthropic poll");
    assert_eq!(page.attempts.len(), 1);
    assert_eq!(page.assurance, AssuranceLevel::Al1Observed);
}

#[test]
fn vpa_stateless_hooks_and_restrict_only_callout_work() {
    let pack_kp = SigningKeypair::generate().expect("pack kp");
    let mut pack = grdr_model::eval::essentials_pack();
    pack_kp.sign_pack(&mut pack).expect("sign essentials");
    let packs = vec![pack];
    let trusted_keys = vec![pack_kp.public_info()];

    let attempt = ActionAttempt {
        id: "att-vpa".to_owned(),
        session_id: "s1".to_owned(),
        device_id: "d1".to_owned(),
        device_name: "host".to_owned(),
        agent_name: "Claude Code".to_owned(),
        action_class: ActionClass::FileRead,
        control_point: ControlPoint::Connector,
        target: "~/.ssh/id_rsa".to_owned(),
        summary: "read key".to_owned(),
        timestamp: Timestamp::UNIX_EPOCH,
        user_id: None,
        user_display: None,
        turn_index: 0,
        span_id: None,
        parent_span_id: None,
        span_kind: Default::default(),
        duration_ms: 0,
        provenance: Default::default(),
        secondary_actions: Vec::new(),
        skill_used: None,
        compaction: false,
        ..Default::default()
    };
    let shadow = evaluate_stateless_only(
        &packs,
        &trusted_keys,
        &attempt,
        OnFailure::Open,
        true,
        Some("pseudo".to_owned()),
        Timestamp::UNIX_EPOCH,
    )
    .expect("eval");
    assert_eq!(shadow.capped_assurance_level, AssuranceLevel::Al1Observed);
    assert!(shadow.stateless_only_enforced);

    let secret = b"whsec-vpa-test";
    let pseudo_key = b"org-pseudonym-key-32-bytes-test!";
    let body = r#"{"prompt":"hello"}"#;
    let ts = 1_700_000_000_i64;
    let signed = format!("wh_1.{ts}.{body}");
    let sig = format!("v1,{}", B64.encode(hmac_sha256(secret, signed.as_bytes())));
    let tracker = VpaReplayAndEnvTracker::default();
    let req = AnthropicHookRequest {
        instance_id: "inst-1".to_owned(),
        webhook_id: "wh_1".to_owned(),
        webhook_timestamp_secs: ts,
        webhook_signature: sig,
        actor_email: Some("alice@example.com".to_owned()),
        tool_name: None,
        target_or_prompt: "hello".to_owned(),
        is_prompt: true,
    };
    let resp = handle_anthropic_inference_hook(
        &req,
        body,
        secret,
        pseudo_key,
        &packs,
        &trusted_keys,
        false,
        OnFailure::Open,
        &tracker,
        Timestamp::from_second(ts).expect("ts"),
    )
    .expect("anth hook");
    assert_eq!(resp["action"], "allow");
    assert!(
        handle_anthropic_inference_hook(
            &req,
            body,
            secret,
            pseudo_key,
            &packs,
            &trusted_keys,
            false,
            OnFailure::Open,
            &tracker,
            Timestamp::from_second(ts).expect("ts"),
        )
        .is_err()
    );

    let jwt_secret = b"copilot-hs256-jwt-verification-secret".to_vec();
    let hdr = B64_URL.encode(br#"{"alg":"HS256","typ":"JWT","kid":"k1"}"#);
    let claims = B64_URL.encode(
        json!({
            "iss": "https://login.microsoftonline.com/tenant/v2.0",
            "aud": "api://guardrails-vpa",
            "appid": "copilot-app-1",
            "exp": ts + 600,
            "nbf": ts - 10,
            "jti": "jti-copilot-1"
        })
        .to_string()
        .as_bytes(),
    );
    let signing_in = format!("{hdr}.{claims}");
    let jwt_sig = B64_URL.encode(hmac_sha256(&jwt_secret, signing_in.as_bytes()));
    let bearer_jwt = format!("Bearer {signing_in}.{jwt_sig}");
    let copilot_policy = CopilotEnvPolicy {
        allowed_issuers: BTreeSet::from([
            "https://login.microsoftonline.com/tenant/v2.0".to_owned()
        ]),
        allowed_audiences: BTreeSet::from(["api://guardrails-vpa".to_owned()]),
        allowed_appids: BTreeSet::from(["copilot-app-1".to_owned()]),
        trusted_jwt_ed25519_keys: BTreeMap::new(),
        trusted_jwt_hs256_keys: BTreeMap::from([("k1".to_owned(), jwt_secret)]),
        trusted_jwt_rs256_keys: BTreeMap::new(),
        pseudonym_key: pseudo_key.to_vec(),
        trusted_pack_keys: trusted_keys,
        vendor_on_failure: OnFailure::Closed,
        shadow_mode: false,
    };
    let cp_req = CopilotStudioRequest {
        instance_id: "cp-1".to_owned(),
        environment_id: "env-1".to_owned(),
        bearer_jwt,
        user_id: Some("user-42".to_owned()),
        tool_definition_name: "search_docs".to_owned(),
        input_values: "query=roadmap".to_owned(),
    };
    let cp_resp = handle_copilot_studio_webhook(
        &cp_req,
        &copilot_policy,
        &packs,
        Timestamp::from_second(ts).expect("ts"),
    )
    .expect("copilot hook");
    assert_eq!(cp_resp["blockAction"], false);
    assert_eq!(cp_resp["reasonCode"], "allow");

    assert_eq!(
        apply_restrict_only_callout(Verdict::Deny, CalloutDecision::Abstain, true)
            .expect("callout"),
        Verdict::Deny
    );
}

#[tokio::test]
async fn wasm_runtime_extender_sdk_cassettes_and_fault_suite_pass() {
    let valid_wasm = b"\x00asm\x01\x00\x00\x00";
    let manifest = WasmComponentManifest {
        world: "grdr:integration@0.1.0".to_owned(),
        wasm_sha256: sha256_hex(valid_wasm),
        grants: BTreeSet::from([WasmGrant::Egress, WasmGrant::State, WasmGrant::Emit]),
        allowed_hosts: Vec::new(),
        allowed_secret_refs: BTreeSet::from(["api_tok".to_owned()]),
        exported_entry: WasmExportKind::Deliver,
    };
    assert!(
        validate_wasm_component_bytes(valid_wasm, &manifest, &WasmComponentLimits::default())
            .is_ok()
    );
    let bad_wasm = b"\x00asm\x01\x00\x00\x00wasi:filesystem";
    let mut bad_manifest = manifest.clone();
    bad_manifest.wasm_sha256 = sha256_hex(bad_wasm);
    assert!(
        validate_wasm_component_bytes(bad_wasm, &bad_manifest, &WasmComponentLimits::default())
            .is_err()
    );

    let mut rt = WasmComponentRuntime::new(
        manifest,
        WasmComponentLimits::default(),
        BTreeMap::from([("api_tok".to_owned(), "tok-secret".to_owned())]),
        SigningKeypair::generate().expect("kp"),
    );
    assert_eq!(
        rt.upgrade_grants(BTreeSet::from([WasmGrant::Egress, WasmGrant::Sign])),
        ComponentLifecycle::PausedWideningGrant
    );
    assert!(!rt.manifest.grants.contains(&WasmGrant::Sign));
    rt.lifecycle = ComponentLifecycle::Active;
    rt.record_abort();
    rt.record_abort();
    assert_eq!(rt.record_abort(), ComponentLifecycle::FailingThreeAborts);

    let hostile =
        "integration: bad\npublisher: com.example\nversion: 1.0.0\nkind: sink\ncommand: /bin/sh\n";
    assert!(parse_integration_yaml_manifest(hostile).is_err());

    let scaffold = scaffold_integration_template("custom-siem", "com.example", ConnectorKind::Sink);
    assert!(parse_integration_yaml_manifest(&scaffold.manifest_yaml).is_ok());

    let markers = grdr_export::default_secret_markers().expect("markers");
    let api_key = format!("sk-proj-{}", "A1b2C3d4".repeat(4));
    let cassette = HttpCassette {
        integration_id: "splunk-hec".to_owned(),
        recorded_at_secs: 1_700_000_000,
        interactions: vec![CassetteInteraction {
            method: "POST".to_owned(),
            path: "/services/collector/event".to_owned(),
            request_headers: BTreeMap::from([
                ("Authorization".to_owned(), "Splunk topsecret".to_owned()),
                (
                    "Proxy-Authorization".to_owned(),
                    "Bearer opaque-token-123".to_owned(),
                ),
                (
                    "X-Upstream-Auth".to_owned(),
                    "Bearer opaque-token-123".to_owned(),
                ),
            ]),
            request_body: format!(
                "{{\"token\":\"{api_key}\",\"auth\":\"Bearer opaque-token-123\"}}"
            ),
            http_status: 200,
            response_headers: BTreeMap::new(),
            response_body: "ok".to_owned(),
        }],
    };
    let scrubbed = record_and_scrub_cassette(cassette, markers);
    let ix = &scrubbed.interactions[0];
    for header in ["Authorization", "Proxy-Authorization"] {
        assert_eq!(
            ix.request_headers.get(header).map(String::as_str),
            Some(markers.replacement.as_str())
        );
    }
    let upstream = ix.request_headers.get("X-Upstream-Auth").expect("header");
    assert!(!upstream.contains("opaque-token-123"), "{upstream}");
    assert!(!ix.request_body.contains(&api_key));
    assert!(
        !ix.request_body.contains("opaque-token-123"),
        "{}",
        ix.request_body
    );
    assert!(check_cassette_freshness(&scrubbed, SupportTier::Tier1, 1_720_000_000).is_err());

    let faults = run_fault_injection_suite(
        "dest_fault",
        "org_fault_suite",
        &CircuitBreakerConfig {
            failure_threshold: 2,
            open_cooldown_secs: 60,
            half_open_success_threshold: 1,
        },
        OutboxLimits {
            max_items: 64,
            max_cursors: 64,
            dedup_ttl_ms: 60_000,
        },
    )
    .await;
    assert_eq!(faults.len(), 6);
    assert!(faults.iter().all(|f| f.passed));
}

#[test]
fn cassette_scrubbing_masks_spaced_json_and_quoted_secrets() {
    let markers = grdr_export::default_secret_markers().expect("markers");
    let cassette = HttpCassette {
        integration_id: "oauth-app".to_owned(),
        recorded_at_secs: 1_700_000_000,
        interactions: vec![CassetteInteraction {
            method: "POST".to_owned(),
            path: "/oauth/token".to_owned(),
            request_headers: BTreeMap::from([(
                "X-Config".to_owned(),
                "password = header-secret value".to_owned(),
            )]),
            request_body: r#"token="a b" password = body-secret-val"#.to_owned(),
            http_status: 200,
            response_headers: BTreeMap::new(),
            response_body: r#"{"access_token":"opaque-access-val","client_secret":"two words","expires_in":3600}"#.to_owned(),
        }],
    };

    let scrubbed = record_and_scrub_cassette(cassette, markers);
    let ix = &scrubbed.interactions[0];
    assert_eq!(
        ix.request_headers.get("X-Config").map(String::as_str),
        Some(format!("password = {} value", markers.replacement).as_str())
    );
    assert_eq!(
        ix.request_body,
        format!(
            "token=\"{}\" password = {}",
            markers.replacement, markers.replacement
        )
    );
    assert_eq!(
        ix.response_body,
        format!(
            r#"{{"access_token":"{}","client_secret":"{}","expires_in":3600}}"#,
            markers.replacement, markers.replacement
        )
    );
}

fn vpa_attempt(target: &str) -> ActionAttempt {
    ActionAttempt {
        id: "att-vpa-neg".to_owned(),
        session_id: "s1".to_owned(),
        device_id: "d1".to_owned(),
        device_name: "host".to_owned(),
        agent_name: "Claude Code".to_owned(),
        action_class: ActionClass::FileRead,
        control_point: ControlPoint::Connector,
        target: target.to_owned(),
        summary: "read".to_owned(),
        timestamp: Timestamp::UNIX_EPOCH,
        user_id: None,
        user_display: None,
        turn_index: 0,
        span_id: None,
        parent_span_id: None,
        span_kind: Default::default(),
        duration_ms: 0,
        provenance: Default::default(),
        secondary_actions: Vec::new(),
        skill_used: None,
        compaction: false,
        ..Default::default()
    }
}

#[test]
fn vpa_refuses_stateful_forbids_instead_of_dropping_them() {
    let kp = SigningKeypair::generate().expect("kp");
    let mut pack = grdr_model::eval::essentials_pack();
    pack.rules.push(PolicyRule {
        id: "custom.session-trifecta".to_owned(),
        title: "Block flow after untrusted and sensitive reads".to_owned(),
        description: "stateful".to_owned(),
        mode: Mode::Block,
        min_grade: ApprovalGrade::G1,
        enabled: true,
        locked: false,
        matcher: RuleMatch {
            action_classes: vec![ActionClass::DataFlow],
            target_prefixes: Vec::new(),
            target_contains: Vec::new(),
            agents: Vec::new(),
        },
        hits: 0,
        would_ask_hits: 0,
        would_block_hits: 0,
        reason_template: "blocked".to_owned(),
        cedar: Some(
            r#"@id("custom.session-trifecta") @class("out-of-boundary")
            forbid (principal is Grdr::Session, action == Grdr::Action::"data.flow", resource is Grdr::Sink)
            when { context.session.labels.containsAll(["untrusted", "sensitive"]) };"#
                .to_owned(),
        ),
    });
    kp.sign_pack(&mut pack).expect("sign");
    let err = evaluate_stateless_only(
        &[pack],
        &[kp.public_info()],
        &vpa_attempt("~/notes.txt"),
        OnFailure::Closed,
        false,
        None,
        Timestamp::UNIX_EPOCH,
    )
    .expect_err("stateful forbid must fail closed");
    assert!(err.to_string().contains("custom.session-trifecta"), "{err}");
}

#[test]
fn vpa_denies_a_stateless_forbid_with_shadow_off_and_rejects_untrusted_signers() {
    let kp = SigningKeypair::generate().expect("kp");
    let mut pack = grdr_model::eval::essentials_pack();
    kp.sign_pack(&mut pack).expect("sign");
    let verdict = evaluate_stateless_only(
        std::slice::from_ref(&pack),
        &[kp.public_info()],
        &vpa_attempt("~/.ssh/id_rsa"),
        OnFailure::Closed,
        false,
        None,
        Timestamp::UNIX_EPOCH,
    )
    .expect("eval");
    assert_eq!(verdict.verdict, Verdict::Deny);

    let other = SigningKeypair::generate().expect("other kp");
    assert!(
        evaluate_stateless_only(
            &[pack],
            &[other.public_info()],
            &vpa_attempt("~/.ssh/id_rsa"),
            OnFailure::Closed,
            false,
            None,
            Timestamp::UNIX_EPOCH,
        )
        .is_err()
    );
}
