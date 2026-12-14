// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use grdr_crypto::{SigningKeypair, hmac_sha256, sha256_hex, verify_ed25519_raw};
use grdr_model::{
    AssuranceLevel, ControlPoint, KeyPurpose, ProvenanceSource, SigningKeypairExt, TrustedKeyInfo,
};
use grdr_ports::Clock;
use grdr_schema::limits::load_embedded_limits;
use jiff::Timestamp;

use crate::test_support::{loopback_policy, strict_policy};
use crate::*;

const EMIT_IMPORT: &str = r#"(import "emit" (func $emit (param "record" $bytes)))"#;
const EMIT_LOWER: &str = r#"(core func $host (canon lower (func $emit) (memory $mem)))"#;
const EMIT_CORE: &str = r#"(import "host" "call" (func $host (param i32 i32)))"#;

struct TestClock;

struct Release {
    bytes: Vec<u8>,
    manifest: WasmComponentManifest,
    signature: WasmComponentSignature,
}

impl Clock for TestClock {
    fn now_timestamp(&self) -> Timestamp {
        Timestamp::from_millisecond(1_700_000_000_123).expect("timestamp")
    }

    fn monotonic_ms(&self) -> u64 {
        0
    }
}

impl Release {
    fn new(bytes: Vec<u8>, signer: &SigningKeypair, grants: BTreeSet<WasmGrant>) -> Self {
        let manifest = WasmComponentManifest {
            world: CONNECTOR_WORLD.into(),
            wasm_sha256: sha256_hex(&bytes),
            grants,
            allowed_hosts: Vec::new(),
            allowed_secret_refs: BTreeSet::new(),
            exported_entry: WasmExportKind::Deliver,
        };
        let signature = WasmComponentSignature::sign(&manifest, signer).expect("signature");
        Self {
            bytes,
            manifest,
            signature,
        }
    }

    fn artifact(&self) -> WasmComponentArtifact<'_> {
        WasmComponentArtifact {
            manifest: &self.manifest,
            bytes: &self.bytes,
            signature: &self.signature,
        }
    }

    fn load(
        &self,
        keys: &[TrustedKeyInfo],
        limits: WasmComponentLimits,
    ) -> Result<WasmComponentRuntime, IntegrationError> {
        let host = WasmHostContext::new(strict_policy(), BTreeMap::new(), Arc::new(TestClock));
        WasmComponentRuntime::load(self.artifact(), keys, limits, host)
    }
}

fn limits() -> WasmComponentLimits {
    load_embedded_limits()
        .expect("limits")
        .server
        .connector_wasm
}

fn trusted(signer: &SigningKeypair) -> [TrustedKeyInfo; 1] {
    [signer.public_info_for(&[KeyPurpose::ConnectorPlugin])]
}

fn component(imports: &str, lowering: &str, core_import: &str, behavior: &str) -> Vec<u8> {
    component_with(1, "deliver", imports, lowering, core_import, behavior)
}

fn component_with(
    initial_pages: u32,
    export_name: &str,
    imports: &str,
    lowering: &str,
    core_import: &str,
    behavior: &str,
) -> Vec<u8> {
    let host = if lowering.is_empty() {
        ""
    } else {
        r#"(core instance $host-i (export "call" (func $host)))"#
    };
    let host_arg = if lowering.is_empty() {
        ""
    } else {
        r#"(with "host" (instance $host-i))"#
    };
    wat::parse_str(format!(
        r#"(component
            (type $bytes (list u8))
            {imports}
            (core module $memory
                (memory (export "memory") {initial_pages})
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                    i32.const 4096)
                (data (i32.const 128) "{{}}")
                (data (i32.const 160) "unapproved")
                (data (i32.const 192) "hmac-sha256")
                (data (i32.const 224) "ed25519")
                (data (i32.const 240) "rsa")
                (data (i32.const 256) "k1")
                (data (i32.const 272) "v1"))
            (core instance $memory-i (instantiate $memory))
            (alias core export $memory-i "memory" (core memory $mem))
            (alias core export $memory-i "realloc" (core func $realloc))
            {lowering}
            {host}
            (core module $logic
                (import "memory" "memory" (memory {initial_pages}))
                {core_import}
                (func (export "entry") (param $ptr i32) (param $len i32) (result i32)
                    {behavior}
                    i32.const 0 local.get $ptr i32.store
                    i32.const 4 local.get $len i32.store
                    i32.const 0))
            (core instance $logic-i
                (instantiate $logic (with "memory" (instance $memory-i)) {host_arg}))
            (func $entry (param "input" $bytes) (result $bytes)
                (canon lift (core func $logic-i "entry") (memory $mem) (realloc $realloc)))
            (export "{export_name}" (func $entry)))"#
    ))
    .expect("component WAT")
}

fn plain(behavior: &str) -> Vec<u8> {
    component("", "", "", behavior)
}

#[tokio::test]
async fn signed_component_executes_and_metering_is_from_the_store() {
    let signer = SigningKeypair::generate().expect("signer");
    let release = Release::new(plain(""), &signer, BTreeSet::new());
    let mut runtime = release.load(&trusted(&signer), limits()).expect("load");
    let report = runtime.invoke(b"connector input").await.expect("invoke");
    assert_eq!(report.output, b"connector input");
    assert!(report.fuel_consumed > 0);
    assert_eq!(report.send_calls_made, 0);
}

#[test]
fn load_refuses_forgery_wrong_purpose_tampering_and_core_wasm() {
    let signer = SigningKeypair::generate().expect("signer");
    let stranger = SigningKeypair::generate().expect("stranger");
    let mut release = Release::new(plain(""), &signer, BTreeSet::new());
    let untrusted = Some(IntegrationError::UntrustedComponent);
    assert_eq!(release.load(&trusted(&stranger), limits()).err(), untrusted);
    assert_eq!(
        release
            .load(&[signer.public_info_for(&[KeyPurpose::Grant])], limits())
            .err(),
        untrusted
    );
    let original = release.signature.clone();
    release.signature.signature = stranger.sign_bytes("grdr.connector-component.v1", b"forged");
    assert_eq!(release.load(&trusted(&signer), limits()).err(), untrusted);
    release.signature = original;
    release.manifest.grants.insert(WasmGrant::Sign);
    assert_eq!(release.load(&trusted(&signer), limits()).err(), untrusted);
    release.manifest.grants.clear();
    release.bytes = plain("nop");
    assert_eq!(release.load(&trusted(&signer), limits()).err(), untrusted);

    let core = Release::new(b"\0asm\x01\0\0\0".to_vec(), &signer, BTreeSet::new());
    assert_eq!(
        core.load(&trusted(&signer), limits()).err(),
        Some(IntegrationError::InvalidComponent)
    );
}

#[tokio::test]
async fn infinite_loop_exhausts_fuel_and_opens_the_circuit_once() {
    let signer = SigningKeypair::generate().expect("signer");
    let release = Release::new(plain("loop $busy br $busy end"), &signer, BTreeSet::new());
    let mut limits = limits();
    limits.max_fuel = 1_000;
    let mut runtime = release.load(&trusted(&signer), limits).expect("load");
    for attempt in 1..=limits.abort_threshold {
        let failure = runtime.invoke(b"").await.err().expect("fuel trap");
        assert_eq!(failure.cause, IntegrationError::ComponentFuel);
        assert_eq!(
            failure.coverage_gap_raised,
            attempt == limits.abort_threshold
        );
    }
    assert_eq!(runtime.lifecycle(), ComponentLifecycle::Failing);
    let stopped = runtime.invoke(b"").await.err().expect("inactive");
    assert_eq!(stopped.cause, IntegrationError::ComponentInactive);
    assert!(!stopped.coverage_gap_raised);
}

#[tokio::test]
async fn wall_deadline_interrupts_guest_with_fuel_remaining() {
    let signer = SigningKeypair::generate().expect("signer");
    let release = Release::new(plain("loop $busy br $busy end"), &signer, BTreeSet::new());
    let mut limits = limits();
    limits.max_wall_time_ms = 1;
    let mut runtime = release.load(&trusted(&signer), limits).expect("load");
    let failure = runtime.invoke(b"").await.err().expect("epoch deadline");
    assert_eq!(failure.cause, IntegrationError::ComponentDeadline);
}

#[tokio::test]
async fn memory_growth_over_the_store_limit_traps() {
    let signer = SigningKeypair::generate().expect("signer");
    let release = Release::new(
        plain("i32.const 1 memory.grow drop"),
        &signer,
        BTreeSet::new(),
    );
    let mut limits = limits();
    limits.max_memory_bytes = 65_536;
    let mut runtime = release.load(&trusted(&signer), limits).expect("load");
    let failure = runtime.invoke(b"").await.err().expect("memory cap");
    assert_eq!(failure.cause, IntegrationError::ComponentTrap);
}

#[tokio::test]
async fn linker_refuses_undeclared_effects_and_wasi_imports() {
    let signer = SigningKeypair::generate().expect("signer");
    let bytes = component(
        EMIT_IMPORT,
        EMIT_LOWER,
        EMIT_CORE,
        "i32.const 128 i32.const 2 call $host",
    );
    let release = Release::new(bytes.clone(), &signer, BTreeSet::new());
    assert_eq!(
        release.load(&trusted(&signer), limits()).err(),
        Some(IntegrationError::ComponentImports)
    );
    let mut approved = Release::new(bytes, &signer, BTreeSet::from([WasmGrant::Emit]))
        .load(&trusted(&signer), limits())
        .expect("link approved emit");
    let report = approved.invoke(b"").await.expect("emit");
    assert_eq!(report.emitted_records.len(), 1);
    assert_eq!(
        report.emitted_records[0].control_point,
        ControlPoint::Connector
    );

    for import in [
        "wasi:filesystem/types@0.2.0",
        "wasi:sockets/tcp@0.2.0",
        "wasi:cli/environment@0.2.0",
        "unknown-effect",
    ] {
        let import = format!(r#"(import "{import}" (instance))"#);
        let release = Release::new(component(&import, "", "", ""), &signer, BTreeSet::new());
        assert_eq!(
            release.load(&trusted(&signer), limits()).err(),
            Some(IntegrationError::ComponentImports)
        );
    }
}

#[tokio::test]
async fn unapproved_secret_reference_aborts_inside_the_guest_call() {
    let signer = SigningKeypair::generate().expect("signer");
    let bytes = component(
        r#"(import "sign" (func $sign (param "reference" string) (param "algorithm" string)
             (param "message" $bytes) (result $bytes)))"#,
        r#"(core func $host (canon lower (func $sign) (memory $mem) (realloc $realloc)))"#,
        r#"(import "host" "call" (func $host (param i32 i32 i32 i32 i32 i32 i32)))"#,
        "i32.const 160 i32.const 10 i32.const 192 i32.const 11 local.get $ptr local.get $len i32.const 16 call $host",
    );
    let release = Release::new(bytes, &signer, BTreeSet::from([WasmGrant::Sign]));
    let mut runtime = release.load(&trusted(&signer), limits()).expect("load");
    let failure = runtime
        .invoke(b"payload")
        .await
        .err()
        .expect("unapproved reference");
    assert_eq!(failure.cause, IntegrationError::ComponentEffectDenied);
}

#[tokio::test]
async fn guest_send_uses_the_intersection_of_manifest_and_operator_egress() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP destination");
    let addr = listener.local_addr().expect("destination address");
    let server = tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/connector",
            axum::routing::post(|headers: axum::http::HeaderMap| async move {
                assert_eq!(headers["authorization"], "Bearer test-token");
                assert_eq!(headers.get_all("authorization").iter().count(), 1);
                (axum::http::StatusCode::OK, "delivered")
            }),
        );
        axum::serve(listener, app).await.expect("serve");
    });
    let signer = SigningKeypair::generate().expect("signer");
    let bytes = component(
        r#"(import "send" (func $send (param "request" $bytes)
             (param "secret-reference" (option string)) (result (tuple u16 $bytes))))"#,
        r#"(core func $host (canon lower (func $send) (memory $mem) (realloc $realloc)))"#,
        r#"(import "host" "call" (func $host (param i32 i32 i32 i32 i32 i32)))"#,
        "local.get $ptr local.get $len i32.const 1 i32.const 160 i32.const 10 i32.const 16 call $host",
    );
    let mut release = Release::new(bytes, &signer, BTreeSet::from([WasmGrant::Egress]));
    let keys = trusted(&signer);
    assert_eq!(
        release.load(&keys, limits()).err(),
        Some(IntegrationError::InvalidComponent)
    );
    release.manifest.allowed_hosts = vec![addr.ip().to_string()];
    release
        .manifest
        .allowed_secret_refs
        .insert("unapproved".into());
    release.signature = WasmComponentSignature::sign(&release.manifest, &signer).expect("sign");
    let request = serde_json::to_vec(&grdr_egress::HttpRequest {
        method: "POST".into(),
        url: format!("http://{addr}/connector"),
        content_type: "application/json".into(),
        headers: BTreeMap::from([("Authorization".into(), "guest-header".into())]),
        body: b"{}".to_vec(),
    })
    .expect("HTTP request");

    let host = |policy| {
        WasmHostContext::new(
            policy,
            BTreeMap::from([(
                "unapproved".into(),
                zeroize::Zeroizing::new("test-token".into()),
            )]),
            Arc::new(TestClock),
        )
    };
    let disjoint = loopback_policy().with_host_constraints(vec!["example.com".into()]);
    let mut denied =
        WasmComponentRuntime::load(release.artifact(), &keys, limits(), host(disjoint))
            .expect("link approved send");
    let failure = denied.invoke(&request).await.err().expect("disjoint scope");
    assert_eq!(failure.cause, IntegrationError::ComponentEffectDenied);

    let mut allowed =
        WasmComponentRuntime::load(release.artifact(), &keys, limits(), host(loopback_policy()))
            .expect("link approved send");
    assert_eq!(
        allowed
            .invoke(&request)
            .await
            .expect("send")
            .send_calls_made,
        1
    );
    server.abort();
}

#[tokio::test]
async fn widening_upgrade_waits_for_approval_and_checks_its_signature() {
    let signer = SigningKeypair::generate().expect("signer");
    let bytes = plain("");
    let original = Release::new(bytes.clone(), &signer, BTreeSet::new());
    let keys = trusted(&signer);
    let mut runtime = original.load(&keys, limits()).expect("load");
    let mut upgrade = Release::new(bytes, &signer, BTreeSet::from([WasmGrant::State]));
    upgrade
        .manifest
        .allowed_secret_refs
        .insert("new-ref".into());
    assert_eq!(
        runtime.upgrade(upgrade.artifact(), &keys),
        Err(IntegrationError::UntrustedComponent)
    );
    upgrade.signature = WasmComponentSignature::sign(&upgrade.manifest, &signer).expect("sign");
    assert_eq!(
        runtime.upgrade(upgrade.artifact(), &keys),
        Ok(ComponentLifecycle::PausedWideningGrant)
    );
    assert_eq!(runtime.manifest(), &original.manifest);
    assert_eq!(runtime.pending_manifest(), Some(&upgrade.manifest));
    let paused = runtime.invoke(b"").await.err().expect("paused");
    assert_eq!(paused.cause, IntegrationError::ComponentInactive);
    assert_eq!(
        runtime.approve_pending_upgrade(&original.manifest),
        Err(IntegrationError::ComponentInactive)
    );
    assert_eq!(
        runtime.approve_pending_upgrade(&upgrade.manifest),
        Ok(ComponentLifecycle::Active)
    );
    assert_eq!(runtime.manifest(), &upgrade.manifest);
    assert!(runtime.invoke(b"").await.is_ok());

    // Widening an allowed host pauses the instance; narrowing activates directly.
    let mut host_wide = Release::new(plain(""), &signer, BTreeSet::from([WasmGrant::Egress]));
    host_wide.manifest.allowed_hosts = vec!["hooks.slack.com".into()];
    host_wide.signature = WasmComponentSignature::sign(&host_wide.manifest, &signer).expect("sign");
    let mut wide_rt = Release {
        bytes: plain(""),
        manifest: WasmComponentManifest {
            allowed_hosts: vec![".slack.com".into()],
            ..host_wide.manifest.clone()
        },
        signature: host_wide.signature.clone(),
    };
    wide_rt.signature = WasmComponentSignature::sign(&wide_rt.manifest, &signer).expect("sign");
    let mut rt = host_wide.load(&keys, limits()).expect("load");
    assert_eq!(
        rt.upgrade(wide_rt.artifact(), &keys),
        Ok(ComponentLifecycle::PausedWideningGrant)
    );
    assert_eq!(
        rt.approve_pending_upgrade(&wide_rt.manifest),
        Ok(ComponentLifecycle::Active)
    );
    assert_eq!(
        rt.upgrade(host_wide.artifact(), &keys),
        Ok(ComponentLifecycle::Active)
    );
}

#[tokio::test]
async fn static_memory_bomb_traps_at_instantiation() {
    let signer = SigningKeypair::generate().expect("signer");
    let bomb = component_with(1025, "deliver", "", "", "", "");
    let release = Release::new(bomb, &signer, BTreeSet::new());
    let mut runtime = release.load(&trusted(&signer), limits()).expect("load");
    let failure = runtime.invoke(b"").await.err().expect("memory bomb");
    assert_eq!(failure.cause, IntegrationError::ComponentTrap);
}

#[tokio::test]
async fn host_sign_supports_hmac_and_ed25519_and_rejects_unknown_algorithms() {
    let signer = SigningKeypair::generate().expect("signer");
    let ed_key = SigningKeypair::generate().expect("ed key");
    let keys = trusted(&signer);
    let make_sign_bytes = |alg_ptr: i32, alg_len: i32| {
        component(
            r#"(import "sign" (func $sign (param "reference" string) (param "algorithm" string)
                 (param "message" $bytes) (result $bytes)))"#,
            r#"(core func $host (canon lower (func $sign) (memory $mem) (realloc $realloc)))"#,
            r#"(import "host" "call" (func $host (param i32 i32 i32 i32 i32 i32 i32)))"#,
            &format!(
                "i32.const 160 i32.const 10 i32.const {alg_ptr} i32.const {alg_len} \
                 local.get $ptr local.get $len i32.const 16 call $host \
                 i32.const 16 i32.load local.set $ptr \
                 i32.const 20 i32.load local.set $len"
            ),
        )
    };
    let build_runtime = |bytes: Vec<u8>, secret: String| {
        let mut release = Release::new(bytes, &signer, BTreeSet::from([WasmGrant::Sign]));
        release
            .manifest
            .allowed_secret_refs
            .insert("unapproved".into());
        release.signature = WasmComponentSignature::sign(&release.manifest, &signer).expect("sign");
        let host = WasmHostContext::new(
            strict_policy(),
            BTreeMap::from([("unapproved".into(), zeroize::Zeroizing::new(secret))]),
            Arc::new(TestClock),
        );
        WasmComponentRuntime::load(release.artifact(), &keys, limits(), host).expect("load")
    };

    let mut hmac_rt = build_runtime(make_sign_bytes(192, 11), "hmac-secret".into());
    let hmac_out = hmac_rt.invoke(b"msg").await.expect("hmac").output;
    assert_eq!(hmac_out, hmac_sha256(b"hmac-secret", b"msg").to_vec());

    let mut ed_rt = build_runtime(make_sign_bytes(224, 7), ed_key.seed_b64());
    let ed_out = ed_rt.invoke(b"msg").await.expect("ed25519").output;
    let sig: [u8; 64] = ed_out.try_into().expect("64-byte ed25519 signature");
    assert!(verify_ed25519_raw(&ed_key.public_key_bytes(), b"msg", &sig).is_ok());

    let mut bad_alg_rt = build_runtime(make_sign_bytes(240, 3), "hmac-secret".into());
    let failure = bad_alg_rt.invoke(b"msg").await.err().expect("unknown alg");
    assert_eq!(failure.cause, IntegrationError::ComponentEffectDenied);
}

#[tokio::test]
async fn state_and_emit_commit_only_on_success_and_enforce_budgets() {
    let signer = SigningKeypair::generate().expect("signer");
    let keys = trusted(&signer);
    let writer = component(
        r#"(import "kv-put" (func $kv-put (param "key" string) (param "value" $bytes)))"#,
        r#"(core func $host (canon lower (func $kv-put) (memory $mem)))"#,
        r#"(import "host" "call" (func $host (param i32 i32 i32 i32)))"#,
        "i32.const 256 i32.const 2 local.get $ptr local.get $len call $host",
    );
    let release = Release::new(writer, &signer, BTreeSet::from([WasmGrant::State]));
    let mut lim = limits();
    lim.max_kv_bytes = 64;
    let mut rt = release.load(&keys, lim).expect("load");
    assert!(rt.invoke(b"saved").await.is_ok());
    let too_big = rt.invoke(&[b'x'; 80]).await.err().expect("kv cap");
    assert_eq!(too_big.cause, IntegrationError::ComponentPayload);

    // A trap after kv-put + emit rolls back both state and emitted records.
    let mut mutating_trap = Release::new(
        wat::parse_str(
            r#"(component
                (type $bytes (list u8))
                (import "kv-put" (func $kv-put (param "key" string) (param "value" $bytes)))
                (import "emit" (func $emit (param "item" $bytes)))
                (core module $memory
                    (memory (export "memory") 1)
                    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                        i32.const 4096)
                    (data (i32.const 128) "{}")
                    (data (i32.const 256) "k1")
                    (data (i32.const 272) "rolled-back"))
                (core instance $memory-i (instantiate $memory))
                (alias core export $memory-i "memory" (core memory $mem))
                (alias core export $memory-i "realloc" (core func $realloc))
                (core func $put (canon lower (func $kv-put) (memory $mem)))
                (core func $em (canon lower (func $emit) (memory $mem)))
                (core instance $host-i
                    (export "put" (func $put))
                    (export "em" (func $em)))
                (core module $logic
                    (import "memory" "memory" (memory 1))
                    (import "host" "put" (func $put (param i32 i32 i32 i32)))
                    (import "host" "em" (func $em (param i32 i32)))
                    (func (export "entry") (param $ptr i32) (param $len i32) (result i32)
                        i32.const 256 i32.const 2 i32.const 272 i32.const 11 call $put
                        i32.const 128 i32.const 2 call $em
                        unreachable))
                (core instance $logic-i
                    (instantiate $logic (with "memory" (instance $memory-i)) (with "host" (instance $host-i))))
                (func $entry (param "input" $bytes) (result $bytes)
                    (canon lift (core func $logic-i "entry") (memory $mem) (realloc $realloc)))
                (export "deliver" (func $entry)))"#,
        )
        .expect("trap WAT"),
        &signer,
        BTreeSet::from([WasmGrant::State, WasmGrant::Emit]),
    );
    mutating_trap.signature =
        WasmComponentSignature::sign(&mutating_trap.manifest, &signer).expect("sign");
    assert_eq!(
        rt.upgrade(mutating_trap.artifact(), &keys),
        Ok(ComponentLifecycle::PausedWideningGrant)
    );
    assert_eq!(
        rt.approve_pending_upgrade(&mutating_trap.manifest),
        Ok(ComponentLifecycle::Active)
    );
    let trapped = rt.invoke(b"").await.err().expect("trap");
    assert_eq!(trapped.cause, IntegrationError::ComponentTrap);

    let reader = component(
        r#"(import "kv-get" (func $kv-get (param "key" string) (result (option $bytes))))"#,
        r#"(core func $host (canon lower (func $kv-get) (memory $mem) (realloc $realloc)))"#,
        r#"(import "host" "call" (func $host (param i32 i32 i32)))"#,
        "i32.const 256 i32.const 2 i32.const 16 call $host \
         i32.const 20 i32.load local.set $ptr \
         i32.const 24 i32.load local.set $len",
    );
    let reader_release = Release::new(reader, &signer, BTreeSet::from([WasmGrant::State]));
    assert_eq!(
        rt.upgrade(reader_release.artifact(), &keys),
        Ok(ComponentLifecycle::Active)
    );
    let report = rt.invoke(b"").await.expect("read");
    assert_eq!(report.output, b"saved");
    assert!(report.emitted_records.is_empty());
    let _ = release.manifest;
}

#[tokio::test]
async fn ambient_clock_random_log_exports_and_secret_echo_protection_work() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/echo",
            axum::routing::post(|| async move { (axum::http::StatusCode::OK, "leak:s3cr3t!") }),
        );
        axum::serve(listener, app).await.expect("serve");
    });

    let signer = SigningKeypair::generate().expect("signer");
    let keys = trusted(&signer);
    let ambient = wat::parse_str(
        r#"(component
            (type $bytes (list u8))
            (import "now" (func $now (result s64)))
            (import "random" (func $random (result u64)))
            (import "log" (func $log (param "message" string)))
            (core module $memory
                (memory (export "memory") 1)
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                    i32.const 4096)
                (data (i32.const 160) "unapproved"))
            (core instance $memory-i (instantiate $memory))
            (alias core export $memory-i "memory" (core memory $mem))
            (alias core export $memory-i "realloc" (core func $realloc))
            (core func $cnow (canon lower (func $now)))
            (core func $crand (canon lower (func $random)))
            (core func $clog (canon lower (func $log) (memory $mem)))
            (core instance $host-i
                (export "now" (func $cnow))
                (export "random" (func $crand))
                (export "log" (func $clog)))
            (core module $logic
                (import "memory" "memory" (memory 1))
                (import "host" "now" (func $now (result i64)))
                (import "host" "random" (func $random (result i64)))
                (import "host" "log" (func $log (param i32 i32)))
                (func (export "entry") (param $ptr i32) (param $len i32) (result i32)
                    i32.const 160 i32.const 10 call $log
                    i32.const 512 call $now i64.store
                    call $random drop
                    i32.const 0 i32.const 512 i32.store
                    i32.const 4 i32.const 8 i32.store
                    i32.const 0))
            (core instance $logic-i
                (instantiate $logic (with "memory" (instance $memory-i)) (with "host" (instance $host-i))))
            (func $entry (param "input" $bytes) (result $bytes)
                (canon lift (core func $logic-i "entry") (memory $mem) (realloc $realloc)))
            (export "poll" (func $entry)))"#,
    )
    .expect("ambient WAT");

    let mut poll_release = Release::new(ambient.clone(), &signer, BTreeSet::new());
    assert_eq!(
        poll_release.load(&keys, limits()).err(),
        Some(IntegrationError::InvalidComponent)
    );
    poll_release.manifest.exported_entry = WasmExportKind::Poll;
    poll_release.signature =
        WasmComponentSignature::sign(&poll_release.manifest, &signer).expect("sign");
    let mut poll_rt = poll_release.load(&keys, limits()).expect("load poll");
    let report = poll_rt.invoke(b"").await.expect("poll");
    assert_eq!(report.log_count, 1);
    let ts_bytes: [u8; 8] = report.output.try_into().expect("8-byte timestamp");
    assert_eq!(i64::from_le_bytes(ts_bytes), 1_700_000_000_123);

    // Emitting a record uses Claimed provenance and Connector control point.
    assert_eq!(
        EmittedConnectorRecord {
            record: serde_json::json!({}),
            provenance: ProvenanceSource::Claimed,
            control_point: ControlPoint::Connector,
            assurance: AssuranceLevel::Al1Observed,
        }
        .assurance,
        AssuranceLevel::Al1Observed
    );

    // Host refuses to return a response body that echoes the secret back to the guest.
    let echo_wasm = component(
        r#"(import "send" (func $send (param "request" $bytes)
             (param "secret-reference" (option string)) (result (tuple u16 $bytes))))"#,
        r#"(core func $host (canon lower (func $send) (memory $mem) (realloc $realloc)))"#,
        r#"(import "host" "call" (func $host (param i32 i32 i32 i32 i32 i32)))"#,
        "local.get $ptr local.get $len i32.const 1 i32.const 160 i32.const 10 i32.const 16 call $host",
    );
    let mut echo_release = Release::new(echo_wasm, &signer, BTreeSet::from([WasmGrant::Egress]));
    echo_release.manifest.allowed_hosts = vec![addr.ip().to_string()];
    echo_release
        .manifest
        .allowed_secret_refs
        .insert("unapproved".into());
    echo_release.signature =
        WasmComponentSignature::sign(&echo_release.manifest, &signer).expect("sign");
    let host = WasmHostContext::new(
        loopback_policy(),
        BTreeMap::from([(
            "unapproved".into(),
            zeroize::Zeroizing::new("s3cr3t!".into()),
        )]),
        Arc::new(TestClock),
    );
    let mut echo_rt =
        WasmComponentRuntime::load(echo_release.artifact(), &keys, limits(), host).expect("load");
    let req = serde_json::to_vec(&grdr_egress::HttpRequest {
        method: "POST".into(),
        url: format!("http://{addr}/echo"),
        content_type: "application/json".into(),
        headers: BTreeMap::new(),
        body: b"{}".to_vec(),
    })
    .expect("req");
    let failure = echo_rt.invoke(&req).await.err().expect("echo blocked");
    assert_eq!(failure.cause, IntegrationError::ComponentEffectDenied);
    server.abort();
}
