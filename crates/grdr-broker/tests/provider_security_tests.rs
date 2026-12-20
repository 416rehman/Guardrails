// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use grdr_broker::{
    BrokerBrand, CODE_BRK_SIGNATURE, HookBrokerEngine, IpcVerdictProvider,
    MAX_IPC_PROVIDER_RESPONSE_BYTES, PeerAuthenticatedTransport, ProviderCapabilities,
    ProviderCaptureCeiling, ProviderEvalError, ProviderEvalRequest, ProviderManifest,
    ProviderOnFailure, ProviderTrustModel, ProviderVerdictKind, ProviderVerdictResponse,
    VerdictProvider, load_providers_dir, sign_provider_manifest_dsse,
};
use grdr_model::eval::SigningKeypair;
use grdr_model::{
    ActionAttempt, ActionClass, CodedError, ControlPoint, DecisionReceipt, Grant, KeyPurpose,
    PolicyPack, TrustedKeyInfo,
};
use grdr_ports::{DecisionEnginePort, LocalFsPort, RegularEntryKind};
use jiff::Timestamp;

struct SimpleFs;

impl LocalFsPort for SimpleFs {
    fn check_no_ancestor_symlinks(&self, _path: &Path) -> Result<(), String> {
        Ok(())
    }

    fn inspect_nofollow(&self, path: &Path) -> Result<RegularEntryKind, String> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => Ok(RegularEntryKind::UnsafeOrOther),
            Ok(meta) if meta.is_file() => Ok(RegularEntryKind::File),
            Ok(meta) if meta.is_dir() => Ok(RegularEntryKind::Dir),
            Ok(_) => Ok(RegularEntryKind::UnsafeOrOther),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RegularEntryKind::Missing),
            Err(e) => Err(e.to_string()),
        }
    }

    fn read_bounded_regular_bytes(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
        if self.inspect_nofollow(path)? != RegularEntryKind::File {
            return Err("not a regular file".into());
        }
        let bytes = fs::read(path).map_err(|e| e.to_string())?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err("exceeded max_bytes".into());
        }
        Ok(bytes)
    }

    fn read_bounded_regular_string(&self, path: &Path, max_bytes: u64) -> Result<String, String> {
        String::from_utf8(self.read_bounded_regular_bytes(path, max_bytes)?)
            .map_err(|e| e.to_string())
    }

    fn read_dir_entries(&self, dir: &Path) -> Result<Vec<PathBuf>, String> {
        let mut out = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
            out.push(entry.map_err(|e| e.to_string())?.path());
        }
        out.sort();
        Ok(out)
    }

    fn ensure_dir_nofollow(&self, dir: &Path, _private_dir: bool) -> Result<(), String> {
        fs::create_dir_all(dir).map_err(|e| e.to_string())
    }

    fn atomic_write_nofollow(
        &self,
        path: &Path,
        bytes: &[u8],
        _private_file: bool,
    ) -> Result<(), String> {
        fs::write(path, bytes).map_err(|e| e.to_string())
    }

    fn remove_regular_file_nofollow(&self, path: &Path) -> Result<(), String> {
        fs::remove_file(path).map_err(|e| e.to_string())
    }
}

struct UnusedEngine;

impl DecisionEnginePort for UnusedEngine {
    fn load_packs(&mut self, _packs: Vec<PolicyPack>) -> Result<(), CodedError> {
        Ok(())
    }

    fn add_grant(&mut self, _grant: Grant) -> Result<(), CodedError> {
        Ok(())
    }

    fn evaluate(&mut self, _attempt: &ActionAttempt) -> Result<DecisionReceipt, CodedError> {
        Err(CodedError::new("GRDR-BRK-0001", "unused", "none"))
    }
}

struct StaticProvider {
    caps: ProviderCapabilities,
    verdict: ProviderVerdictKind,
}

impl VerdictProvider for StaticProvider {
    fn capabilities(&self) -> &ProviderCapabilities {
        &self.caps
    }

    fn evaluate(
        &self,
        _request: &ProviderEvalRequest,
    ) -> Result<ProviderVerdictResponse, ProviderEvalError> {
        Ok(ProviderVerdictResponse {
            provider_id: self.caps.provider_id.clone(),
            verdict: self.verdict,
            reason_code: format!("provider/{}/test", self.caps.provider_id),
            reason: "test verdict".into(),
            rewritten_target: None,
            latency_ms: 1,
        })
    }
}

struct StubTransport {
    response: Result<Vec<u8>, ProviderEvalError>,
}

impl PeerAuthenticatedTransport for StubTransport {
    fn call(
        &self,
        _endpoint: &str,
        _request_bytes: &[u8],
        _timeout: Duration,
        _max_response_bytes: usize,
    ) -> Result<Vec<u8>, ProviderEvalError> {
        self.response.clone()
    }
}

fn trusted_info(signer: &SigningKeypair, purpose: KeyPurpose) -> TrustedKeyInfo {
    TrustedKeyInfo {
        key_id: signer.key_id().to_owned(),
        public_key_b64: signer.public_key_b64(),
        purposes: vec![purpose],
    }
}

fn native_yaml(id: &str, endpoint: &str) -> String {
    format!(
        "schema: grdr.hook-broker.provider/v1alpha1\nid: {id}\nendpoint: {endpoint}\ncapabilities:\n  action_classes: [exec]\n  timeout_ms: 100\n"
    )
}

fn cmd_yaml(id: &str) -> String {
    format!(
        "schema: grdr.hook-broker.provider/v1alpha1\nid: {id}\nkind: command-hook\ncommand: /opt/vendor/check\ncapabilities:\n  action_classes: [exec]\n  timeout_ms: 100\n"
    )
}

#[test]
fn load_providers_dir_verifies_dsse_signatures_for_native_and_command_hook() {
    let root = std::env::temp_dir().join(format!(
        "grdr-brk-sig-{}-{}",
        std::process::id(),
        Timestamp::now().as_nanosecond()
    ));
    let dir = root.join("providers.d");
    fs::create_dir_all(&dir).unwrap();

    let trusted_signer = SigningKeypair::generate().unwrap();
    let rogue_signer = SigningKeypair::generate().unwrap();
    let trusted = vec![trusted_info(&trusted_signer, KeyPurpose::ConnectorPlugin)];
    let wrong_purpose = vec![trusted_info(&trusted_signer, KeyPurpose::EtwSources)];

    let native = native_yaml("com.example.native", "unix:///run/grdr/native.sock");
    let cmd = cmd_yaml("com.example.cmd");

    fs::write(dir.join("01-native.yaml"), &native).unwrap();
    fs::write(
        dir.join("01-native.yaml.sig"),
        sign_provider_manifest_dsse(native.as_bytes(), &trusted_signer).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("02-cmd.yaml"), &cmd).unwrap();
    fs::write(
        dir.join("02-cmd.yaml.sig"),
        sign_provider_manifest_dsse(cmd.as_bytes(), &trusted_signer).unwrap(),
    )
    .unwrap();

    let loaded = load_providers_dir(&dir, &SimpleFs, &trusted).unwrap();
    assert_eq!(loaded.len(), 2);

    // Wrong key purpose or empty trust roots must refuse.
    assert_eq!(
        load_providers_dir(&dir, &SimpleFs, &wrong_purpose)
            .unwrap_err()
            .code,
        CODE_BRK_SIGNATURE
    );
    assert_eq!(
        load_providers_dir(&dir, &SimpleFs, &[]).unwrap_err().code,
        CODE_BRK_SIGNATURE
    );

    // Rogue signature on command-hook manifest is refused.
    fs::write(
        dir.join("02-cmd.yaml.sig"),
        sign_provider_manifest_dsse(cmd.as_bytes(), &rogue_signer).unwrap(),
    )
    .unwrap();
    assert_eq!(
        load_providers_dir(&dir, &SimpleFs, &trusted)
            .unwrap_err()
            .code,
        CODE_BRK_SIGNATURE
    );

    // Tampered manifest bytes fail verification against valid signature of original bytes.
    fs::write(
        dir.join("02-cmd.yaml.sig"),
        sign_provider_manifest_dsse(cmd.as_bytes(), &trusted_signer).unwrap(),
    )
    .unwrap();
    let tampered = format!("{native}# tampered\n");
    fs::write(dir.join("01-native.yaml"), tampered).unwrap();
    assert_eq!(
        load_providers_dir(&dir, &SimpleFs, &trusted)
            .unwrap_err()
            .code,
        CODE_BRK_SIGNATURE
    );

    // Unsigned manifest (missing .sig) is refused for both native and command-hook.
    fs::write(dir.join("01-native.yaml"), &native).unwrap();
    fs::remove_file(dir.join("01-native.yaml.sig")).unwrap();
    assert_eq!(
        load_providers_dir(&dir, &SimpleFs, &trusted)
            .unwrap_err()
            .code,
        CODE_BRK_SIGNATURE
    );
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("02-cmd.yaml"), &cmd).unwrap();
    assert_eq!(
        load_providers_dir(&dir, &SimpleFs, &trusted)
            .unwrap_err()
            .code,
        CODE_BRK_SIGNATURE
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn validate_ipc_endpoint_rejects_plain_loopback_http_and_accepts_peer_auth_transports() {
    for rejected in [
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
        "https://127.0.0.1:8443",
        "https://[::1]:8443",
        "ipc://127.0.0.1:8080",
        "127.0.0.1:8080",
        "[::1]:8080",
        "mtls://169.254.169.254:443",
        "mtls://localhost:8443",
        "mtls://127.0.0.1:0",
        "unix:///tmp/untrusted.sock",
        "unix:///./tmp/a.sock",
        "unix:///var/./tmp/a.sock",
        "unix:///var//tmp/a.sock",
        "unix:///run/grdr/",
        "unix:///run/grdr/../evil.sock",
    ] {
        let err = ProviderManifest::from_yaml_str(&native_yaml("com.example.ep", rejected))
            .expect_err(&format!("endpoint must be rejected: {rejected}"));
        assert_eq!(err.code, "GRDR-BRK-0005", "{rejected}");
    }

    for accepted in [
        "unix:///run/grdr/providers/dlp.sock",
        r"\\.\pipe\grdr_provider_dlp",
        "mtls://127.0.0.1:8443",
        "mtls://[::1]:8443",
    ] {
        assert!(
            ProviderManifest::from_yaml_str(&native_yaml("com.example.ep", accepted)).is_ok(),
            "endpoint must be accepted: {accepted}"
        );
    }
}

#[test]
fn missing_core_receipt_fails_closed_even_when_providers_allow_or_ignore() {
    let attempt = ActionAttempt {
        id: "att-no-core".into(),
        session_id: "sess-1".into(),
        device_id: "dev-1".into(),
        device_name: "host".into(),
        agent_name: "claude-code".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: "ls".into(),
        summary: "ls".into(),
        timestamp: Timestamp::UNIX_EPOCH,
        ..Default::default()
    };

    let empty_broker = HookBrokerEngine::new(Vec::new(), BrokerBrand::workspace_default()).unwrap();
    let empty_dec = empty_broker.evaluate_action::<UnusedEngine>(&attempt, None, 1_000);
    assert_eq!(empty_dec.verdict, ProviderVerdictKind::Deny);
    assert_eq!(empty_dec.reason_code, "GRDR-BRK-0001");
    assert_eq!(
        empty_dec.winning_provider_id.as_deref(),
        Some("grdr.broker")
    );

    let allow_prov: Arc<dyn VerdictProvider> = Arc::new(StaticProvider {
        caps: ProviderCapabilities {
            provider_id: "p.allow".into(),
            action_classes: ["exec".to_owned()].into_iter().collect(),
            max_capture_level: ProviderCaptureCeiling::MetadataOnly,
            on_failure: ProviderOnFailure::Ignore,
            trust_model: ProviderTrustModel::DeterministicRule,
            may_modify: false,
            timeout_ms: 100,
            priority: 1,
        },
        verdict: ProviderVerdictKind::Allow,
    });
    let allow_broker =
        HookBrokerEngine::new(vec![allow_prov], BrokerBrand::workspace_default()).unwrap();
    let allow_dec = allow_broker.evaluate_action::<UnusedEngine>(&attempt, None, 1_000);
    assert_eq!(allow_dec.verdict, ProviderVerdictKind::Deny);
    assert_eq!(allow_dec.reason_code, "GRDR-BRK-0001");

    let deny_prov: Arc<dyn VerdictProvider> = Arc::new(StaticProvider {
        caps: ProviderCapabilities {
            provider_id: "p.deny".into(),
            action_classes: ["exec".to_owned()].into_iter().collect(),
            max_capture_level: ProviderCaptureCeiling::MetadataOnly,
            on_failure: ProviderOnFailure::FailClosed,
            trust_model: ProviderTrustModel::DeterministicRule,
            may_modify: false,
            timeout_ms: 100,
            priority: 1,
        },
        verdict: ProviderVerdictKind::Deny,
    });
    let deny_broker =
        HookBrokerEngine::new(vec![deny_prov], BrokerBrand::workspace_default()).unwrap();
    let deny_dec = deny_broker.evaluate_action::<UnusedEngine>(&attempt, None, 1_000);
    assert_eq!(deny_dec.verdict, ProviderVerdictKind::Deny);
    assert_eq!(deny_dec.winning_provider_id.as_deref(), Some("p.deny"));
}

#[test]
fn ipc_verdict_provider_validates_framing_bounds_and_provider_id() {
    let manifest =
        ProviderManifest::from_yaml_str(&native_yaml("com.example.ipc", "unix:///run/grdr/p.sock"))
            .unwrap();
    let req = ProviderEvalRequest {
        request_id: "r1".into(),
        session_id: "sp_1".into(),
        action_class: "exec".into(),
        target_preview: String::new(),
        deadline_ms: 50,
    };

    let good_bytes = serde_json::to_vec(&ProviderVerdictResponse {
        provider_id: "com.example.ipc".into(),
        verdict: ProviderVerdictKind::StepUp,
        reason_code: "provider/com.example.ipc/review".into(),
        reason: "needs review".into(),
        rewritten_target: None,
        latency_ms: 3,
    })
    .unwrap();
    let good = IpcVerdictProvider::new(
        &manifest,
        StubTransport {
            response: Ok(good_bytes),
        },
    )
    .unwrap();
    assert_eq!(
        good.evaluate(&req).unwrap().verdict,
        ProviderVerdictKind::StepUp
    );

    let spoof_bytes = serde_json::to_vec(&ProviderVerdictResponse {
        provider_id: "com.example.other".into(),
        verdict: ProviderVerdictKind::Allow,
        reason_code: "ok".into(),
        reason: "ok".into(),
        rewritten_target: None,
        latency_ms: 1,
    })
    .unwrap();
    let spoof = IpcVerdictProvider::new(
        &manifest,
        StubTransport {
            response: Ok(spoof_bytes),
        },
    )
    .unwrap();
    assert!(matches!(
        spoof.evaluate(&req),
        Err(ProviderEvalError::MalformedResponse(_))
    ));

    let oversized = vec![b'x'; MAX_IPC_PROVIDER_RESPONSE_BYTES.saturating_add(1)];
    let big = IpcVerdictProvider::new(
        &manifest,
        StubTransport {
            response: Ok(oversized),
        },
    )
    .unwrap();
    assert!(matches!(
        big.evaluate(&req),
        Err(ProviderEvalError::MalformedResponse(_))
    ));

    let bad_json = IpcVerdictProvider::new(
        &manifest,
        StubTransport {
            response: Ok(b"{not-json".to_vec()),
        },
    )
    .unwrap();
    assert!(matches!(
        bad_json.evaluate(&req),
        Err(ProviderEvalError::MalformedResponse(_))
    ));

    // Unknown field inside ProviderDsseSignature must be rejected.
    let signer = SigningKeypair::generate().unwrap();
    let trusted = vec![trusted_info(&signer, KeyPurpose::ConnectorPlugin)];
    let raw = native_yaml("com.example.sig", "unix:///run/grdr/p.sock");
    let sig_json = sign_provider_manifest_dsse(raw.as_bytes(), &signer).unwrap();
    let mut sig_val: serde_json::Value = serde_json::from_str(&sig_json).unwrap();
    sig_val["signatures"][0]["extra"] = serde_json::json!(true);
    let extra_err = grdr_broker::verify_provider_manifest_dsse(
        raw.as_bytes(),
        &serde_json::to_string(&sig_val).unwrap(),
        &trusted,
    )
    .unwrap_err();
    assert_eq!(extra_err.code, CODE_BRK_SIGNATURE);

    // Oversized reason_code from provider is capped to 128 chars by HookBrokerEngine.
    let long_reason_code = "r".repeat(256);
    let long_resp = serde_json::to_vec(&ProviderVerdictResponse {
        provider_id: "com.example.ipc".into(),
        verdict: ProviderVerdictKind::StepUp,
        reason_code: long_reason_code,
        reason: "needs review".into(),
        rewritten_target: None,
        latency_ms: 1,
    })
    .unwrap();
    let long_prov: Arc<dyn VerdictProvider> = Arc::new(
        IpcVerdictProvider::new(
            &manifest,
            StubTransport {
                response: Ok(long_resp),
            },
        )
        .unwrap(),
    );
    struct AllowCore;
    impl DecisionEnginePort for AllowCore {
        fn load_packs(&mut self, _packs: Vec<PolicyPack>) -> Result<(), CodedError> {
            Ok(())
        }
        fn add_grant(&mut self, _grant: Grant) -> Result<(), CodedError> {
            Ok(())
        }
        fn evaluate(&mut self, attempt: &ActionAttempt) -> Result<DecisionReceipt, CodedError> {
            Ok(DecisionReceipt {
                receipt_id: "r".into(),
                attempt_id: attempt.id.clone(),
                session_id: attempt.session_id.clone(),
                device_id: attempt.device_id.clone(),
                agent_name: attempt.agent_name.clone(),
                action_class: attempt.action_class,
                control_point: attempt.control_point,
                target: attempt.target.clone(),
                verdict: grdr_model::Verdict::Allow,
                would_be: None,
                rule_id: None,
                pack_id: None,
                mode_applied: None,
                grant_id: None,
                reason: "ok".into(),
                next_step: String::new(),
                receipt_digest: String::new(),
                decided_at: Timestamp::UNIX_EPOCH,
                key_id: None,
                signature: None,
                signature_verified: None,
                claimed_session_id: None,
                root_session_id: None,
            })
        }
    }
    let broker = HookBrokerEngine::new(vec![long_prov], BrokerBrand::workspace_default()).unwrap();
    let mut core = AllowCore;
    let dec = broker.evaluate_action(
        &ActionAttempt {
            id: "a1".into(),
            session_id: "s1".into(),
            device_id: "d1".into(),
            device_name: "host".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "ls".into(),
            summary: "ls".into(),
            timestamp: Timestamp::UNIX_EPOCH,
            ..Default::default()
        },
        Some(&mut core),
        1_000,
    );
    assert_eq!(dec.verdict, ProviderVerdictKind::StepUp);
    assert_eq!(dec.reason_code.chars().count(), 128);
}
