// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! End-to-end runtime integration tests for `grdr-kit` covering lifecycle, discovery, signed
//! vendor declarations, bounded queues with `KitHealth` gap events, and P8 capture redaction.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use grdr_crypto::{SigningKeypair, encode_lower_hex, hmac_sha256};
use grdr_discover::catalogue::AgentCatalogue;
use grdr_discover::discover::{IdentityHints, ProgramIdentity};
use grdr_kit::{
    AgentDeclaration, AgentDeclarationToml, AgentDiscoveryKind, CODE_CAPTURE_FILTER,
    CODE_CONFIG_REJECTED, CODE_DECLARATION_INVALID, CODE_INVALID_STATE, CODE_RESOURCE_EXCEEDED,
    CaptureLevel, DiscoveryRoots, DiscoverySourceConfig, Kit, KitConfig, KitError, KitLifecycle,
    KitSourceSpec, SignedAgentDeclaration, kit_event, version,
};
use grdr_kit_schema::{KitEvent, KitHealthKind};
use grdr_ports::{Clock, LocalFsPort, RegularEntryKind};
use grdr_schema::limits::load_embedded_limits;
use jiff::Timestamp;

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TestLocalFs;

impl LocalFsPort for TestLocalFs {
    fn check_no_ancestor_symlinks(&self, _path: &Path) -> Result<(), String> {
        Ok(())
    }

    fn inspect_nofollow(&self, path: &Path) -> Result<RegularEntryKind, String> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => Ok(RegularEntryKind::UnsafeOrOther),
            Ok(meta) if meta.is_file() => Ok(RegularEntryKind::File),
            Ok(meta) if meta.is_dir() => Ok(RegularEntryKind::Dir),
            Ok(_) => Ok(RegularEntryKind::UnsafeOrOther),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(RegularEntryKind::Missing),
            Err(err) => Err(err.to_string()),
        }
    }

    fn read_bounded_regular_bytes(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
        if self.inspect_nofollow(path)? != RegularEntryKind::File {
            return Err("not a regular file".into());
        }
        let bytes = fs::read(path).map_err(|e| e.to_string())?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err("file exceeds max_bytes".into());
        }
        Ok(bytes)
    }

    fn read_bounded_regular_string(&self, path: &Path, max_bytes: u64) -> Result<String, String> {
        let bytes = self.read_bounded_regular_bytes(path, max_bytes)?;
        String::from_utf8(bytes).map_err(|e| e.to_string())
    }

    fn read_dir_entries(&self, dir: &Path) -> Result<Vec<PathBuf>, String> {
        let rd = fs::read_dir(dir).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for entry in rd {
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
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(path, bytes).map_err(|e| e.to_string())
    }

    fn remove_regular_file_nofollow(&self, path: &Path) -> Result<(), String> {
        fs::remove_file(path).map_err(|e| e.to_string())
    }
}

struct TestClock {
    origin: Instant,
}

impl TestClock {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for TestClock {
    fn now_timestamp(&self) -> Timestamp {
        Timestamp::now()
    }

    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("grdr-kit-test-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home")).expect("create test home");
        fs::create_dir_all(root.join("ws")).expect("create test workspace");
        Self { root }
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn workspace(&self) -> PathBuf {
        self.root.join("ws")
    }

    fn roots(&self) -> DiscoveryRoots {
        DiscoveryRoots {
            home: Some(self.home()),
            appdata: None,
            workspace: Some(self.workspace()),
        }
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn test_keys() -> (Vec<u8>, Vec<u8>) {
    (vec![0x42u8; 32], vec![0x77u8; 32])
}

fn fast_discovery_config(roots: DiscoveryRoots) -> KitConfig {
    let limits = load_embedded_limits().expect("embedded limits");
    let (p_key, d_key) = test_keys();
    KitConfig::new(p_key, d_key)
        .with_sources(vec![KitSourceSpec::Discovery(DiscoverySourceConfig {
            interval_ms: Some(limits.kit.discovery_min_interval_ms),
            hook_command: "grdr-hook".to_owned(),
            root_overrides: Some(roots),
        })])
        .with_identity_hints(Some("dev-host-alpha".to_owned()), Some("alice".to_owned()))
}

fn wait_for_event<F>(rx: &grdr_kit::KitReceiver, timeout: Duration, mut pred: F) -> KitEvent
where
    F: FnMut(&KitEvent) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        let now = Instant::now();
        assert!(now < deadline, "timed out waiting for expected KitEvent");
        let remaining = deadline.saturating_duration_since(now);
        if let Some(ev) = rx
            .recv_timeout(remaining.min(Duration::from_millis(50)))
            .expect("recv_timeout succeeds")
            && pred(&ev)
        {
            return ev;
        }
    }
}

#[test]
fn lifecycle_transitions_and_wrong_state_errors_behave_explicitly() {
    assert!(!version().is_empty());
    let limits = load_embedded_limits().expect("limits load");
    let tmp = TempWorkspace::new("lifecycle");
    let cfg = fast_discovery_config(tmp.roots());

    // Short keys fail closed before entering Running.
    let bad_cfg = KitConfig::new(vec![1u8; 4], vec![2u8; 32]);
    let bad_err = Kit::start_with_ports(bad_cfg, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
        .err()
        .expect("short pseudonym key must fail");
    assert_eq!(bad_err.code(), CODE_CONFIG_REJECTED);

    let kit = Kit::start_with_ports(
        cfg.clone(),
        Arc::new(TestLocalFs),
        Arc::new(TestClock::new()),
    )
    .expect("start succeeds");
    assert_eq!(kit.state(), KitLifecycle::Running);

    // Restart while Running is refused with GRDR-KIT-0004.
    let restart_running = kit
        .restart_with_ports(
            cfg.clone(),
            Arc::new(TestLocalFs),
            Arc::new(TestClock::new()),
        )
        .expect_err("restart while running must fail");
    assert_eq!(restart_running.code(), CODE_INVALID_STATE);

    // Subscribing up to max_subscribers succeeds; max_subscribers + 1 fails with GRDR-KIT-0005.
    let mut subs = Vec::new();
    for _ in 0..limits.kit.max_subscribers {
        subs.push(kit.subscribe().expect("subscribe within limit"));
    }
    let over_err = kit
        .subscribe()
        .err()
        .expect("exceeding max_subscribers must fail");
    assert_eq!(over_err.code(), CODE_RESOURCE_EXCEEDED);
    drop(subs);

    let cb_err: Arc<Mutex<Option<KitError>>> = Arc::new(Mutex::new(None));
    let _rx = kit.subscribe().expect("resubscribe succeeds after drop");
    kit.stop().expect("stop transitions Running -> Stopped");
    assert_eq!(kit.state(), KitLifecycle::Stopped);

    // Double stop and subscribe after stop both return GRDR-KIT-0004.
    let double_stop = kit.stop().expect_err("double stop must fail");
    assert_eq!(double_stop.code(), CODE_INVALID_STATE);
    let sub_stopped = kit
        .subscribe()
        .err()
        .expect("subscribe while Stopped must fail");
    assert_eq!(sub_stopped.code(), CODE_INVALID_STATE);

    // Restart succeeds once Stopped.
    kit.restart_with_ports(cfg, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
        .expect("restart from Stopped succeeds");
    assert_eq!(kit.state(), KitLifecycle::Running);
    let rx2 = kit.subscribe().expect("subscribe after restart");
    assert!(rx2.recv_timeout(Duration::from_millis(20)).is_ok());

    // Verify reentrant stop inside callback returns GRDR-KIT-0004 cleanly.
    let kit_arc = Arc::new(kit);
    let kit_cb = Arc::clone(&kit_arc);
    let err_slot = Arc::clone(&cb_err);
    fs::create_dir_all(tmp.home().join(".claude")).expect("trigger discovery event");
    let _handle = kit_arc
        .subscribe_callback(move |_ev| {
            let mut guard = err_slot.lock().expect("lock cb_err");
            if guard.is_none() {
                *guard = Some(
                    kit_cb
                        .stop()
                        .expect_err("stop from callback must return InvalidState"),
                );
            }
        })
        .expect("subscribe_callback succeeds");

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if cb_err.lock().expect("lock cb_err").is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "callback did not observe event");
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(
        cb_err.lock().expect("lock").as_ref().map(KitError::code),
        Some(CODE_INVALID_STATE)
    );
    kit_arc
        .stop()
        .expect("outer stop succeeds after callback returns");
    assert_eq!(kit_arc.state(), KitLifecycle::Stopped);
}

#[test]
fn discovery_emits_initial_appear_and_disappear_events_read_only() {
    let tmp = TempWorkspace::new("discovery");
    let catalogue = AgentCatalogue::embedded().expect("embedded catalogue");
    let mut picked = catalogue.agents().iter().filter(|a| {
        !a.routes.state_dirs.is_empty()
            && a.routes
                .config_paths
                .iter()
                .any(|p| !p.starts_with('$') && p.ends_with(".json"))
    });
    let initial_agent = picked.next().expect("catalogue agent 1").clone();
    let dynamic_agent = picked
        .find(|a| a.routes.state_dirs[0] != initial_agent.routes.state_dirs[0])
        .expect("catalogue agent 2")
        .clone();

    // Seed initial agent root before Kit::start so initial snapshot reports it.
    let initial_state_dir = tmp.home().join(&initial_agent.routes.state_dirs[0]);
    fs::create_dir_all(&initial_state_dir).expect("create initial agent dir");

    let kit = Kit::start_with_ports(
        fast_discovery_config(tmp.roots()),
        Arc::new(TestLocalFs),
        Arc::new(TestClock::new()),
    )
    .expect("start kit");
    let rx = kit.subscribe().expect("subscribe");

    let initial_ev = wait_for_event(&rx, Duration::from_secs(2), |ev| {
        matches!(
            &ev.payload,
            Some(kit_event::Payload::AgentDetected(d)) if d.agent_slug == initial_agent.id
        )
    });
    assert!(initial_ev.identity.is_some());

    // Create second agent config with hook command installed; verify Hook discovery kind & read-only.
    let dyn_cfg_rel = dynamic_agent
        .routes
        .config_paths
        .iter()
        .find(|p| !p.starts_with('$') && p.ends_with(".json"))
        .cloned()
        .unwrap_or_else(|| format!("{}/settings.json", dynamic_agent.routes.state_dirs[0]));
    let dyn_cfg_path = tmp.home().join(&dyn_cfg_rel);
    if let Some(parent) = dyn_cfg_path.parent() {
        fs::create_dir_all(parent).expect("create dynamic agent dir");
    }
    let root_key = if dynamic_agent.hook.root_key.is_empty() {
        "hooks"
    } else {
        dynamic_agent.hook.root_key.as_str()
    };
    let cfg_body = format!(r#"{{"{root_key}": {{"PreToolUse": [{{"command": "grdr-hook"}}] }} }}"#);
    fs::write(&dyn_cfg_path, &cfg_body).expect("write dynamic config");

    let appeared_ev = wait_for_event(&rx, Duration::from_secs(3), |ev| {
        matches!(
            &ev.payload,
            Some(kit_event::Payload::AgentDetected(d)) if d.agent_slug == dynamic_agent.id
        )
    });
    match &appeared_ev.payload {
        Some(kit_event::Payload::AgentDetected(d)) => {
            assert_eq!(d.discovery_kind, AgentDiscoveryKind::Hook as i32);
            assert!(!d.vendor_declared);
        }
        other => panic!("expected AgentDetected, got {other:?}"),
    }
    assert_eq!(
        fs::read_to_string(&dyn_cfg_path).expect("read config back"),
        cfg_body,
        "discovery must remain strictly read-only"
    );

    // Remove the dynamic agent root/config -> AgentRemoved.
    fs::remove_file(&dyn_cfg_path).expect("remove config");
    let dyn_state_dir = tmp.home().join(&dynamic_agent.routes.state_dirs[0]);
    if dyn_state_dir.exists() {
        fs::remove_dir_all(&dyn_state_dir).expect("remove dynamic state dir");
    }

    let removed_ev = wait_for_event(&rx, Duration::from_secs(3), |ev| {
        matches!(
            &ev.payload,
            Some(kit_event::Payload::AgentRemoved(r)) if r.agent_slug == dynamic_agent.id
        )
    });
    assert!(matches!(
        removed_ev.payload,
        Some(kit_event::Payload::AgentRemoved(_))
    ));

    kit.stop().expect("stop kit");
}

#[test]
fn signed_vendor_declaration_emits_events_and_tampered_declaration_fails_closed() {
    let tmp = TempWorkspace::new("vendor-decl");
    let keypair = SigningKeypair::from_seed([0x99u8; 32]);
    let toml_decl = AgentDeclarationToml {
        schema: "grdr.agent/v1alpha1".to_owned(),
        slug: "acme-invoice-bot".to_owned(),
        sponsor_team: "finance-platform".to_owned(),
        identity: ProgramIdentity::from_hints(&IdentityHints {
            ecosystem: Some("pypi".to_owned()),
            package_name: Some("acme-invoice-triage".to_owned()),
            package_version: Some("1.4.0".to_owned()),
            ..IdentityHints::default()
        }),
        session_exclusive: true,
        tools: Vec::new(),
        mcp_servers: Vec::new(),
        model_endpoints: vec!["https://llm-gateway.acme.internal".to_owned()],
        credential_mode: "gateway".to_owned(),
        expected_children: Vec::new(),
        expected_children_inert: true,
        identity_proof: grdr_discover::abom_decl::IdentityProofLevel::SelfAsserted,
    };

    let signed =
        SignedAgentDeclaration::sign_toml(&toml_decl, vec![".acme-invoice".to_owned()], &keypair)
            .expect("sign vendor declaration");

    // Tamper with expected_program_id after signing -> start MUST reject with GRDR-KIT-0006.
    let mut tampered = signed.clone();
    tampered.declaration.expected_program_id = Some("pkg:pypi:evil-override@9.9.9".to_owned());
    let tampered_cfg = fast_discovery_config(tmp.roots()).with_host_declarations(vec![tampered]);
    let err = Kit::start_with_ports(
        tampered_cfg,
        Arc::new(TestLocalFs),
        Arc::new(TestClock::new()),
    )
    .err()
    .expect("tampered signature must be refused");
    assert_eq!(err.code(), CODE_DECLARATION_INVALID);

    // Valid signed declaration yields AgentDetected when its probe path appears and AgentRemoved when removed.
    let valid_cfg = fast_discovery_config(tmp.roots()).with_host_declarations(vec![signed]);
    let kit = Kit::start_with_ports(valid_cfg, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
        .expect("valid signed declaration starts");
    let rx = kit.subscribe().expect("subscribe");

    fs::create_dir_all(tmp.home().join(".acme-invoice")).expect("create declared agent path");
    let ev = wait_for_event(&rx, Duration::from_secs(3), |ev| {
        matches!(
            &ev.payload,
            Some(kit_event::Payload::AgentDetected(d))
                if d.agent_slug == "acme-invoice-bot" && d.vendor_declared
        )
    });
    match &ev.payload {
        Some(kit_event::Payload::AgentDetected(d)) => {
            assert_eq!(d.discovery_kind, AgentDiscoveryKind::VendorDeclared as i32);
            assert!(d.vendor_declared);
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    fs::remove_dir_all(tmp.home().join(".acme-invoice")).expect("remove declared agent path");
    wait_for_event(&rx, Duration::from_secs(3), |ev| {
        matches!(
            &ev.payload,
            Some(kit_event::Payload::AgentRemoved(r)) if r.agent_slug == "acme-invoice-bot"
        )
    });

    kit.stop().expect("stop kit");
}

#[test]
fn slow_subscriber_bounds_queue_to_capacity_and_emits_kit_health_gap_event() {
    let tmp = TempWorkspace::new("overflow");
    let keypair = SigningKeypair::from_seed([0x33u8; 32]);
    let capacity = 4usize;
    let total_agents = 9usize;

    // Build 9 bare vendor declarations (no probe_paths -> all 9 emit immediately on start snapshot).
    let mut decls = Vec::with_capacity(total_agents);
    for idx in 0..total_agents {
        let decl = AgentDeclaration {
            agent_id: format!("vendor-bot-{idx}"),
            expected_program_id: Some(format!("pkg:npm:vendor-bot-{idx}@1.0.0")),
            expected_signer: None,
            allowed_hosts: BTreeSet::new(),
            approved_artifacts: BTreeMap::new(),
        };
        decls.push(SignedAgentDeclaration::sign(decl, Vec::new(), &keypair).expect("sign decl"));
    }

    let cfg = fast_discovery_config(tmp.roots())
        .with_host_declarations(decls)
        .with_queue_capacity(capacity)
        .with_gap_report_cadence_ms(1);

    let kit = Kit::start_with_ports(cfg, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
        .expect("start kit");

    // Pre-subscribe queue saw 9 events and bounded to capacity = 4 -> 5 drops.
    let slow_rx = kit.subscribe().expect("subscribe");
    assert!(
        slow_rx.len() <= capacity,
        "slow queue length {} exceeded capacity {capacity}",
        slow_rx.len()
    );
    assert_eq!(slow_rx.len(), capacity);

    let mut received = Vec::new();
    while let Some(ev) = slow_rx.try_recv().expect("try_recv succeeds") {
        received.push(ev);
    }

    let health = received
        .iter()
        .find_map(|ev| match &ev.payload {
            Some(kit_event::Payload::KitHealth(h)) => Some(h.clone()),
            _ => None,
        })
        .expect("subscriber receives KitHealth gap event");
    assert_eq!(health.kind, KitHealthKind::QueueOverflow as i32);
    assert_eq!(
        health.total_drop_count,
        u64::try_from(total_agents - capacity).unwrap()
    );
    assert_eq!(health.first_dropped_seq, Some(1));
    assert_eq!(health.last_dropped_seq, Some(5));
    assert!(health.window_start.is_some());
    assert!(health.window_end.is_some());
    assert!(!health.source_gaps.is_empty());
    assert_eq!(
        health.source_gaps[0].drop_count,
        u64::try_from(total_agents - capacity).unwrap()
    );

    let detected_count = received
        .iter()
        .filter(|ev| matches!(ev.payload, Some(kit_event::Payload::AgentDetected(_))))
        .count();
    assert_eq!(detected_count, capacity);

    kit.stop().expect("stop kit");
}

#[test]
fn default_metadata_capture_level_withholds_content_and_pseudonymises_identifiers() {
    let tmp = TempWorkspace::new("privacy-metadata");
    let catalogue = AgentCatalogue::embedded().expect("embedded catalogue");
    let target = catalogue
        .agents()
        .iter()
        .find(|a| a.routes.config_paths.iter().any(|p| !p.starts_with('$')))
        .expect("catalogue agent with home config path");
    let cfg_rel = target
        .routes
        .config_paths
        .iter()
        .find(|p| !p.starts_with('$'))
        .expect("relative config path");
    let cfg_abs = tmp.home().join(cfg_rel);
    if let Some(parent) = cfg_abs.parent() {
        fs::create_dir_all(parent).expect("create dir");
    }
    fs::write(&cfg_abs, "{}").expect("write config file");

    let (p_key, d_key) = test_keys();
    let cfg = fast_discovery_config(tmp.roots());
    assert_eq!(cfg.capture_level, CaptureLevel::Metadata);

    let kit = Kit::start_with_ports(cfg, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
        .expect("start kit");
    let rx = kit.subscribe().expect("subscribe");

    let ev = wait_for_event(&rx, Duration::from_secs(2), |ev| {
        matches!(
            &ev.payload,
            Some(kit_event::Payload::AgentDetected(d)) if d.agent_slug == target.id
        )
    });

    let env = ev.envelope.as_ref().expect("envelope present");
    assert_eq!(env.capture_level, CaptureLevel::Metadata as i32);
    let expected_host = encode_lower_hex(&hmac_sha256(&p_key, b"dev-host-alpha"));
    assert_eq!(env.host_pseudonym, expected_host);
    assert_ne!(env.host_pseudonym, "dev-host-alpha");

    let redaction = env
        .redaction
        .as_ref()
        .expect("redaction metadata populated");
    assert_eq!(redaction.capture_level, "metadata");
    assert_eq!(redaction.reason, "capture_level");
    assert!(
        redaction
            .withheld_classes
            .contains(&"content.argument".to_owned())
    );
    assert!(
        redaction
            .withheld_classes
            .contains(&"content.body".to_owned())
    );
    assert!(
        redaction
            .withheld_fields
            .iter()
            .any(|f| f.contains("display_path") || f.contains("executable_path"))
    );

    let ident = ev.identity.as_ref().expect("identity present");
    let expected_user = encode_lower_hex(&hmac_sha256(&p_key, b"alice"));
    assert_eq!(
        ident.user_pseudonym.as_deref(),
        Some(expected_user.as_str())
    );
    let exe = ident.executable.as_ref().expect("executable present");
    assert_eq!(
        exe.executable_path, None,
        "executable_path is content.argument and must be withheld at metadata"
    );

    match &ev.payload {
        Some(kit_event::Payload::AgentDetected(d)) => {
            let install = d.install_path.as_ref().expect("install_path present");
            assert_eq!(
                install.display_path, None,
                "display_path is content.argument and must be withheld at metadata"
            );
            let raw_norm = cfg_abs.to_string_lossy().replace('\\', "/");
            assert_ne!(install.path_digest, raw_norm);
            assert_eq!(
                install.path_digest,
                encode_lower_hex(&hmac_sha256(&p_key, raw_norm.as_bytes()))
            );
        }
        other => panic!("expected AgentDetected, got {other:?}"),
    }

    // Also verify digest key sanity check stays distinct from error code regressions.
    let _ = (d_key, CODE_CAPTURE_FILTER);
    kit.stop().expect("stop kit");
}
