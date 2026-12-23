// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! End-to-end runtime integration tests for `grdr-kit` covering lifecycle, concurrency,
//! `ReadOnlyOsFs`, discovery, signed vendor declarations, bounded queues with `KitHealth` gap
//! events, and P8 capture levels.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, mpsc};
use std::time::{Duration, Instant};

use grdr_crypto::{SigningKeypair, encode_lower_hex, hmac_sha256, sha256_hex};
use grdr_discover::abom::{DiffState, ObservedAgentState, PresenceState, reconcile_inventory_diff};
use grdr_discover::catalogue::AgentCatalogue;
use grdr_discover::discover::{IdentityHints, ProgramIdentity};
use grdr_kit::{
    AgentDeclaration, AgentDeclarationToml, AgentDiscoveryKind, CODE_ABI_MISMATCH,
    CODE_CAPTURE_FILTER, CODE_CONFIG_REJECTED, CODE_DECLARATION_INVALID, CODE_INVALID_ARGUMENT,
    CODE_INVALID_STATE, CODE_RESOURCE_EXCEEDED, CaptureLevel, DiscoveryRoots,
    DiscoverySourceConfig, Kit, KitConfig, KitError, KitLifecycle, KitSourceSpec,
    SignedAgentDeclaration, abi_version, check_abi_version, kit_event, version,
};
use grdr_kit_schema::{AgentRemovalReason, KitEvent, KitHealthKind};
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
        let file = fs::File::open(path).map_err(|e| e.to_string())?;
        let mut bytes = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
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

fn assert_strictly_monotonic_seq(events: &[KitEvent]) {
    let seqs: Vec<u64> = events
        .iter()
        .map(|ev| ev.envelope.as_ref().expect("envelope present").seq)
        .collect();
    for pair in seqs.windows(2) {
        if let [prev, next] = pair {
            assert!(
                prev < next,
                "expected strictly monotonic seq, observed {seqs:?}"
            );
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

    // Restart succeeds once Stopped and empty queue returns Ok(None).
    kit.restart_with_ports(cfg, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
        .expect("restart from Stopped succeeds");
    assert_eq!(kit.state(), KitLifecycle::Running);
    let rx2 = kit.subscribe().expect("subscribe after restart");
    assert_eq!(rx2.try_recv().expect("try_recv succeeds"), None);

    // Verify subscribe_callback delivers events and reentrant stop returns GRDR-KIT-0004 cleanly.
    let kit_arc = Arc::new(kit);
    let kit_cb = Arc::clone(&kit_arc);
    let (cb_tx, cb_rx) = mpsc::channel::<(String, KitError)>();
    fs::create_dir_all(tmp.home().join(".claude")).expect("trigger discovery event");
    let _handle = kit_arc
        .subscribe_callback(move |ev| {
            if let Some(kit_event::Payload::AgentDetected(d)) = &ev.payload {
                let err = kit_cb
                    .stop()
                    .expect_err("stop from callback must return InvalidState");
                let _ = cb_tx.send((d.agent_slug.clone(), err));
            }
        })
        .expect("subscribe_callback succeeds");

    let (slug, cb_err) = cb_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("callback did not deliver AgentDetected");
    assert_eq!(slug, "claude-code");
    assert_eq!(cb_err.code(), CODE_INVALID_STATE);

    kit_arc
        .stop()
        .expect("outer stop succeeds after callback returns");
    assert_eq!(kit_arc.state(), KitLifecycle::Stopped);
}

#[test]
fn concurrent_restart_with_ports_serializes_without_leaking_workers() {
    let tmp = TempWorkspace::new("concurrent-restart");
    let cfg = fast_discovery_config(tmp.roots());
    let kit = Arc::new(
        Kit::start_with_ports(
            cfg.clone(),
            Arc::new(TestLocalFs),
            Arc::new(TestClock::new()),
        )
        .expect("start kit"),
    );
    kit.stop().expect("stop kit");
    assert_eq!(kit.state(), KitLifecycle::Stopped);

    let workers = 4usize;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let k = Arc::clone(&kit);
        let b = Arc::clone(&barrier);
        let c = cfg.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            k.restart_with_ports(c, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
        }));
    }

    let mut ok_count = 0usize;
    let mut invalid_state_count = 0usize;
    for handle in handles {
        match handle.join().expect("restart thread join") {
            Ok(()) => ok_count += 1,
            Err(err) => {
                assert_eq!(err.code(), CODE_INVALID_STATE);
                invalid_state_count += 1;
            }
        }
    }

    assert_eq!(ok_count, 1, "exactly one concurrent restart must succeed");
    assert_eq!(invalid_state_count, workers - 1);
    assert_eq!(kit.state(), KitLifecycle::Running);
    kit.stop().expect("clean stop after concurrent restart");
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
    let initial_ident = initial_ev.identity.as_ref().expect("identity present");
    assert_eq!(
        initial_ident
            .executable
            .as_ref()
            .expect("executable ref")
            .executable_path,
        None
    );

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
            assert!(d.install_path.is_some());
        }
        other => panic!("expected AgentDetected, got {other:?}"),
    }
    assert_eq!(
        fs::read_to_string(&dyn_cfg_path).expect("read config back"),
        cfg_body,
        "discovery must remain strictly read-only"
    );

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
fn signed_vendor_declaration_preserves_canonical_id_and_fails_closed_on_tamper() {
    let tmp = TempWorkspace::new("vendor-decl");
    let keypair = SigningKeypair::from_seed([0x99u8; 32]);
    let expected_program_id = "pkg:pypi:acme-invoice-triage@1.4.0";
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

    // Verify ProgramIdentity::from_canonical_id reconciles without drift.
    let agent_decl = toml_decl.to_agent_declaration();
    let obs = ObservedAgentState {
        agent_id: agent_decl.agent_id.clone(),
        program_identity: ProgramIdentity::from_canonical_id(expected_program_id),
        presence: PresenceState::InstalledOnly,
        observed_signer: None,
        observed_hosts: BTreeSet::new(),
        observed_artifacts: BTreeMap::new(),
    };
    let diff = reconcile_inventory_diff(&[agent_decl], &[obs]);
    assert_eq!(diff.len(), 1);
    assert_eq!(diff[0].diff_state, DiffState::DeclaredAndInstalled);
    assert!(diff[0].drift_kinds.is_empty());
    assert_eq!(diff[0].program_id, expected_program_id);

    let signed =
        SignedAgentDeclaration::sign_toml(&toml_decl, vec![".acme-invoice".to_owned()], &keypair)
            .expect("sign vendor declaration");

    // Tamper with expected_program_id after signing -> start MUST reject with GRDR-KIT-0006.
    let mut tampered = signed.clone();
    tampered.declaration.expected_program_id = Some("pkg:pypi:evil-override@9.9.9".to_owned());
    let tampered_cfg = fast_discovery_config(tmp.roots())
        .with_trusted_declaration_keys(vec![keypair.public_key_b64()])
        .with_host_declarations(vec![tampered]);
    let err = Kit::start_with_ports(
        tampered_cfg,
        Arc::new(TestLocalFs),
        Arc::new(TestClock::new()),
    )
    .err()
    .expect("tampered signature must be refused");
    assert_eq!(err.code(), CODE_DECLARATION_INVALID);

    // Valid signed declaration yields AgentDetected and AgentRemoved with exact expected_program_id.
    let valid_cfg = fast_discovery_config(tmp.roots())
        .with_trusted_declaration_keys(vec![keypair.public_key_b64()])
        .with_host_declarations(vec![signed]);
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
    let detected_exe = ev
        .identity
        .as_ref()
        .and_then(|i| i.executable.as_ref())
        .expect("detected executable ref");
    assert_eq!(detected_exe.identity, expected_program_id);
    assert_eq!(detected_exe.executable_path, None);

    fs::remove_dir_all(tmp.home().join(".acme-invoice")).expect("remove declared agent path");
    let removed = wait_for_event(&rx, Duration::from_secs(3), |ev| {
        matches!(
            &ev.payload,
            Some(kit_event::Payload::AgentRemoved(r)) if r.agent_slug == "acme-invoice-bot"
        )
    });
    let removed_exe = removed
        .identity
        .as_ref()
        .and_then(|i| i.executable.as_ref())
        .expect("removed executable ref");
    assert_eq!(removed_exe.identity, expected_program_id);

    kit.stop().expect("stop kit");
}

#[test]
fn catalogue_declaration_collision_preserves_catalogue_metadata_and_ignores_absent_agent() {
    let keypair = SigningKeypair::from_seed([0x44u8; 32]);
    let catalogue_decl = SignedAgentDeclaration::sign(
        AgentDeclaration {
            agent_id: "claude-code".to_owned(),
            expected_program_id: None,
            expected_signer: None,
            allowed_hosts: BTreeSet::new(),
            approved_artifacts: BTreeMap::new(),
        },
        Vec::new(),
        &keypair,
    )
    .expect("sign catalogue declaration");

    // 1. Absent catalogue agent with empty probe_paths must NOT emit false-positive AgentDetected.
    let tmp_absent = TempWorkspace::new("collision-absent");
    let absent_cfg = fast_discovery_config(tmp_absent.roots())
        .with_trusted_declaration_keys(vec![keypair.public_key_b64()])
        .with_host_declarations(vec![catalogue_decl.clone()]);
    let kit_absent = Kit::start_with_ports(
        absent_cfg,
        Arc::new(TestLocalFs),
        Arc::new(TestClock::new()),
    )
    .expect("start absent kit");
    let rx_absent = kit_absent.subscribe().expect("subscribe");
    assert_eq!(rx_absent.try_recv().expect("try_recv"), None);
    kit_absent.stop().expect("stop absent kit");

    // 2. Present catalogue agent preserves Hook/Config discovery_kind and install_path without duplicates.
    let tmp_present = TempWorkspace::new("collision-present");
    let claude_cfg = tmp_present.home().join(".claude/settings.json");
    fs::create_dir_all(claude_cfg.parent().expect("parent")).expect("create .claude");
    fs::write(
        &claude_cfg,
        r#"{"hooks":{"PreToolUse":[{"command":"grdr-hook"}]}}"#,
    )
    .expect("write claude settings");

    let present_cfg = fast_discovery_config(tmp_present.roots())
        .with_trusted_declaration_keys(vec![keypair.public_key_b64()])
        .with_host_declarations(vec![catalogue_decl]);
    let kit_present = Kit::start_with_ports(
        present_cfg,
        Arc::new(TestLocalFs),
        Arc::new(TestClock::new()),
    )
    .expect("start present kit");
    let rx_present = kit_present.subscribe().expect("subscribe");

    let mut events = Vec::new();
    while let Some(ev) = rx_present.try_recv().expect("try_recv") {
        events.push(ev);
    }
    let claude_events: Vec<&KitEvent> = events
        .iter()
        .filter(|ev| {
            matches!(
                &ev.payload,
                Some(kit_event::Payload::AgentDetected(d)) if d.agent_slug == "claude-code"
            )
        })
        .collect();
    assert_eq!(
        claude_events.len(),
        1,
        "must emit exactly one AgentDetected without duplicating catalogue+declaration"
    );
    match &claude_events[0].payload {
        Some(kit_event::Payload::AgentDetected(d)) => {
            assert_eq!(d.discovery_kind, AgentDiscoveryKind::Hook as i32);
            assert!(d.vendor_declared);
            assert!(d.install_path.is_some());
        }
        other => panic!("unexpected payload: {other:?}"),
    }
    kit_present.stop().expect("stop present kit");
}

#[test]
fn slow_subscriber_bounds_queue_to_capacity_and_emits_monotonic_kit_health() {
    let tmp = TempWorkspace::new("overflow");
    let keypair = SigningKeypair::from_seed([0x33u8; 32]);
    let capacity = 4usize;
    let total_agents = 9usize;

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
        .with_trusted_declaration_keys(vec![keypair.public_key_b64()])
        .with_host_declarations(decls)
        .with_queue_capacity(capacity);

    let kit = Kit::start_with_ports(cfg, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
        .expect("start kit");

    let slow_rx = kit.subscribe().expect("subscribe");
    assert_eq!(slow_rx.len(), capacity);

    let mut received = Vec::new();
    while let Some(ev) = slow_rx.try_recv().expect("try_recv succeeds") {
        received.push(ev);
    }

    // Dropped events use up stream seq numbers: events 1..=5 are lost, 6..=9 are delivered.
    assert_strictly_monotonic_seq(&received);
    let detected_seqs: Vec<u64> = received
        .iter()
        .filter(|ev| matches!(ev.payload, Some(kit_event::Payload::AgentDetected(_))))
        .map(|ev| ev.envelope.as_ref().expect("env").seq)
        .collect();
    assert_eq!(detected_seqs, vec![6, 7, 8, 9]);
    assert!(matches!(
        received[0].payload,
        Some(kit_event::Payload::KitHealth(_))
    ));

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
    assert_eq!(received[0].envelope.as_ref().expect("env").seq, 5);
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
fn multi_subscriber_isolation_keeps_healthy_subscriber_gap_free() {
    let tmp = TempWorkspace::new("multi-sub");
    let catalogue = AgentCatalogue::embedded().expect("embedded catalogue");
    let state_dirs: Vec<String> = catalogue
        .agents()
        .iter()
        .filter_map(|a| a.routes.state_dirs.first().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(5)
        .collect();
    assert!(state_dirs.len() >= 5, "expected at least 5 distinct agents");

    let cfg = fast_discovery_config(tmp.roots()).with_queue_capacity(2);
    let kit = Kit::start_with_ports(cfg, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
        .expect("start kit");

    // Publication visits subscribers in id order, so the slow queue has every event by the time
    // the fast subscriber sees it.
    let slow_rx = kit.subscribe().expect("subscribe slow");
    let fast_rx = kit.subscribe().expect("subscribe fast");

    let mut fast_events = Vec::new();
    for dir in &state_dirs[..4] {
        fs::create_dir_all(tmp.home().join(dir)).expect("create agent dir");
        let ev = wait_for_event(&fast_rx, Duration::from_secs(2), |ev| {
            matches!(ev.payload, Some(kit_event::Payload::AgentDetected(_)))
        });
        fast_events.push(ev);
    }

    // Wait until slow_rx has buffered the latest events before draining.
    let deadline = Instant::now() + Duration::from_secs(2);
    while slow_rx.len() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut slow_events = Vec::new();
    while let Some(ev) = slow_rx.try_recv().expect("try_recv slow") {
        slow_events.push(ev);
    }
    assert_strictly_monotonic_seq(&slow_events);
    let slow_health = slow_events
        .iter()
        .find_map(|ev| match &ev.payload {
            Some(kit_event::Payload::KitHealth(h)) => Some(h.clone()),
            _ => None,
        })
        .expect("slow subscriber observed overflow KitHealth");
    assert_eq!(slow_health.total_drop_count, 2);
    assert_eq!(slow_health.first_dropped_seq, Some(1));
    assert_eq!(slow_health.last_dropped_seq, Some(2));
    let slow_detected_seqs: Vec<u64> = slow_events
        .iter()
        .filter(|ev| matches!(ev.payload, Some(kit_event::Payload::AgentDetected(_))))
        .map(|ev| ev.envelope.as_ref().expect("env").seq)
        .collect();
    assert_eq!(slow_detected_seqs, vec![3, 4]);

    // Trigger one more event and confirm fast_rx stays contiguous with zero KitHealth phantom gaps.
    fs::create_dir_all(tmp.home().join(&state_dirs[4])).expect("create 5th agent dir");
    fast_events.push(wait_for_event(&fast_rx, Duration::from_secs(2), |ev| {
        matches!(ev.payload, Some(kit_event::Payload::AgentDetected(_)))
    }));
    slow_events.push(wait_for_event(&slow_rx, Duration::from_secs(2), |ev| {
        matches!(ev.payload, Some(kit_event::Payload::AgentDetected(_)))
    }));

    assert_strictly_monotonic_seq(&fast_events);
    assert_strictly_monotonic_seq(&slow_events);
    let fast_seqs: Vec<u64> = fast_events
        .iter()
        .map(|ev| ev.envelope.as_ref().expect("env").seq)
        .collect();
    assert_eq!(fast_seqs, vec![1, 2, 3, 4, 5]);
    assert!(
        fast_events
            .iter()
            .all(|ev| !matches!(ev.payload, Some(kit_event::Payload::KitHealth(_)))),
        "healthy fast subscriber must never see KitHealth or phantom sequence gaps"
    );

    let slow_seqs: Vec<u64> = slow_events
        .iter()
        .map(|ev| ev.envelope.as_ref().expect("env").seq)
        .collect();
    // The health event sits at the last dropped seq (2); events 3..=5 follow without a gap.
    assert_eq!(slow_seqs, vec![2, 3, 4, 5]);

    kit.stop().expect("stop kit");
}

#[test]
fn real_read_only_os_fs_kit_start_handles_regular_oversized_and_unsafe_paths() {
    let tmp = TempWorkspace::new("osfs-e2e");
    let limits = load_embedded_limits().expect("embedded limits");
    let (p_key, d_key) = test_keys();

    // Seed an agent with a normal config file and verify Kit::start uses ReadOnlyOsFs end-to-end.
    let claude_cfg = tmp.home().join(".claude/settings.json");
    fs::create_dir_all(claude_cfg.parent().expect("parent")).expect("create .claude");
    fs::write(
        &claude_cfg,
        r#"{"hooks":{"PreToolUse":[{"command":"grdr-hook"}]}}"#,
    )
    .expect("write claude settings");

    // Seed an oversized config file for cursor (> config_file_max_bytes); hook scan ignores it safely.
    let cursor_cfg = tmp.home().join(".cursor/mcp.json");
    fs::create_dir_all(cursor_cfg.parent().expect("parent")).expect("create .cursor");
    let oversized_len =
        usize::try_from(limits.endpoint.mcp.config_file_max_bytes).expect("fits usize") + 128;
    let mut big = vec![b' '; oversized_len];
    let prefix = br#"{"hooks":{"PreToolUse":[{"command":"grdr-hook"}]}}"#;
    if let Some(head) = big.get_mut(..prefix.len()) {
        head.copy_from_slice(prefix);
    }
    fs::write(&cursor_cfg, big).expect("write oversized cursor config");

    // Seed an unsafe symlink/junction state dir for codex -> must NOT be detected via ReadOnlyOsFs.
    let unsafe_target = tmp.root.join("codex-target");
    fs::create_dir_all(&unsafe_target).expect("create codex target dir");
    let codex_dir = tmp.home().join(".codex");
    #[cfg(windows)]
    {
        let out = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&codex_dir)
            .arg(&unsafe_target)
            .output()
            .expect("spawn mklink /J");
        assert!(out.status.success(), "mklink /J failed");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&unsafe_target, &codex_dir).expect("create symlink");
    }

    let cfg = KitConfig::new(p_key, d_key).with_sources(vec![KitSourceSpec::Discovery(
        DiscoverySourceConfig {
            interval_ms: Some(limits.kit.discovery_min_interval_ms),
            hook_command: "grdr-hook".to_owned(),
            root_overrides: Some(tmp.roots()),
        },
    )]);
    let kit = Kit::start(cfg).expect("Kit::start with ReadOnlyOsFs succeeds");
    let rx = kit.subscribe().expect("subscribe");

    let claude_ev = wait_for_event(&rx, Duration::from_secs(2), |ev| {
        matches!(
            &ev.payload,
            Some(kit_event::Payload::AgentDetected(d)) if d.agent_slug == "claude-code"
        )
    });
    match claude_ev.payload {
        Some(kit_event::Payload::AgentDetected(d)) => {
            assert_eq!(d.discovery_kind, AgentDiscoveryKind::Hook as i32);
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    let cursor_ev = wait_for_event(&rx, Duration::from_secs(2), |ev| {
        matches!(
            &ev.payload,
            Some(kit_event::Payload::AgentDetected(d)) if d.agent_slug == "cursor"
        )
    });
    match cursor_ev.payload {
        Some(kit_event::Payload::AgentDetected(d)) => {
            assert_ne!(
                d.discovery_kind,
                AgentDiscoveryKind::Hook as i32,
                "oversized config must not be parsed as Hook"
            );
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    assert_eq!(
        rx.try_recv().expect("try_recv after initial snapshot"),
        None,
        "unsafe symlink/junction .codex directory must not emit AgentDetected"
    );

    kit.stop().expect("stop kit");
}

#[test]
fn config_and_declaration_pinning_boundaries_fail_closed() {
    let limits = load_embedded_limits().expect("embedded limits");
    let tmp = TempWorkspace::new("config-bounds");
    let (p_key, d_key) = test_keys();
    let keypair = SigningKeypair::from_seed([0x55u8; 32]);
    let other_keypair = SigningKeypair::from_seed([0x66u8; 32]);

    // 1. GRDR-KIT-0001 InvalidArgument on invalid sign() arguments.
    let bad_slug = AgentDeclaration {
        agent_id: "../bad".to_owned(),
        expected_program_id: None,
        expected_signer: None,
        allowed_hosts: BTreeSet::new(),
        approved_artifacts: BTreeMap::new(),
    };
    let sign_err = SignedAgentDeclaration::sign(bad_slug, Vec::new(), &keypair)
        .expect_err("invalid slug must fail with InvalidArgument");
    assert_eq!(sign_err.code(), CODE_INVALID_ARGUMENT);

    let ok_decl = AgentDeclaration {
        agent_id: "acme-bot".to_owned(),
        expected_program_id: None,
        expected_signer: None,
        allowed_hosts: BTreeSet::new(),
        approved_artifacts: BTreeMap::new(),
    };
    let bad_probe =
        SignedAgentDeclaration::sign(ok_decl.clone(), vec!["../escape".to_owned()], &keypair)
            .expect_err("unsafe probe path must fail with InvalidArgument");
    assert_eq!(bad_probe.code(), CODE_INVALID_ARGUMENT);

    // 2. GRDR-KIT-0002 AbiMismatch checks.
    assert!(check_abi_version(0).is_ok());
    assert!(check_abi_version(abi_version()).is_ok());
    assert_eq!(
        check_abi_version(0x0001_0000)
            .expect_err("major mismatch")
            .code(),
        CODE_ABI_MISMATCH
    );
    assert_eq!(
        check_abi_version(abi_version() + 1)
            .expect_err("higher minor mismatch")
            .code(),
        CODE_ABI_MISMATCH
    );
    let abi_cfg = fast_discovery_config(tmp.roots()).with_expected_abi(0x0001_0000);
    assert_eq!(
        Kit::start_with_ports(abi_cfg, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
            .err()
            .expect("expected_abi mismatch fails")
            .code(),
        CODE_ABI_MISMATCH
    );

    // 3. Bounds: max_sources, discovery_min_interval_ms, queue_capacity,
    //    local_endpoint, control-char hook_command.
    let too_many_sources = KitConfig::new(p_key.clone(), d_key.clone()).with_sources(vec![
        KitSourceSpec::Discovery(DiscoverySourceConfig::default());
        limits.kit.max_sources + 1
    ]);
    assert_eq!(
        Kit::start_with_ports(
            too_many_sources,
            Arc::new(TestLocalFs),
            Arc::new(TestClock::new())
        )
        .err()
        .expect("max_sources exceeded")
        .code(),
        CODE_RESOURCE_EXCEEDED
    );

    let too_fast_interval =
        KitConfig::new(p_key.clone(), d_key.clone()).with_sources(vec![KitSourceSpec::Discovery(
            DiscoverySourceConfig {
                interval_ms: Some(limits.kit.discovery_min_interval_ms - 1),
                hook_command: "grdr-hook".to_owned(),
                root_overrides: Some(tmp.roots()),
            },
        )]);
    assert_eq!(
        Kit::start_with_ports(
            too_fast_interval,
            Arc::new(TestLocalFs),
            Arc::new(TestClock::new())
        )
        .err()
        .expect("below min interval")
        .code(),
        CODE_CONFIG_REJECTED
    );

    for bad_cap in [0usize, limits.kit.queue_capacity + 1] {
        let bad_q = fast_discovery_config(tmp.roots()).with_queue_capacity(bad_cap);
        assert_eq!(
            Kit::start_with_ports(bad_q, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
                .err()
                .expect("invalid queue_capacity")
                .code(),
            CODE_CONFIG_REJECTED
        );
    }

    for bad_ep in ["", "   ", "pipe\nbad"] {
        let bad_ep_cfg = fast_discovery_config(tmp.roots()).with_local_endpoint(bad_ep);
        assert_eq!(
            Kit::start_with_ports(
                bad_ep_cfg,
                Arc::new(TestLocalFs),
                Arc::new(TestClock::new())
            )
            .err()
            .expect("invalid local_endpoint")
            .code(),
            CODE_CONFIG_REJECTED
        );
    }

    // 4. Declaration limits: max_declaration_bytes, unsafe probe_paths, duplicate agent_id, pinning.
    let signed_ok = SignedAgentDeclaration::sign(ok_decl.clone(), Vec::new(), &keypair).unwrap();
    let mut forged_probe = signed_ok.clone();
    forged_probe.probe_paths = vec!["../secret".to_owned()];
    assert_eq!(
        Kit::start_with_ports(
            fast_discovery_config(tmp.roots())
                .with_trusted_declaration_keys(vec![keypair.public_key_b64()])
                .with_host_declarations(vec![forged_probe]),
            Arc::new(TestLocalFs),
            Arc::new(TestClock::new()),
        )
        .err()
        .expect("unsafe probe_paths")
        .code(),
        CODE_DECLARATION_INVALID
    );

    let huge_decl = SignedAgentDeclaration::sign(
        AgentDeclaration {
            agent_id: "huge-bot".to_owned(),
            expected_program_id: Some("x".repeat(limits.kit.max_declaration_bytes + 64)),
            expected_signer: None,
            allowed_hosts: BTreeSet::new(),
            approved_artifacts: BTreeMap::new(),
        },
        Vec::new(),
        &keypair,
    )
    .expect("sign oversized declaration");
    assert_eq!(
        Kit::start_with_ports(
            fast_discovery_config(tmp.roots())
                .with_trusted_declaration_keys(vec![keypair.public_key_b64()])
                .with_host_declarations(vec![huge_decl]),
            Arc::new(TestLocalFs),
            Arc::new(TestClock::new()),
        )
        .err()
        .expect("oversized declaration")
        .code(),
        CODE_DECLARATION_INVALID
    );

    let dup_decl = SignedAgentDeclaration::sign(ok_decl, Vec::new(), &other_keypair).unwrap();
    assert_eq!(
        Kit::start_with_ports(
            fast_discovery_config(tmp.roots())
                .with_trusted_declaration_keys(vec![
                    keypair.public_key_b64(),
                    other_keypair.public_key_b64(),
                ])
                .with_host_declarations(vec![signed_ok.clone(), dup_decl]),
            Arc::new(TestLocalFs),
            Arc::new(TestClock::new()),
        )
        .err()
        .expect("duplicate agent_id")
        .code(),
        CODE_DECLARATION_INVALID
    );

    // Trust pinning allowlist checks.
    let bad_pin =
        fast_discovery_config(tmp.roots()).with_trusted_declaration_keys(vec![" not-b64 ".into()]);
    assert_eq!(
        Kit::start_with_ports(bad_pin, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
            .err()
            .expect("malformed pinned key")
            .code(),
        CODE_CONFIG_REJECTED
    );

    let empty_pin = fast_discovery_config(tmp.roots())
        .with_trusted_declaration_keys(Vec::new())
        .with_host_declarations(vec![signed_ok.clone()]);
    assert_eq!(
        Kit::start_with_ports(empty_pin, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
            .err()
            .expect("empty pin allowlist must reject declarations")
            .code(),
        CODE_DECLARATION_INVALID
    );

    let wrong_pin = fast_discovery_config(tmp.roots())
        .with_trusted_declaration_keys(vec![other_keypair.public_key_b64()])
        .with_host_declarations(vec![signed_ok.clone()]);
    assert_eq!(
        Kit::start_with_ports(wrong_pin, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
            .err()
            .expect("untrusted key must fail")
            .code(),
        CODE_DECLARATION_INVALID
    );

    let valid_pin = fast_discovery_config(tmp.roots())
        .with_trusted_declaration_keys(vec![keypair.public_key_b64()])
        .with_host_declarations(vec![signed_ok]);
    let pinned_kit =
        Kit::start_with_ports(valid_pin, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
            .expect("pinned key must succeed");
    pinned_kit.stop().expect("stop pinned kit");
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
            .any(|f| f.contains("display_path"))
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
        "config files must not populate executable_path"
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

    let _ = (d_key, CODE_CAPTURE_FILTER);
    kit.stop().expect("stop kit");
}

#[test]
fn capture_levels_redacted_arguments_redacted_content_and_full_content_enforce_p8() {
    let tmp = TempWorkspace::new("privacy-levels");
    let claude_cfg = tmp.home().join(".claude/settings.json");
    fs::create_dir_all(claude_cfg.parent().expect("parent")).expect("create .claude");
    fs::write(&claude_cfg, "{}").expect("write config");
    let raw_norm = claude_cfg.to_string_lossy().replace('\\', "/");
    let (p_key, _) = test_keys();
    let expected_host_hmac = encode_lower_hex(&hmac_sha256(&p_key, b"dev-host-alpha"));
    let expected_user_hmac = encode_lower_hex(&hmac_sha256(&p_key, b"alice"));
    let expected_path_hmac = encode_lower_hex(&hmac_sha256(&p_key, raw_norm.as_bytes()));

    for (level, level_str, expect_pseudo, expect_body_withheld) in [
        (
            CaptureLevel::RedactedArguments,
            "redacted_arguments",
            true,
            true,
        ),
        (
            CaptureLevel::RedactedContent,
            "redacted_content",
            true,
            false,
        ),
        (CaptureLevel::FullContent, "full_content", false, false),
    ] {
        let cfg = fast_discovery_config(tmp.roots()).with_capture_level(level);
        let kit = Kit::start_with_ports(cfg, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
            .expect("start kit");
        let rx = kit.subscribe().expect("subscribe");
        let ev = wait_for_event(&rx, Duration::from_secs(2), |ev| {
            matches!(
                &ev.payload,
                Some(kit_event::Payload::AgentDetected(d)) if d.agent_slug == "claude-code"
            )
        });
        let env = ev.envelope.as_ref().expect("envelope");
        let redaction = env.redaction.as_ref().expect("redaction");
        assert_eq!(redaction.capture_level, level_str);
        assert_eq!(
            redaction
                .withheld_classes
                .contains(&"content.body".to_owned()),
            expect_body_withheld
        );
        assert!(
            !redaction
                .withheld_classes
                .contains(&"content.argument".to_owned())
        );

        let ident = ev.identity.as_ref().expect("identity");
        let exe = ident.executable.as_ref().expect("executable");
        assert_eq!(
            exe.executable_path, None,
            "config path must never leak into executable_path even at {level_str}"
        );

        let install = match &ev.payload {
            Some(kit_event::Payload::AgentDetected(d)) => {
                d.install_path.as_ref().expect("install_path")
            }
            other => panic!("expected AgentDetected, got {other:?}"),
        };
        assert_eq!(install.display_path.as_deref(), Some(raw_norm.as_str()));

        if expect_pseudo {
            assert_eq!(env.host_pseudonym, expected_host_hmac);
            assert_eq!(
                ident.user_pseudonym.as_deref(),
                Some(expected_user_hmac.as_str())
            );
            assert_eq!(install.path_digest, expected_path_hmac);
        } else {
            assert_eq!(env.host_pseudonym, "dev-host-alpha");
            assert_eq!(ident.user_pseudonym.as_deref(), Some("alice"));
            assert_eq!(install.path_digest, raw_norm);
        }

        kit.stop().expect("stop kit");
    }
}

#[test]
fn default_config_refuses_declaration_resigned_with_untrusted_key() {
    let tmp = TempWorkspace::new("untrusted-resign");
    let vendor = SigningKeypair::from_seed([0x71u8; 32]);
    let attacker = SigningKeypair::from_seed([0x72u8; 32]);
    let decl = |program: &str| AgentDeclaration {
        agent_id: "acme-invoice".to_owned(),
        expected_program_id: Some(program.to_owned()),
        expected_signer: None,
        allowed_hosts: BTreeSet::new(),
        approved_artifacts: BTreeMap::new(),
    };
    let resigned = SignedAgentDeclaration::sign(
        decl("pkg:pypi:evil-override@9.9.9"),
        vec![".acme-invoice".to_owned()],
        &attacker,
    )
    .expect("sign with attacker key");

    // No trusted keys configured: a self-consistent signature must not be accepted.
    let unpinned =
        fast_discovery_config(tmp.roots()).with_host_declarations(vec![resigned.clone()]);
    let err = Kit::start_with_ports(unpinned, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
        .err()
        .expect("unpinned declarations must be refused");
    assert_eq!(err.code(), CODE_DECLARATION_INVALID);

    // A pinned vendor key does not accept the attacker's re-signed copy either.
    let pinned = fast_discovery_config(tmp.roots())
        .with_trusted_declaration_keys(vec![vendor.public_key_b64()])
        .with_host_declarations(vec![resigned]);
    let err = Kit::start_with_ports(pinned, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
        .err()
        .expect("untrusted signer must be refused");
    assert_eq!(err.code(), CODE_DECLARATION_INVALID);
}

fn package_less_agent(catalogue: &AgentCatalogue) -> (String, String, String) {
    let manifest = catalogue
        .agents()
        .iter()
        .find(|a| {
            a.routes.npm.is_empty()
                && a.routes.pypi.is_empty()
                && a.routes.config_paths.iter().any(|p| !p.starts_with('$'))
                && a.routes.state_dirs.iter().any(|p| !p.starts_with('$'))
        })
        .expect("catalogue agent without package route");
    let cfg_rel = manifest
        .routes
        .config_paths
        .iter()
        .find(|p| !p.starts_with('$'))
        .expect("config path")
        .clone();
    let state_rel = manifest
        .routes
        .state_dirs
        .iter()
        .find(|p| !p.starts_with('$'))
        .expect("state dir")
        .clone();
    (manifest.id.clone(), cfg_rel, state_rel)
}

fn is_agent_detected(ev: &KitEvent, slug: &str) -> bool {
    matches!(&ev.payload, Some(kit_event::Payload::AgentDetected(d)) if d.agent_slug == slug)
}

fn is_agent_removed(ev: &KitEvent, slug: &str) -> bool {
    matches!(&ev.payload, Some(kit_event::Payload::AgentRemoved(d)) if d.agent_slug == slug)
}

fn instance_id(ev: &KitEvent) -> String {
    ev.identity
        .as_ref()
        .expect("identity")
        .agent_instance_id
        .clone()
}

#[test]
fn package_less_agent_emits_keyed_identity_and_no_unkeyed_path_digest() {
    let tmp = TempWorkspace::new("keyed-identity");
    let catalogue = AgentCatalogue::embedded().expect("embedded catalogue");
    let (slug, cfg_rel, _) = package_less_agent(&catalogue);
    let cfg_abs = tmp.home().join(&cfg_rel);
    fs::create_dir_all(cfg_abs.parent().expect("parent")).expect("create dir");
    fs::write(&cfg_abs, "{}").expect("write config");

    let kit = Kit::start_with_ports(
        fast_discovery_config(tmp.roots()),
        Arc::new(TestLocalFs),
        Arc::new(TestClock::new()),
    )
    .expect("start kit");
    let rx = kit.subscribe().expect("subscribe");
    let ev = wait_for_event(&rx, Duration::from_secs(2), |ev| {
        is_agent_detected(ev, &slug)
    });

    let exe = ev
        .identity
        .as_ref()
        .and_then(|i| i.executable.as_ref())
        .expect("executable ref");
    assert!(
        exe.identity.starts_with("path:hmac_"),
        "unkeyed identity: {}",
        exe.identity
    );

    let raw = cfg_abs.to_string_lossy().into_owned();
    let normalised = raw.replace('\\', "/");
    let template = format!("$HOME/{cfg_rel}");
    let dump = format!("{ev:?}");
    for candidate in [&raw, &normalised, &template, &cfg_rel] {
        let digest = sha256_hex(candidate.as_bytes());
        assert!(
            !dump.contains(&digest),
            "event leaks unkeyed digest of `{candidate}`"
        );
        let unkeyed_instance = sha256_hex(format!("{slug}:path:{digest}").as_bytes());
        assert!(!dump.contains(&unkeyed_instance));
    }
    assert_eq!(
        dump.matches("\"path:").count(),
        dump.matches("\"path:hmac_").count(),
        "every path-kind identifier must be keyed"
    );

    let other = TempWorkspace::new("keyed-identity-other");
    let other_abs = other.home().join(&cfg_rel);
    fs::create_dir_all(other_abs.parent().expect("parent")).expect("create dir");
    fs::write(&other_abs, "{}").expect("write config");
    let other_cfg = KitConfig::new(vec![0x10u8; 32], vec![0x20u8; 32])
        .with_sources(vec![KitSourceSpec::Discovery(DiscoverySourceConfig {
            interval_ms: None,
            hook_command: "grdr-hook".to_owned(),
            root_overrides: Some(other.roots()),
        })])
        .with_identity_hints(Some("dev-host-alpha".to_owned()), Some("alice".to_owned()));
    let other_kit =
        Kit::start_with_ports(other_cfg, Arc::new(TestLocalFs), Arc::new(TestClock::new()))
            .expect("start other kit");
    let other_rx = other_kit.subscribe().expect("subscribe");
    let other_ev = wait_for_event(&other_rx, Duration::from_secs(2), |ev| {
        is_agent_detected(ev, &slug)
    });
    assert_ne!(
        instance_id(&ev),
        instance_id(&other_ev),
        "instance ids under different vendor keys must not link"
    );
    other_kit.stop().expect("stop other kit");
    kit.stop().expect("stop kit");
}

#[test]
fn hook_toggle_reannounces_same_instance_with_updated_discovery_kind() {
    let tmp = TempWorkspace::new("changed-hook");
    let settings = tmp.home().join(".claude/settings.json");
    fs::create_dir_all(settings.parent().expect("parent")).expect("create .claude");
    fs::write(&settings, "{}").expect("write settings");

    let kit = Kit::start_with_ports(
        fast_discovery_config(tmp.roots()),
        Arc::new(TestLocalFs),
        Arc::new(TestClock::new()),
    )
    .expect("start kit");
    let rx = kit.subscribe().expect("subscribe");
    let first = wait_for_event(&rx, Duration::from_secs(2), |ev| {
        is_agent_detected(ev, "claude-code")
    });
    fs::write(
        &settings,
        r#"{"hooks":{"PreToolUse":[{"command":"grdr-hook"}]}}"#,
    )
    .expect("install hook");
    let second = wait_for_event(&rx, Duration::from_secs(2), |ev| {
        is_agent_detected(ev, "claude-code") || is_agent_removed(ev, "claude-code")
    });
    assert!(is_agent_detected(&second, "claude-code"));
    assert_eq!(instance_id(&first), instance_id(&second));
    match (&first.payload, &second.payload) {
        (
            Some(kit_event::Payload::AgentDetected(before)),
            Some(kit_event::Payload::AgentDetected(after)),
        ) => {
            assert_eq!(before.discovery_kind, AgentDiscoveryKind::Config as i32);
            assert_eq!(after.discovery_kind, AgentDiscoveryKind::Hook as i32);
        }
        other => panic!("unexpected payloads: {other:?}"),
    }
    kit.stop().expect("stop kit");
}

#[test]
fn program_identity_change_retires_old_instance_before_announcing_new_one() {
    let tmp = TempWorkspace::new("changed-identity");
    let catalogue = AgentCatalogue::embedded().expect("embedded catalogue");
    let (slug, cfg_rel, state_rel) = package_less_agent(&catalogue);
    fs::create_dir_all(tmp.home().join(&state_rel)).expect("create state dir");

    let kit = Kit::start_with_ports(
        fast_discovery_config(tmp.roots()),
        Arc::new(TestLocalFs),
        Arc::new(TestClock::new()),
    )
    .expect("start kit");
    let rx = kit.subscribe().expect("subscribe");
    let first = wait_for_event(&rx, Duration::from_secs(2), |ev| {
        is_agent_detected(ev, &slug)
    });

    // The config file becomes the primary evidence path, which changes the program identity.
    let cfg_abs = tmp.home().join(&cfg_rel);
    fs::create_dir_all(cfg_abs.parent().expect("parent")).expect("create dir");
    fs::write(&cfg_abs, "{}").expect("write config");

    let removed = wait_for_event(&rx, Duration::from_secs(2), |ev| {
        is_agent_removed(ev, &slug) || is_agent_detected(ev, &slug)
    });
    assert!(
        is_agent_removed(&removed, &slug),
        "old instance must be retired before the new one is announced"
    );
    assert_eq!(instance_id(&removed), instance_id(&first));
    match &removed.payload {
        Some(kit_event::Payload::AgentRemoved(r)) => {
            assert_eq!(r.reason, AgentRemovalReason::Superseded as i32);
        }
        other => panic!("expected AgentRemoved, got {other:?}"),
    }
    let second = wait_for_event(&rx, Duration::from_secs(2), |ev| {
        is_agent_detected(ev, &slug)
    });
    assert_ne!(instance_id(&second), instance_id(&first));
    kit.stop().expect("stop kit");
}

#[test]
fn later_subscriber_receives_inventory_of_agents_already_present() {
    let tmp = TempWorkspace::new("late-subscriber");
    let catalogue = AgentCatalogue::embedded().expect("embedded catalogue");
    let (slug, _, state_rel) = package_less_agent(&catalogue);
    fs::create_dir_all(tmp.home().join(&state_rel)).expect("create state dir");

    let kit = Kit::start_with_ports(
        fast_discovery_config(tmp.roots()),
        Arc::new(TestLocalFs),
        Arc::new(TestClock::new()),
    )
    .expect("start kit");
    let first = kit.subscribe().expect("first subscriber");
    wait_for_event(&first, Duration::from_secs(2), |ev| {
        is_agent_detected(ev, &slug)
    });
    drop(first);

    let late = kit.subscribe().expect("late subscriber");
    let replayed = wait_for_event(&late, Duration::from_secs(2), |ev| {
        is_agent_detected(ev, &slug)
    });
    assert_eq!(replayed.envelope.as_ref().expect("env").seq, 1);
    kit.stop().expect("stop kit");
}

#[test]
fn dropping_last_handle_inside_callback_does_not_hang() {
    let tmp = TempWorkspace::new("drop-in-callback");
    let kit = Arc::new(
        Kit::start_with_ports(
            fast_discovery_config(tmp.roots()),
            Arc::new(TestLocalFs),
            Arc::new(TestClock::new()),
        )
        .expect("start kit"),
    );
    let (done_tx, done_rx) = mpsc::channel();
    let holder = Arc::new(std::sync::Mutex::new(Some(Arc::clone(&kit))));
    let cb_holder = Arc::clone(&holder);
    let _sub = kit
        .subscribe_callback(move |_| {
            // Dropping the final strong handle here runs `Kit::drop` on the callback thread.
            let taken = cb_holder.lock().expect("lock").take();
            drop(taken);
            let _ = done_tx.send(());
        })
        .expect("subscribe callback");
    let agent = tmp.home().join(".claude");
    fs::create_dir_all(&agent).expect("create agent dir");
    drop(kit);
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("callback finished without deadlock");
}

#[test]
fn dropping_subscription_handle_releases_subscriber_slot() {
    let tmp = TempWorkspace::new("sub-handle-drop");
    let limits = grdr_schema::limits::load_embedded_limits().expect("embedded limits");
    let kit = Kit::start_with_ports(
        fast_discovery_config(tmp.roots()),
        Arc::new(TestLocalFs),
        Arc::new(TestClock::new()),
    )
    .expect("start kit");
    for _ in 0..limits.kit.max_subscribers.saturating_add(8) {
        let sub = kit.subscribe_callback(|_| {}).expect("subscribe callback");
        drop(sub);
    }
    kit.stop().expect("stop kit");
}
