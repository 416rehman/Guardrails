// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Loads the real kernel object into the running kernel. It needs root, a mounted bpffs and the
//! object built as described in `bpf/grdr-sensor-linux-bpf/AGENTS.md`, so it runs only when
//! `GRDR_KERNEL_OBJECT` names that object; the privileged CI job sets it.
//!
//! The kernel identifies a task by its tgid in the initial PID namespace. A test inside a PID
//! namespace (a WSL2 distribution, a container) sees other numbers, so the tests learn the tgid
//! of each child from its exec event, as the sensor does when it registers an agent root.
//!
//! When `GRDR_REQUIRE_KERNEL_TESTS` is set, as in the privileged CI job, a missing
//! `GRDR_KERNEL_OBJECT` fails every test instead of skipping it, so the job cannot pass without
//! having loaded the object.

#![cfg(target_os = "linux")]

#[cfg(test)]
mod tests {

    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use grdr_crypto::SigningKeypair;
    use grdr_model::ActionClass;
    use grdr_ports::SensorPort;
    use grdr_sensor_linux::LinuxSensor;
    use grdr_sensor_linux::catalogue::HarnessCatalogue;
    use grdr_sensor_linux::cgroup_dns::{update_cgroup_domain_policy, update_cgroup_net_policy};
    use grdr_sensor_linux::cgroup_dns_map::DnsSink;
    use grdr_sensor_linux::ebpf_decoder::LinuxEventSource;
    use grdr_sensor_linux::ebpf_wire::{DecodedPayload, DecodedRingEvent, decode_raw_frame};
    use grdr_sensor_linux::fanotify_broker::{FanotifyBrokerConfig, FanotifyFailMode};
    use grdr_sensor_linux::fanotify_sys::FanotifyBroker;
    use grdr_sensor_linux::kernel_abi::{
        BROKER_KIND_DOCKER, BROKER_KIND_UNIX, BpfProgramFamily, DnsMapKey, DnsMapValue,
        EnforcementMode, LineageSlot, NET_POLICY_FLAG_PROXY_ONLY, NetScopePolicyValue,
        ProtectedInodeKey, RingEventKind, RingEventVerdict, fnv1a_64, kernel_dev,
    };
    use grdr_sensor_linux::kernel_attach::{AttachReport, ProgramState, SkipReason};
    use grdr_sensor_linux::kernel_maps::{KernelRings, PolicyMaps};
    use grdr_sensor_linux::kernel_object::{KernelObject, KernelObjectConfig};
    use grdr_sensor_linux::kernel_trust::{
        MANIFEST_SIGNATURE_DOMAIN, ObjectManifest, ObjectTrust, manifest_path, signature_path,
    };
    use grdr_sensor_linux::limits::linux_sensor;

    const BPFFS_ROOT: &str = "/sys/fs/bpf";
    const WORK_ROOT: &str = "/run";
    const REQUIRE_ENV: &str = "GRDR_REQUIRE_KERNEL_TESTS";
    const OBJECT_ENV: &str = "GRDR_KERNEL_OBJECT";
    const LSM_LIST: &str = "/sys/kernel/security/lsm";
    const CGROUP_ROOT: &str = "/sys/fs/cgroup";
    const OBJECT_LIMIT: u64 = 16 * 1024 * 1024;
    const BTF_LIMIT: u64 = 128 * 1024 * 1024;
    const FANOTIFY_HOLD_MS: u64 = 3_000;
    const FANOTIFY_POLL_ROUNDS: usize = 25;
    const FANOTIFY_POLL_MS: i32 = 200;
    const EXEC_WAIT: Duration = Duration::from_secs(5);
    const EXEC_POLL: Duration = Duration::from_millis(20);
    const PIN_ROOT_MODE: u32 = 0o700;
    const TRACKED_AGENT: u8 = 1;
    const VERDICT_CAP_DENIED: u8 = 2;
    const EXPECTED_PROGRAMS: [&str; 5] = [
        "tp_sched_process_exec",
        "cgroup_connect4",
        "cgroup_skb_egress",
        "lsm_file_open",
        "lsm_bprm_check_security",
    ];

    const OBJECT_INVENTORY: &str =
        include_str!("../../../bpf/grdr-sensor-linux-bpf/src/hooks_inventory.rs");

    static KERNEL_LOCK: Mutex<()> = Mutex::new(());

    struct Sandbox {
        work_dir: PathBuf,
        object_path: PathBuf,
        pin_root: PathBuf,
        cgroup_dir: PathBuf,
        signing_key_b64: String,
    }

    impl Sandbox {
        /// `None` only when no object is named, which skips the test; a named object with a missing
        /// prerequisite fails loudly so a misconfigured privileged job cannot pass by doing nothing.
        fn acquire(tag: &str) -> Option<Self> {
            let Some(named) = std::env::var_os(OBJECT_ENV) else {
                assert!(
                    std::env::var_os(REQUIRE_ENV).is_none(),
                    "{REQUIRE_ENV} is set but {OBJECT_ENV} names no object: the privileged job did not build it"
                );
                return None;
            };
            let built_object = PathBuf::from(named);
            let euid = fs::metadata("/proc/self").expect("stat /proc/self").uid();
            assert_eq!(
                euid, 0,
                "GRDR_KERNEL_OBJECT is set, so the test must run as root"
            );
            let mounts = fs::read_to_string("/proc/mounts").expect("read /proc/mounts");
            assert!(
                mounts.lines().any(|line| {
                    let mut fields = line.split_whitespace().skip(1);
                    fields.next() == Some(BPFFS_ROOT) && fields.next() == Some("bpf")
                }),
                "GRDR_KERNEL_OBJECT is set, so bpffs must be mounted at {BPFFS_ROOT}"
            );
            let unique = format!("grdr-test-{tag}-{}", std::process::id());
            let pin_root = Path::new(BPFFS_ROOT).join(&unique);
            let cgroup_dir = Path::new(CGROUP_ROOT).join(&unique);
            fs::DirBuilder::new()
                .recursive(true)
                .mode(PIN_ROOT_MODE)
                .create(&pin_root)
                .expect("create bpffs pin root");
            fs::create_dir_all(&cgroup_dir).expect("create cgroup directory");
            let work_dir = Path::new(WORK_ROOT).join(&unique);
            fs::DirBuilder::new()
                .recursive(true)
                .mode(PIN_ROOT_MODE)
                .create(&work_dir)
                .expect("create a root-only work directory");
            let object_path = work_dir.join("kernel.o");
            fs::copy(&built_object, &object_path).expect("copy the object to a root-owned path");
            let signing_key_b64 = sign_object(&object_path);
            Some(Self {
                work_dir,
                object_path,
                pin_root,
                cgroup_dir,
                signing_key_b64,
            })
        }

        fn config(&self, modes: &[(BpfProgramFamily, EnforcementMode)]) -> KernelObjectConfig {
            KernelObjectConfig {
                object_path: self.object_path.clone(),
                trust: ObjectTrust {
                    manifest_public_key_b64: self.signing_key_b64.clone(),
                },
                pin_root: self.pin_root.clone(),
                sequence_dir: self.work_dir.clone(),
                object_max_bytes: OBJECT_LIMIT,
                btf_max_bytes: BTF_LIMIT,
                protected_tgid: 0,
                modes: modes.iter().copied().collect::<BTreeMap<_, _>>(),
            }
        }

        fn cgroup_id(&self) -> u64 {
            fs::metadata(&self.cgroup_dir).map(|m| m.ino()).unwrap_or(0)
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.pin_root.join("links"));
            let _ = fs::remove_dir_all(self.pin_root.join("maps"));
            let _ = fs::remove_dir(&self.pin_root);
            let _ = fs::remove_dir(&self.cgroup_dir);
            let _ = fs::remove_dir_all(&self.work_dir);
        }
    }

    /// Writes the signed manifest next to the object, as the release job does, and returns the
    /// public key that verifies it.
    fn sign_object(object_path: &Path) -> String {
        let key = SigningKeypair::generate().expect("generate an ephemeral signing key");
        write_manifest(object_path, &key, 1);
        key.public_key_b64()
    }

    fn write_manifest(object_path: &Path, key: &SigningKeypair, sequence: u64) {
        let object = fs::read(object_path).expect("read the object");
        let manifest =
            serde_json::to_vec(&ObjectManifest::for_object(&object, sequence)).expect("manifest");
        fs::write(manifest_path(object_path), &manifest).expect("write manifest");
        fs::write(
            signature_path(object_path),
            key.sign_bytes(MANIFEST_SIGNATURE_DOMAIN, &manifest),
        )
        .expect("write signature");
    }

    fn lsm_enforcement_available() -> bool {
        fs::read_to_string(LSM_LIST)
            .is_ok_and(|list| list.split(',').any(|lsm| lsm.trim() == "bpf"))
    }

    fn namespace_inode(name: &str) -> u32 {
        let meta = fs::metadata(format!("/proc/self/ns/{name}")).expect("namespace link");
        u32::try_from(meta.ino()).expect("namespace inode fits u32")
    }

    fn lineage_slot(tgid: u32, cgroup_id: u64) -> LineageSlot {
        LineageSlot {
            tgid,
            ppid: 1,
            root_agent_tgid: tgid,
            generation: 0,
            state: TRACKED_AGENT,
            isolation: 0,
            verdict_cap: VERDICT_CAP_DENIED,
            _pad: [0; 7],
            session_hash: 0xFEED,
            cgroup_id,
            mnt_ns_inum: 0,
            pid_ns_inum: 0,
            net_ns_inum: 0,
            user_ns_inum: 0,
        }
    }

    fn drain_frames(source: &mut impl LinuxEventSource) -> Vec<DecodedRingEvent> {
        source
            .poll_raw_frames(4096)
            .expect("poll rings")
            .iter()
            .filter_map(|frame| decode_raw_frame(frame).ok())
            .collect()
    }

    /// The tgid, in the initial PID namespace, of the bash that was just spawned.
    fn kernel_tgid_of_new_bash(rings: &mut KernelRings) -> u32 {
        let deadline = Instant::now() + EXEC_WAIT;
        while Instant::now() < deadline {
            let found = drain_frames(rings)
            .into_iter()
            .filter(|event| matches!(&event.payload, DecodedPayload::Execve { comm, .. } if comm == "bash"))
            .map(|event| event.header.tgid)
            .next_back();
            if let Some(tgid) = found {
                return tgid;
            }
            std::thread::sleep(EXEC_POLL);
        }
        panic!("no exec event for the spawned bash");
    }

    struct Tracking<'a> {
        maps: &'a mut PolicyMaps,
        cgroup_id: u64,
    }

    /// Runs `script` in a bash that is moved into `cgroup` before it is released, and registered as a
    /// tracked agent first when `tracking` is given; true when the script succeeds.
    fn run_in_cgroup(
        script: &str,
        cgroup: &Path,
        rings: &mut KernelRings,
        tracking: Option<Tracking<'_>>,
    ) -> bool {
        let mut child: Child = Command::new("bash")
            .arg("-c")
            .arg(format!("read _; {script}"))
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn bash");
        fs::write(cgroup.join("cgroup.procs"), child.id().to_string())
            .expect("move the child into the cgroup");
        if let Some(Tracking { maps, cgroup_id }) = tracking {
            let tgid = kernel_tgid_of_new_bash(rings);
            maps.register_lineage(lineage_slot(tgid, cgroup_id))
                .expect("register lineage");
            assert!(
                maps.lineage(tgid).expect("read lineage back").is_some(),
                "tgid {tgid} must read back from proc_lineage"
            );
        }
        child
            .stdin
            .take()
            .expect("child stdin")
            .write_all(b"go\n")
            .expect("release child");
        child.wait().expect("wait for child").success()
    }

    fn connect_script(port: u16) -> String {
        format!("exec 3<>/dev/tcp/127.0.0.1/{port}")
    }

    fn inventory_hook_names() -> Vec<String> {
        let hooks = OBJECT_INVENTORY
            .split("const HOOKS")
            .nth(1)
            .and_then(|rest| rest.split("const MAPS").next())
            .unwrap_or_default();
        hooks
            .lines()
            .filter_map(|line| line.trim().strip_prefix("name: \"")?.strip_suffix("\","))
            .map(str::to_string)
            .collect()
    }

    fn assert_only_absent_hooks_skipped(report: &AttachReport) {
        let lsm_active = lsm_enforcement_available();
        let mut wrong_signature = Vec::new();
        for (program, reason) in report.skipped() {
            if reason == SkipReason::HookSignatureDiffers {
                wrong_signature.push(program);
                continue;
            }
            if !lsm_active && program.starts_with("lsm_") && reason == SkipReason::BpfLsmInactive {
                continue;
            }
            assert_eq!(
                reason,
                SkipReason::HookAbsentFromKernel,
                "{program} was skipped for an unexpected reason"
            );
        }
        let attached_bpf_variants = report
            .attached()
            .filter(|program| program.starts_with("lsm_bpf"))
            .count();
        assert!(
            wrong_signature
                .iter()
                .all(|program| program.starts_with("lsm_bpf")),
            "only the two variants of the bpf hook may differ in signature: {wrong_signature:?}"
        );
        assert!(
            (attached_bpf_variants == 1 && wrong_signature.len() == 1)
                || (attached_bpf_variants == 0 && wrong_signature.is_empty()),
            "exactly one variant of the bpf hook fits a kernel that has the hook"
        );
        let attached: Vec<&str> = report.attached().collect();
        if !lsm_active {
            assert!(
                attached.iter().all(|program| !program.starts_with("lsm_")),
                "no BPF LSM program may attach while bpf is absent from active LSMs: {attached:?}"
            );
        }
        for expected in EXPECTED_PROGRAMS {
            if expected.starts_with("lsm_") && !lsm_active {
                continue;
            }
            assert!(
                attached.contains(&expected),
                "{expected} not attached: {attached:?}"
            );
        }
    }

    #[test]
    fn unpinning_after_a_failed_start_leaves_no_links_and_allows_a_new_attach() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("unpin") else {
            return;
        };
        let config = sandbox.config(&[(BpfProgramFamily::CgroupSock, EnforcementMode::Observe)]);
        let mut object = KernelObject::load(&config).expect("load kernel object");
        object
            .attach_all(Some(&sandbox.cgroup_dir))
            .expect("attach programs");
        let links = sandbox.pin_root.join("links");
        assert!(fs::read_dir(&links).expect("links dir").next().is_some());
        object.unpin_links().expect("unpin the links");
        assert!(
            fs::read_dir(&links).expect("links dir").next().is_none(),
            "no link pin may stay behind"
        );
        drop(object);
        let mut fresh = KernelObject::load(&config).expect("load a fresh object");
        let report = fresh
            .attach_all(Some(&sandbox.cgroup_dir))
            .expect("a fresh object attaches");
        assert_eq!(
            report.generation, 0,
            "an unpinned generation leaves nothing behind"
        );
    }

    #[test]
    fn every_program_passes_the_verifier_attaches_and_pins() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("attach") else {
            return;
        };
        let config = sandbox.config(&[(BpfProgramFamily::CgroupSock, EnforcementMode::Observe)]);
        let mut object = KernelObject::load(&config).expect("load kernel object");
        let report = object
            .attach_all(Some(&sandbox.cgroup_dir))
            .expect("attach programs");
        assert_only_absent_hooks_skipped(&report);
        let mut loaded: Vec<&str> = report
            .programs
            .iter()
            .map(|entry| entry.program.as_str())
            .collect();
        loaded.sort_unstable();
        let mut inventory = inventory_hook_names();
        inventory.sort_unstable();
        assert_eq!(
            loaded, inventory,
            "the object and its hook inventory must list the same programs"
        );
        for entry in &report.programs {
            if let ProgramState::Attached { pinned_as } = &entry.state {
                assert!(pinned_as.exists(), "pin missing for {}", entry.program);
            }
        }
        assert!(
            object.attach_all(Some(&sandbox.cgroup_dir)).is_err(),
            "an attached object must refuse a second attach"
        );
        let mut successor = KernelObject::load(&config).expect("load the successor object");
        let second = successor
            .attach_all(Some(&sandbox.cgroup_dir))
            .expect("hand over to a new generation");
        assert_eq!(second.generation, report.generation + 1);
        let stale: Vec<_> = fs::read_dir(sandbox.pin_root.join("links"))
            .expect("links dir")
            .flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .ends_with(&format!("__gen{}", report.generation))
            })
            .collect();
        assert!(stale.is_empty(), "previous generation pins must be gone");
        assert_eq!(successor.ring_drop_counts().expect("drops"), [0; 5]);
    }

    #[test]
    fn exec_trace_reports_a_spawned_process_through_the_ring() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("exec") else {
            return;
        };
        let mut object = KernelObject::load(&sandbox.config(&[])).expect("load");
        object.attach_all(None).expect("attach");
        let mut rings = object.take_rings().expect("rings");
        let status = Command::new("/bin/true").status().expect("run true");
        assert!(status.success());
        let events = drain_frames(&mut rings);
        let saw_true = events.iter().any(|event| {
            event.header.kind == RingEventKind::Execve
                && matches!(&event.payload, DecodedPayload::Execve { filename, comm, .. }
                if filename.ends_with("true") && comm == "true")
        });
        assert!(
            saw_true,
            "no exec event for /bin/true in {} frames",
            events.len()
        );
    }

    #[test]
    fn cgroup_connect_denies_a_tracked_agent_until_a_rule_allows_it() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("net") else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let config = sandbox.config(&[(BpfProgramFamily::CgroupSock, EnforcementMode::Enforce)]);
        let mut object = KernelObject::load(&config).expect("load");
        object
            .attach_all(Some(&sandbox.cgroup_dir))
            .expect("attach");
        let mut maps = object.policy_maps().expect("policy maps");
        let mut rings = object.take_rings().expect("rings");
        let cgroup_id = sandbox.cgroup_id();
        let script = connect_script(port);

        assert!(
            !run_in_cgroup(
                &script,
                &sandbox.cgroup_dir,
                &mut rings,
                Some(Tracking {
                    maps: &mut maps,
                    cgroup_id,
                }),
            ),
            "an enforced tracked agent must not reach an address without a rule"
        );
        let frames = drain_frames(&mut rings);
        let denied = frames.iter().any(|event| {
            event.header.kind == RingEventKind::NetConnect
                && event.header.verdict == RingEventVerdict::Denied
                && matches!(&event.payload, DecodedPayload::NetOp { port: p, addr, .. }
                if *p == port && addr == "127.0.0.1")
        });
        assert!(denied, "the denial must reach the net ring: {frames:?}");

        update_cgroup_net_policy(
            &mut maps,
            cgroup_id,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            true,
            false,
            0,
        )
        .expect("install allow rule");
        assert!(
            run_in_cgroup(
                &script,
                &sandbox.cgroup_dir,
                &mut rings,
                Some(Tracking {
                    maps: &mut maps,
                    cgroup_id,
                }),
            ),
            "an allow rule must let the tracked agent connect"
        );
    }

    #[test]
    fn lineage_follows_forks_so_a_descendant_is_denied_too() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("fork") else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let config = sandbox.config(&[(BpfProgramFamily::CgroupSock, EnforcementMode::Enforce)]);
        let mut object = KernelObject::load(&config).expect("load");
        object
            .attach_all(Some(&sandbox.cgroup_dir))
            .expect("attach");
        let mut maps = object.policy_maps().expect("policy maps");
        let mut rings = object.take_rings().expect("rings");
        let nested = format!("bash -c '{}'", connect_script(port));
        assert!(
            !run_in_cgroup(
                &nested,
                &sandbox.cgroup_dir,
                &mut rings,
                Some(Tracking {
                    maps: &mut maps,
                    cgroup_id: sandbox.cgroup_id(),
                }),
            ),
            "a child forked by a tracked agent must inherit its lineage and be denied"
        );
    }

    #[test]
    fn egress_backstop_drops_a_session_cgroup_that_has_no_rule() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("skb") else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let config = sandbox.config(&[(BpfProgramFamily::CgroupSock, EnforcementMode::Enforce)]);
        let mut object = KernelObject::load(&config).expect("load");
        object
            .attach_all(Some(&sandbox.cgroup_dir))
            .expect("attach");
        let mut maps = object.policy_maps().expect("policy maps");
        let mut rings = object.take_rings().expect("rings");
        let cgroup_id = sandbox.cgroup_id();
        maps.mark_session_cgroup(
            cgroup_id,
            NetScopePolicyValue {
                verdict_flags: NET_POLICY_FLAG_PROXY_ONLY,
                audit_only: 0,
                _pad: [0; 2],
                reserved: 0,
                expires_ns: 0,
            },
        )
        .expect("mark session cgroup");
        update_cgroup_net_policy(
            &mut maps,
            cgroup_id,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            true,
            false,
            0,
        )
        .expect("install allow rule for the listener port");
        let allowed = format!("timeout 3 bash -c '{}'", connect_script(port));
        assert!(
            run_in_cgroup(&allowed, &sandbox.cgroup_dir, &mut rings, None),
            "traffic with a rule must pass the egress backstop"
        );
        let blocked_port = port.wrapping_add(1);
        let blocked = format!("timeout 2 bash -c '{}'", connect_script(blocked_port));
        assert!(
            !run_in_cgroup(&blocked, &sandbox.cgroup_dir, &mut rings, None),
            "traffic without a rule must be dropped by the egress backstop"
        );
    }

    #[test]
    fn enforcement_survives_the_loader_and_maps_are_reused_on_restart() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("pin") else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let config = sandbox.config(&[(BpfProgramFamily::CgroupSock, EnforcementMode::Enforce)]);
        let cgroup_id = sandbox.cgroup_id();
        {
            let mut object = KernelObject::load(&config).expect("load");
            object
                .attach_all(Some(&sandbox.cgroup_dir))
                .expect("attach");
        }

        let mut object = KernelObject::load(&config).expect("second loader reuses pinned maps");
        let mut maps = object.policy_maps().expect("maps after restart");
        let mut rings = object.take_rings().expect("rings after restart");
        assert!(
            !run_in_cgroup(
                &connect_script(port),
                &sandbox.cgroup_dir,
                &mut rings,
                Some(Tracking {
                    maps: &mut maps,
                    cgroup_id,
                }),
            ),
            "the pinned links must still deny after the first loader exited"
        );
    }

    #[test]
    fn fanotify_holds_a_marked_open_until_the_decision_arrives() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(_sandbox) = Sandbox::acquire("fanotify") else {
            return;
        };
        let protected = std::env::temp_dir().join(format!("grdr-fanotify-{}", std::process::id()));
        fs::write(&protected, b"secret").expect("create protected file");
        let mut broker = FanotifyBroker::open(FanotifyBrokerConfig {
            mark_paths: vec![protected.clone()],
            hold_timeout_ms: FANOTIFY_HOLD_MS,
            fail_mode: FanotifyFailMode::Closed,
            pre_content: false,
        })
        .expect("open fanotify broker");

        for (allow, expected_errno) in [(false, Some(libc::EPERM)), (true, None)] {
            let target = protected.clone();
            let opener = std::thread::spawn(move || {
                fs::File::open(&target)
                    .map(|_| ())
                    .map_err(|err| err.raw_os_error())
            });
            let mut handled = 0usize;
            for _ in 0..FANOTIFY_POLL_ROUNDS {
                handled = handled.saturating_add(
                    broker
                        .poll_and_respond(FANOTIFY_POLL_MS, |_| true, move |_| Some(allow))
                        .expect("poll fanotify"),
                );
                if handled > 0 {
                    break;
                }
            }
            assert!(
                handled > 0,
                "the open of a marked file must reach the broker"
            );
            let outcome = opener.join().expect("opener thread");
            assert_eq!(outcome.err().flatten(), expected_errno, "allow={allow}");
        }
        let stats = broker.stats();
        assert_eq!((stats.denied, stats.allowed), (1, 1));
        fs::remove_file(&protected).expect("remove protected file");
    }

    #[test]
    fn the_object_must_carry_a_valid_signed_manifest() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("trust") else {
            return;
        };
        let good = sandbox.config(&[]);
        KernelObject::load(&good).expect("a signed object loads");

        let mut wrong_key = good.clone();
        wrong_key.trust.manifest_public_key_b64 = SigningKeypair::generate()
            .expect("another key")
            .public_key_b64();
        assert!(
            KernelObject::load(&wrong_key).is_err(),
            "another key must not verify"
        );

        let mut tampered = fs::read(&sandbox.object_path).expect("read object");
        tampered.push(0);
        fs::write(&sandbox.object_path, tampered).expect("tamper with the object");
        assert!(
            KernelObject::load(&good).is_err(),
            "an object that no longer matches its manifest must not load"
        );
    }

    #[test]
    fn a_manifest_below_the_accepted_sequence_is_refused() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("rollback") else {
            return;
        };
        let good = sandbox.config(&[]);
        KernelObject::load(&good).expect("sequence 1 loads");

        let release_key = SigningKeypair::generate().expect("release key");
        let mut as_release = good.clone();
        as_release.trust.manifest_public_key_b64 = release_key.public_key_b64();
        write_manifest(&sandbox.object_path, &release_key, 0);
        let Err(err) = KernelObject::load(&as_release) else {
            panic!("an older signed object must not load");
        };
        assert!(
            err.to_string().contains("rollback"),
            "the refusal names the cause: {err}"
        );
        write_manifest(&sandbox.object_path, &release_key, 2);
        KernelObject::load(&as_release).expect("a newer sequence loads");
    }

    #[test]
    fn a_world_writable_object_directory_is_refused() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("perm") else {
            return;
        };
        let config = sandbox.config(&[]);
        let mut mode = fs::metadata(&sandbox.work_dir).expect("stat").permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut mode, 0o777);
        fs::set_permissions(&sandbox.work_dir, mode).expect("loosen the directory");
        assert!(KernelObject::load(&config).is_err());
    }

    /// The capacities of the loaded maps whose kernel name is `name`; the kernel keeps 15 characters.
    fn loaded_capacities(name: &str) -> Vec<u32> {
        let kernel_name: String = name.chars().take(15).collect();
        aya::maps::loaded_maps()
            .flatten()
            .filter(|info| info.name_as_str() == Some(kernel_name.as_str()))
            .map(|info| info.max_entries())
            .collect()
    }

    #[test]
    fn map_capacities_come_from_limits_toml() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("limits") else {
            return;
        };
        let limits = linux_sensor().expect("limits");
        let expected = [
            ("dns_map", limits.dns_map_max_entries),
            ("proc_lineage", limits.proc_lineage_max_entries),
            ("net_scope_policy", limits.net_scope_policy_max_entries),
            ("session_cgroups", limits.session_cgroups_max_entries),
            ("exec_events", limits.ringbuf_size_per_cpu_bytes),
        ];
        let as_built = aya::Ebpf::load(&fs::read(&sandbox.object_path).expect("object"))
            .expect("load the object as built");
        for (name, capacity) in expected {
            assert!(
                loaded_capacities(name).contains(&capacity),
                "{name} was not built with the limits.toml capacity {capacity}: the object is older than the file"
            );
        }
        drop(as_built);

        let _object = KernelObject::load(&sandbox.config(&[])).expect("load");
        for (name, capacity) in expected {
            assert!(
                loaded_capacities(name).contains(&capacity),
                "the loader did not size {name} to {capacity}"
            );
        }
    }

    #[test]
    fn exec_event_carries_namespaces_and_bounded_argv() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("ns") else {
            return;
        };
        let mut object = KernelObject::load(&sandbox.config(&[])).expect("load");
        object.attach_all(None).expect("attach");
        let mut rings = object.take_rings().expect("rings");
        let long_argument = "x".repeat(600);
        let status = Command::new("/bin/true")
            .arg("alpha")
            .arg(&long_argument)
            .status()
            .expect("run true");
        assert!(status.success());
        let events = drain_frames(&mut rings);
        let exec = events
            .iter()
            .find_map(|event| match &event.payload {
                DecodedPayload::Execve {
                    comm,
                    ns,
                    argv_preview,
                    ..
                } if comm == "true" => Some((*ns, argv_preview.clone())),
                _ => None,
            })
            .expect("exec event for /bin/true");
        assert_eq!(exec.0.mnt_ns_inum, namespace_inode("mnt"));
        assert_eq!(exec.0.pid_ns_inum, namespace_inode("pid"));
        assert_eq!(exec.0.net_ns_inum, namespace_inode("net"));
        assert_eq!(exec.0.user_ns_inum, namespace_inode("user"));
        assert!(
            exec.1.starts_with("/bin/true alpha x"),
            "argv was {:?}",
            exec.1
        );
        assert!(exec.1.len() <= 256, "argv preview is bounded");
    }

    fn dns_entry(cgroup_id: u64, domain: &str) -> (DnsMapKey, DnsMapValue) {
        (
            DnsMapKey::from_v4(cgroup_id, [127, 0, 0, 1]),
            DnsMapValue {
                domain_hash: fnv1a_64(domain.as_bytes()),
                cgroup_id,
                expires_ns: u64::MAX,
                flags: 0,
                _pad: 0,
            },
        )
    }

    #[test]
    fn a_dns_hit_allows_a_connect_only_through_a_domain_rule_of_the_same_cgroup() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("dns") else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let config = sandbox.config(&[(BpfProgramFamily::CgroupSock, EnforcementMode::Enforce)]);
        let mut object = KernelObject::load(&config).expect("load");
        object
            .attach_all(Some(&sandbox.cgroup_dir))
            .expect("attach");
        let mut maps = object.policy_maps().expect("policy maps");
        let mut rings = object.take_rings().expect("rings");
        let cgroup_id = sandbox.cgroup_id();
        let script = connect_script(port);

        let (key, value) = dns_entry(cgroup_id, "agent.test");
        maps.record_dns(key, value).expect("record the name");
        assert!(
            !run_in_cgroup(
                &script,
                &sandbox.cgroup_dir,
                &mut rings,
                Some(Tracking {
                    maps: &mut maps,
                    cgroup_id,
                })
            ),
            "a name the interposer saw is not permission to connect"
        );

        let (foreign_key, foreign_value) = dns_entry(cgroup_id.wrapping_add(1), "agent.test");
        maps.record_dns(foreign_key, foreign_value)
            .expect("record for another cgroup");
        update_cgroup_domain_policy(&mut maps, cgroup_id.wrapping_add(1), "agent.test", true, 0)
            .expect("rule for another cgroup");
        assert!(
            !run_in_cgroup(
                &script,
                &sandbox.cgroup_dir,
                &mut rings,
                Some(Tracking {
                    maps: &mut maps,
                    cgroup_id,
                })
            ),
            "another cgroup name and rule must not allow this one"
        );

        update_cgroup_domain_policy(&mut maps, cgroup_id, "agent.test", true, 0)
            .expect("allow the domain");
        assert!(
            run_in_cgroup(
                &script,
                &sandbox.cgroup_dir,
                &mut rings,
                Some(Tracking {
                    maps: &mut maps,
                    cgroup_id,
                })
            ),
            "the domain rule of this cgroup must let the resolved address through"
        );
    }

    #[test]
    fn surviving_threads_stay_tracked_after_the_leader_thread_exits() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("leader") else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let config = sandbox.config(&[(BpfProgramFamily::CgroupSock, EnforcementMode::Enforce)]);
        let mut object = KernelObject::load(&config).expect("load");
        object
            .attach_all(Some(&sandbox.cgroup_dir))
            .expect("attach");
        let mut maps = object.policy_maps().expect("policy maps");
        let mut rings = object.take_rings().expect("rings");
        let script = format!(
            "exec python3 -c 'import ctypes, os, platform, socket, threading, time\n\
             exit_nr = 60 if platform.machine() == \"x86_64\" else 93\n\
             def work():\n\
             \ttime.sleep(0.5)\n\
             \ttry:\n\
             \t\tsocket.create_connection((\"127.0.0.1\", {port}), 2)\n\
             \t\tos._exit(0)\n\
             \texcept OSError:\n\
             \t\tos._exit(3)\n\
             threading.Thread(target=work).start()\n\
             ctypes.CDLL(None).syscall(exit_nr, 0)'"
        );
        assert!(
            !run_in_cgroup(
                &script,
                &sandbox.cgroup_dir,
                &mut rings,
                Some(Tracking {
                    maps: &mut maps,
                    cgroup_id: sandbox.cgroup_id(),
                }),
            ),
            "a thread that outlives the leader thread must still be denied"
        );
    }

    #[test]
    fn a_rename_over_a_protected_file_is_denied() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("rename") else {
            return;
        };
        if !lsm_enforcement_available() {
            eprintln!("skipped: the running kernel does not list bpf among its active LSMs");
            return;
        }
        let dir = sandbox.work_dir.join("protected");
        fs::create_dir_all(&dir).expect("directory");
        let (protected, scratch) = (dir.join("policy.toml"), dir.join("scratch"));
        fs::write(&protected, b"keep").expect("protected file");
        fs::write(&scratch, b"replace").expect("scratch file");
        let config = sandbox.config(&[(BpfProgramFamily::LsmFile, EnforcementMode::Enforce)]);
        let mut object = KernelObject::load(&config).expect("load");
        object.attach_all(None).expect("attach");
        let mut maps = object.policy_maps().expect("policy maps");
        let mut rings = object.take_rings().expect("rings");
        let meta = fs::metadata(&protected).expect("stat");
        maps.protect_inode(
            ProtectedInodeKey {
                dev: kernel_dev(meta.dev()),
                ino: meta.ino(),
            },
            1,
        )
        .expect("protect the inode");
        let script = format!("mv -f {} {}", scratch.display(), protected.display());
        assert!(
            !run_in_cgroup(
                &script,
                &sandbox.cgroup_dir,
                &mut rings,
                Some(Tracking {
                    maps: &mut maps,
                    cgroup_id: sandbox.cgroup_id(),
                }),
            ),
            "renaming another file over a protected inode must be denied"
        );
        assert_eq!(fs::read(&protected).expect("read"), b"keep");
    }

    #[test]
    fn unix_broker_socket_connect_denies_docker_and_allows_plain_unix() {
        use std::os::unix::net::UnixListener;

        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("broker") else {
            return;
        };
        if !lsm_enforcement_available() {
            eprintln!("skipped: the running kernel does not list bpf among its active LSMs");
            return;
        }
        let docker_sock = sandbox.work_dir.join("docker.sock");
        let plain_sock = sandbox.work_dir.join("plain.sock");
        let _docker_listener = UnixListener::bind(&docker_sock).expect("bind docker broker socket");
        let _plain_listener = UnixListener::bind(&plain_sock).expect("bind plain unix socket");

        let config = sandbox.config(&[(BpfProgramFamily::IpcEdge, EnforcementMode::Enforce)]);
        let mut object = KernelObject::load(&config).expect("load");
        object.attach_all(None).expect("attach");
        let mut maps = object.policy_maps().expect("policy maps");
        let mut rings = object.take_rings().expect("rings");

        let docker_meta = fs::metadata(&docker_sock).expect("stat docker.sock");
        maps.register_broker_socket(
            ProtectedInodeKey {
                dev: kernel_dev(docker_meta.dev()),
                ino: docker_meta.ino(),
            },
            BROKER_KIND_DOCKER,
        )
        .expect("register docker broker socket");
        let plain_meta = fs::metadata(&plain_sock).expect("stat plain.sock");
        maps.register_broker_socket(
            ProtectedInodeKey {
                dev: kernel_dev(plain_meta.dev()),
                ino: plain_meta.ino(),
            },
            BROKER_KIND_UNIX,
        )
        .expect("register plain unix socket");

        let connect_unix = |sock: &Path| {
            format!(
                "python3 -c 'import socket, sys; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(sys.argv[1]); s.close()' {}",
                sock.display()
            )
        };
        assert!(
            !run_in_cgroup(
                &connect_unix(&docker_sock),
                &sandbox.cgroup_dir,
                &mut rings,
                Some(Tracking {
                    maps: &mut maps,
                    cgroup_id: sandbox.cgroup_id(),
                }),
            ),
            "connecting to a registered Docker broker socket must be denied"
        );
        let frames = drain_frames(&mut rings);
        assert!(
            frames.iter().any(|ev| {
                ev.header.kind == RingEventKind::TaskPtrace
                    && ev.header.verdict == RingEventVerdict::Denied
                    && matches!(ev.payload, DecodedPayload::Ipc { op: 6, .. })
            }),
            "denied broker connect must emit an IPC denied ring event: {frames:?}"
        );
        assert!(
            run_in_cgroup(
                &connect_unix(&plain_sock),
                &sandbox.cgroup_dir,
                &mut rings,
                Some(Tracking {
                    maps: &mut maps,
                    cgroup_id: sandbox.cgroup_id(),
                }),
            ),
            "connecting to an ordinary UNIX socket must remain allowed"
        );
    }

    #[test]
    fn non_agent_read_of_watched_claude_json_raises_a3_finding_with_wall_time() {
        let _guard = KERNEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sandbox) = Sandbox::acquire("a3store") else {
            return;
        };
        if !lsm_enforcement_available() {
            eprintln!("skipped: the running kernel does not list bpf among its active LSMs");
            return;
        }
        let home = sandbox.work_dir.join("home");
        fs::create_dir_all(&home).expect("create fake home");
        let store = home.join(".claude.json");
        fs::write(&store, br#"{"oauth":"placeholder"}"#).expect("write .claude.json");

        let config = sandbox.config(&[(BpfProgramFamily::LsmFile, EnforcementMode::Observe)]);
        let mut object = KernelObject::load(&config).expect("load");
        object.attach_all(None).expect("attach");
        let mut maps = object.policy_maps().expect("policy maps");
        let rings = object.take_rings().expect("rings");

        let meta = fs::metadata(&store).expect("stat .claude.json");
        let dev = kernel_dev(meta.dev());
        let ino = meta.ino();
        maps.watch_store_inode(ProtectedInodeKey { dev, ino })
            .expect("watch .claude.json inode");

        let mut sensor =
            LinuxSensor::new(rings, HarnessCatalogue::empty(), None, "dev-1", "node-1");
        sensor.register_watched_store_inode(dev, ino, store.to_string_lossy().into_owned());

        let status = Command::new("/bin/cat")
            .arg(&store)
            .stdout(Stdio::null())
            .status()
            .expect("run cat");
        assert!(status.success());

        let attempts = sensor.poll_events(1024).expect("poll sensor");
        let findings = sensor.drain_findings();
        let finding = findings
            .iter()
            .find(|f| f.rule_id.as_deref() == Some("grdr.det.core.r32.non-agent-store-read"))
            .unwrap_or_else(|| {
                panic!(
                    "expected A3 finding for non-agent read of .claude.json; attempts={}",
                    attempts.len()
                )
            });
        assert!(
            finding.target.ends_with("/.claude.json"),
            "finding target should hold full path: {}",
            finding.target
        );
        assert!(
            finding.detected_at.as_second() > 1_700_000_000,
            "finding timestamp must be wall time, got {}",
            finding.detected_at
        );
        assert!(
            attempts
                .iter()
                .all(|a| a.timestamp.as_second() > 1_700_000_000),
            "decoded action attempts must carry Unix wall timestamps"
        );
        assert!(
            attempts
                .iter()
                .any(|a| a.action_class == ActionClass::FileRead),
            "read attempt should be recorded as FileRead"
        );
    }
}
