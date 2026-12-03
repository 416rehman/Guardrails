// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use aya::{
    Btf, Ebpf, EbpfLoader,
    maps::{Array, MapData},
};

use crate::SensorError;
use crate::bpffs::{BpffsLoaderConfig, ensure_bpffs_pin_dir};
use crate::fs_safe::open_nofollow_bounded_bytes;
use crate::kernel_abi::{
    BpfProgramFamily, EnforcementMode, HookConfigMapValue, KernelLayout, LAYOUT_FIELD_COUNT,
    LAYOUT_FIELD_SOURCES,
};
use crate::kernel_btf::{KernelBtf, MemberRef};
use crate::kernel_trust::{
    ObjectTrust, check_sequence_floor, read_verified_object, record_sequence_floor,
};
use crate::limits::linux_sensor;

const KERNEL_BTF_PATH: &str = "/sys/kernel/btf/vmlinux";
const MAPS_SUBDIR: &str = "maps";
const LINKS_SUBDIR: &str = "links";
const PIN_DIR_MODE: u32 = 0o700;
const HOOK_CONFIG_MAP: &str = "hook_config";
const KERNEL_LAYOUT_MAP: &str = "kernel_layout";
pub(crate) const RING_MAPS: [&str; 5] = [
    "exec_events",
    "file_events",
    "net_events",
    "ipc_events",
    "health_events",
];

#[derive(Debug, Clone)]
pub struct KernelObjectConfig {
    pub object_path: PathBuf,
    pub trust: ObjectTrust,
    pub pin_root: PathBuf,
    /// Where the highest accepted manifest sequence is kept. It must survive a reboot.
    pub sequence_dir: PathBuf,
    pub object_max_bytes: u64,
    pub btf_max_bytes: u64,
    pub protected_tgid: u32,
    pub modes: BTreeMap<BpfProgramFamily, EnforcementMode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObjectState {
    Loaded,
    Attached { generation: u64 },
}

pub struct KernelObject {
    pub(crate) state: ObjectState,
    pub(crate) ebpf: Ebpf,
    pub(crate) btf: Btf,
    pub(crate) btf_blob: Vec<u8>,
    pub(crate) pin_root: PathBuf,
}

pub(crate) fn kernel_failure(path: &str, detail: impl std::fmt::Display) -> SensorError {
    SensorError::KernelProbe {
        path: path.to_string(),
        detail: detail.to_string(),
    }
}

/// Keeps the whole cause chain: `aya` reports the failing syscall and hides the errno in `source`.
pub(crate) fn kernel_error(path: &str, err: impl std::error::Error) -> SensorError {
    let mut detail = err.to_string();
    let mut cause = err.source();
    while let Some(inner) = cause {
        detail.push_str(": ");
        detail.push_str(&inner.to_string());
        cause = inner.source();
    }
    kernel_failure(path, detail)
}

impl KernelObjectConfig {
    fn mode_of(&self, family: BpfProgramFamily) -> EnforcementMode {
        self.modes
            .get(&family)
            .copied()
            .unwrap_or(EnforcementMode::Observe)
    }
}

impl KernelObject {
    pub fn load(config: &KernelObjectConfig) -> Result<Self, SensorError> {
        let verified =
            read_verified_object(&config.object_path, &config.trust, config.object_max_bytes)?;
        check_sequence_floor(&config.sequence_dir, verified.sequence)?;
        let object = verified.bytes;
        let btf_blob = open_nofollow_bounded_bytes(
            Path::new(KERNEL_BTF_PATH),
            config.btf_max_bytes,
            "kernel BTF",
        )?;
        let layout = resolve_layout(&btf_blob)?;
        let btf = Btf::from_sys_fs().map_err(|err| kernel_error(KERNEL_BTF_PATH, err))?;
        let maps_dir = prepare_pin_dirs(&config.pin_root)?;
        let mut loader = EbpfLoader::new();
        loader.btf(&btf).default_map_pin_directory(&maps_dir);
        for (map, entries) in map_capacities()? {
            loader.map_max_entries(map, entries);
        }
        let mut ebpf = loader
            .load(&object)
            .map_err(|err| kernel_error(&config.object_path.display().to_string(), err))?;
        write_layout(&mut ebpf, layout)?;
        write_hook_config(&mut ebpf, config)?;
        record_sequence_floor(&config.sequence_dir, verified.sequence)?;
        Ok(Self {
            state: ObjectState::Loaded,
            ebpf,
            btf,
            btf_blob,
            pin_root: config.pin_root.clone(),
        })
    }

    pub fn pin_root(&self) -> &Path {
        &self.pin_root
    }
}

/// The capacity of every map the loader sizes from `[endpoint.linux_sensor]` of `limits.toml`.
fn map_capacities() -> Result<Vec<(&'static str, u32)>, SensorError> {
    let limits = linux_sensor()?;
    let table = [
        ("dns_map", limits.dns_map_max_entries),
        ("expectation_map", limits.expectation_map_max_entries),
        ("protected_inodes", limits.protected_inodes_max_entries),
        ("proc_lineage", limits.proc_lineage_max_entries),
        ("net_scope_policy", limits.net_scope_policy_max_entries),
        ("domain_policy", limits.net_scope_policy_max_entries),
        ("broker_sockets", limits.broker_sockets_max_entries),
        ("self_protect", limits.self_protect_max_entries),
        ("session_cgroups", limits.session_cgroups_max_entries),
        ("session_overflow", limits.session_cgroups_max_entries),
    ];
    let rings = RING_MAPS
        .into_iter()
        .map(|name| (name, limits.ringbuf_size_per_cpu_bytes));
    Ok(table.into_iter().chain(rings).collect())
}

fn resolve_layout(btf_blob: &[u8]) -> Result<KernelLayout, SensorError> {
    let btf = KernelBtf::parse(btf_blob)?;
    let mut offsets = [0u32; LAYOUT_FIELD_COUNT];
    for (slot, (struct_name, member_name)) in offsets.iter_mut().zip(LAYOUT_FIELD_SOURCES) {
        *slot = btf.member_offset(MemberRef {
            struct_name,
            member_name,
        })?;
    }
    Ok(KernelLayout::from_offsets(offsets))
}

fn prepare_pin_dirs(pin_root: &Path) -> Result<PathBuf, SensorError> {
    let root = BpffsLoaderConfig {
        pin_root: pin_root.to_path_buf(),
        allow_existing_grdr_pin: true,
    };
    ensure_bpffs_pin_dir(&root)?;
    for sub in [MAPS_SUBDIR, LINKS_SUBDIR] {
        let dir = pin_root.join(sub);
        match fs::DirBuilder::new().mode(PIN_DIR_MODE).create(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(kernel_error(&dir.display().to_string(), err)),
        }
    }
    Ok(pin_root.join(MAPS_SUBDIR))
}

fn write_layout(ebpf: &mut Ebpf, layout: KernelLayout) -> Result<(), SensorError> {
    let map = ebpf
        .map_mut(KERNEL_LAYOUT_MAP)
        .ok_or_else(|| kernel_failure(KERNEL_LAYOUT_MAP, "map missing from kernel object"))?;
    let mut array: Array<&mut MapData, KernelLayout> =
        Array::try_from(map).map_err(|err| kernel_error(KERNEL_LAYOUT_MAP, err))?;
    array
        .set(0, &layout, 0)
        .map_err(|err| kernel_error(KERNEL_LAYOUT_MAP, err))
}

fn write_hook_config(ebpf: &mut Ebpf, config: &KernelObjectConfig) -> Result<(), SensorError> {
    let map = ebpf
        .map_mut(HOOK_CONFIG_MAP)
        .ok_or_else(|| kernel_failure(HOOK_CONFIG_MAP, "map missing from kernel object"))?;
    let mut array: Array<&mut MapData, HookConfigMapValue> =
        Array::try_from(map).map_err(|err| kernel_error(HOOK_CONFIG_MAP, err))?;
    for family in BpfProgramFamily::ALL {
        let index = family as u32;
        let value = HookConfigMapValue {
            mode: config.mode_of(family) as u32,
            protected_tgid: config.protected_tgid,
            hold_timeout_ms: 0,
            _pad: 0,
        };
        array
            .set(index, &value, 0)
            .map_err(|err| kernel_error(HOOK_CONFIG_MAP, err))?;
    }
    Ok(())
}
