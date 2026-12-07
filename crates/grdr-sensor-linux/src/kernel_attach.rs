// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs;
use std::path::{Path, PathBuf};

use aya::programs::{
    CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSockAddr, Lsm, Program, RawTracePoint,
    links::FdLink,
};

use crate::SensorError;
use crate::fs_safe::{verify_ancestor_chain_non_symlink, verify_non_symlink_dir};
use crate::kernel_abi::shared::{LSM_BPF_HOOK_PARAMS, LSM_BPF_HOOK_PARAMS_WITH_KERNEL_FLAG};
use crate::kernel_btf::KernelBtf;
use crate::kernel_object::{KernelObject, ObjectState, kernel_error, kernel_failure};

const LINKS_SUBDIR: &str = "links";
// bpffs refuses any name that contains a dot, so the generation cannot be a file extension.
const GENERATION_MARKER: &str = "__gen";
// A cgroup link always allows other programs on the same hook, and a flag value makes the kernel
// reject LINK_CREATE with EINVAL, so the mode passes no flags.
const CGROUP_LINK_MODE: CgroupAttachMode = CgroupAttachMode::Single;
const LSM_PROGRAM_PREFIX: &str = "lsm_";
const RAW_TP_PROGRAM_PREFIX: &str = "tp_";
const LSM_KERNEL_SYMBOL_PREFIX: &str = "bpf_lsm_";
const KERNEL_FLAG_VARIANT_SUFFIX: &str = "_kernel_flag";
const BPF_HOOK: &str = "bpf";
const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
const SECURITY_LSM_PATH: &str = "/sys/kernel/security/lsm";

struct AttachContext<'a> {
    btf: &'a aya::Btf,
    btf_blob: &'a [u8],
    bpf_lsm_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// `bpf` is absent from `/sys/kernel/security/lsm`, so `BPF_PROG_TYPE_LSM` loads are refused.
    BpfLsmInactive,
    HookAbsentFromKernel,
    /// The kernel hook takes a different number of parameters than this program was written for.
    HookSignatureDiffers,
    NoCgroupTarget,
    UnsupportedProgramType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramState {
    Attached { pinned_as: PathBuf },
    Skipped(SkipReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramReport {
    pub program: String,
    pub state: ProgramState,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AttachReport {
    pub generation: u64,
    pub programs: Vec<ProgramReport>,
}

impl AttachReport {
    pub fn attached(&self) -> impl Iterator<Item = &str> {
        self.programs.iter().filter_map(|entry| match entry.state {
            ProgramState::Attached { .. } => Some(entry.program.as_str()),
            ProgramState::Skipped(_) => None,
        })
    }

    pub fn skipped(&self) -> impl Iterator<Item = (&str, SkipReason)> {
        self.programs.iter().filter_map(|entry| match entry.state {
            ProgramState::Skipped(reason) => Some((entry.program.as_str(), reason)),
            ProgramState::Attached { .. } => None,
        })
    }
}

impl KernelObject {
    /// Attaches every program the kernel can host and pins each link, so the daemon exiting leaves
    /// enforcement in place. The new generation of pins is complete before the previous one goes.
    pub fn attach_all(&mut self, cgroup_dir: Option<&Path>) -> Result<AttachReport, SensorError> {
        if let ObjectState::Attached { generation } = self.state {
            return Err(kernel_failure(
                "attach_all",
                format!(
                    "kernel object already attached as generation {generation}; load a new object to hand over"
                ),
            ));
        }
        let links_dir = self.pin_root.join(LINKS_SUBDIR);
        verify_non_symlink_dir(&links_dir, "link pin dir")?;
        let previous = existing_generations(&links_dir)?;
        let generation = previous
            .iter()
            .map(|(_, generation)| *generation)
            .max()
            .map_or(0, |highest| highest.saturating_add(1));
        let cgroup = cgroup_dir.map(open_cgroup_dir).transpose()?;
        let programs = match self.attach_programs(&links_dir, generation, cgroup.as_ref()) {
            Ok(programs) => programs,
            Err(err) => {
                return Err(match remove_generation(&links_dir, generation) {
                    Ok(()) => err,
                    Err(cleanup) => kernel_failure(
                        "attach_all",
                        format!("{err}; removing its pins failed too: {cleanup}"),
                    ),
                });
            }
        };
        for (stale, _) in previous {
            fs::remove_file(&stale)
                .map_err(|err| kernel_error(&stale.display().to_string(), err))?;
        }
        self.state = ObjectState::Attached { generation };
        Ok(AttachReport {
            generation,
            programs,
        })
    }

    fn attach_programs(
        &mut self,
        links_dir: &Path,
        generation: u64,
        cgroup: Option<&fs::File>,
    ) -> Result<Vec<ProgramReport>, SensorError> {
        let mut programs = Vec::new();
        let names: Vec<String> = self
            .ebpf
            .programs()
            .map(|(name, _)| name.to_string())
            .collect();
        let bpf_lsm_active = is_bpf_lsm_active();
        for name in names {
            let attach_context = AttachContext {
                btf: &self.btf,
                btf_blob: &self.btf_blob,
                bpf_lsm_active,
            };
            let Some(program) = self.ebpf.program_mut(&name) else {
                continue;
            };
            let pin = links_dir.join(format!("{name}{GENERATION_MARKER}{generation}"));
            let state = attach_program(program, &name, &attach_context, cgroup, &pin)?;
            programs.push(ProgramReport {
                program: name,
                state,
            });
        }
        Ok(programs)
    }

    /// Removes the pins of the attached generation, so a start that fails after attaching leaves
    /// no enforcement behind that nothing reads.
    pub fn unpin_links(&mut self) -> Result<(), SensorError> {
        let ObjectState::Attached { generation } = self.state else {
            return Ok(());
        };
        remove_generation(&self.pin_root.join(LINKS_SUBDIR), generation)?;
        self.state = ObjectState::Loaded;
        Ok(())
    }
}

fn remove_generation(links_dir: &Path, wanted: u64) -> Result<(), SensorError> {
    for (pin, generation) in existing_generations(links_dir)? {
        if generation == wanted {
            fs::remove_file(&pin).map_err(|err| kernel_error(&pin.display().to_string(), err))?;
        }
    }
    Ok(())
}

fn existing_generations(links_dir: &Path) -> Result<Vec<(PathBuf, u64)>, SensorError> {
    let entries = fs::read_dir(links_dir)
        .map_err(|err| kernel_error(&links_dir.display().to_string(), err))?;
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some((_, suffix)) = name.rsplit_once(GENERATION_MARKER) else {
            continue;
        };
        if let Ok(generation) = suffix.parse::<u64>() {
            found.push((entry.path(), generation));
        }
    }
    Ok(found)
}

/// The kernel hook a program targets and, for the two variants of the `bpf` hook, how many
/// parameters that hook must have for the program to read the right result slot.
fn lsm_target(name: &str) -> (&str, Option<usize>) {
    let program = name.strip_prefix(LSM_PROGRAM_PREFIX).unwrap_or(name);
    if let Some(hook) = program.strip_suffix(KERNEL_FLAG_VARIANT_SUFFIX) {
        return (hook, Some(LSM_BPF_HOOK_PARAMS_WITH_KERNEL_FLAG));
    }
    (
        program,
        (program == BPF_HOOK).then_some(LSM_BPF_HOOK_PARAMS),
    )
}

fn attach_program(
    program: &mut Program,
    name: &str,
    attach_context: &AttachContext,
    cgroup: Option<&fs::File>,
    pin: &Path,
) -> Result<ProgramState, SensorError> {
    match program {
        Program::RawTracePoint(raw) => {
            let tracepoint = name.strip_prefix(RAW_TP_PROGRAM_PREFIX).unwrap_or(name);
            attach_raw_tracepoint(raw, tracepoint, pin, name)
        }
        Program::Lsm(lsm) => {
            if !attach_context.bpf_lsm_active {
                return Ok(ProgramState::Skipped(SkipReason::BpfLsmInactive));
            }
            let (hook, expected_params) = lsm_target(name);
            let kernel_btf = KernelBtf::parse(attach_context.btf_blob)?;
            let symbol = format!("{LSM_KERNEL_SYMBOL_PREFIX}{hook}");
            let Some(kernel_params) = kernel_btf.function_param_count(&symbol)? else {
                return Ok(ProgramState::Skipped(SkipReason::HookAbsentFromKernel));
            };
            if expected_params.is_some_and(|expected| expected != kernel_params) {
                return Ok(ProgramState::Skipped(SkipReason::HookSignatureDiffers));
            }
            attach_lsm(lsm, hook, attach_context.btf, pin, name)
        }
        Program::CgroupSockAddr(sock_addr) => match cgroup {
            Some(dir) => attach_cgroup_sock_addr(sock_addr, dir, pin, name),
            None => Ok(ProgramState::Skipped(SkipReason::NoCgroupTarget)),
        },
        Program::CgroupSkb(skb) => match cgroup {
            Some(dir) => attach_cgroup_skb(skb, dir, pin, name),
            None => Ok(ProgramState::Skipped(SkipReason::NoCgroupTarget)),
        },
        _ => Ok(ProgramState::Skipped(SkipReason::UnsupportedProgramType)),
    }
}

fn pinned(link: FdLink, pin: &Path, name: &str) -> Result<ProgramState, SensorError> {
    link.pin(pin).map_err(|err| kernel_error(name, err))?;
    Ok(ProgramState::Attached {
        pinned_as: pin.to_path_buf(),
    })
}

fn attach_raw_tracepoint(
    program: &mut RawTracePoint,
    tracepoint: &str,
    pin: &Path,
    name: &str,
) -> Result<ProgramState, SensorError> {
    program.load().map_err(|err| kernel_error(name, err))?;
    let id = program
        .attach(tracepoint)
        .map_err(|err| kernel_error(name, err))?;
    let link = program
        .take_link(id)
        .map_err(|err| kernel_error(name, err))?;
    pinned(link.into(), pin, name)
}

fn attach_lsm(
    program: &mut Lsm,
    hook: &str,
    btf: &aya::Btf,
    pin: &Path,
    name: &str,
) -> Result<ProgramState, SensorError> {
    program
        .load(hook, btf)
        .map_err(|err| kernel_error(name, err))?;
    let id = program.attach().map_err(|err| kernel_error(name, err))?;
    let link = program
        .take_link(id)
        .map_err(|err| kernel_error(name, err))?;
    pinned(link.into(), pin, name)
}

fn attach_cgroup_sock_addr(
    program: &mut CgroupSockAddr,
    cgroup: &fs::File,
    pin: &Path,
    name: &str,
) -> Result<ProgramState, SensorError> {
    program.load().map_err(|err| kernel_error(name, err))?;
    let id = program
        .attach(cgroup, CGROUP_LINK_MODE)
        .map_err(|err| kernel_error(name, err))?;
    let link = program
        .take_link(id)
        .map_err(|err| kernel_error(name, err))?;
    let fd_link = FdLink::try_from(link).map_err(|err| kernel_error(name, err))?;
    pinned(fd_link, pin, name)
}

fn attach_cgroup_skb(
    program: &mut CgroupSkb,
    cgroup: &fs::File,
    pin: &Path,
    name: &str,
) -> Result<ProgramState, SensorError> {
    program.load().map_err(|err| kernel_error(name, err))?;
    let id = program
        .attach(cgroup, CgroupSkbAttachType::Egress, CGROUP_LINK_MODE)
        .map_err(|err| kernel_error(name, err))?;
    let link = program
        .take_link(id)
        .map_err(|err| kernel_error(name, err))?;
    let fd_link = FdLink::try_from(link).map_err(|err| kernel_error(name, err))?;
    pinned(fd_link, pin, name)
}

#[allow(
    unsafe_code,
    reason = "fstatfs on the opened cgroup directory to confirm it is cgroup2 before attaching"
)]
fn open_cgroup_dir(cgroup_dir: &Path) -> Result<fs::File, SensorError> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let label = cgroup_dir.display().to_string();
    verify_ancestor_chain_non_symlink(cgroup_dir, true, "cgroup net dir")?;
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(cgroup_dir)
        .map_err(|err| kernel_error(&label, err))?;
    // SAFETY: statfs is plain data that fstatfs fully overwrites for the valid open descriptor.
    let mut st: libc::statfs = unsafe { core::mem::zeroed() };
    // SAFETY: the descriptor is open for the call and `st` is a writable stack struct.
    if unsafe { libc::fstatfs(dir.as_raw_fd(), &raw mut st) } != 0 {
        return Err(kernel_error(&label, std::io::Error::last_os_error()));
    }
    if u64::try_from(st.f_type).ok() != Some(CGROUP2_SUPER_MAGIC) {
        return Err(kernel_failure(
            &label,
            "attach target is not a cgroup2 directory",
        ));
    }
    Ok(dir)
}

pub fn lsm_list_has_bpf(contents: &str) -> bool {
    contents.split(',').any(|entry| entry.trim() == "bpf")
}

pub fn is_bpf_lsm_active() -> bool {
    fs::read_to_string(SECURITY_LSM_PATH).is_ok_and(|contents| lsm_list_has_bpf(&contents))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsm_list_detects_active_bpf_entry() {
        assert!(lsm_list_has_bpf("lockdown,capability,landlock,bpf"));
        assert!(lsm_list_has_bpf("bpf\n"));
        assert!(!lsm_list_has_bpf("lockdown,capability,landlock,apparmor"));
        assert!(!lsm_list_has_bpf("capability,bpf_other"));
    }
}
