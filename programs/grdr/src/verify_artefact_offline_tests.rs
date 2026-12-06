// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Offline verification opens no socket. The test runs itself again as a child under a seccomp
//! filter that kills the process on any `socket(2)` call, then verifies the real Sigstore vector
//! and every forgery, and runs the full `verify-artefact` command path (files, pinned trusted
//! root, TUF chain) in that child.

use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::{Command, ExitStatus};

use grdr_sandbox_engine::linux_seccomp::{
    BPF_JMP_JEQ_K, BPF_JMP_JSET_K, BPF_LD_W_ABS, BPF_RET_K, BpfFilterInsn, SECCOMP_RET_ALLOW_VAL,
    SECCOMP_RET_KILL_PROCESS_VAL, SeccompTargetArch, X32_SYSCALL_BIT, lookup_seccomp_syscall_nr,
};
use grdr_sandbox_engine::linux_sys::{ChildPrivilegeStep, install_linux_pre_exec};

use crate::airgap::airgap_s31_artefact::s31_verify_artefact_offline_and_forgeries;
use crate::airgap::verify_artefact::tests as cli;

const CHILD_ROLE: &str = "GRDR_TEST_NO_SOCKET_ROLE";
const SECCOMP_DATA_NR: u32 = 0;
const SECCOMP_DATA_ARCH: u32 = 4;

fn socket_kill_filter() -> Vec<BpfFilterInsn> {
    let arch = SeccompTargetArch::current().expect("supported Linux architecture");
    let socket = lookup_seccomp_syscall_nr("socket", arch).expect("socket in the catalogue");
    let insn = |code, jt, jf, k| BpfFilterInsn { code, jt, jf, k };
    vec![
        insn(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARCH),
        insn(BPF_JMP_JEQ_K, 1, 0, arch.audit_arch()),
        insn(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS_VAL),
        insn(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_NR),
        insn(BPF_JMP_JSET_K, 1, 0, X32_SYSCALL_BIT),
        insn(BPF_JMP_JEQ_K, 0, 1, socket),
        insn(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS_VAL),
        insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW_VAL),
    ]
}

fn run_child(role: &str) -> ExitStatus {
    let module = module_path!()
        .split_once("::")
        .map_or(module_path!(), |(_, rest)| rest);
    let mut cmd = Command::new(std::env::current_exe().expect("test binary path"));
    cmd.args([
        &format!("{module}::offline_verification_opens_no_socket"),
        "--exact",
        "--test-threads=1",
    ])
    .env(CHILD_ROLE, role);
    install_linux_pre_exec(
        &mut cmd,
        ChildPrivilegeStep::NoNewPrivs,
        None,
        Vec::new(),
        Vec::new(),
        false,
        false,
        Some(socket_kill_filter()),
        None,
        None,
    )
    .expect("install seccomp filter");
    cmd.status().expect("spawn child test")
}

#[test]
fn offline_verification_opens_no_socket() {
    match std::env::var(CHILD_ROLE).as_deref() {
        Ok("probe") => {
            let _ = std::net::TcpListener::bind(("127.0.0.1", 0));
        }
        Ok("verify") => {
            let report = s31_verify_artefact_offline_and_forgeries(Path::new("."))
                .expect("real vector verifies and every forgery is refused");
            assert!(report.passed);
            cli::an_unpinned_trusted_root_is_refused_before_any_bundle_is_read();
            cli::a_mismatched_trusted_root_pin_is_refused();
            cli::a_correct_pin_still_requires_the_bundle_to_match_the_artefact();
            cli::a_bundle_that_is_not_utf8_is_a_malformed_bundle();
            cli::explicit_pin_mismatch_non_designated_target_and_deferred_watermarks_fail_closed();
        }
        _ => {
            let probe = run_child("probe");
            assert!(
                probe.signal().is_some(),
                "the filter must kill a child that opens a socket: {probe:?}"
            );
            let verify = run_child("verify");
            assert!(
                verify.success(),
                "offline verification opened a socket or failed: {verify:?}"
            );
        }
    }
}
