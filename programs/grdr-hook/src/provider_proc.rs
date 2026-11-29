// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! A re-hosted provider process together with every descendant it starts: a process group on
//! Unix, a kill-on-close Job Object on Windows.

use std::io::ErrorKind;
use std::process::{Child, Command};

#[cfg(unix)]
use std::process::Stdio;

#[cfg(windows)]
use grdr_peer_os::win_job::KillOnCloseJob;

pub(crate) struct ContainedChild {
    child: Child,
    #[cfg(windows)]
    job: KillOnCloseJob,
}

impl ContainedChild {
    pub(crate) fn spawn(cmd: &mut Command) -> Result<Self, String> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.process_group(0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
        }
        #[cfg(windows)]
        let job = KillOnCloseJob::create()
            .map_err(|e| format!("provider job object unavailable: {e}"))?;
        let spawned = cmd.spawn().map_err(|e| e.to_string())?;
        #[cfg(windows)]
        {
            let mut child = spawned;
            join_job(&job, &mut child)?;
            Ok(Self { child, job })
        }
        #[cfg(unix)]
        Ok(Self { child: spawned })
    }

    pub(crate) fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Ends every process the provider started after it has exited, so none can keep a pipe open.
    pub(crate) fn end_descendants(&self) {
        #[cfg(unix)]
        kill_process_group(self.child.id());
        #[cfg(windows)]
        self.terminate_job();
    }

    /// Ends the provider and every descendant, then reaps the provider.
    pub(crate) fn terminate(&mut self) {
        #[cfg(unix)]
        kill_process_group(self.child.id());
        #[cfg(windows)]
        self.terminate_job();
        reap(&mut self.child);
    }

    #[cfg(windows)]
    fn terminate_job(&self) {
        if let Err(err) = self.job.terminate(1) {
            eprintln!("provider job terminate failed: {err}");
        }
    }
}

/// A provider that already exited before it could join the job has no descendants to contain.
#[cfg(windows)]
fn join_job(job: &KillOnCloseJob, child: &mut Child) -> Result<(), String> {
    use std::os::windows::io::AsHandle as _;

    let Err(err) = job.assign(child.as_handle()) else {
        return Ok(());
    };
    if matches!(child.try_wait(), Ok(Some(_))) {
        return Ok(());
    }
    reap(child);
    Err(format!("provider could not join its job object: {err}"))
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    match Command::new("/bin/kill")
        .env_clear()
        .args(["-s", "KILL", "--", &format!("-{pid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(_) => {}
        Err(err) => eprintln!("kill -KILL -{pid} failed: {err}"),
    }
}

fn reap(child: &mut Child) {
    let pid = child.id();
    if let Err(err) = child.kill()
        && err.kind() != ErrorKind::InvalidInput
    {
        eprintln!("child.kill failed for provider pid {pid}: {err}");
    }
    if let Err(err) = child.wait() {
        eprintln!("child.wait failed for provider pid {pid}: {err}");
    }
}
