// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![cfg(target_os = "macos")]

use std::env::current_exe;
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};

use grdr_os_service::rss::child_process_rss_bytes;

const GROWTH_BYTES: usize = 32 * 1024 * 1024;
const READY: [u8; 1] = *b"!";

#[test]
fn measures_rss_growth_and_rejects_exited_child() -> Result<(), Box<dyn std::error::Error>> {
    let mut child = Command::new(current_exe()?)
        .args(["--exact", "rss_child", "--ignored", "--nocapture"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    let readings = (|| -> Result<_, Box<dyn std::error::Error>> {
        let mut input = child.stdin.take().ok_or("missing child stdin")?;
        let mut output = child.stderr.take().ok_or("missing child stderr")?;
        let mut ready = [0];
        output.read_exact(&mut ready)?;
        if ready != READY {
            return Err("child did not acknowledge startup".into());
        }
        let before = child_process_rss_bytes(&mut child);
        input.write_all(&READY)?;
        output.read_exact(&mut ready)?;
        if ready != READY {
            return Err("child did not acknowledge allocation".into());
        }
        Ok((before, child_process_rss_bytes(&mut child)))
    })();
    let status = child.wait()?;
    let (before, after) = readings?;
    let before = before.filter(|&rss| rss > 0).ok_or("missing live RSS")?;
    let after = after.ok_or("missing RSS after child allocation")?;
    if !status.success() {
        return Err(format!("RSS fixture exited with {status}").into());
    }
    if after.saturating_sub(before) < u64::try_from(GROWTH_BYTES / 2)? {
        return Err(format!("RSS did not grow as expected: {before} to {after} bytes").into());
    }
    if child_process_rss_bytes(&mut child).is_some() {
        return Err("RSS reported for an exited child".into());
    }
    Ok(())
}

#[test]
#[ignore = "launched by measures_rss_growth_and_rejects_exited_child"]
fn rss_child() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stderr().lock();
    let mut command = [0];
    output.write_all(&READY)?;
    input.read_exact(&mut command)?;
    let resident = vec![0xA5_u8; GROWTH_BYTES];
    output.write_all(&READY)?;
    if input.read(&mut command)? != 0 {
        return Err(io::Error::other("expected parent to close stdin"));
    }
    black_box(&resident);
    Ok(())
}
