// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Linux names a process after the file name it was started from, so a helper the daemon starts
//! through `/proc/self/fd/<n>` would show as the descriptor number in `ps`, `pgrep` and journald.
//! The daemon passes the install path as `argv[0]`, and the helper takes its name from that.

/// Names the running process after the file name in `argv[0]`. Does nothing outside Linux, where
/// the process name already comes from the program file.
#[cfg(target_os = "linux")]
pub fn adopt_launch_name() -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let Some(arg0) = std::env::args_os().next() else {
        return Ok(());
    };
    let Some(name) = std::path::Path::new(&arg0).file_name() else {
        return Ok(());
    };
    std::fs::write("/proc/self/comm", name.as_bytes())
}

#[cfg(not(target_os = "linux"))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the same call writes the process name on Linux"
)]
pub fn adopt_launch_name() -> std::io::Result<()> {
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn process_takes_its_name_from_argv0() {
        adopt_launch_name().expect("write comm");
        let arg0 = std::env::args_os().next().expect("argv0");
        let expected: String = std::path::Path::new(&arg0)
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .chars()
            .take(15)
            .collect();
        let comm = std::fs::read_to_string("/proc/self/comm").expect("read comm");
        assert_eq!(comm.trim_end(), expected);
    }
}
