// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Host install profile detection combining trusted service records and live endpoint probes.

use std::path::Path;

use crate::scm_probe::ScmServiceProbe;

/// Returns `true` when any Windows SCM probe reports a currently running daemon service.
#[must_use]
pub fn scm_probes_indicate_running_protected(probes: &[Option<ScmServiceProbe>]) -> bool {
    probes.iter().flatten().any(|probe| probe.running)
}

/// Returns `true` when any Windows SCM probe found the daemon service installed, running or not.
#[must_use]
pub fn scm_probes_indicate_installed_protected(probes: &[Option<ScmServiceProbe>]) -> bool {
    probes.iter().any(Option::is_some)
}

/// A directory only the OS owner can change: not a link, root-owned and not group or world
/// writable on Unix, administrator-owned with no write grant to other principals on Windows. A stopped daemon leaves these behind, so they still mark a Protected install.
#[must_use]
pub fn trusted_protected_dir_exists(path: &Path) -> bool {
    if crate::fs_open::check_no_ancestor_symlinks(path).is_err() {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        meta.uid() == 0 && (meta.mode() & 0o022) == 0
    }
    #[cfg(windows)]
    {
        crate::fs_open::open_nofollow_dir_for_inspection(path)
            .and_then(|dir| crate::fs_open_trust::verify_open_dir_trust(&dir, path, true))
            .is_ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

fn protected_data_dir_is_trusted() -> bool {
    grdr_wire::data_dirs::data_dirs(grdr_wire::peer_auth::Profile::Protected)
        .is_some_and(|dirs| trusted_protected_dir_exists(&dirs.data_dir))
}

/// Checks whether a Protected install is present: the daemon service is installed (even when
/// stopped), its verified Unix socket accepts connections, or the root-owned Protected run or
/// data directory exists.
#[must_use]
pub fn protected_endpoint_or_service_present(
    windows_daemon_service: &str,
    protected_unix_socket: Option<&Path>,
) -> bool {
    #[cfg(windows)]
    {
        let _ = protected_unix_socket;
        if !windows_daemon_service.trim().is_empty() {
            let probes = crate::scm_probe::probe_scm_services(&[windows_daemon_service]);
            if scm_probes_indicate_installed_protected(&probes) {
                return true;
            }
        }
        protected_data_dir_is_trusted()
    }
    #[cfg(unix)]
    {
        let _ = windows_daemon_service;
        if let Some(socket_path) = protected_unix_socket {
            if unix_socket_is_trusted_and_live(socket_path) {
                return true;
            }
            if socket_path
                .parent()
                .is_some_and(trusted_protected_dir_exists)
            {
                return true;
            }
        }
        protected_data_dir_is_trusted()
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (windows_daemon_service, protected_unix_socket);
        false
    }
}

/// Detects the active install profile from the Protected install mode record and live endpoint probes.
#[cfg(feature = "install-profile-detect")]
#[must_use]
pub fn detect_install_profile() -> grdr_model::InstallProfile {
    let platform = grdr_wire::data_dirs::current_platform();
    grdr_wire::data_dirs::resolve_service_install_profile(
        platform,
        |path| {
            let max_bytes = grdr_wire::data_dirs::install_mode_max_bytes().ok()?;
            crate::fs_open::read_trusted_file_bounded(path, true, max_bytes).ok()
        },
        protected_endpoint_or_service_present,
    )
}

/// Maps [`detect_install_profile`] onto the wire IPC [`Profile`](grdr_wire::peer_auth::Profile).
#[cfg(feature = "install-profile-detect")]
#[must_use]
pub fn detect_wire_profile() -> grdr_wire::peer_auth::Profile {
    match detect_install_profile() {
        grdr_model::InstallProfile::Protected => grdr_wire::peer_auth::Profile::Protected,
        grdr_model::InstallProfile::User => grdr_wire::peer_auth::Profile::User,
    }
}

#[cfg(unix)]
fn unix_socket_is_trusted_and_live(socket_path: &Path) -> bool {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

    if crate::fs_open::check_no_ancestor_symlinks(socket_path).is_err() {
        return false;
    }
    if let Some(parent) = socket_path.parent() {
        let Ok(dir) = crate::fs_open::open_nofollow_dir(parent) else {
            return false;
        };
        if crate::fs_open_trust::verify_open_dir_trust(&dir, parent, true).is_err() {
            return false;
        }
    }
    let Ok(meta) = std::fs::symlink_metadata(socket_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() || (meta.mode() & 0o002) != 0
    {
        return false;
    }
    unix_stream_connect_is_live(socket_path)
}

#[cfg(unix)]
fn unix_stream_connect_is_live(socket_path: &Path) -> bool {
    use std::io::ErrorKind;
    use std::os::unix::net::UnixStream;

    match UnixStream::connect(socket_path) {
        Ok(_) => true,
        Err(err) => err.kind() == ErrorKind::WouldBlock,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_windows_service_counts_as_installed_but_not_running() {
        let stopped = [Some(ScmServiceProbe {
            state_code: 1,
            pid: None,
            running: false,
        })];
        assert!(!scm_probes_indicate_running_protected(&stopped));
        assert!(scm_probes_indicate_installed_protected(&stopped));

        let absent = [None];
        assert!(!scm_probes_indicate_running_protected(&absent));
        assert!(!scm_probes_indicate_installed_protected(&absent));

        let running = [Some(ScmServiceProbe {
            state_code: 4,
            pid: Some(4242),
            running: true,
        })];
        assert!(scm_probes_indicate_running_protected(&running));
    }

    #[cfg(unix)]
    #[test]
    fn user_owned_dir_is_not_a_trusted_protected_dir() {
        let dir = std::env::temp_dir().join(format!("grdr-trusted-dir-{}", std::process::id()));
        let _ = crate::fs_open::create_private_dir_all(&dir);
        let is_root = crate::unix_path::current_effective_ids().is_some_and(|(euid, _)| euid == 0);
        assert_eq!(trusted_protected_dir_exists(&dir), is_root);
        assert!(!trusted_protected_dir_exists(&dir.join("missing")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn user_created_dir_is_not_a_trusted_protected_dir() {
        let dir = std::env::temp_dir().join(format!("grdr-trusted-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create user dir");
        let is_elevated =
            crate::win_peer::windows_pid_is_elevated_admin(std::process::id()).unwrap_or(false);
        let trusted_initial = trusted_protected_dir_exists(&dir);
        let icacls = std::process::Command::new("icacls")
            .arg(&dir)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)M"])
            .output()
            .expect("grant BUILTIN\\Users modify access");
        let trusted_user_writable = trusted_protected_dir_exists(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            icacls.status.success(),
            "icacls /grant failed: {}",
            String::from_utf8_lossy(&icacls.stderr)
        );
        if !is_elevated {
            assert!(
                !trusted_initial,
                "a folder a standard user created must not mark a Protected install"
            );
        }
        assert!(
            !trusted_user_writable,
            "a folder writable by BUILTIN\\Users must not mark a Protected install"
        );
        assert!(!trusted_protected_dir_exists(&dir));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_liveness_requires_active_listener() {
        use std::os::unix::net::UnixListener;

        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("grdr-sock-live-test-{}", std::process::id()));
        let _ = crate::fs_open::create_private_dir_all(&dir);
        let sock_path = dir.join("daemon.sock");
        let _ = std::fs::remove_file(&sock_path);

        let listener = UnixListener::bind(&sock_path).expect("bind live socket");
        let live_ok = super::unix_stream_connect_is_live(&sock_path);
        assert!(live_ok);

        drop(listener);
        let stale_ok = super::unix_stream_connect_is_live(&sock_path);
        assert!(
            !stale_ok,
            "stale socket without live listener must not probe live"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
