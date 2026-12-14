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

/// Checks whether the Protected service is actively running or its verified Unix socket accepts connections.
#[must_use]
pub fn protected_endpoint_or_service_present(
    windows_daemon_service: &str,
    protected_unix_socket: Option<&Path>,
) -> bool {
    #[cfg(windows)]
    {
        let _ = protected_unix_socket;
        if windows_daemon_service.trim().is_empty() {
            return false;
        }
        let probes = crate::scm_probe::probe_scm_services(&[windows_daemon_service]);
        scm_probes_indicate_running_protected(&probes)
    }
    #[cfg(unix)]
    {
        let _ = windows_daemon_service;
        let Some(socket_path) = protected_unix_socket else {
            return false;
        };
        unix_socket_is_trusted_and_live(socket_path)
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
            crate::fs_open::read_trusted_file_bounded(
                path,
                true,
                grdr_wire::data_dirs::INSTALL_MODE_MAX_BYTES,
            )
            .ok()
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
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    use std::os::unix::net::UnixStream;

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
    matches!(
        UnixStream::connect(socket_path),
        Ok(_) | Err(err) if err.kind() == ErrorKind::WouldBlock
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_windows_service_does_not_count_as_active_protected_service() {
        let stopped = [Some(ScmServiceProbe {
            state_code: 1,
            pid: None,
            running: false,
        })];
        assert!(!scm_probes_indicate_running_protected(&stopped));

        let absent = [None];
        assert!(!scm_probes_indicate_running_protected(&absent));

        let running = [Some(ScmServiceProbe {
            state_code: 4,
            pid: Some(4242),
            running: true,
        })];
        assert!(scm_probes_indicate_running_protected(&running));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_liveness_requires_active_listener() {
        use std::io::ErrorKind;
        use std::os::unix::net::{UnixListener, UnixStream};

        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("grdr-sock-live-test-{}", std::process::id()));
        let _ = crate::fs_open::create_private_dir_all(&dir);
        let sock_path = dir.join("daemon.sock");
        let _ = std::fs::remove_file(&sock_path);

        let listener = UnixListener::bind(&sock_path).expect("bind live socket");
        let live_ok = matches!(
            UnixStream::connect(&sock_path),
            Ok(_) | Err(err) if err.kind() == ErrorKind::WouldBlock
        );
        assert!(live_ok);

        drop(listener);
        let stale_ok = matches!(
            UnixStream::connect(&sock_path),
            Ok(_) | Err(err) if err.kind() == ErrorKind::WouldBlock
        );
        assert!(
            !stale_ok,
            "stale socket without live listener must not probe live"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
