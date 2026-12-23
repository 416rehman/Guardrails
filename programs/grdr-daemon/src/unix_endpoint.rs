// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Unix IPC socket ownership and listener binding.

use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::endpoint::{PathExpectation, ResolvedEndpoint, check_directory_path};
use grdr_wire::frame::embedded_max_frame_bytes;
use grdr_wire::messages::EndpointServiceKind;
use grdr_wire::peer_auth::Profile;

use crate::ipc_server::{AdoptedListenerOrigin, adopt_service_listener};
use crate::peer_transport::{AuthContext, IpcServerError, server_identity_policy};
use crate::sensor_health::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};

struct OwnedUnixSocket {
    path: std::path::PathBuf,
    dev: u64,
    ino: u64,
}

struct UnixSocketGuard(Option<OwnedUnixSocket>);

pub struct BoundEndpoint {
    pub auth: AuthContext,
    pub endpoint_label: String,
    owned_sock: UnixSocketGuard,
    /// Set when an inherited listener sat at the wrong path and was refused.
    pub adoption_gap: Option<SensorReport>,
    pub acceptor: grdr_ipc_os::unix_domain::UnixDomainAcceptor,
}

impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

        if let Some(owned) = &self.0
            && let Ok(meta) = std::fs::symlink_metadata(&owned.path)
            && meta.file_type().is_socket()
            && meta.dev() == owned.dev
            && meta.ino() == owned.ino
            && let Err(err) = std::fs::remove_file(&owned.path)
        {
            tracing::warn!(error = %err, "failed removing unix socket");
        }
    }
}

impl BoundEndpoint {
    pub fn disarm_unlink_and_take_listener(
        mut self,
    ) -> (EndpointServiceKind, std::os::unix::net::UnixListener) {
        self.owned_sock.0 = None;
        (self.auth.service, self.acceptor.into_listener())
    }
}

pub fn bind_platform_endpoint(
    service: EndpointServiceKind,
    profile: Profile,
    resolved: &ResolvedEndpoint,
) -> Result<BoundEndpoint, IpcServerError> {
    use grdr_ipc_os::LocalEndpointAddress;
    use grdr_ipc_os::unix_domain::UnixDomainAcceptor;

    let sock_path = resolved
        .unix_path
        .clone()
        .ok_or_else(|| IpcServerError::Failed("missing Unix socket endpoint path".to_string()))?;

    let (adopted, adoption_gap) = match adopt_service_listener(service)? {
        Some(adopted) => {
            let allow_unnamed = match adopted.origin {
                AdoptedListenerOrigin::Systemd => false,
                #[cfg(target_os = "macos")]
                AdoptedListenerOrigin::Launchd => true,
            };
            match verify_adopted_listener_path(&adopted.listener, &sock_path, allow_unnamed) {
                Ok(()) => (Some(adopted.listener), None),
                Err(gap) => {
                    let detail = match &gap.coverage {
                        SensorCoverage::Reduced(reason) | SensorCoverage::Unavailable(reason) => {
                            reason.detail.as_str()
                        }
                        SensorCoverage::Full => "",
                    };
                    tracing::error!(
                        service = ?service,
                        origin = ?adopted.origin,
                        detail = %detail,
                        "refused inherited listener: its path differs from the resolved endpoint"
                    );
                    (None, Some(gap))
                }
            }
        }
        None => (None, None),
    };

    let (acceptor, owned_sock) = if let Some(listener) = adopted {
        let acc = UnixDomainAcceptor::from_listener(
            listener,
            LocalEndpointAddress::UnixSocket {
                path: sock_path.clone(),
            },
        )
        .map_err(|err| IpcServerError::Failed(err.to_string()))?;
        (acc, None)
    } else {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

        prepare_unix_socket_parent(&sock_path, profile)?;
        let sock_mode = unix_socket_mode(service, profile);
        let bound = UnixDomainAcceptor::bind_with_mode(
            LocalEndpointAddress::UnixSocket {
                path: sock_path.clone(),
            },
            sock_mode,
        )
        .map_err(|err| IpcServerError::Failed(format!("bind endpoint socket failed: {err}")))?;
        let meta = std::fs::symlink_metadata(&sock_path)
            .map_err(|err| IpcServerError::Failed(format!("stat bound socket failed: {err}")))?;
        if !meta.file_type().is_socket() {
            return Err(IpcServerError::Failed(
                "bound endpoint path is not a unix socket".to_string(),
            ));
        }
        (
            bound,
            Some(OwnedUnixSocket {
                path: sock_path,
                dev: meta.dev(),
                ino: meta.ino(),
            }),
        )
    };

    let policy = server_identity_policy(profile, service, Vec::new());
    let max_frame_bytes = embedded_max_frame_bytes().unwrap_or(1_048_576);
    Ok(BoundEndpoint {
        auth: AuthContext {
            service,
            profile,
            policy,
            max_frame_bytes,
        },
        endpoint_label: format!("{:?}", service),
        owned_sock: UnixSocketGuard(owned_sock),
        adoption_gap,
        acceptor,
    })
}

/// An inherited (launchd or systemd) listener is served only when it sits at the path every client
/// resolves. Otherwise hooks would connect to a path nothing serves, so it is refused and the gap
/// is reported in Status.
#[cfg(test)]
pub(crate) fn check_adopted_listener_path(
    listener: &std::os::unix::net::UnixListener,
    expected: &std::path::Path,
) -> Result<(), SensorReport> {
    verify_adopted_listener_path(listener, expected, false)
}

pub(crate) fn verify_adopted_listener_path(
    listener: &std::os::unix::net::UnixListener,
    expected: &std::path::Path,
    allow_unnamed: bool,
) -> Result<(), SensorReport> {
    let (found, local_addr_err) = match grdr_peer_os::unix_listener_local_pathname(listener) {
        Ok(path) => (path, None),
        Err(err) => (None, Some(err.to_string())),
    };
    match found.as_deref() {
        Some(path) if path == expected || same_existing_socket_inode(path, expected) => {
            return Ok(());
        }
        None if allow_unnamed && active_unix_socket_present(expected) => {
            tracing::info!(
                socket = %expected.display(),
                "inherited listener has no pathname; verified active socket at expected path"
            );
            return Ok(());
        }
        _ => {}
    }
    let found_desc = match (found.as_deref(), local_addr_err.as_deref()) {
        (Some(path), _) => path.display().to_string(),
        (None, Some(err)) => format!("an unnamed address ({err})"),
        (None, None) => "an unnamed address".to_owned(),
    };
    let detail = format!(
        "GRDR-DAEMON-0002: inherited listener at {found_desc} but clients resolve {}",
        expected.display()
    );
    Err(SensorReport::new(
        "ipc-endpoint",
        SensorCoverage::Reduced(SensorReason::with_detail(
            SensorReasonCode::AdoptedListenerPathMismatch,
            &detail,
        )),
    ))
}

fn same_existing_socket_inode(found: &std::path::Path, expected: &std::path::Path) -> bool {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

    let Ok(found_meta) = std::fs::symlink_metadata(found) else {
        return false;
    };
    let Ok(expected_meta) = std::fs::symlink_metadata(expected) else {
        return false;
    };
    if found_meta.file_type().is_symlink() || expected_meta.file_type().is_symlink() {
        return false;
    }
    if !found_meta.file_type().is_socket() || !expected_meta.file_type().is_socket() {
        return false;
    }
    found_meta.dev() == expected_meta.dev() && found_meta.ino() == expected_meta.ino()
}

fn active_unix_socket_present(expected: &std::path::Path) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    use std::time::{Duration, Instant};

    if grdr_peer_os::fs_open::check_no_ancestor_symlinks(expected).is_err() {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(expected) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return false;
    }
    let start = Instant::now();
    loop {
        match std::os::unix::net::UnixStream::connect(expected) {
            Ok(_) => return true,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) && start.elapsed() < Duration::from_millis(150) =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => return false,
        }
    }
}

fn prepare_unix_socket_parent(
    sock_path: &std::path::Path,
    profile: Profile,
) -> Result<(), IpcServerError> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};

    let Some(parent) = sock_path.parent() else {
        return Err(IpcServerError::Failed(
            "socket path has no parent directory".to_string(),
        ));
    };
    grdr_peer_os::fs_open::check_no_ancestor_symlinks(parent)
        .map_err(|e| IpcServerError::Failed(e.to_string()))?;
    std::fs::create_dir_all(parent)
        .map_err(|err| IpcServerError::Failed(format!("create socket dir: {err}")))?;
    let dir_mode = if profile == Profile::Protected {
        0o755
    } else {
        0o700
    };
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(dir_mode))
        .map_err(|err| IpcServerError::Failed(format!("chmod socket dir: {err}")))?;

    let (uid, gid) = grdr_peer_os::unix_peer::current_effective_ids()
        .ok_or_else(|| IpcServerError::Failed("effective uid unavailable".to_string()))?;
    let mut facts = grdr_peer_os::unix_peer::inspect_unix_directory_live(parent)
        .map_err(|err| IpcServerError::Failed(format!("root-down path check failed: {err}")))?;
    grdr_peer_os::unix_peer::refresh_unix_directory_post_check(&mut facts, parent)
        .map_err(|err| IpcServerError::Failed(format!("root-down post check failed: {err}")))?;
    check_directory_path(
        &facts,
        &PathExpectation {
            profile,
            trusted_owner_uids: vec![0, uid],
            trusted_group_gids: vec![0, gid],
            allow_world_writable_socket_leaf: false,
        },
    )
    .map_err(|err| IpcServerError::Failed(format!("unsafe socket parent directory: {err}")))?;

    if let Ok(meta) = std::fs::symlink_metadata(sock_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(IpcServerError::Failed(
                "refusing non-socket or symlink file at endpoint path".to_string(),
            ));
        }
        use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline};
        use grdr_ipc_os::unix_domain::UnixDomainConnector;
        let clock = SystemClock::new();
        let now_ts = clock
            .now_wall()
            .map_err(|e| IpcServerError::Failed(e.to_string()))?;
        let probe = UnixDomainConnector.connect(
            &grdr_ipc_os::LocalEndpointAddress::UnixSocket {
                path: sock_path.to_path_buf(),
            },
            IpcDeadline::from_millis_capped(150, 250),
            &FixedTimestampSource::new(now_ts),
        );
        match probe {
            Ok(_) => {
                return Err(IpcServerError::Failed(
                    "refusing stale-socket unlink while listener is active".to_string(),
                ));
            }
            Err(grdr_ipc_os::IpcError::Unavailable(_)) => {
                std::fs::remove_file(sock_path).map_err(|err| {
                    IpcServerError::Failed(format!("remove stale socket failed: {err}"))
                })?;
            }
            Err(err) => {
                return Err(IpcServerError::Failed(format!(
                    "socket probe failed unexpectedly: {err}"
                )));
            }
        }
    }
    Ok(())
}

/// The mode of a socket this process binds itself. Management stays group-only on every
/// platform; a socket the service manager opens carries its group in the unit or the plist.
const fn unix_socket_mode(service: EndpointServiceKind, profile: Profile) -> u32 {
    if !matches!(profile, Profile::Protected) {
        return 0o600;
    }
    match service {
        EndpointServiceKind::Decide => 0o666,
        _ => 0o660,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_inherited_listener_at_another_path_is_refused_with_a_coded_gap() {
        let root = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-adopt-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&root).expect("create dir");
        let actual = root.join("launchd.sock");
        let expected = root.join("decide.sock");
        let listener = std::os::unix::net::UnixListener::bind(&actual).expect("bind");

        let gap = check_adopted_listener_path(&listener, &expected).expect_err("refused");
        assert_eq!(gap.source, "ipc-endpoint");
        let SensorCoverage::Reduced(reason) = &gap.coverage else {
            assert!(matches!(gap.coverage, SensorCoverage::Reduced(_)));
            return;
        };
        assert_eq!(reason.code, SensorReasonCode::AdoptedListenerPathMismatch);
        assert_eq!(
            crate::sensor_health::degraded_reason(std::slice::from_ref(&gap)).as_deref(),
            Some("sensor-reduced:ipc-endpoint:adopted_listener_path_mismatch")
        );
        assert!(check_adopted_listener_path(&listener, &actual).is_ok());

        drop(listener);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn adopted_listener_accepts_same_inode_alias_and_active_unnamed_socket_fallback() {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-alias-adopt-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let real_dir = root.join("real");
        let alias_dir = root.join("alias");
        std::fs::create_dir_all(&real_dir).expect("create real dir");
        std::os::unix::fs::symlink(&real_dir, &alias_dir).expect("symlink alias dir");

        let real_sock = real_dir.join("decide.sock");
        let alias_sock = alias_dir.join("decide.sock");
        let stale_sock = real_dir.join("stale.sock");
        let plain_file = real_dir.join("not-a-sock");
        std::fs::write(&plain_file, b"x").expect("write file");

        let stale_listener =
            std::os::unix::net::UnixListener::bind(&stale_sock).expect("bind stale");
        drop(stale_listener);

        let listener = std::os::unix::net::UnixListener::bind(&real_sock).expect("bind real");
        assert!(verify_adopted_listener_path(&listener, &alias_sock, false).is_ok());
        assert!(verify_adopted_listener_path(&listener, &alias_sock, true).is_ok());

        assert!(!active_unix_socket_present(&real_dir.join("missing.sock")));
        assert!(!active_unix_socket_present(&plain_file));
        assert!(!active_unix_socket_present(&stale_sock));
        assert!(active_unix_socket_present(&real_sock));

        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt as _;
            let abstract_name = format!("grdr-unnamed-{}", uuid::Uuid::now_v7().simple());
            let abstract_addr =
                std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes())
                    .expect("abstract addr");
            let unnamed =
                std::os::unix::net::UnixListener::bind_addr(&abstract_addr).expect("bind unnamed");
            assert!(verify_adopted_listener_path(&unnamed, &real_sock, false).is_err());
            assert!(verify_adopted_listener_path(&unnamed, &stale_sock, true).is_err());
            assert!(verify_adopted_listener_path(&unnamed, &real_sock, true).is_ok());
        }

        drop(listener);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bound_endpoint_drop_preserves_replaced_socket_inode() {
        use std::os::unix::fs::MetadataExt as _;

        let root = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-owned-sock-{}", uuid::Uuid::now_v7().simple()));
        let _ = std::fs::remove_dir_all(&root);
        let sock_path = root.join("ingest.sock");
        let resolved = ResolvedEndpoint {
            service: EndpointServiceKind::SensorIngest,
            profile: Profile::User,
            source: grdr_wire::endpoint::AddressSource::Override,
            unix_path: Some(sock_path.clone()),
            pipe_name: None,
        };
        let bound = bind_platform_endpoint(resolved.service, resolved.profile, &resolved)
            .expect("bind initial socket");
        let orig_meta = std::fs::symlink_metadata(&sock_path).expect("stat initial");

        std::fs::remove_file(&sock_path).expect("remove initial");
        let replacement = std::os::unix::net::UnixListener::bind(&sock_path).expect("bind new");
        let new_meta = std::fs::symlink_metadata(&sock_path).expect("stat replacement");
        assert_ne!(orig_meta.ino(), new_meta.ino());

        drop(bound);
        let after = std::fs::symlink_metadata(&sock_path).expect("replacement must remain");
        assert_eq!(after.ino(), new_meta.ino());

        drop(replacement);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn protected_management_sockets_stay_group_only_and_decide_is_peer_authenticated() {
        assert_eq!(
            unix_socket_mode(EndpointServiceKind::Decide, Profile::Protected),
            0o666
        );
        assert_eq!(
            unix_socket_mode(EndpointServiceKind::Local, Profile::Protected),
            0o660
        );
        assert_eq!(
            unix_socket_mode(EndpointServiceKind::SensorIngest, Profile::Protected),
            0o660
        );
        assert_eq!(
            unix_socket_mode(EndpointServiceKind::Local, Profile::User),
            0o600
        );
    }

    #[test]
    fn launchd_plist_sockets_match_protected_macos_endpoints() {
        let plist = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../deploy/packaging/launchd/com.guardrailshq.grdr.daemon.plist"),
        )
        .expect("read launchd plist");
        for (service, key) in [
            (EndpointServiceKind::Decide, "decide"),
            (EndpointServiceKind::Local, "local"),
        ] {
            let resolved = grdr_wire::endpoint::resolve_endpoint(
                service,
                Profile::Protected,
                &grdr_wire::endpoint::EndpointOverrides::default(),
                grdr_wire::endpoint::PlatformKind::MacOs,
            )
            .expect("resolve protected macOS endpoint");
            let expected = resolved.unix_path.expect("unix path");
            let needle = format!(
                "<key>{key}</key>\n    <dict>\n      <key>SockPathName</key>\n      <string>{}</string>",
                expected.display()
            );
            assert!(
                plist.replace("\r\n", "\n").contains(&needle),
                "launchd plist must declare {key} socket at {}",
                expected.display()
            );
        }
    }
}
