// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Unix IPC socket ownership and listener binding.

use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::endpoint::{PathExpectation, ResolvedEndpoint, check_directory_path};
use grdr_wire::frame::embedded_max_frame_bytes;
use grdr_wire::messages::EndpointServiceKind;
use grdr_wire::peer_auth::Profile;

use crate::ipc_server::adopt_service_listener;
use crate::peer_transport::{AuthContext, IpcServerError, server_identity_policy};

struct OwnedUnixSocket {
    path: std::path::PathBuf,
    dev: u64,
    ino: u64,
}

pub struct BoundEndpoint {
    pub auth: AuthContext,
    pub endpoint_label: String,
    owned_sock: Option<OwnedUnixSocket>,
    pub acceptor: grdr_ipc_os::unix_domain::UnixDomainAcceptor,
}

impl Drop for BoundEndpoint {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

        if let Some(owned) = &self.owned_sock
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

    let (acceptor, owned_sock) = if let Some(listener) = adopt_service_listener(service)? {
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
        let sock_mode = if profile == Profile::Protected {
            if service == EndpointServiceKind::Decide {
                0o666
            } else {
                0o660
            }
        } else {
            0o600
        };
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
        owned_sock,
        acceptor,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
