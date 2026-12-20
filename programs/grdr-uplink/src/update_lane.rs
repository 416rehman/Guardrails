// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Unprivileged `update` lane polling vendor, server mirror, site mirror, and `dir:` origins
//! through [`crate::dialer::Dialer`] and staging verified-size files to disk without making
//! trust decisions inside `grdr-uplink` (`grdr-updater` owns all TUF/DSSE/platform verification).

use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

use grdr_model::update::UpdateAuthority;
use grdr_ports::dist::load_embedded_dist_manifest;
use serde::{Deserialize, Serialize};

use crate::dialer::{DialPurpose, NetworkMode, ProxySelection};
use crate::error::UplinkError;
use crate::staging_fs::{
    create_private_dir_components, ensure_ancestors_safe, ensure_not_symlink_if_exists,
    set_private_file_handle_permissions, sync_parent_dir,
};
use crate::worker_http::LiveEnv;
use crate::worker_pool::WorkerHttpPool;

const MAX_UPDATE_METADATA_BYTES: usize = 4 * 1024 * 1024;
const MAX_UPDATE_PAYLOAD_BYTES: usize = 134_217_728;
const DEFAULT_METADATA_FILES: &[&str] = &["timestamp.json", "snapshot.json", "targets.json"];

/// Origin kind for the `grdr-uplink` update transport lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateOriginKind {
    Vendor,
    ServerMirror,
    SiteMirror,
    OfflineBundle,
}

/// Resolved update origin candidate tried in priority order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOriginSpec {
    pub kind: UpdateOriginKind,
    pub id: String,
    pub uri: String,
    #[serde(default)]
    pub resolved_ips: Vec<IpAddr>,
}

/// Command payload sent by `grdr-daemon` to instruct `grdr-uplink` to poll and stage an update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollUpdateDirective {
    pub channel: String,
    #[serde(default)]
    pub authority: UpdateAuthority,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub pinned_version: Option<String>,
    #[serde(default)]
    pub server_url: Option<String>,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub resolved_ips: Vec<IpAddr>,
    #[serde(default = "default_metadata_files")]
    pub metadata_files: Vec<String>,
    #[serde(default)]
    pub target_rel_path: Option<String>,
    #[serde(default)]
    pub delta_rel_path: Option<String>,
    pub staging_dir: PathBuf,
}

/// Result returned by `grdr-uplink` after polling and staging TUF metadata and optional payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedUpdateRepoOutcome {
    pub origin_kind: UpdateOriginKind,
    pub origin_id: String,
    pub origin_uri: String,
    pub staging_dir: PathBuf,
    pub staged_files: Vec<String>,
    #[serde(default)]
    pub staged_target_rel_path: Option<String>,
    #[serde(default)]
    pub staged_delta_rel_path: Option<String>,
    #[serde(default)]
    pub skipped_reason: Option<String>,
}

fn default_metadata_files() -> Vec<String> {
    DEFAULT_METADATA_FILES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// Resolve ordered update origins from `install.toml` `update_sources`, enrolled `server_url`,
/// and (only for unconfigured standalone installs in `NetworkMode::Standard`) `deploy/release/dist.toml`.
pub fn resolve_update_origins(
    install_sources: &[String],
    server_url: Option<&str>,
    resolved_ips: &[IpAddr],
    network_mode: &NetworkMode,
) -> Result<Vec<UpdateOriginSpec>, UplinkError> {
    let mut out = Vec::new();
    for (idx, raw) in install_sources.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(dir_path) = trimmed.strip_prefix("dir:") {
            out.push(UpdateOriginSpec {
                kind: UpdateOriginKind::OfflineBundle,
                id: format!("offline-{idx}"),
                uri: format!("dir:{}", dir_path.trim()),
                resolved_ips: Vec::new(),
            });
            continue;
        }
        if let Some(file_path) = trimmed.strip_prefix("file://") {
            out.push(UpdateOriginSpec {
                kind: UpdateOriginKind::OfflineBundle,
                id: format!("offline-{idx}"),
                uri: format!("dir:{}", file_path.trim()),
                resolved_ips: Vec::new(),
            });
            continue;
        }
        if trimmed.eq_ignore_ascii_case("server") {
            if let Some(srv) = server_url.map(str::trim).filter(|s| !s.is_empty()) {
                out.push(UpdateOriginSpec {
                    kind: UpdateOriginKind::ServerMirror,
                    id: format!("server-mirror-{idx}"),
                    uri: format!("{}/v1/updates", srv.trim_end_matches('/')),
                    resolved_ips: resolved_ips.to_vec(),
                });
            }
            continue;
        }
        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            let kind = if server_url.is_some_and(|srv| same_origin_or_subpath(trimmed, srv)) {
                UpdateOriginKind::ServerMirror
            } else {
                UpdateOriginKind::SiteMirror
            };
            out.push(UpdateOriginSpec {
                kind,
                id: format!("site-{idx}"),
                uri: trimmed.trim_end_matches('/').to_owned(),
                resolved_ips: resolved_ips.to_vec(),
            });
            continue;
        }
        out.push(UpdateOriginSpec {
            kind: UpdateOriginKind::OfflineBundle,
            id: format!("offline-{idx}"),
            uri: format!("dir:{trimmed}"),
            resolved_ips: Vec::new(),
        });
    }

    if install_sources.is_empty()
        && let Some(srv) = server_url.map(str::trim).filter(|s| !s.is_empty())
    {
        out.push(UpdateOriginSpec {
            kind: UpdateOriginKind::ServerMirror,
            id: "fleet-server-mirror".to_owned(),
            uri: format!("{}/v1/updates", srv.trim_end_matches('/')),
            resolved_ips: resolved_ips.to_vec(),
        });
    }

    if install_sources.is_empty() && server_url.is_none() && *network_mode == NetworkMode::Standard
    {
        let dist = load_embedded_dist_manifest().map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("load embedded dist.toml update sources: {e}"),
        })?;
        for src in dist.update_sources_by_priority() {
            let role_base = src.uri.trim_end_matches('/');
            if !out.iter().any(|existing| existing.uri == role_base) {
                out.push(UpdateOriginSpec {
                    kind: UpdateOriginKind::Vendor,
                    id: src.id.clone(),
                    uri: role_base.to_owned(),
                    resolved_ips: Vec::new(),
                });
            }
        }
    }
    Ok(out)
}

fn same_origin_or_subpath(uri: &str, base: &str) -> bool {
    let base = base.trim_end_matches('/');
    uri == base
        || uri
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Poll candidate update origins in order through [`crate::dialer::Dialer`] (or confined `dir:` reads)
/// and stage raw files into `directive.staging_dir` for verification by `grdr-updater`.
pub(crate) fn poll_and_stage_update(
    pool: &mut WorkerHttpPool,
    env: LiveEnv<'_>,
    directive: &PollUpdateDirective,
) -> Result<StagedUpdateRepoOutcome, UplinkError> {
    if directive.authority == UpdateAuthority::Image && directive.channel == "binary" {
        return Err(UplinkError::InvalidEndpoint {
            detail: "authority `image` refuses staging binary updates".to_owned(),
        });
    }
    if directive.paused {
        return Ok(StagedUpdateRepoOutcome {
            origin_kind: UpdateOriginKind::Vendor,
            origin_id: "paused".to_owned(),
            origin_uri: String::new(),
            staging_dir: directive.staging_dir.clone(),
            staged_files: Vec::new(),
            staged_target_rel_path: None,
            staged_delta_rel_path: None,
            skipped_reason: Some("updates paused".to_owned()),
        });
    }

    validate_rel_dir_path(&directive.staging_dir)?;
    let origins = resolve_update_origins(
        &directive.sources,
        directive.server_url.as_deref(),
        &directive.resolved_ips,
        env.network_mode,
    )?;
    if origins.is_empty() {
        return Err(UplinkError::InvalidEndpoint {
            detail: "no update origins resolved".to_owned(),
        });
    }

    let mut errors = Vec::new();
    for origin in origins {
        match stage_from_origin(
            pool,
            env.network_mode,
            env.proxy,
            env.tls_pins,
            env.tls_options,
            env.now_mono_ms,
            &origin,
            directive,
        ) {
            Ok(outcome) => return Ok(outcome),
            Err(err) => errors.push(format!("{}: {err}", origin.id)),
        }
    }
    Err(UplinkError::Transport {
        detail: format!("all update origins failed: {}", errors.join("; ")),
    })
}

#[allow(clippy::too_many_arguments)]
fn stage_from_origin(
    pool: &mut WorkerHttpPool,
    network_mode: &NetworkMode,
    proxy: &ProxySelection,
    tls_pins: &crate::tls_pin::TlsPinPolicy,
    tls_options: &crate::tls_pin::TlsTransportOptions,
    now_mono_ms: u64,
    origin: &UpdateOriginSpec,
    directive: &PollUpdateDirective,
) -> Result<StagedUpdateRepoOutcome, UplinkError> {
    let mut staged_files = Vec::new();
    let meta_names = if directive.metadata_files.is_empty() {
        default_metadata_files()
    } else {
        directive.metadata_files.clone()
    };

    for rel in &meta_names {
        let bytes = fetch_origin_file(
            pool,
            network_mode,
            proxy,
            tls_pins,
            tls_options,
            now_mono_ms,
            origin,
            rel,
            MAX_UPDATE_METADATA_BYTES,
        )?;
        write_staged_rel_file(&directive.staging_dir, rel, &bytes)?;
        staged_files.push(rel.clone());
    }

    for opt_meta in ["binaries.json", "compat-matrix.dsse.json"] {
        if !staged_files.iter().any(|s| s == opt_meta)
            && let Ok(bytes) = fetch_origin_file(
                pool,
                network_mode,
                proxy,
                tls_pins,
                tls_options,
                now_mono_ms,
                origin,
                opt_meta,
                MAX_UPDATE_METADATA_BYTES,
            )
        {
            write_staged_rel_file(&directive.staging_dir, opt_meta, &bytes)?;
            staged_files.push(opt_meta.to_owned());
        }
    }

    let mut staged_delta_rel_path = None;
    if let Some(delta_rel) = directive.delta_rel_path.as_deref()
        && let Ok(bytes) = fetch_origin_file(
            pool,
            network_mode,
            proxy,
            tls_pins,
            tls_options,
            now_mono_ms,
            origin,
            delta_rel,
            MAX_UPDATE_PAYLOAD_BYTES,
        )
    {
        write_staged_rel_file(&directive.staging_dir, delta_rel, &bytes)?;
        staged_files.push(delta_rel.to_owned());
        staged_delta_rel_path = Some(delta_rel.to_owned());
    }

    let mut staged_target_rel_path = None;
    if staged_delta_rel_path.is_none()
        && let Some(target_rel) = directive.target_rel_path.as_deref()
    {
        let bytes = fetch_origin_file(
            pool,
            network_mode,
            proxy,
            tls_pins,
            tls_options,
            now_mono_ms,
            origin,
            target_rel,
            MAX_UPDATE_PAYLOAD_BYTES,
        )?;
        write_staged_rel_file(&directive.staging_dir, target_rel, &bytes)?;
        staged_files.push(target_rel.to_owned());
        staged_target_rel_path = Some(target_rel.to_owned());

        for ext in [".intoto.jsonl", ".dsse.json"] {
            let sidecar = format!("{target_rel}{ext}");
            if let Ok(sb) = fetch_origin_file(
                pool,
                network_mode,
                proxy,
                tls_pins,
                tls_options,
                now_mono_ms,
                origin,
                &sidecar,
                MAX_UPDATE_METADATA_BYTES,
            ) {
                write_staged_rel_file(&directive.staging_dir, &sidecar, &sb)?;
                staged_files.push(sidecar);
            }
        }
    }

    Ok(StagedUpdateRepoOutcome {
        origin_kind: origin.kind,
        origin_id: origin.id.clone(),
        origin_uri: origin.uri.clone(),
        staging_dir: directive.staging_dir.clone(),
        staged_files,
        staged_target_rel_path,
        staged_delta_rel_path,
        skipped_reason: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn fetch_origin_file(
    pool: &mut WorkerHttpPool,
    network_mode: &NetworkMode,
    proxy: &ProxySelection,
    tls_pins: &crate::tls_pin::TlsPinPolicy,
    tls_options: &crate::tls_pin::TlsTransportOptions,
    now_mono_ms: u64,
    origin: &UpdateOriginSpec,
    rel_path: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, UplinkError> {
    validate_safe_rel_path(rel_path)?;
    if origin.kind == UpdateOriginKind::OfflineBundle {
        let root_str = origin.uri.strip_prefix("dir:").unwrap_or(&origin.uri);
        let root = Path::new(root_str);
        ensure_ancestors_safe(&root.join(rel_path))?;
        let full = root.join(rel_path);
        ensure_not_symlink_if_exists(&full)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        crate::staging_fs::apply_nofollow_flags(&mut opts);
        let file = opts.open(&full).map_err(|e| UplinkError::Io {
            detail: format!("open offline update file `{}`: {e}", full.display()),
        })?;
        let cap = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
        let mut buf = Vec::new();
        file.take(cap)
            .read_to_end(&mut buf)
            .map_err(|e| UplinkError::Io {
                detail: format!("read offline update file `{}`: {e}", full.display()),
            })?;
        if buf.len() > max_bytes {
            return Err(UplinkError::AckUnverified {
                reason: format!("offline file `{rel_path}` exceeds {max_bytes} bytes"),
            });
        }
        return Ok(buf);
    }

    let url = format!(
        "{}/{}",
        origin.uri.trim_end_matches('/'),
        rel_path.trim_start_matches('/')
    );
    let client = pool.client_for_target(
        network_mode,
        proxy,
        &origin.uri,
        &origin.resolved_ips,
        DialPurpose::ArtifactDownload,
        tls_pins,
        tls_options,
        now_mono_ms,
    )?;
    let (status, _hdrs, body) = pool.get_bounded_bytes(&client, &url, max_bytes)?;
    if !status.is_success() {
        return Err(UplinkError::Transport {
            detail: format!("GET `{url}` returned HTTP {}", status.as_u16()),
        });
    }
    Ok(body)
}

fn validate_rel_dir_path(path: &Path) -> Result<(), UplinkError> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(UplinkError::StagingError {
            detail: format!(
                "staging_dir `{}` must be normalized absolute path",
                path.display()
            ),
        });
    }
    Ok(())
}

fn validate_safe_rel_path(rel: &str) -> Result<(), UplinkError> {
    grdr_update::validate_staged_rel_path(rel).map_err(|e| UplinkError::StagingError {
        detail: format!("unsafe update file relative path `{rel}`: {e}"),
    })
}

fn write_staged_rel_file(staging_dir: &Path, rel: &str, bytes: &[u8]) -> Result<(), UplinkError> {
    validate_safe_rel_path(rel)?;
    create_private_dir_components(staging_dir)?;
    grdr_update::ensure_staged_rel_parent_dir(staging_dir, rel).map_err(|e| {
        UplinkError::StagingError {
            detail: format!("unsafe update staging directory for `{rel}`: {e}"),
        }
    })?;
    let target = staging_dir.join(rel);
    ensure_ancestors_safe(&target)?;
    ensure_not_symlink_if_exists(&target)?;
    let tmp = target.with_extension("part");
    ensure_not_symlink_if_exists(&tmp)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    crate::staging_fs::apply_nofollow_flags(&mut opts);
    {
        use std::io::Write as _;
        let mut f = opts.open(&tmp).map_err(|e| UplinkError::Io {
            detail: format!("open update temp file {}: {e}", tmp.display()),
        })?;
        f.write_all(bytes).map_err(|e| UplinkError::Io {
            detail: format!("write update temp file {}: {e}", tmp.display()),
        })?;
        set_private_file_handle_permissions(&f, &tmp)?;
        f.sync_all().map_err(|e| UplinkError::Io {
            detail: format!("sync update temp file {}: {e}", tmp.display()),
        })?;
    }
    std::fs::rename(&tmp, &target).map_err(|e| UplinkError::Io {
        detail: format!("rename update temp file {}: {e}", target.display()),
    })?;
    sync_parent_dir(&target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::OutboundAuth;
    use crate::tls_pin::{TlsPinPolicy, TlsTransportOptions};

    #[test]
    fn resolves_all_four_update_origins_and_stages_offline_and_http_mirrors() {
        let origins = resolve_update_origins(
            &[
                "dir:/media/usb/grdr".to_owned(),
                "https://mirror.corp.example/grdr".to_owned(),
                "server".to_owned(),
                "https://fleet.example.evil/grdr".to_owned(),
            ],
            Some("https://fleet.example"),
            &[],
            &NetworkMode::Standard,
        )
        .expect("resolve origins");

        assert_eq!(origins[0].kind, UpdateOriginKind::OfflineBundle);
        assert_eq!(origins[1].kind, UpdateOriginKind::SiteMirror);
        assert_eq!(origins[2].kind, UpdateOriginKind::ServerMirror);
        assert_eq!(origins[3].kind, UpdateOriginKind::SiteMirror);
        assert!(!origins.iter().any(|o| o.kind == UpdateOriginKind::Vendor));

        let isolated = resolve_update_origins(
            &[],
            None,
            &[],
            &NetworkMode::Isolated {
                allow_list: Vec::new(),
            },
        )
        .expect("resolve isolated");
        assert!(isolated.is_empty());

        let standalone = resolve_update_origins(&[], None, &[], &NetworkMode::Standard)
            .expect("resolve standalone");
        assert!(
            standalone
                .iter()
                .all(|o| o.kind == UpdateOriginKind::Vendor)
                && !standalone.is_empty()
        );

        // 1. Offline dir: staging with zero trust verification in uplink (arbitrary bytes pass straight through).
        let base =
            std::env::temp_dir().join(format!("grdr-uplink-upd-{}", uuid::Uuid::now_v7().simple()));
        let bundle_dir = base.join("bundle");
        let stage_dir = base.join("stage-offline");
        std::fs::create_dir_all(bundle_dir.join("packs")).unwrap();
        std::fs::write(bundle_dir.join("timestamp.json"), b"raw-untrusted-ts").unwrap();
        std::fs::write(bundle_dir.join("snapshot.json"), b"raw-untrusted-snap").unwrap();
        std::fs::write(bundle_dir.join("targets.json"), b"raw-untrusted-targets").unwrap();
        std::fs::write(bundle_dir.join("packs/det.json"), b"raw-pack").unwrap();

        let mut pool = WorkerHttpPool::new().unwrap();
        pool.enable_test_http_loopback();
        let auth = OutboundAuth::default();
        let tls_pins = TlsPinPolicy::default();
        let tls_opts = TlsTransportOptions::default();
        let env = LiveEnv {
            network_mode: &NetworkMode::Standard,
            proxy: &ProxySelection::Direct,
            tls_pins: &tls_pins,
            tls_options: &tls_opts,
            pinned_anchor: None,
            signer: None,
            outbound_auth: &auth,
            device_id: "dev-1",
            now_wall_s: 1_760_000_000,
            now_mono_ms: 1_000,
            protected: false,
        };
        let off_out = poll_and_stage_update(
            &mut pool,
            env,
            &PollUpdateDirective {
                channel: "detection".to_owned(),
                authority: UpdateAuthority::Image,
                paused: false,
                pinned_version: None,
                server_url: None,
                sources: vec![format!("dir:{}", bundle_dir.display())],
                resolved_ips: Vec::new(),
                metadata_files: default_metadata_files(),
                target_rel_path: Some("packs/det.json".to_owned()),
                delta_rel_path: None,
                staging_dir: stage_dir.clone(),
            },
        )
        .expect("offline bundle staging");
        assert_eq!(off_out.origin_kind, UpdateOriginKind::OfflineBundle);
        assert_eq!(
            std::fs::read(stage_dir.join("packs/det.json")).unwrap(),
            b"raw-pack"
        );

        // 2. Authority::Image refuses staging binary channel.
        let img_err = poll_and_stage_update(
            &mut pool,
            env,
            &PollUpdateDirective {
                channel: "binary".to_owned(),
                authority: UpdateAuthority::Image,
                paused: false,
                pinned_version: None,
                server_url: None,
                sources: vec![format!("dir:{}", bundle_dir.display())],
                resolved_ips: Vec::new(),
                metadata_files: default_metadata_files(),
                target_rel_path: None,
                delta_rel_path: None,
                staging_dir: base.join("stage-img"),
            },
        );
        assert!(matches!(img_err, Err(UplinkError::InvalidEndpoint { .. })));

        // 3. Site mirror & Server mirror HTTP GET via WorkerHttpPool.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_thread = std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            for _ in 0..5 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let (code, body): (&str, &[u8]) = if path.ends_with("timestamp.json") {
                    ("200 OK", b"http-ts")
                } else if path.ends_with("snapshot.json") {
                    ("200 OK", b"http-snap")
                } else if path.ends_with("targets.json") {
                    ("200 OK", b"http-targets")
                } else {
                    ("404 Not Found", b"missing")
                };
                let resp = format!(
                    "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.write_all(body);
            }
        });
        let http_stage = base.join("stage-http");
        let http_out = poll_and_stage_update(
            &mut pool,
            env,
            &PollUpdateDirective {
                channel: "binary".to_owned(),
                authority: UpdateAuthority::SelfManaged,
                paused: false,
                pinned_version: None,
                server_url: Some(format!("http://127.0.0.1:{port}")),
                sources: vec![format!("http://127.0.0.1:{port}/v1/updates")],
                resolved_ips: Vec::new(),
                metadata_files: default_metadata_files(),
                target_rel_path: None,
                delta_rel_path: None,
                staging_dir: http_stage.clone(),
            },
        )
        .expect("HTTP mirror poll");
        assert_eq!(http_out.origin_kind, UpdateOriginKind::ServerMirror);
        assert_eq!(
            std::fs::read(http_stage.join("targets.json")).unwrap(),
            b"http-targets"
        );

        let _ = srv_thread.join();
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
#[path = "update_lane_security_tests.rs"]
mod security_tests;
