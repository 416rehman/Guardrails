// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Upstream readers for `grdr server mirror sync`: a directory tree, a mirror export archive, or an
//! anonymous HTTP(S) static host.
//! Mirrors are untrusted: callers verify every byte read here against signed TUF metadata.

use std::collections::BTreeMap;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use grdr_wire::dialer::is_non_public_ip;
use reqwest::StatusCode;
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use url::Url;

use crate::airgap::AirgapCliError;
use crate::airgap_limits::airgap_limits;
use crate::egress::{NetworkMode, check_destination_allowed, parse_endpoint_host_port};
use crate::fs_safe::{open_regular_read, path_exists_nofollow, read_bounded_regular};
use crate::tar_archive::{list_archive_members, validate_archive_rel_path};

const USER_AGENT: &str = concat!("grdr-mirror/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorHttpPolicy {
    pub network_mode: NetworkMode,
    pub allow_patterns: Vec<String>,
    #[cfg(test)]
    pub allow_loopback_for_tests: bool,
}

/// Where one member's payload sits inside a mirror export file.
#[derive(Debug, Clone, Copy)]
pub struct ArchiveMember {
    offset: u64,
    size: u64,
}

pub enum MirrorOrigin {
    Directory(PathBuf),
    /// A mirror export file, indexed once and read member by member on demand.
    Archive {
        path: PathBuf,
        members: BTreeMap<String, ArchiveMember>,
    },
    Http {
        base: Url,
        timeout: Duration,
        policy: MirrorHttpPolicy,
        max_redirect_hops: usize,
    },
}

struct ValidatedHttpTarget {
    host: String,
    addrs: Vec<SocketAddr>,
}

impl Default for MirrorHttpPolicy {
    fn default() -> Self {
        Self {
            network_mode: NetworkMode::Standard,
            allow_patterns: Vec::new(),
            #[cfg(test)]
            allow_loopback_for_tests: false,
        }
    }
}

#[cfg(test)]
impl MirrorHttpPolicy {
    pub fn loopback_for_tests() -> Self {
        Self {
            network_mode: NetworkMode::Standard,
            allow_patterns: Vec::new(),
            allow_loopback_for_tests: true,
        }
    }
}

impl MirrorOrigin {
    pub fn open_with_policy(
        spec: &str,
        http_timeout: Duration,
        policy: MirrorHttpPolicy,
    ) -> Result<Self, AirgapCliError> {
        if spec.starts_with("https://") || spec.starts_with("http://") {
            return Self::open_http(spec, http_timeout, policy);
        }
        if spec.contains("://") {
            return Err(AirgapCliError::InvalidInput(format!(
                "unsupported mirror origin URL scheme: `{spec}`"
            )));
        }
        match std::fs::symlink_metadata(spec) {
            Ok(meta) if meta.file_type().is_symlink() => Err(AirgapCliError::Io {
                path: spec.to_owned(),
                detail: "symlinks are refused as mirror origins".into(),
            }),
            Ok(meta) if meta.is_file() => Self::open_archive(spec),
            Ok(_) => Ok(Self::Directory(PathBuf::from(spec))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok(Self::Directory(PathBuf::from(spec)))
            }
            Err(err) => Err(AirgapCliError::Io {
                path: spec.to_owned(),
                detail: err.to_string(),
            }),
        }
    }

    fn open_archive(spec: &str) -> Result<Self, AirgapCliError> {
        let path = PathBuf::from(spec);
        let headers = list_archive_members(&path)
            .map_err(|e| AirgapCliError::InvalidInput(format!("mirror export `{spec}`: {e}")))?;
        let members = headers
            .into_iter()
            .map(|h| {
                (
                    h.path,
                    ArchiveMember {
                        offset: h.data_offset,
                        size: h.size,
                    },
                )
            })
            .collect();
        Ok(Self::Archive { path, members })
    }

    fn open_http(
        spec: &str,
        http_timeout: Duration,
        policy: MirrorHttpPolicy,
    ) -> Result<Self, AirgapCliError> {
        let base = Url::parse(spec)
            .map_err(|e| AirgapCliError::InvalidInput(format!("invalid mirror origin URL: {e}")))?;
        let _ = validate_http_url_syntax(&base, &policy)?;
        let _ = parse_endpoint_host_port(spec)
            .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
        let max_redirect_hops = airgap_limits()?.max_mirror_redirect_hops;
        Ok(Self::Http {
            base,
            timeout: http_timeout,
            policy,
            max_redirect_hops,
        })
    }

    pub fn read_required(&self, rel: &str, max_bytes: u64) -> Result<Vec<u8>, AirgapCliError> {
        self.read(rel, max_bytes)?
            .ok_or_else(|| AirgapCliError::Io {
                path: self.describe(rel),
                detail: "not found at mirror origin".into(),
            })
    }

    pub fn read(&self, rel: &str, max_bytes: u64) -> Result<Option<Vec<u8>>, AirgapCliError> {
        validate_archive_rel_path(rel).map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
        match self {
            Self::Directory(root) => read_directory(root, rel, max_bytes),
            Self::Archive { path, members } => read_archive(path, members, rel, max_bytes),
            Self::Http {
                base,
                timeout,
                policy,
                max_redirect_hops,
            } => read_http(base, *timeout, policy, *max_redirect_hops, rel, max_bytes),
        }
    }

    fn describe(&self, rel: &str) -> String {
        match self {
            Self::Directory(root) => rel
                .split('/')
                .fold(root.clone(), |acc, seg| acc.join(seg))
                .display()
                .to_string(),
            Self::Archive { path, .. } => format!("{}!{rel}", path.display()),
            Self::Http { base, .. } => format!("{}/{rel}", base.as_str().trim_end_matches('/')),
        }
    }
}

fn is_blocked_ip(ip: IpAddr, policy: &MirrorHttpPolicy) -> bool {
    #[cfg(test)]
    if policy.allow_loopback_for_tests && ip.is_loopback() {
        return false;
    }
    #[cfg(not(test))]
    let _ = policy;
    is_non_public_ip(ip)
}

fn is_forbidden_hostname(host: &str, policy: &MirrorHttpPolicy) -> bool {
    #[cfg(test)]
    if policy.allow_loopback_for_tests && (host == "localhost" || host.ends_with(".localhost")) {
        return false;
    }
    #[cfg(not(test))]
    let _ = policy;
    matches!(
        host,
        "localhost"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || host.ends_with(".localhost")
        || host.ends_with(".local")
}

fn validate_http_url_syntax(
    url: &Url,
    policy: &MirrorHttpPolicy,
) -> Result<(String, u16), AirgapCliError> {
    if url.scheme() != "https" && url.scheme() != "http" {
        return Err(AirgapCliError::InvalidInput(format!(
            "mirror origin URL scheme `{}` is forbidden; use http or https",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AirgapCliError::InvalidInput(
            "mirror origin must be anonymous: remove credentials from the URL".into(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AirgapCliError::InvalidInput(
            "mirror origin URL must not carry a query or fragment".into(),
        ));
    }
    let (host, port) = parse_endpoint_host_port(url.as_str())
        .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    if port == 0 {
        return Err(AirgapCliError::InvalidInput(
            "mirror origin URL port must be 1..=65535".into(),
        ));
    }
    check_destination_allowed(
        policy.network_mode,
        &policy.allow_patterns,
        &host,
        "updates.mirrors",
    )
    .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    if is_forbidden_hostname(&host, policy) {
        return Err(AirgapCliError::InvalidInput(format!(
            "mirror origin host `{host}` is forbidden by egress SSRF guard"
        )));
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_blocked_ip(ip, policy)
    {
        return Err(AirgapCliError::InvalidInput(format!(
            "mirror origin address `{ip}` is forbidden by egress SSRF guard"
        )));
    }
    Ok((host, port))
}

fn resolve_and_validate_http_target(
    url: &Url,
    policy: &MirrorHttpPolicy,
    require_https: bool,
) -> Result<ValidatedHttpTarget, AirgapCliError> {
    if require_https && url.scheme() != "https" {
        return Err(AirgapCliError::InvalidInput(
            "mirror origin redirect attempted https to http downgrade".into(),
        ));
    }
    let (host, port) = validate_http_url_syntax(url, policy)?;
    let resolved: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| AirgapCliError::Io {
                path: url.to_string(),
                detail: format!("DNS resolution failed for `{host}`: {e}"),
            })?
            .collect()
    };
    if resolved.is_empty() {
        return Err(AirgapCliError::Io {
            path: url.to_string(),
            detail: format!("DNS resolution returned no addresses for `{host}`"),
        });
    }
    for addr in &resolved {
        if is_blocked_ip(addr.ip(), policy) {
            return Err(AirgapCliError::InvalidInput(format!(
                "mirror origin `{host}` resolved to forbidden non-public address `{}`",
                addr.ip()
            )));
        }
    }
    Ok(ValidatedHttpTarget {
        host,
        addrs: resolved,
    })
}

fn read_archive(
    archive: &Path,
    members: &BTreeMap<String, ArchiveMember>,
    rel: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, AirgapCliError> {
    let Some(member) = members.get(rel) else {
        return Ok(None);
    };
    let label = format!("{}!{rel}", archive.display());
    if member.size > max_bytes {
        return Err(AirgapCliError::Io {
            path: label,
            detail: format!("entry exceeds bound {max_bytes}"),
        });
    }
    let io_err = |detail: String| AirgapCliError::Io {
        path: label.clone(),
        detail,
    };
    let mut file = open_regular_read(archive).map_err(|e| io_err(e.to_string()))?;
    file.seek(SeekFrom::Start(member.offset))
        .map_err(|e| io_err(e.to_string()))?;
    let mut bytes = Vec::new();
    file.take(member.size)
        .read_to_end(&mut bytes)
        .map_err(|e| io_err(e.to_string()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != member.size {
        return Err(io_err("archive shrank after it was indexed".into()));
    }
    Ok(Some(bytes))
}

fn read_directory(
    root: &Path,
    rel: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, AirgapCliError> {
    let path = rel
        .split('/')
        .fold(root.to_path_buf(), |acc, seg| acc.join(seg));
    if !path_exists_nofollow(&path).map_err(|e| AirgapCliError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })? {
        return Ok(None);
    }
    read_bounded_regular(&path, max_bytes)
        .map(Some)
        .map_err(|e| AirgapCliError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        })
}

fn read_http(
    base: &Url,
    timeout: Duration,
    policy: &MirrorHttpPolicy,
    max_redirect_hops: usize,
    rel: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, AirgapCliError> {
    let mut current = base.clone();
    current
        .path_segments_mut()
        .map_err(|()| AirgapCliError::InvalidInput("mirror origin URL cannot be a base".into()))?
        .pop_if_empty()
        .extend(rel.split('/'));
    let mut saw_https = current.scheme() == "https";

    for hop in 0..=max_redirect_hops {
        let target = resolve_and_validate_http_target(&current, policy, saw_https)?;
        let mut builder = Client::builder()
            .timeout(timeout)
            .user_agent(USER_AGENT)
            .no_proxy()
            .redirect(Policy::none())
            .https_only(current.scheme() == "https");
        if target.host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(&target.host, &target.addrs);
        }
        let client = builder
            .build()
            .map_err(|e| AirgapCliError::InvalidInput(format!("mirror HTTP client: {e}")))?;

        let io_err = |detail: String| AirgapCliError::Io {
            path: current.to_string(),
            detail,
        };
        let response = client
            .get(current.clone())
            .send()
            .map_err(|e| io_err(e.to_string()))?;
        let status = response.status();
        if status.is_redirection() {
            if hop >= max_redirect_hops {
                return Err(io_err("too many redirects".into()));
            }
            let loc = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| io_err("redirect response missing valid Location header".into()))?;
            let next = current
                .join(loc)
                .map_err(|e| AirgapCliError::InvalidInput(format!("invalid redirect URL: {e}")))?;
            saw_https = saw_https || current.scheme() == "https";
            current = next;
            continue;
        }
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(io_err(format!("unexpected HTTP status {status}")));
        }
        if response.content_length().is_some_and(|len| len > max_bytes) {
            return Err(io_err(format!("response exceeds bound {max_bytes}")));
        }
        let mut body = Vec::new();
        response
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut body)
            .map_err(|e| io_err(e.to_string()))?;
        if u64::try_from(body.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(io_err(format!("response exceeds bound {max_bytes}")));
        }
        return Ok(Some(body));
    }
    Err(AirgapCliError::Io {
        path: current.to_string(),
        detail: "too many redirects".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;

    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    struct StaticServer {
        origin: String,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl StaticServer {
        fn start(root: PathBuf) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = format!("http://{}/site", listener.local_addr().unwrap());
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&stop);
            let handle = std::thread::spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    stream.set_nonblocking(false).unwrap();
                    let mut request_line = String::new();
                    BufReader::new(stream.try_clone().unwrap())
                        .read_line(&mut request_line)
                        .unwrap();
                    let target = request_line.split_whitespace().nth(1).unwrap_or("/");
                    let rel = target.strip_prefix("/site/").unwrap_or("");
                    let reply = match std::fs::read(root.join(rel)) {
                        Ok(body) => {
                            let mut out = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            )
                            .into_bytes();
                            out.extend(body);
                            out
                        }
                        Err(_) => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    };
                    stream.write_all(&reply).unwrap();
                }
            });
            Self {
                origin,
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for StaticServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                handle.join().unwrap();
            }
        }
    }

    fn fixture_tree() -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("grdr-origin-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(root.join("tuf")).unwrap();
        std::fs::write(root.join("tuf/timestamp.json"), b"{\"v\":1}").unwrap();
        root
    }

    #[test]
    fn http_and_directory_origins_return_identical_bytes() {
        let root = fixture_tree();
        let server = StaticServer::start(root.clone());
        let http = MirrorOrigin::open_with_policy(
            &server.origin,
            TEST_TIMEOUT,
            MirrorHttpPolicy::loopback_for_tests(),
        )
        .unwrap();
        let dir = MirrorOrigin::open_with_policy(
            root.to_str().unwrap(),
            TEST_TIMEOUT,
            MirrorHttpPolicy::default(),
        )
        .unwrap();
        assert_eq!(
            http.read_required("tuf/timestamp.json", 1024).unwrap(),
            dir.read_required("tuf/timestamp.json", 1024).unwrap()
        );
        assert!(http.read("tuf/binaries.json", 1024).unwrap().is_none());
        assert!(dir.read("tuf/binaries.json", 1024).unwrap().is_none());
        drop(server);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn oversized_http_body_is_refused() {
        let root = fixture_tree();
        let server = StaticServer::start(root.clone());
        let http = MirrorOrigin::open_with_policy(
            &server.origin,
            TEST_TIMEOUT,
            MirrorHttpPolicy::loopback_for_tests(),
        )
        .unwrap();
        let err = http.read("tuf/timestamp.json", 3).unwrap_err();
        assert!(err.to_string().contains("exceeds bound"), "{err}");
        drop(server);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn credentials_queries_and_traversal_are_refused() {
        for spec in [
            "https://user:secret@mirror.example/tuf",
            "https://mirror.example/tuf?token=1",
            "https://mirror.example/tuf#frag",
            "http://169.254.169.254/latest/meta-data",
            "http://127.0.0.1:8080/site",
            "http://10.0.0.1/site",
            "http://[::ffff:127.0.0.1]/site",
            "http://[fd00::1]/site",
            "http://localhost/site",
            "file:///etc/passwd",
        ] {
            assert!(
                MirrorOrigin::open_with_policy(spec, TEST_TIMEOUT, MirrorHttpPolicy::default())
                    .is_err(),
                "{spec}"
            );
        }
        let isolated = MirrorHttpPolicy {
            network_mode: NetworkMode::Isolated,
            allow_patterns: vec![".corp.example".into()],
            allow_loopback_for_tests: false,
        };
        assert!(
            MirrorOrigin::open_with_policy(
                "https://outside.example/tuf",
                TEST_TIMEOUT,
                isolated.clone()
            )
            .is_err()
        );
        assert!(
            MirrorOrigin::open_with_policy(
                "https://mirror.corp.example/tuf",
                TEST_TIMEOUT,
                isolated
            )
            .is_ok()
        );
        let dir =
            MirrorOrigin::open_with_policy("mirror", TEST_TIMEOUT, MirrorHttpPolicy::default())
                .unwrap();
        assert!(dir.read("../escape", 8).is_err());
        assert!(dir.read("tuf/../../escape", 8).is_err());
    }

    #[test]
    fn redirect_to_ssrf_target_or_disallowed_scheme_is_refused() {
        for location in [
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.1/internal",
            "file:///etc/passwd",
            "https://user:pass@mirror.example/tuf",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = format!("http://{}/site", listener.local_addr().unwrap());
            let loc = location.to_owned();
            let handle = std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req = String::new();
                    let _ = BufReader::new(stream.try_clone().unwrap()).read_line(&mut req);
                    let reply = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(reply.as_bytes());
                }
            });
            let http = MirrorOrigin::open_with_policy(
                &origin,
                TEST_TIMEOUT,
                MirrorHttpPolicy::loopback_for_tests(),
            )
            .unwrap();
            assert!(
                http.read("tuf/timestamp.json", 1024).is_err(),
                "redirect to `{location}` must be refused"
            );
            handle.join().unwrap();
        }
    }

    use crate::airgap::airgap_s31_mirror::{SignedOrigin, signed_origin};

    fn sync_args(
        from: String,
        fixture: &SignedOrigin,
        mirror: PathBuf,
    ) -> crate::airgap::airgap_mirror::MirrorSyncArgs {
        crate::airgap::airgap_mirror::MirrorSyncArgs {
            from,
            http_timeout_secs: Some(10),
            mirror_dir: mirror,
            root: Some(fixture.root_path.clone()),
            expected_root_fingerprint: Some(fixture.root_fingerprint.clone()),
            deployment_root: None,
            freshness: None,
            platforms: Vec::new(),
            all: true,
            network_mode: NetworkMode::Standard,
            allow: Vec::new(),
            json: false,
        }
    }

    #[test]
    fn mirror_sync_over_http_converges_and_reuses_immutable_targets() {
        use crate::airgap::airgap_mirror_sync::run_mirror_sync_with_policy;
        let work = fixture_tree();
        let fixture = signed_origin(&work, 3).unwrap();
        let server = StaticServer::start(fixture.origin.clone());
        let args = sync_args(server.origin.clone(), &fixture, fixture.mirror.clone());
        let first =
            run_mirror_sync_with_policy(&args, MirrorHttpPolicy::loopback_for_tests()).unwrap();
        assert!(first.active_snapshot_committed && first.convergence.fully_converged);
        assert_eq!((first.synced_files, first.cache_hits_immutable), (3, 0));
        let second =
            run_mirror_sync_with_policy(&args, MirrorHttpPolicy::loopback_for_tests()).unwrap();
        assert_eq!((second.synced_files, second.cache_hits_immutable), (0, 3));
        drop(server);
        let _ = std::fs::remove_dir_all(&work);
    }

    #[test]
    fn mirror_export_archive_imports_into_a_second_mirror() {
        use crate::airgap::airgap_mirror::{
            MirrorExportArgs, MirrorKindCli, run_mirror_export, run_mirror_sync,
        };
        let work = fixture_tree();
        let fixture = signed_origin(&work, 2).unwrap();
        let first = sync_args(
            fixture.origin.display().to_string(),
            &fixture,
            fixture.mirror.clone(),
        );
        run_mirror_sync(&first).unwrap();
        let export = work.join("content.tar");
        run_mirror_export(&MirrorExportArgs {
            mirror_dir: fixture.mirror.clone(),
            out: export.clone(),
            kind: MirrorKindCli::Content,
            base: None,
            split_bytes: None,
            json: false,
        })
        .unwrap();
        let second_mirror = work.join("mirror-2");
        let imported = run_mirror_sync(&sync_args(
            export.display().to_string(),
            &fixture,
            second_mirror,
        ))
        .unwrap();
        assert!(imported.active_snapshot_committed);
        assert_eq!(imported.synced_files, 2);
        let _ = std::fs::remove_dir_all(&work);
    }

    fn plan(
        release: &str,
        generation: u64,
        status: grdr_update::ReleasePublishStatus,
        reason: &str,
    ) -> grdr_update::SignedRolloutPlan {
        grdr_update::SignedRolloutPlan {
            release_id: release.into(),
            generation,
            open_at: jiff::Timestamp::now(),
            ramp_window_secs: 60,
            rate_scale_bps: 10_000,
            self_hosted_min_delay_hours: 0,
            self_hosted_jitter_hours: 0,
            active_ring_index: 0,
            rings: Vec::new(),
            publish_status: status,
            halted_reason: Some(reason.into()),
            yanked: None,
        }
    }

    #[test]
    fn rollout_plan_must_be_signed_and_listed_by_the_snapshot() {
        use crate::airgap::airgap_mirror::run_mirror_sync;
        use grdr_update::{ReleasePublishStatus, sign_metadata};

        let work = fixture_tree();
        let fixture = signed_origin(&work, 1).unwrap();
        let args = sync_args(
            fixture.origin.display().to_string(),
            &fixture,
            fixture.mirror.clone(),
        );
        let active = plan("rel", 1, ReleasePublishStatus::Active, "");

        fixture.publish(1, None).unwrap();
        let outsider = grdr_crypto::SigningKeypair::generate().unwrap();
        std::fs::write(
            fixture.origin.join("tuf/rollout.json"),
            serde_json::to_vec(&sign_metadata(active.clone(), &[&fixture.keys[0]]).unwrap())
                .unwrap(),
        )
        .unwrap();
        let unlisted = run_mirror_sync(&args).unwrap_err().to_string();
        assert!(
            unlisted.contains("does not list rollout.json"),
            "{unlisted}"
        );

        fixture.publish(2, Some(&active)).unwrap();
        std::fs::write(
            fixture.origin.join("tuf/rollout.json"),
            serde_json::to_vec(&sign_metadata(active.clone(), &[&outsider]).unwrap()).unwrap(),
        )
        .unwrap();
        assert!(
            run_mirror_sync(&args).is_err(),
            "a plan the Rollout role did not sign"
        );
        assert!(!fixture.mirror.join("tuf/rollout.json").exists());

        fixture.publish(3, Some(&active)).unwrap();
        run_mirror_sync(&args).unwrap();
        assert!(fixture.mirror.join("tuf/rollout.json").is_file());
        let _ = std::fs::remove_dir_all(&work);
    }

    #[test]
    fn an_older_valid_rollout_plan_cannot_replace_a_halt() {
        use crate::airgap::airgap_mirror::run_mirror_sync;
        use grdr_update::ReleasePublishStatus::{Active, Halted};

        let work = fixture_tree();
        let fixture = signed_origin(&work, 1).unwrap();
        let args = sync_args(
            fixture.origin.display().to_string(),
            &fixture,
            fixture.mirror.clone(),
        );
        fixture
            .publish(2, Some(&plan("rel", 1, Active, "")))
            .unwrap();
        run_mirror_sync(&args).unwrap();
        fixture
            .publish(3, Some(&plan("rel", 2, Halted, "regression")))
            .unwrap();
        run_mirror_sync(&args).unwrap();

        fixture
            .publish(4, Some(&plan("rel", 1, Active, "")))
            .unwrap();
        let replay = run_mirror_sync(&args).unwrap_err().to_string();
        assert!(replay.contains("rollout::rel"), "{replay}");

        fixture
            .publish(5, Some(&plan("rel", 2, Active, "swapped")))
            .unwrap();
        let swapped = run_mirror_sync(&args).unwrap_err().to_string();
        assert!(swapped.contains("reuses generation 2"), "{swapped}");

        fixture
            .publish(6, Some(&plan("rel", 3, Active, "")))
            .unwrap();
        run_mirror_sync(&args).unwrap();
        let _ = std::fs::remove_dir_all(&work);
    }

    #[test]
    fn a_snapshot_without_a_rollout_entry_clears_the_mirrors_old_plan() {
        use crate::airgap::airgap_mirror::run_mirror_sync;
        use grdr_update::ReleasePublishStatus::Active;

        let work = fixture_tree();
        let fixture = signed_origin(&work, 1).unwrap();
        let args = sync_args(
            fixture.origin.display().to_string(),
            &fixture,
            fixture.mirror.clone(),
        );
        fixture
            .publish(2, Some(&plan("rel", 1, Active, "")))
            .unwrap();
        run_mirror_sync(&args).unwrap();
        assert!(fixture.mirror.join("tuf/rollout.json").is_file());

        std::fs::remove_file(fixture.origin.join("tuf/rollout.json")).unwrap();
        fixture.publish(3, None).unwrap();
        run_mirror_sync(&args).unwrap();
        assert!(!fixture.mirror.join("tuf/rollout.json").exists());

        fixture.publish(4, None).unwrap();
        run_mirror_sync(&args).unwrap();
        let _ = std::fs::remove_dir_all(&work);
    }

    #[test]
    fn an_origin_that_withholds_a_listed_binaries_file_is_refused() {
        use crate::airgap::airgap_mirror::run_mirror_sync;
        use grdr_update::TufRole;

        let work = fixture_tree();
        let fixture = signed_origin(&work, 1).unwrap();
        let args = sync_args(
            fixture.origin.display().to_string(),
            &fixture,
            fixture.mirror.clone(),
        );
        run_mirror_sync(&args).unwrap();
        let held = fixture.mirror.join("tuf/binaries.json");
        std::fs::write(&held, b"{}").unwrap();

        fixture
            .publish_listing(2, None, &[TufRole::Binaries])
            .unwrap();
        let refused = run_mirror_sync(&args).unwrap_err().to_string();
        assert!(refused.contains("lists binaries.json"), "{refused}");
        assert_eq!(std::fs::read(&held).unwrap(), b"{}");
        let _ = std::fs::remove_dir_all(&work);
    }

    #[test]
    fn partial_sync_failure_during_root_rotation_preserves_watermarks_and_rejects_rollback() {
        use crate::airgap::airgap_mirror::run_mirror_sync;
        use grdr_crypto::SigningKeypair;
        use grdr_model::SigningKeypairExt as _;
        use grdr_update::{RootKeyRole, RootMetadata, SignedMetadata, TufRole, sign_metadata};

        let work = fixture_tree();
        let fixture = signed_origin(&work, 2).unwrap();
        let mut args = sync_args(
            fixture.origin.display().to_string(),
            &fixture,
            fixture.mirror.clone(),
        );
        fixture.publish(5, None).unwrap();
        run_mirror_sync(&args).unwrap();

        let mut bad_fp = args.clone();
        bad_fp.expected_root_fingerprint = Some("fp_mismatch".into());
        assert!(run_mirror_sync(&bad_fp).is_err());

        // Rotate origin root v1 -> v2 with new online key, publish v2 targets with a missing file.
        let mut root_v2: RootMetadata = serde_json::from_slice::<SignedMetadata<RootMetadata>>(
            &std::fs::read(&fixture.root_path).unwrap(),
        )
        .unwrap()
        .signed;
        let new_online = SigningKeypair::generate().unwrap();
        root_v2.version = 2;
        root_v2
            .keys
            .insert(new_online.key_id().to_owned(), new_online.public_info());
        let new_role = RootKeyRole {
            key_ids: vec![new_online.key_id().to_owned()],
            threshold: 1,
        };
        root_v2.roles.insert(TufRole::Timestamp, new_role.clone());
        root_v2.roles.insert(TufRole::Snapshot, new_role.clone());
        root_v2.roles.insert(TufRole::Targets, new_role);
        let signed_v2 = sign_metadata(root_v2, &[&fixture.keys[0]]).unwrap();
        let v2_fp = crate::airgap::airgap_bundle_tuf::root_fingerprint(&signed_v2.signed).unwrap();

        let partial_origin = work.join("partial-origin");
        std::fs::create_dir_all(partial_origin.join("tuf")).unwrap();
        std::fs::write(
            partial_origin.join("tuf/root.json"),
            serde_json::to_vec(&signed_v2).unwrap(),
        )
        .unwrap();
        let missing_desc = grdr_update::TargetDescriptor {
            role: TufRole::ContentPolicy,
            pack_kind: grdr_update::PackKind::SchemaPolicy,
            signer_class: grdr_update::SignerClass::ProjectContent,
            version: "2.0.0".into(),
            generation: 1,
            sha256: grdr_update::canonical_sha256(b"never-served"),
            length: 12,
        };
        crate::airgap::airgap_s31_mirror::write_mirror_tuf_meta(
            &partial_origin,
            &[&new_online],
            signed_v2.signed.expires,
            1,
            BTreeMap::from([("p/missing.json".into(), missing_desc)]),
        )
        .unwrap();

        args.from = partial_origin.display().to_string();
        args.root = None;
        args.expected_root_fingerprint = Some(v2_fp);
        assert!(
            run_mirror_sync(&args).is_err(),
            "missing target during root rotation must fail"
        );

        // Previous v1 root and v5 watermarks must remain intact: a v1 rollback at version 1 fails.
        fixture.publish(1, None).unwrap();
        args.from = fixture.origin.display().to_string();
        args.expected_root_fingerprint = Some(fixture.root_fingerprint.clone());
        assert!(
            run_mirror_sync(&args).is_err(),
            "watermark must NOT have been zeroed by failed partial rotation sync"
        );
        let _ = std::fs::remove_dir_all(&work);
    }

    #[test]
    fn tampered_cache_and_missing_listed_rollout_fail_closed_in_sync_export_and_import() {
        use crate::airgap::airgap_mirror::{
            MirrorExportArgs, MirrorKindCli, run_mirror_export, run_mirror_sync,
        };
        use crate::airgap::airgap_update_import::refuse_halted_release;
        use grdr_update::ReleasePublishStatus::Halted;

        let work = fixture_tree();
        let fixture = signed_origin(&work, 1).unwrap();
        let args = sync_args(
            fixture.origin.display().to_string(),
            &fixture,
            fixture.mirror.clone(),
        );
        fixture
            .publish(2, Some(&plan("b@1.0.0", 1, Halted, "halt")))
            .unwrap();
        run_mirror_sync(&args).unwrap();

        // Removing tuf/rollout.json when signed snapshot lists TufRole::Rollout must fail closed.
        let rollout_file = fixture.mirror.join("tuf/rollout.json");
        let saved_rollout = std::fs::read(&rollout_file).unwrap();
        std::fs::remove_file(&rollout_file).unwrap();
        assert!(
            run_mirror_export(&MirrorExportArgs {
                mirror_dir: fixture.mirror.clone(),
                out: work.join("exp.tar"),
                kind: MirrorKindCli::Metadata,
                base: None,
                split_bytes: None,
                json: false,
            })
            .is_err(),
            "mirror export must refuse missing rollout.json listed in snapshot"
        );
        let root_meta: grdr_update::SignedMetadata<grdr_update::RootMetadata> =
            serde_json::from_slice(&std::fs::read(&fixture.root_path).unwrap()).unwrap();
        assert!(
            refuse_halted_release(
                &fixture.mirror,
                "b",
                "1.0.0",
                &root_meta,
                jiff::Timestamp::now()
            )
            .is_err(),
            "refuse_halted_release must fail closed when snapshot lists missing rollout.json"
        );
        std::fs::write(&rollout_file, saved_rollout).unwrap();

        // Tampering with a cached target on disk must fail both mirror sync and mirror export.
        let target_dir = fixture.mirror.join("targets/p");
        let cached_file = std::fs::read_dir(&target_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        std::fs::write(&cached_file, b"tampered-bytes").unwrap();
        assert!(
            run_mirror_sync(&args).is_err(),
            "mirror sync must detect tampered cached target"
        );
        assert!(
            run_mirror_export(&MirrorExportArgs {
                mirror_dir: fixture.mirror.clone(),
                out: work.join("exp2.tar"),
                kind: MirrorKindCli::Content,
                base: None,
                split_bytes: None,
                json: false,
            })
            .is_err(),
            "mirror export must detect tampered target on disk"
        );
        let _ = std::fs::remove_dir_all(&work);
    }
}
