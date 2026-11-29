// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Upstream readers for `grdr server mirror sync`: a directory tree, a mirror export archive, or an
//! anonymous HTTP(S) static host.
//! Mirrors are untrusted: callers verify every byte read here against signed TUF metadata.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use url::Url;

use crate::airgap::AirgapCliError;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::read_bounded_regular;
use crate::tar_archive::{read_tar_file, validate_archive_rel_path};

const USER_AGENT: &str = concat!("grdr-mirror/", env!("CARGO_PKG_VERSION"));

pub enum MirrorOrigin {
    Directory(PathBuf),
    Archive {
        label: String,
        files: BTreeMap<String, Vec<u8>>,
    },
    Http {
        base: Url,
        client: Client,
    },
}

impl MirrorOrigin {
    pub fn open(spec: &str, http_timeout: Duration) -> Result<Self, AirgapCliError> {
        if spec.starts_with("https://") || spec.starts_with("http://") {
            return Self::open_http(spec, http_timeout);
        }
        if std::fs::metadata(spec).is_ok_and(|meta| meta.is_file()) {
            return Self::open_archive(spec);
        }
        Ok(Self::Directory(PathBuf::from(spec)))
    }

    fn open_archive(spec: &str) -> Result<Self, AirgapCliError> {
        let entries = read_tar_file(Path::new(spec))
            .map_err(|e| AirgapCliError::InvalidInput(format!("mirror export `{spec}`: {e}")))?;
        Ok(Self::Archive {
            label: spec.to_owned(),
            files: entries.into_iter().map(|e| (e.path, e.bytes)).collect(),
        })
    }

    fn open_http(spec: &str, http_timeout: Duration) -> Result<Self, AirgapCliError> {
        let base = Url::parse(spec)
            .map_err(|e| AirgapCliError::InvalidInput(format!("invalid mirror origin URL: {e}")))?;
        if !base.username().is_empty() || base.password().is_some() {
            return Err(AirgapCliError::InvalidInput(
                "mirror origin must be anonymous: remove credentials from the URL".into(),
            ));
        }
        if base.query().is_some() || base.fragment().is_some() {
            return Err(AirgapCliError::InvalidInput(
                "mirror origin URL must not carry a query or fragment".into(),
            ));
        }
        let client = Client::builder()
            .timeout(http_timeout)
            .user_agent(USER_AGENT)
            .redirect(redirect_policy(airgap_limits()?.max_mirror_redirect_hops))
            .build()
            .map_err(|e| AirgapCliError::InvalidInput(format!("mirror HTTP client: {e}")))?;
        Ok(Self::Http { base, client })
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
            Self::Archive { label, files } => read_archive(label, files, rel, max_bytes),
            Self::Http { base, client } => read_http(base, client, rel, max_bytes),
        }
    }

    fn describe(&self, rel: &str) -> String {
        match self {
            Self::Directory(root) => rel
                .split('/')
                .fold(root.clone(), |acc, seg| acc.join(seg))
                .display()
                .to_string(),
            Self::Archive { label, .. } => format!("{label}!{rel}"),
            Self::Http { base, .. } => format!("{}/{rel}", base.as_str().trim_end_matches('/')),
        }
    }
}

fn redirect_policy(max_hops: usize) -> Policy {
    Policy::custom(move |attempt| {
        if attempt.previous().len() >= max_hops {
            return attempt.error("too many redirects");
        }
        let downgrades_https = attempt.url().scheme() != "https"
            && attempt
                .previous()
                .iter()
                .any(|prev| prev.scheme() == "https");
        if downgrades_https {
            attempt.stop()
        } else {
            attempt.follow()
        }
    })
}

fn read_archive(
    label: &str,
    files: &BTreeMap<String, Vec<u8>>,
    rel: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, AirgapCliError> {
    let Some(bytes) = files.get(rel) else {
        return Ok(None);
    };
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(AirgapCliError::Io {
            path: format!("{label}!{rel}"),
            detail: format!("entry exceeds bound {max_bytes}"),
        });
    }
    Ok(Some(bytes.clone()))
}

fn read_directory(
    root: &Path,
    rel: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, AirgapCliError> {
    let path = rel
        .split('/')
        .fold(root.to_path_buf(), |acc, seg| acc.join(seg));
    if std::fs::symlink_metadata(&path).is_err() {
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
    client: &Client,
    rel: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, AirgapCliError> {
    let mut url = base.clone();
    url.path_segments_mut()
        .map_err(|()| AirgapCliError::InvalidInput("mirror origin URL cannot be a base".into()))?
        .pop_if_empty()
        .extend(rel.split('/'));
    let io_err = |detail: String| AirgapCliError::Io {
        path: url.to_string(),
        detail,
    };
    let response = client
        .get(url.clone())
        .send()
        .map_err(|e| io_err(e.to_string()))?;
    let status = response.status();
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
    Ok(Some(body))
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
        let http = MirrorOrigin::open(&server.origin, TEST_TIMEOUT).unwrap();
        let dir = MirrorOrigin::open(root.to_str().unwrap(), TEST_TIMEOUT).unwrap();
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
        let http = MirrorOrigin::open(&server.origin, TEST_TIMEOUT).unwrap();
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
        ] {
            assert!(MirrorOrigin::open(spec, TEST_TIMEOUT).is_err(), "{spec}");
        }
        let dir = MirrorOrigin::open("mirror", TEST_TIMEOUT).unwrap();
        assert!(dir.read("../escape", 8).is_err());
        assert!(dir.read("tuf/../../escape", 8).is_err());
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
            json: false,
        }
    }

    #[test]
    fn mirror_sync_over_http_converges_and_reuses_immutable_targets() {
        use crate::airgap::airgap_mirror::run_mirror_sync;
        let work = fixture_tree();
        let fixture = signed_origin(&work, 3).unwrap();
        let server = StaticServer::start(fixture.origin.clone());
        let args = sync_args(server.origin.clone(), &fixture, fixture.mirror.clone());
        let first = run_mirror_sync(&args).unwrap();
        assert!(first.active_snapshot_committed && first.convergence.fully_converged);
        assert_eq!((first.synced_files, first.cache_hits_immutable), (3, 0));
        let second = run_mirror_sync(&args).unwrap();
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
            serde_json::to_vec(&sign_metadata(active.clone(), &[&fixture.key]).unwrap()).unwrap(),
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
}
