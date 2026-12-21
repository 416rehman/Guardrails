// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Drives the data-plane probe against a loopback S3 emulation that follows the
//! documented versioning semantics, with versioning switched on or off.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use crate::{S3BlobConfig, S3BlobStore, S3Credentials, S3DataPlaneReport, S3Probe, S3ProbeOutcome};

/// Versions of one key, oldest first; `None` is a delete marker.
type Versions = Vec<(String, Option<Vec<u8>>)>;

/// A misbehaviour the emulation can be told to show.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Fault {
    #[default]
    None,
    /// Listings ignore `prefix` and return every key in the bucket.
    IgnoresPrefix,
    /// A plain GET returns the version before the newest, or nothing.
    StaleRead,
    /// A ranged GET returns the whole object with 200.
    IgnoresRange,
    /// CompleteMultipartUpload stores the parts in reverse order.
    ReordersParts,
}

#[derive(Default)]
struct Bucket {
    versioning: bool,
    fault: Fault,
    /// Entries per `ListObjectVersions` page; `0` means one page.
    page_size: usize,
    next_version: u64,
    objects: BTreeMap<String, Versions>,
    uploads: BTreeMap<String, BTreeMap<u32, Vec<u8>>>,
}

struct Reply {
    code: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn reply(code: u16, body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        code,
        headers: Vec::new(),
        body: body.into(),
    }
}

fn decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut rest = bytes;
    while let Some((&first, tail)) = rest.split_first() {
        match (first, tail.get(..2)) {
            (b'%', Some(hex)) => {
                let hex = std::str::from_utf8(hex).unwrap();
                out.push(u8::from_str_radix(hex, 16).unwrap());
                rest = &tail[2..];
            }
            _ => {
                out.push(first);
                rest = tail;
            }
        }
    }
    String::from_utf8(out).unwrap()
}

impl Bucket {
    fn new_version(&mut self) -> String {
        if !self.versioning {
            return "null".into();
        }
        self.next_version = self.next_version.checked_add(1).unwrap();
        format!("v{}", self.next_version)
    }

    fn store(&mut self, key: &str, body: Option<Vec<u8>>) -> String {
        let id = self.new_version();
        let entry = self.objects.entry(key.to_string()).or_default();
        if !self.versioning {
            entry.clear();
        }
        entry.push((id.clone(), body));
        id
    }

    fn handle(
        &mut self,
        method: &str,
        key: &str,
        q: &BTreeMap<String, String>,
        hdr: &BTreeMap<String, String>,
        body: Vec<u8>,
    ) -> Reply {
        let prefix = match self.fault {
            Fault::IgnoresPrefix => "",
            _ => q.get("prefix").map_or("", String::as_str),
        };
        match (method, key.is_empty()) {
            ("GET", true) if q.contains_key("versions") => {
                self.list_versions(prefix, q.get("key-marker").zip(q.get("version-id-marker")))
            }
            ("GET", true) => self.list(prefix, q.get("max-keys").and_then(|v| v.parse().ok())),
            ("POST", false) if q.contains_key("uploads") => {
                let id = format!("up-{}", self.uploads.len().checked_add(1).unwrap());
                self.uploads.insert(id.clone(), BTreeMap::new());
                reply(
                    200,
                    format!(
                        "<InitiateMultipartUploadResult><UploadId>{id}</UploadId></InitiateMultipartUploadResult>"
                    ),
                )
            }
            ("POST", false) => {
                let parts = self.uploads.remove(&q["uploadId"]).unwrap();
                let mut parts: Vec<Vec<u8>> = parts.into_values().collect();
                if self.fault == Fault::ReordersParts {
                    parts.reverse();
                }
                let id = self.store(key, Some(parts.concat()));
                let mut r = reply(200, "<CompleteMultipartUploadResult/>");
                r.headers.push(("x-amz-version-id".into(), id));
                r
            }
            ("PUT", false) if q.contains_key("uploadId") => {
                let number: u32 = q["partNumber"].parse().unwrap();
                self.uploads
                    .get_mut(&q["uploadId"])
                    .unwrap()
                    .insert(number, body);
                let mut r = reply(200, "");
                r.headers
                    .push(("etag".into(), format!("\"part-{number}\"")));
                r
            }
            ("PUT", false) => {
                let id = self.store(key, Some(body));
                let mut r = reply(200, "");
                r.headers.push(("x-amz-version-id".into(), id));
                r.headers.push(("etag".into(), "\"e\"".into()));
                r
            }
            ("DELETE", false) if q.contains_key("uploadId") => reply(204, ""),
            ("DELETE", false) if q.contains_key("versionId") => {
                if let Some(versions) = self.objects.get_mut(key) {
                    versions.retain(|(id, _)| id != &q["versionId"]);
                }
                reply(204, "")
            }
            ("DELETE", false) => {
                if !self.versioning {
                    self.objects.remove(key);
                    return reply(204, "");
                }
                let id = self.store(key, None);
                let mut r = reply(204, "");
                r.headers
                    .push(("x-amz-delete-marker".into(), "true".into()));
                r.headers.push(("x-amz-version-id".into(), id));
                r
            }
            ("GET", false) => self.get(key, q.get("versionId"), hdr.get("range")),
            _ => reply(400, "<Error><Code>Unsupported</Code></Error>"),
        }
    }

    fn get(&self, key: &str, version: Option<&String>, range: Option<&String>) -> Reply {
        let found = self.objects.get(key).and_then(|versions| match version {
            Some(v) => versions.iter().find(|(id, _)| id == v),
            None if self.fault == Fault::StaleRead => {
                versions.len().checked_sub(2).and_then(|i| versions.get(i))
            }
            None => versions.last(),
        });
        let Some((_, Some(bytes))) = found else {
            return reply(404, "<Error><Code>NoSuchKey</Code></Error>");
        };
        match range
            .and_then(|r| r.strip_prefix("bytes="))
            .filter(|_| self.fault != Fault::IgnoresRange)
        {
            Some(spec) => {
                let (a, b) = spec.split_once('-').unwrap();
                let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
                reply(206, bytes[a..=b].to_vec())
            }
            None => reply(200, bytes.clone()),
        }
    }

    fn list(&self, prefix: &str, max_keys: Option<usize>) -> Reply {
        let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
        let mut count = 0usize;
        for (key, versions) in &self.objects {
            if let Some((_, Some(bytes))) = versions.last()
                && key.starts_with(prefix)
            {
                if max_keys.is_some_and(|limit| count >= limit) {
                    break;
                }
                xml.push_str(&format!(
                    "<Contents><Key>{key}</Key><Size>{}</Size></Contents>",
                    bytes.len()
                ));
                count = count.saturating_add(1);
            }
        }
        xml.push_str("</ListBucketResult>");
        reply(200, xml)
    }

    fn list_versions(&self, prefix: &str, after: Option<(&String, &String)>) -> Reply {
        let mut all = Vec::new();
        for (key, versions) in self.objects.iter().filter(|(k, _)| k.starts_with(prefix)) {
            for (idx, (id, body)) in versions.iter().enumerate() {
                let latest = idx.checked_add(1) == Some(versions.len());
                all.push((key.clone(), id.clone(), body.is_some(), latest));
            }
        }
        let start = after.map_or(0, |(k, v)| {
            all.iter()
                .position(|(key, id, ..)| key == k && id == v)
                .map_or(0, |p| p.checked_add(1).unwrap())
        });
        let size = if self.page_size == 0 {
            all.len()
        } else {
            self.page_size
        };
        let page: Vec<_> = all.iter().skip(start).take(size).collect();
        let truncated = start.checked_add(page.len()).unwrap() < all.len();
        let mut xml = format!("<ListVersionsResult><IsTruncated>{truncated}</IsTruncated>");
        if let (true, Some((key, id, ..))) = (truncated, page.last()) {
            xml.push_str(&format!(
                "<NextKeyMarker>{key}</NextKeyMarker><NextVersionIdMarker>{id}</NextVersionIdMarker>"
            ));
        }
        for (key, id, is_object, latest) in page {
            let tag = if *is_object {
                "Version"
            } else {
                "DeleteMarker"
            };
            xml.push_str(&format!("<{tag}><Key>{key}</Key><VersionId>{id}</VersionId><IsLatest>{latest}</IsLatest></{tag}>"));
        }
        xml.push_str("</ListVersionsResult>");
        reply(200, xml)
    }
}

fn serve(stream: TcpStream, bucket: Arc<Mutex<Bucket>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap().to_string();
        let target = parts.next().unwrap().to_string();
        let mut headers = BTreeMap::new();
        loop {
            let mut h = String::new();
            reader.read_line(&mut h).unwrap();
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            let (k, v) = h.split_once(':').unwrap();
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
        let len: usize = headers
            .get("content-length")
            .map_or(0, |v| v.parse().unwrap());
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).unwrap();
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        let key = decode(
            path.trim_start_matches("/probe-bucket")
                .trim_start_matches('/'),
        );
        let q: BTreeMap<String, String> = query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (decode(k), decode(v))
            })
            .collect();
        let r = bucket
            .lock()
            .unwrap()
            .handle(&method, &key, &q, &headers, body);
        let mut head = format!(
            "HTTP/1.1 {} X\r\nserver: SeaweedFS 4.53\r\ncontent-length: {}\r\n",
            r.code,
            r.body.len()
        );
        for (k, v) in &r.headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        writer.write_all(head.as_bytes()).unwrap();
        writer.write_all(&r.body).unwrap();
    }
}

fn start(versioning: bool) -> (String, Arc<Mutex<Bucket>>) {
    start_with(Bucket {
        versioning,
        ..Bucket::default()
    })
}

fn start_with(bucket: Bucket) -> (String, Arc<Mutex<Bucket>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let bucket = Arc::new(Mutex::new(bucket));
    let shared = Arc::clone(&bucket);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let b = Arc::clone(&shared);
            std::thread::spawn(move || serve(stream, b));
        }
    });
    (format!("http://{addr}"), bucket)
}

fn store(endpoint: &str) -> S3BlobStore {
    let cfg = S3BlobConfig::new(
        endpoint,
        "probe-bucket",
        "custom-region-1",
        S3Credentials::new("ak", "sk"),
    )
    .with_allow_insecure_loopback_http()
    .with_key_prefix("guardrails/lake");
    S3BlobStore::connect(cfg).unwrap()
}

#[test]
fn strict_listing_and_has_any_key_surface_non_conforming_objects() {
    use grdr_ports::{CODE_BLOB_IO, OrgId, TenantCtx, TenantRelPath};

    let (endpoint, bucket) = start_with(Bucket {
        versioning: true,
        ..Bucket::default()
    });
    {
        let mut b = bucket.lock().unwrap();
        b.store(
            "guardrails/lake/org=org-1/spaced name.json",
            Some(b"bad".to_vec()),
        );
        b.store("guardrails/lake/org=org-1/valid.json", Some(b"ok".to_vec()));
    }
    let s3 = store(&endpoint);
    let ctx = TenantCtx::single(OrgId::new("org-1").unwrap());
    let all = TenantRelPath::parse_prefix("").unwrap();

    assert!(s3.has_any_key(&ctx, &all).unwrap());
    let err = s3.list_strict(&ctx, &all).unwrap_err();
    assert_eq!(err.code, CODE_BLOB_IO);
    assert!(err.message.contains("spaced name.json"), "{}", err.message);

    let (endpoint2, bucket2) = start_with(Bucket {
        versioning: true,
        fault: Fault::IgnoresPrefix,
        ..Bucket::default()
    });
    bucket2
        .lock()
        .unwrap()
        .store("other-prefix/stray.json", Some(b"x".to_vec()));
    let err = store(&endpoint2).list_strict(&ctx, &all).unwrap_err();
    assert_eq!(err.code, CODE_BLOB_IO);
    assert!(err.message.contains("stray.json"), "{}", err.message);
}

#[test]
fn data_plane_probe_passes_on_versioned_bucket_and_leaves_nothing_behind() {
    let (endpoint, bucket) = start(true);
    let report = store(&endpoint).run_data_plane_probes();
    assert!(report.is_conformant(), "{report:?}");
    assert_eq!(report.results.len(), 9);
    assert_eq!(report.server.as_deref(), Some("SeaweedFS 4.53"));
    assert!(bucket.lock().unwrap().objects.values().all(Vec::is_empty));
}

fn faulty(fault: Fault) -> (S3DataPlaneReport, Arc<Mutex<Bucket>>) {
    let (endpoint, bucket) = start_with(Bucket {
        versioning: true,
        fault,
        ..Bucket::default()
    });
    (store(&endpoint).run_data_plane_probes(), bucket)
}

fn failed(report: &S3DataPlaneReport) -> Vec<S3Probe> {
    report.failures().map(|(probe, _)| probe).collect()
}

#[test]
fn data_plane_probe_follows_paginated_version_listings() {
    let (endpoint, bucket) = start_with(Bucket {
        versioning: true,
        page_size: 1,
        ..Bucket::default()
    });
    let report = store(&endpoint).run_data_plane_probes();
    assert!(report.is_conformant(), "{report:?}");
    assert!(bucket.lock().unwrap().objects.values().all(Vec::is_empty));
}

#[test]
fn data_plane_probe_never_deletes_outside_its_prefix_when_listing_ignores_prefix() {
    let (endpoint, bucket) = start_with(Bucket {
        versioning: true,
        fault: Fault::IgnoresPrefix,
        ..Bucket::default()
    });
    let lake_key = "guardrails/lake/org-a/segment-1";
    {
        let mut b = bucket.lock().unwrap();
        b.store(lake_key, Some(b"old".to_vec()));
        b.store(lake_key, Some(b"new".to_vec()));
    }
    let report = store(&endpoint).run_data_plane_probes();
    let failures = failed(&report);
    assert!(failures.contains(&S3Probe::ListAfterWrite), "{report:?}");
    assert!(
        failures.contains(&S3Probe::NoncurrentVersionListing),
        "{report:?}"
    );
    let b = bucket.lock().unwrap();
    assert_eq!(b.objects[lake_key].len(), 2, "lake versions must survive");
    assert!(
        b.objects
            .iter()
            .filter(|(k, _)| k.as_str() != lake_key)
            .all(|(_, v)| v.is_empty())
    );
}

#[test]
fn data_plane_probe_fails_on_stale_reads_ignored_ranges_and_broken_multipart() {
    let (stale, _) = faulty(Fault::StaleRead);
    assert!(
        failed(&stale).contains(&S3Probe::ReadAfterWrite),
        "{stale:?}"
    );
    let (range, _) = faulty(Fault::IgnoresRange);
    assert_eq!(failed(&range), vec![S3Probe::RangeRead], "{range:?}");
    let (multipart, bucket) = faulty(Fault::ReordersParts);
    assert_eq!(
        failed(&multipart),
        vec![S3Probe::MultipartUpload],
        "{multipart:?}"
    );
    assert!(bucket.lock().unwrap().objects.values().all(Vec::is_empty));
}

#[test]
fn data_plane_probe_fails_versioning_checks_on_unversioned_bucket() {
    let (endpoint, bucket) = start(false);
    let report = store(&endpoint).run_data_plane_probes();
    assert!(!report.is_conformant());
    assert!(bucket.lock().unwrap().objects.values().all(Vec::is_empty));
    let failed: Vec<S3Probe> = report.failures().map(|(probe, _)| probe).collect();
    for probe in [
        S3Probe::VersionedOverwrite,
        S3Probe::VersionedDelete,
        S3Probe::NoncurrentVersionRead,
        S3Probe::NoncurrentVersionListing,
    ] {
        assert!(failed.contains(&probe), "{probe:?} should fail: {report:?}");
    }
    let passed = |probe| {
        report
            .results
            .iter()
            .any(|r| r.probe == probe && r.outcome == S3ProbeOutcome::Passed)
    };
    assert!(passed(S3Probe::ReadAfterWrite));
    assert!(passed(S3Probe::RangeRead));
    assert!(passed(S3Probe::MultipartUpload));
}

#[test]
fn data_plane_probe_reports_unreachable_endpoint() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let report = store(&endpoint).run_data_plane_probes();
    assert!(!report.is_conformant());
}

/// Runs the probe against a real versioned bucket, such as SeaweedFS:
/// `GRDR_TEST_S3_ENDPOINT`, `GRDR_TEST_S3_BUCKET`, `GRDR_TEST_S3_REGION`,
/// `GRDR_TEST_S3_ACCESS_KEY` and `GRDR_TEST_S3_SECRET_KEY`.
#[test]
#[ignore = "requires GRDR_TEST_S3_* pointing to a disposable versioned bucket"]
fn data_plane_probe_passes_against_a_live_store_with_path_style_and_a_custom_region() {
    let var = |name: &str| std::env::var(name).unwrap();
    let cfg = S3BlobConfig::new(
        var("GRDR_TEST_S3_ENDPOINT"),
        var("GRDR_TEST_S3_BUCKET"),
        var("GRDR_TEST_S3_REGION"),
        S3Credentials::new(
            var("GRDR_TEST_S3_ACCESS_KEY"),
            var("GRDR_TEST_S3_SECRET_KEY"),
        ),
    )
    .with_allow_insecure_loopback_http()
    .with_key_prefix(format!("grdr-live-{}", uuid::Uuid::now_v7().simple()));
    let report = S3BlobStore::connect(cfg).unwrap().run_data_plane_probes();
    assert!(report.is_conformant(), "{report:?}");
    assert!(report.server.is_some(), "{report:?}");
}
