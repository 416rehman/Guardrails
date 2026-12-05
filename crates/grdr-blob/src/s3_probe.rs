// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::sha256_hex;
use grdr_model::CodedError;
use serde::Serialize;

use crate::s3_blob::{S3BlobStore, s3_status_error};
use crate::s3_http::{S3HttpMethod, S3HttpRequest, S3HttpResponse, S3ResponseStatus};
use crate::s3_xml::{
    S3VersionKind, complete_multipart_upload_xml, parse_initiate_multipart_upload,
    parse_list_object_versions, parse_list_objects_v2, parse_s3_error,
};

/// S3 rejects every multipart part except the last when it is smaller than 5 MiB.
const MULTIPART_MIN_PART_BYTES: usize = 5 * 1024 * 1024;
const PROBE_OBJECT_BYTES: usize = 4_096;
const RANGE_OFFSET: usize = 17;
const RANGE_LEN: usize = 211;
const PROBE_DIR: &str = ".grdr-probe";
/// The probe writes a handful of versions, so a longer listing means the store ignored the
/// prefix or loops.
const MAX_LIST_PAGES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum S3Probe {
    ReadAfterWrite,
    ListAfterWrite,
    RangeRead,
    VersionedOverwrite,
    VersionedDelete,
    NoncurrentVersionRead,
    NoncurrentVersionListing,
    MultipartUpload,
    Cleanup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum S3ProbeOutcome {
    Passed,
    Failed { detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct S3ProbeResult {
    pub probe: S3Probe,
    pub outcome: S3ProbeOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct S3DataPlaneReport {
    pub bucket: String,
    /// The `Server` header the store answered with, which names the implementation.
    pub server: Option<String>,
    pub results: Vec<S3ProbeResult>,
}

impl S3Probe {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadAfterWrite => "read_after_write",
            Self::ListAfterWrite => "list_after_write",
            Self::RangeRead => "range_read",
            Self::VersionedOverwrite => "versioned_overwrite",
            Self::VersionedDelete => "versioned_delete",
            Self::NoncurrentVersionRead => "noncurrent_version_read",
            Self::NoncurrentVersionListing => "noncurrent_version_listing",
            Self::MultipartUpload => "multipart_upload",
            Self::Cleanup => "cleanup",
        }
    }
}

impl S3DataPlaneReport {
    pub fn is_conformant(&self) -> bool {
        self.results
            .iter()
            .all(|r| r.outcome == S3ProbeOutcome::Passed)
    }

    pub fn failures(&self) -> impl Iterator<Item = (S3Probe, &str)> {
        self.results.iter().filter_map(|r| match &r.outcome {
            S3ProbeOutcome::Passed => None,
            S3ProbeOutcome::Failed { detail } => Some((r.probe, detail.as_str())),
        })
    }
}

struct ProbeRun<'a> {
    store: &'a S3BlobStore,
    dir: String,
    results: Vec<S3ProbeResult>,
    /// Every object version and delete marker this run created; cleanup removes these and
    /// nothing else.
    written: Vec<(String, Option<String>)>,
    server: Option<String>,
}

impl S3BlobStore {
    /// Exercises the object operations Guardrails relies on under a scratch prefix, then
    /// permanently removes exactly the versions it wrote.
    pub fn run_data_plane_probes(&self) -> S3DataPlaneReport {
        let prefix = self.config().normalized_prefix();
        let run_id = uuid::Uuid::now_v7().simple().to_string();
        let dir = if prefix.is_empty() {
            format!("{PROBE_DIR}/{run_id}/")
        } else {
            format!("{prefix}/{PROBE_DIR}/{run_id}/")
        };
        let mut run = ProbeRun {
            store: self,
            dir,
            results: Vec::new(),
            written: Vec::new(),
            server: None,
        };
        if let Err((probe, detail)) = run.versioned_object_probes(&run_id) {
            run.record(probe, Err(detail));
        }
        let multipart = run.multipart_probe(&run_id);
        run.record(S3Probe::MultipartUpload, multipart);
        let cleanup = run.cleanup();
        run.record(S3Probe::Cleanup, cleanup);
        S3DataPlaneReport {
            bucket: self.config().bucket.clone(),
            server: run.server,
            results: run.results,
        }
    }
}

impl ProbeRun<'_> {
    fn remember(&mut self, key: &str, resp: &S3HttpResponse) {
        if self.server.is_none() {
            self.server.clone_from(&resp.server);
        }
        if resp.status.is_error() {
            return;
        }
        let entry = (key.to_string(), resp.version_id.clone());
        if !self.written.contains(&entry) {
            self.written.push(entry);
        }
    }

    fn record(&mut self, probe: S3Probe, res: Result<(), String>) {
        let outcome = match res {
            Ok(()) => S3ProbeOutcome::Passed,
            Err(detail) => S3ProbeOutcome::Failed { detail },
        };
        self.results.push(S3ProbeResult { probe, outcome });
    }

    fn versioned_object_probes(&mut self, run_id: &str) -> Result<(), (S3Probe, String)> {
        let key = format!("{}object", self.dir);
        let first = probe_bytes(run_id, "v1", PROBE_OBJECT_BYTES);
        let second = probe_bytes(run_id, "v2", PROBE_OBJECT_BYTES);

        let put_first = self
            .send(
                S3HttpMethod::Put,
                Some(&key),
                Vec::new(),
                &[],
                first.clone(),
            )
            .map_err(|e| (S3Probe::ReadAfterWrite, e.message))?;
        self.remember(&key, &put_first);
        if put_first.status.is_error() {
            return Err((
                S3Probe::ReadAfterWrite,
                s3_status_error("probe PUT", &put_first).message,
            ));
        }
        let read = self.get(&key, Vec::new(), &[]).and_then(|resp| {
            expect_body(&resp, &first, "read-after-write returned different bytes")
        });
        self.record(S3Probe::ReadAfterWrite, read);
        let listed = self.list_contains(&key);
        self.record(S3Probe::ListAfterWrite, listed);
        let range = self.range_read(&key, &first);
        self.record(S3Probe::RangeRead, range);

        let put_second = self
            .send(
                S3HttpMethod::Put,
                Some(&key),
                Vec::new(),
                &[],
                second.clone(),
            )
            .map_err(|e| (S3Probe::VersionedOverwrite, e.message))?;
        self.remember(&key, &put_second);
        let overwrite = versioned_overwrite(&put_first, &put_second);
        self.record(S3Probe::VersionedOverwrite, overwrite);

        let delete = self
            .send(
                S3HttpMethod::Delete,
                Some(&key),
                Vec::new(),
                &[],
                Vec::new(),
            )
            .map_err(|e| (S3Probe::VersionedDelete, e.message))?;
        self.remember(&key, &delete);
        let deleted = self.versioned_delete(&key, &delete);
        self.record(S3Probe::VersionedDelete, deleted);

        let noncurrent = match put_second.version_id.as_deref() {
            Some(version) => self
                .get(&key, vec![("versionId".into(), version.to_string())], &[])
                .and_then(|resp| {
                    expect_body(
                        &resp,
                        &second,
                        "noncurrent version returned different bytes",
                    )
                }),
            None => Err("overwrite returned no x-amz-version-id".to_string()),
        };
        self.record(S3Probe::NoncurrentVersionRead, noncurrent);
        let listing = self.noncurrent_listing(&key, &put_first, &put_second);
        self.record(S3Probe::NoncurrentVersionListing, listing);
        Ok(())
    }

    fn range_read(&self, key: &str, full: &[u8]) -> Result<(), String> {
        let end = RANGE_OFFSET.saturating_add(RANGE_LEN);
        let expected = full
            .get(RANGE_OFFSET..end)
            .ok_or("probe object too short")?;
        let header = format!("bytes={RANGE_OFFSET}-{}", end.saturating_sub(1));
        let resp = self.get(key, Vec::new(), &[("range", header.as_str())])?;
        if resp.status != S3ResponseStatus::PartialContent {
            return Err(format!(
                "range GET answered HTTP {} instead of 206",
                resp.status.code()
            ));
        }
        expect_body(&resp, expected, "range GET returned different bytes")
    }

    fn list_contains(&self, key: &str) -> Result<(), String> {
        let resp = self
            .send(
                S3HttpMethod::Get,
                None,
                vec![
                    ("list-type".into(), "2".into()),
                    ("prefix".into(), self.dir.clone()),
                ],
                &[],
                Vec::new(),
            )
            .map_err(|e| e.message)?;
        if resp.status.is_error() {
            return Err(s3_status_error("ListObjectsV2", &resp).message);
        }
        let page =
            parse_list_objects_v2(&String::from_utf8_lossy(&resp.body)).map_err(|e| e.message)?;
        self.within_prefix(page.entries.iter().map(|e| e.key.as_str()), "ListObjectsV2")?;
        if page.entries.iter().any(|e| e.key == key) {
            Ok(())
        } else {
            Err("object written by the probe was missing from ListObjectsV2".into())
        }
    }

    fn versioned_delete(&self, key: &str, delete: &S3HttpResponse) -> Result<(), String> {
        if delete.status.is_error() {
            return Err(s3_status_error("DELETE", delete).message);
        }
        if !delete.delete_marker {
            return Err("DELETE did not create a delete marker; enable bucket versioning".into());
        }
        let after = self.get(key, Vec::new(), &[])?;
        if after.status == S3ResponseStatus::NotFound {
            Ok(())
        } else {
            Err(format!(
                "GET after DELETE answered HTTP {} instead of 404",
                after.status.code()
            ))
        }
    }

    fn noncurrent_listing(
        &self,
        key: &str,
        first: &S3HttpResponse,
        second: &S3HttpResponse,
    ) -> Result<(), String> {
        let versions = self.list_versions()?;
        let has_version = |resp: &S3HttpResponse| {
            resp.version_id.as_deref().is_some_and(|id| {
                versions
                    .iter()
                    .any(|v| v.key == key && v.version_id == id && v.kind == S3VersionKind::Object)
            })
        };
        let marker_latest = versions
            .iter()
            .any(|v| v.key == key && v.kind == S3VersionKind::DeleteMarker && v.is_latest);
        if has_version(first) && has_version(second) && marker_latest {
            Ok(())
        } else {
            Err(
                "ListObjectVersions did not show both noncurrent versions behind a delete marker"
                    .into(),
            )
        }
    }

    fn multipart_probe(&mut self, run_id: &str) -> Result<(), String> {
        let key = format!("{}multipart", self.dir);
        let init = self
            .send(
                S3HttpMethod::Post,
                Some(&key),
                vec![("uploads".into(), String::new())],
                &[],
                Vec::new(),
            )
            .map_err(|e| e.message)?;
        if init.status.is_error() {
            return Err(s3_status_error("CreateMultipartUpload", &init).message);
        }
        let upload_id = parse_initiate_multipart_upload(&String::from_utf8_lossy(&init.body))
            .map_err(|e| e.message)?;
        let parts = [
            probe_bytes(run_id, "part-1", MULTIPART_MIN_PART_BYTES),
            probe_bytes(run_id, "part-2", PROBE_OBJECT_BYTES),
        ];
        let res = self.upload_and_complete(&key, &upload_id, &parts);
        if res.is_err() {
            let _ = self.send(
                S3HttpMethod::Delete,
                Some(&key),
                vec![("uploadId".into(), upload_id)],
                &[],
                Vec::new(),
            );
        }
        res
    }

    fn upload_and_complete(
        &mut self,
        key: &str,
        upload_id: &str,
        parts: &[Vec<u8>],
    ) -> Result<(), String> {
        let mut etags = Vec::with_capacity(parts.len());
        let mut number = 0u32;
        for part in parts {
            number = number.saturating_add(1);
            let resp = self
                .send(
                    S3HttpMethod::Put,
                    Some(key),
                    vec![
                        ("partNumber".into(), number.to_string()),
                        ("uploadId".into(), upload_id.to_string()),
                    ],
                    &[],
                    part.clone(),
                )
                .map_err(|e| e.message)?;
            if resp.status.is_error() {
                return Err(s3_status_error("UploadPart", &resp).message);
            }
            let etag = resp.etag.ok_or("UploadPart returned no ETag")?;
            etags.push((number, etag));
        }
        let complete = self
            .send(
                S3HttpMethod::Post,
                Some(key),
                vec![("uploadId".into(), upload_id.to_string())],
                &[],
                complete_multipart_upload_xml(&etags).into_bytes(),
            )
            .map_err(|e| e.message)?;
        // CompleteMultipartUpload may answer 200 with an <Error> body.
        let complete_body = String::from_utf8_lossy(&complete.body);
        if complete.status.is_error() || parse_s3_error(&complete_body).is_some() {
            return Err(s3_status_error("CompleteMultipartUpload", &complete).message);
        }
        self.remember(key, &complete);
        let expected = parts.concat();
        let read = self.get(key, Vec::new(), &[])?;
        expect_body(
            &read,
            &expected,
            "multipart object read back different bytes",
        )
    }

    fn cleanup(&self) -> Result<(), String> {
        let mut failures = Vec::new();
        for (key, version) in self.written.iter().rev() {
            if !key.starts_with(&self.dir) {
                failures.push(format!(
                    "refused to delete `{key}` outside the probe prefix"
                ));
                continue;
            }
            let query = version
                .iter()
                .map(|v| ("versionId".to_string(), v.clone()))
                .collect();
            match self.send(S3HttpMethod::Delete, Some(key), query, &[], Vec::new()) {
                Ok(r) if !r.status.is_error() || r.status == S3ResponseStatus::NotFound => {}
                Ok(r) => failures.push(s3_status_error("DELETE version", &r).message),
                Err(e) => failures.push(e.message),
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "could not remove probe versions under `{}`: {}",
                self.dir,
                failures.join("; ")
            ))
        }
    }

    /// Lists every version under the probe prefix, following pagination, and fails when the
    /// store returns keys outside the prefix it was asked for.
    fn list_versions(&self) -> Result<Vec<crate::s3_xml::S3VersionEntry>, String> {
        let mut out = Vec::new();
        let mut markers: Option<(String, String)> = None;
        for _ in 0..MAX_LIST_PAGES {
            let mut query = vec![
                ("versions".to_string(), String::new()),
                ("prefix".to_string(), self.dir.clone()),
            ];
            if let Some((key, version)) = markers.take() {
                query.push(("key-marker".into(), key));
                if !version.is_empty() {
                    query.push(("version-id-marker".into(), version));
                }
            }
            let resp = self
                .send(S3HttpMethod::Get, None, query, &[], Vec::new())
                .map_err(|e| e.message)?;
            if resp.status.is_error() {
                return Err(s3_status_error("ListObjectVersions", &resp).message);
            }
            let page = parse_list_object_versions(&String::from_utf8_lossy(&resp.body))
                .map_err(|e| e.message)?;
            self.within_prefix(
                page.entries.iter().map(|e| e.key.as_str()),
                "ListObjectVersions",
            )?;
            out.extend(page.entries);
            match page.next_markers {
                Some(next) => markers = Some(next),
                None => return Ok(out),
            }
        }
        Err(format!(
            "ListObjectVersions under `{}` did not finish within {MAX_LIST_PAGES} pages",
            self.dir
        ))
    }

    fn within_prefix<'k>(
        &self,
        mut keys: impl Iterator<Item = &'k str>,
        op: &str,
    ) -> Result<(), String> {
        match keys.find(|k| !k.starts_with(&self.dir)) {
            None => Ok(()),
            Some(stray) => Err(format!(
                "{op} returned `{stray}` outside the requested prefix `{}`; the store does not honour prefix filtering",
                self.dir
            )),
        }
    }

    fn get(
        &self,
        key: &str,
        query: Vec<(String, String)>,
        headers: &[(&str, &str)],
    ) -> Result<S3HttpResponse, String> {
        self.send(S3HttpMethod::Get, Some(key), query, headers, Vec::new())
            .map_err(|e| e.message)
    }

    fn send(
        &self,
        method: S3HttpMethod,
        key: Option<&str>,
        query: Vec<(String, String)>,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<S3HttpResponse, CodedError> {
        self.store.http.execute(S3HttpRequest {
            method,
            key: key.map(str::to_string),
            query,
            extra_headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            body,
        })
    }
}

fn versioned_overwrite(first: &S3HttpResponse, second: &S3HttpResponse) -> Result<(), String> {
    if second.status.is_error() {
        return Err(s3_status_error("probe overwrite PUT", second).message);
    }
    match (first.version_id.as_deref(), second.version_id.as_deref()) {
        (Some(a), Some(b)) if a != b && a != "null" && b != "null" => Ok(()),
        _ => Err("overwrite did not produce a new object version; enable bucket versioning".into()),
    }
}

fn expect_body(resp: &S3HttpResponse, expected: &[u8], mismatch: &str) -> Result<(), String> {
    if resp.status.is_error() {
        return Err(format!("GET answered HTTP {}", resp.status.code()));
    }
    if resp.body == expected {
        Ok(())
    } else {
        Err(format!(
            "{mismatch} (sha256 {} != {})",
            sha256_hex(&resp.body),
            sha256_hex(expected)
        ))
    }
}

fn probe_bytes(run_id: &str, label: &str, len: usize) -> Vec<u8> {
    let seed = format!("grdr-probe/{run_id}/{label}/");
    seed.bytes().cycle().take(len).collect()
}

#[cfg(test)]
#[path = "s3_probe_tests.rs"]
mod tests;
