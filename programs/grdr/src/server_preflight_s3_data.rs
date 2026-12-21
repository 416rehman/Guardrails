// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use grdr_blob::{
    S3AddressingStyle as BlobAddressing, S3BlobConfig, S3BlobStore, S3Credentials as BlobCreds,
    S3DataPlaneReport, S3ProbeOutcome,
};
use grdr_compat::TestedObjectStore;

use crate::fs_safe;
use crate::server_preflight::PreflightOptions;
use crate::server_preflight::probe_types::{
    ObjectStoreDataProbe, PreflightThresholds, ProbeOutcomeKind, RawProbeResult, S3AddressingStyle,
};
use crate::server_preflight::s3_auth::S3Credentials;
use crate::server_preflight::s3_http::s3_res;

const CHECK: &str = "object_store_data_plane";
const TIER_CHECK: &str = "object_store_tier";
const MS_PER_S: u64 = 1_000;

/// Runs the data-plane probe when the operator asked for it; it writes to the bucket and
/// needs credentials, so a plain preflight only reports that it was skipped.
pub(super) fn data_plane_checks(
    endpoint: &str,
    opts: &PreflightOptions<'_>,
    thresholds: &PreflightThresholds,
) -> Vec<RawProbeResult> {
    match opts.object_store_data_probe {
        ObjectStoreDataProbe::Run => probe_s3_data_plane(endpoint, opts, thresholds),
        ObjectStoreDataProbe::Skip => vec![s3_res(
            "PF-04",
            CHECK,
            ProbeOutcomeKind::Warn,
            "The object-store data-plane conformance probe did not run.".into(),
            Some(
                "Rerun with --check-object-store-data to write, read, version and delete scratch objects in the bucket.",
            ),
        )],
    }
}

/// Places a conformant store in its support tier: Tier 1 when its `Server` header names a
/// tested implementation from `contracts/support.toml`, Tier 2 (a warning) otherwise.
pub(super) fn tier_check(
    report: &S3DataPlaneReport,
    tested: &[TestedObjectStore],
) -> RawProbeResult {
    let product = report.server.as_deref().and_then(|server| {
        tested
            .iter()
            .find(|t| server.contains(t.server_header.as_str()))
    });
    match (report.is_conformant(), product) {
        (false, _) => s3_res(
            "PF-04",
            TIER_CHECK,
            ProbeOutcomeKind::Fail,
            format!(
                "Bucket `{}` is not conformant, so it has no support tier.",
                report.bucket
            ),
            Some("Fix the failed object-store probes above."),
        ),
        (true, Some(t)) => s3_res(
            "PF-04",
            TIER_CHECK,
            ProbeOutcomeKind::Pass,
            format!(
                "Bucket `{}` runs on tested store `{}` (Tier 1).",
                report.bucket, t.product
            ),
            None,
        ),
        (true, None) => s3_res(
            "PF-04",
            TIER_CHECK,
            ProbeOutcomeKind::Warn,
            format!(
                "Bucket `{}` passed every probe on an untested store ({}); it runs as Tier 2.",
                report.bucket,
                report.server.as_deref().unwrap_or("no Server header")
            ),
            Some("Use a tested object store from the support matrix for Tier 1 support."),
        ),
    }
}

/// Writes, reads, lists, range-reads, overwrites, deletes and multipart-uploads scratch
/// objects in the lake bucket, then removes every version it created.
fn probe_s3_data_plane(
    endpoint: &str,
    opts: &PreflightOptions<'_>,
    thresholds: &PreflightThresholds,
) -> Vec<RawProbeResult> {
    let Some(bucket) = opts
        .object_store_bucket
        .map(str::trim)
        .filter(|b| !b.is_empty())
    else {
        return Vec::new();
    };
    let store = match connect(endpoint, bucket, opts, thresholds) {
        Ok(store) => store,
        Err(detail) => {
            return vec![s3_res(
                "PF-04",
                CHECK,
                ProbeOutcomeKind::Fail,
                detail,
                Some(
                    "Set GRDR_OBJECT_STORE_ACCESS_KEY and GRDR_OBJECT_STORE_SECRET_KEY and check the CA files.",
                ),
            )];
        }
    };
    let report = store.run_data_plane_probes();
    let tier = match grdr_compat::load_embedded_support_contract() {
        Ok(contract) => tier_check(&report, &contract.platform.object_store_server_headers),
        Err(err) => s3_res(
            "PF-04",
            TIER_CHECK,
            ProbeOutcomeKind::Fail,
            format!("The embedded support contract failed to load: {err}"),
            Some("Rebuild grdr from a tree with a valid contracts/support.toml."),
        ),
    };
    let mut out: Vec<RawProbeResult> = report
        .results
        .iter()
        .cloned()
        .map(|result| match result.outcome {
            S3ProbeOutcome::Passed => s3_res(
                "PF-04",
                result.probe.as_str(),
                ProbeOutcomeKind::Pass,
                format!("Bucket `{bucket}` passed the {} probe.", result.probe.as_str()),
                None,
            ),
            S3ProbeOutcome::Failed { detail } => s3_res(
                "PF-04",
                result.probe.as_str(),
                ProbeOutcomeKind::Fail,
                format!(
                    "Bucket `{bucket}` failed the {} probe: {detail}",
                    result.probe.as_str()
                ),
                Some("Use an S3-compatible store with read-after-write consistency, versioning and multipart uploads enabled on this bucket."),
            ),
        })
        .collect();
    out.push(tier);
    out
}

fn connect(
    endpoint: &str,
    bucket: &str,
    opts: &PreflightOptions<'_>,
    thresholds: &PreflightThresholds,
) -> Result<S3BlobStore, String> {
    let creds =
        S3Credentials::for_options(opts.object_store_credentials, opts.object_store_region)?
            .ok_or("The data-plane probe needs object-store credentials.")?;
    let mut blob_creds = BlobCreds::new(creds.access_key.as_str(), creds.secret_key.as_str());
    if let Some(token) = &creds.session_token {
        blob_creds = blob_creds.with_session_token(token.as_str());
    }
    let addressing = match opts.object_store_addressing {
        S3AddressingStyle::PathStyle => BlobAddressing::PathStyle,
        S3AddressingStyle::VirtualHosted => BlobAddressing::VirtualHosted,
    };
    let mut cfg = S3BlobConfig::new(endpoint.trim(), bucket, creds.region.as_str(), blob_creds)
        .with_addressing(addressing)
        .with_timeouts_ms(
            thresholds.probe_http_timeout_s.saturating_mul(MS_PER_S),
            thresholds.s3_data_probe_timeout_s.saturating_mul(MS_PER_S),
        );
    if let Some(prefix) = opts.object_store_prefix {
        cfg = cfg.with_key_prefix(prefix);
    }
    if let Some(pem) = trust_anchor_pem(opts, thresholds)? {
        cfg = cfg.with_ca_cert_pem(pem);
    }
    S3BlobStore::connect(cfg).map_err(|e| e.message)
}

fn trust_anchor_pem(
    opts: &PreflightOptions<'_>,
    thresholds: &PreflightThresholds,
) -> Result<Option<String>, String> {
    if let Some(pem) = opts.boot_ca_pem.filter(|p| !p.trim().is_empty()) {
        return Ok(Some(pem.to_owned()));
    }
    let mut pem = String::new();
    let files = opts
        .cert_files
        .iter()
        .map(|p| p.as_path())
        .chain(opts.ssl_cert_file);
    for path in files {
        pem.push_str(&read_pem(path, thresholds)?);
        pem.push('\n');
    }
    Ok((!pem.trim().is_empty()).then_some(pem))
}

fn read_pem(path: &Path, thresholds: &PreflightThresholds) -> Result<String, String> {
    let bytes = fs_safe::read_bounded_regular(path, thresholds.max_cert_pem_bytes)
        .map_err(|e| format!("Failed reading CA file `{}`: {e}", path.display()))?;
    String::from_utf8(bytes).map_err(|_| format!("CA file `{}` is not UTF-8 PEM.", path.display()))
}

#[cfg(test)]
mod tests {
    use grdr_blob::{S3Probe, S3ProbeResult};

    use super::*;
    use grdr_server_config::ObjectStoreCredentials;

    use crate::server_preflight::probe_types::load_preflight_thresholds;

    fn report(server: Option<&str>, passed: bool) -> S3DataPlaneReport {
        let outcome = if passed {
            S3ProbeOutcome::Passed
        } else {
            S3ProbeOutcome::Failed {
                detail: "stale read".into(),
            }
        };
        S3DataPlaneReport {
            bucket: "grdr-lake".into(),
            server: server.map(str::to_string),
            results: vec![S3ProbeResult {
                probe: S3Probe::ReadAfterWrite,
                outcome,
            }],
        }
    }

    #[test]
    fn the_probe_uses_the_credentials_region_and_prefix_the_boot_configuration_names() {
        let credentials = ObjectStoreCredentials {
            access_key_id: "AKIDLAKE".into(),
            secret_access_key: "s3cr3t".to_owned().into(),
            session_token: None,
        };
        let mut opts = PreflightOptions::for_profile("ha");
        opts.object_store_region = Some("eu-west-1");
        opts.object_store_prefix = Some("lake");
        opts.object_store_credentials = Some(&credentials);
        let thresholds = load_preflight_thresholds().unwrap();

        let store = connect(
            "https://s3.example.invalid",
            "grdr-lake",
            &opts,
            &thresholds,
        )
        .unwrap();

        let config = store.config();
        assert_eq!(config.region, "eu-west-1");
        assert_eq!(config.key_prefix.as_deref(), Some("lake"));
        assert_eq!(config.credentials.access_key_id, "AKIDLAKE");
    }

    #[test]
    fn the_server_header_places_a_conformant_store_in_its_tier() {
        let tested = grdr_compat::load_embedded_support_contract()
            .unwrap()
            .platform
            .object_store_server_headers
            .clone();
        let kind = |r: &S3DataPlaneReport| tier_check(r, &tested).kind;
        assert_eq!(
            kind(&report(Some("SeaweedFS 4.53"), true)),
            ProbeOutcomeKind::Pass
        );
        assert_eq!(
            kind(&report(Some("AmazonS3"), true)),
            ProbeOutcomeKind::Pass
        );
        assert_eq!(kind(&report(Some("MinIO"), true)), ProbeOutcomeKind::Warn);
        assert_eq!(kind(&report(None, true)), ProbeOutcomeKind::Warn);
        assert_eq!(
            kind(&report(Some("AmazonS3"), false)),
            ProbeOutcomeKind::Fail
        );
    }
}
