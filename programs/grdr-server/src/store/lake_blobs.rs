// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use grdr_blob::{FilesystemBlobStore, S3AddressingStyle, S3BlobConfig, S3BlobStore, S3Credentials};
use grdr_model::{CodedError, error::CODE_STORE_IO};
use grdr_ports::{
    BlobMetadata, BlobObject, BlobPort, BlobVersionCondition, ByteRange, SingleCtx, TenantCtx,
    TenantPath, TenantRelPath,
};
use grdr_server_config::{ClusterLake, S3Lake};

pub const CODE_STORE_LAKE_PROBE: &str = "GRDR-STORE-0009";
const MS_PER_S: u64 = 1_000;

/// Where the lake's objects live: a directory on this host or a bucket.
#[derive(Debug)]
pub(crate) enum LakeBlobs {
    Filesystem(FilesystemBlobStore),
    S3(Box<S3BlobStore>),
}

impl LakeBlobs {
    pub(super) fn open_directory(dir: &Path) -> Result<Self, CodedError> {
        FilesystemBlobStore::open(dir).map(Self::Filesystem)
    }

    pub(super) fn open(lake: &ClusterLake) -> Result<Self, CodedError> {
        match lake {
            ClusterLake::Dir(dir) => Self::open_directory(dir),
            ClusterLake::S3(s3) => Self::open_s3(s3),
        }
    }

    #[cfg(test)]
    pub(super) fn root_dir(&self) -> Option<&Path> {
        match self {
            Self::Filesystem(store) => Some(store.root_dir()),
            Self::S3(_) => None,
        }
    }

    /// Connects to the bucket and refuses it unless it passes the data-plane probe, so a
    /// store that cannot give read-after-write, listing, ranges, versions and multipart
    /// uploads never holds the lake. Runs once per start (includes a 5 MiB multipart upload
    /// and deletes only its own versions; noncurrent versions expire via bucket lifecycle).
    fn open_s3(lake: &S3Lake) -> Result<Self, CodedError> {
        let limits = grdr_schema::limits::load_embedded_limits().map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Embedded operational limits failed to load: {e}"),
                "Rebuild the server from a tree with a valid contracts/limits.toml.",
            )
        })?;
        let pf = &limits.server.preflight;
        let config = s3_blob_config(lake).with_timeouts_ms(
            pf.probe_http_timeout_s.saturating_mul(MS_PER_S),
            pf.s3_data_probe_timeout_s.saturating_mul(MS_PER_S),
        );
        let store = S3BlobStore::connect(config)?;
        let report = store.run_data_plane_probes();
        if !report.is_conformant() {
            let failed = report
                .failures()
                .map(|(probe, detail)| format!("{}: {detail}", probe.as_str()))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(CodedError::new(
                CODE_STORE_LAKE_PROBE,
                format!(
                    "Lake bucket `{}` failed the object-store data-plane probe: {failed}",
                    lake.bucket
                ),
                "Run `grdr server preflight --check-object-store-data` against this configuration; use a bucket with versioning, read-after-write consistency and multipart uploads.",
            ));
        }
        Ok(Self::S3(Box::new(store)))
    }
}

fn s3_blob_config(lake: &S3Lake) -> S3BlobConfig {
    let credentials = &lake.credentials;
    let mut sigv4 = S3Credentials::new(
        credentials.access_key_id.as_str(),
        credentials.secret_access_key.as_str(),
    );
    if let Some(token) = &credentials.session_token {
        sigv4 = sigv4.with_session_token(token.as_str());
    }
    let addressing = if lake.path_style {
        S3AddressingStyle::PathStyle
    } else {
        S3AddressingStyle::VirtualHosted
    };
    let mut config = S3BlobConfig::new(&lake.endpoint, &lake.bucket, &lake.region, sigv4)
        .with_addressing(addressing);
    if let Some(prefix) = &lake.prefix {
        config = config.with_key_prefix(prefix);
    }
    if let Some(pem) = &lake.ca_pem {
        config = config.with_ca_cert_pem(pem);
    }
    config
}

impl BlobPort for LakeBlobs {
    fn put(
        &self,
        ctx: &SingleCtx,
        path: &TenantPath,
        bytes: &[u8],
    ) -> Result<BlobMetadata, CodedError> {
        match self {
            Self::Filesystem(store) => store.put(ctx, path, bytes),
            Self::S3(store) => store.put(ctx, path, bytes),
        }
    }

    fn put_versioned(
        &self,
        ctx: &SingleCtx,
        path: &TenantPath,
        bytes: &[u8],
        condition: &BlobVersionCondition,
    ) -> Result<BlobMetadata, CodedError> {
        match self {
            Self::Filesystem(store) => store.put_versioned(ctx, path, bytes, condition),
            Self::S3(store) => store.put_versioned(ctx, path, bytes, condition),
        }
    }

    fn get(&self, ctx: &TenantCtx, path: &TenantPath) -> Result<Option<BlobObject>, CodedError> {
        match self {
            Self::Filesystem(store) => store.get(ctx, path),
            Self::S3(store) => store.get(ctx, path),
        }
    }

    fn get_range(
        &self,
        ctx: &TenantCtx,
        path: &TenantPath,
        range: ByteRange,
    ) -> Result<Option<Vec<u8>>, CodedError> {
        match self {
            Self::Filesystem(store) => store.get_range(ctx, path, range),
            Self::S3(store) => store.get_range(ctx, path, range),
        }
    }

    fn list(
        &self,
        ctx: &TenantCtx,
        prefix: &TenantRelPath,
    ) -> Result<Vec<BlobMetadata>, CodedError> {
        match self {
            Self::Filesystem(store) => store.list(ctx, prefix),
            Self::S3(store) => store.list(ctx, prefix),
        }
    }

    fn delete(&self, ctx: &SingleCtx, path: &TenantPath) -> Result<bool, CodedError> {
        match self {
            Self::Filesystem(store) => store.delete(ctx, path),
            Self::S3(store) => store.delete(ctx, path),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use grdr_server_config::ObjectStoreCredentials;

    use super::*;

    fn lake(endpoint: &str) -> S3Lake {
        S3Lake {
            endpoint: endpoint.to_owned(),
            bucket: "grdr-lake".to_owned(),
            region: "eu-west-1".to_owned(),
            prefix: Some("lake".to_owned()),
            path_style: true,
            credentials: ObjectStoreCredentials {
                access_key_id: "AKIDLAKE".to_owned(),
                secret_access_key: "s3cr3t".to_owned().into(),
                session_token: None,
            },
            ca_pem: None,
        }
    }

    #[test]
    fn a_bucket_that_cannot_be_reached_is_refused_with_the_probe_code() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("https://{}", listener.local_addr().unwrap());
        drop(listener);
        let err = LakeBlobs::open(&ClusterLake::S3(lake(&endpoint))).unwrap_err();
        assert_eq!(err.code, CODE_STORE_LAKE_PROBE);
        assert!(
            !err.message.contains("s3cr3t"),
            "probe error leaked secret access key"
        );
    }

    #[test]
    fn a_bucket_that_names_no_valid_endpoint_is_refused_before_any_request() {
        let err = LakeBlobs::open(&ClusterLake::S3(lake("not a url"))).unwrap_err();
        assert_ne!(err.code, CODE_STORE_LAKE_PROBE);
    }

    #[test]
    fn the_bucket_settings_reach_the_s3_client() {
        let config = s3_blob_config(&lake("https://s3.example.invalid"));
        assert_eq!(config.bucket, "grdr-lake");
        assert_eq!(config.region, "eu-west-1");
        assert_eq!(config.key_prefix.as_deref(), Some("lake"));
        assert_eq!(config.addressing, S3AddressingStyle::PathStyle);
        assert_eq!(config.credentials.access_key_id, "AKIDLAKE");
    }

    #[test]
    fn a_directory_lake_opens_a_filesystem_store() {
        let dir = std::env::temp_dir().join(format!("grdr-lake-blobs-{}", std::process::id()));
        let opened = LakeBlobs::open(&ClusterLake::Dir(dir.clone())).unwrap();
        assert!(matches!(opened, LakeBlobs::Filesystem(_)));
        let _ = std::fs::remove_dir_all(dir);
    }
}
