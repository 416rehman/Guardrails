// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

mod fs_blob;
mod s3_blob;
pub mod s3_config;
mod s3_http;
mod s3_list;
mod s3_probe;
mod s3_sigv4;
mod s3_tls;
mod s3_xml;

pub use fs_blob::FilesystemBlobStore;
pub use s3_blob::{S3BlobStore, S3ConformanceReport};
pub use s3_config::{
    S3AddressingStyle, S3BlobConfig, S3Credentials, S3LifecycleMode, S3TransportSecurity,
};
pub use s3_http::MAX_S3_RESPONSE_BYTES;
pub use s3_probe::{S3DataPlaneReport, S3Probe, S3ProbeOutcome, S3ProbeResult};
pub use s3_tls::{build_s3_tls_config, fips_rustls_provider};

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_ports::{BlobPort, OrgId, SingleCtx, TenantCtx, TenantPath};

    #[test]
    fn filesystem_blob_passes_port_contract() {
        let dir = std::env::temp_dir().join(format!("grdr-blob-contract-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let blobs = FilesystemBlobStore::open(&dir).unwrap();
        grdr_ports_testkit::assert_blob_port_contract(&blobs).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn filesystem_blob_persists_across_reopen_and_blocks_traversal() {
        let dir = std::env::temp_dir().join(format!("grdr-blob-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let org = OrgId::new("org-fs-1").unwrap();
        let ctx = SingleCtx::new(org);
        assert!(TenantPath::parse(&ctx, "../../etc/passwd").is_err());

        let path = TenantPath::parse(&ctx, "manifests/daily.json").unwrap();
        {
            let blobs = FilesystemBlobStore::open(&dir).unwrap();
            blobs.put(&ctx, &path, b"{\"ok\":true}").unwrap();
        }

        let reopened = FilesystemBlobStore::open(&dir).unwrap();
        let read_ctx = TenantCtx::Single(ctx);
        let obj = reopened.get(&read_ctx, &path).unwrap().unwrap();
        assert_eq!(obj.bytes, b"{\"ok\":true}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn filesystem_blob_refuses_an_alias_to_another_organisation() {
        let dir = std::env::temp_dir().join(format!("grdr-blob-alias-{}", uuid::Uuid::now_v7()));
        let blobs = FilesystemBlobStore::open(&dir).unwrap();
        let a = SingleCtx::new(OrgId::new("org_a").unwrap());
        let b = SingleCtx::new(OrgId::new("org_b").unwrap());
        let a_path = TenantPath::parse(&a, "document").unwrap();
        blobs.put(&a, &a_path, b"private").unwrap();
        std::os::unix::fs::symlink(dir.join("org=org_a"), dir.join("org=org_b")).unwrap();

        let b_path = TenantPath::parse(&b, "document").unwrap();
        let b_read = TenantCtx::Single(b.clone());
        assert!(blobs.get(&b_read, &b_path).is_err());
        assert!(blobs.list(&b_read, b_path.relative()).is_err());
        assert!(blobs.delete(&b, &b_path).is_err());
        assert!(blobs.get(&TenantCtx::Single(a), &a_path).unwrap().is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
