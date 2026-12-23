// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

mod fs_blob;
mod fs_blob_os;
mod fs_blob_stream;
mod s3_blob;
pub mod s3_config;
mod s3_http;
mod s3_list;
mod s3_probe;
mod s3_sigv4;
mod s3_tls;
mod s3_xml;

pub use fs_blob::FilesystemBlobStore;
pub use fs_blob_stream::StagedBlob;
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

    #[test]
    fn streamed_objects_hash_while_copying_and_move_without_a_buffer() {
        let dir = std::env::temp_dir().join(format!("grdr-blob-stream-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let blobs = FilesystemBlobStore::open(&dir).unwrap();
        let ctx = SingleCtx::new(OrgId::new("org-fs-2").unwrap());
        let read_ctx = TenantCtx::Single(ctx.clone());
        let staged = TenantPath::parse(&ctx, "staging/s1/big.bin").unwrap();
        let body = vec![7_u8; 300_000];

        let meta = blobs
            .put_stream(&ctx, &staged, &mut body.as_slice(), 4096)
            .unwrap();
        assert_eq!(meta.size_bytes, 300_000);
        assert_eq!(meta.etag, grdr_crypto::sha256_hex(&body));
        let (digest, len) = blobs.digest(&read_ctx, &staged, 4096).unwrap().unwrap();
        assert_eq!((digest, len), (meta.etag.clone(), 300_000));

        let final_path = TenantPath::parse(&ctx, "bundles/1.0.0/big.bin").unwrap();
        blobs.rename_object(&ctx, &staged, &final_path).unwrap();
        assert!(blobs.get(&read_ctx, &staged).unwrap().is_none());
        assert_eq!(
            blobs.get(&read_ctx, &final_path).unwrap().unwrap().bytes,
            body
        );

        struct Broken;
        impl std::io::Read for Broken {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("media gone"))
            }
        }
        let aborted = TenantPath::parse(&ctx, "staging/s1/aborted.bin").unwrap();
        assert!(blobs.put_stream(&ctx, &aborted, &mut Broken, 4096).is_err());
        assert!(blobs.get(&read_ctx, &aborted).unwrap().is_none());

        let staged_uncommitted = TenantPath::parse(&ctx, "staging/s1/uncommitted.bin").unwrap();
        let handle = blobs
            .stage_stream(&ctx, &staged_uncommitted, &mut b"draft".as_slice(), 4096)
            .unwrap();
        assert!(blobs.get(&read_ctx, &staged_uncommitted).unwrap().is_none());
        handle.discard().unwrap();
        assert!(blobs.get(&read_ctx, &staged_uncommitted).unwrap().is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn filesystem_blob_refuses_symlinks_on_read_write_and_stream() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("grdr-blob-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let outside = dir.join("outside.txt");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&outside, b"secret").unwrap();
        let store_dir = dir.join("store");
        let blobs = FilesystemBlobStore::open(&store_dir).unwrap();
        let ctx = SingleCtx::new(OrgId::new("org-fs-sym").unwrap());
        let read_ctx = TenantCtx::Single(ctx.clone());
        let org_dir = store_dir.join("org=org-fs-sym");
        std::fs::create_dir_all(&org_dir).unwrap();
        symlink(&outside, org_dir.join("evil.bin")).unwrap();
        let path = TenantPath::parse(&ctx, "evil.bin").unwrap();
        assert!(blobs.get(&read_ctx, &path).is_err());
        assert!(blobs.digest(&read_ctx, &path, 1024).is_err());
        assert!(blobs.put(&ctx, &path, b"overwrite").is_err());
        assert!(
            blobs
                .put_stream(&ctx, &path, &mut b"overwrite".as_slice(), 1024)
                .is_err()
        );
        assert_eq!(std::fs::read(&outside).unwrap(), b"secret");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
