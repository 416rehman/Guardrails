// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Streaming bundle coverage: multi-blob OCI layouts, tampering anywhere in the stream, tar
//! compliance, split parts, and a multi-gigabyte import held to a memory ceiling.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use grdr_crypto::Sha256Hasher;
use grdr_os_service::current_process_rss_bytes;
use grdr_ports::{BlobPort as _, OrgId, SingleCtx, TenantCtx, TenantPath};
use grdr_update::{AirgapArtifactDigest, UpdateError, canonical_sha256};
use jiff::Timestamp;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_import::{
    CommonImportOptions, ImportOptions, ServerAirgapImportArgs, run_server_airgap_import,
};
use crate::airgap::airgap_import_ops::{
    BlobStagingPlan, promote_staged_bundle_blobs, stage_bundle_blobs,
};
use crate::airgap::airgap_s31_authority::{S31Authority, build_with_authority, create_authority};
use crate::airgap::airgap_s31_extended::{empty_s31_req, write_s31_packs};
use crate::airgap::airgap_verify_flow::{AirgapVerifyRequest, verify_airgap_tar};
use crate::airgap_stream::{BundleSource, digest_payload, for_each_member};
use crate::airgap_verify::load_parsed_tar_bundle;
use crate::tar_archive::{TarError, decode_tar, list_archive_members};

const BLOCK: usize = 512;
const TYPEFLAG_FILE: u8 = b'0';
const TYPEFLAG_DIR: u8 = b'5';
const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        Self::at_base(crate::fs_safe::private_test_base_dir())
    }

    fn new_on_disk() -> Self {
        #[cfg(unix)]
        {
            // Prefer disk-backed HOME over XDG_RUNTIME_DIR, which is often a small tmpfs on CI.
            if let Some(val) = std::env::var_os("HOME") {
                let candidate = PathBuf::from(val);
                if candidate.is_absolute()
                    && grdr_peer_os::fs_open::check_no_ancestor_symlinks(&candidate).is_ok()
                    && grdr_peer_os::fs_open::open_nofollow_dir(&candidate)
                        .and_then(|dir| {
                            grdr_peer_os::fs_open::verify_open_dir_trust(&dir, &candidate, false)
                        })
                        .is_ok()
                {
                    return Self::at_base(candidate);
                }
            }
        }
        Self::new()
    }

    fn at_base(base: PathBuf) -> Self {
        let path = base.join(format!(
            "grdr-airgap-stream-{}",
            uuid::Uuid::now_v7().simple()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: impl AsRef<Path>) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ustar_header(path: &str, size: u64, typeflag: u8) -> [u8; BLOCK] {
    let mut hdr = [0_u8; BLOCK];
    hdr[..path.len()].copy_from_slice(path.as_bytes());
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    hdr[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let sum: u32 = hdr.iter().map(|b| u32::from(*b)).sum();
    hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    hdr
}

fn tar_member(path: &str, body: &[u8]) -> Vec<u8> {
    let mut out = ustar_header(path, body.len() as u64, TYPEFLAG_FILE).to_vec();
    out.extend_from_slice(body);
    out.resize(out.len().div_ceil(BLOCK) * BLOCK, 0);
    out
}

fn tar_end() -> Vec<u8> {
    vec![0_u8; BLOCK * 2]
}

fn hex_of(bytes: &[u8]) -> String {
    canonical_sha256(bytes)
}

/// An OCI Image Layout directory: a config, a layer and the image manifest that names them.
fn write_oci_layout(dir: &Path) -> Vec<String> {
    let blobs = dir.join("blobs").join("sha256");
    fs::create_dir_all(&blobs).unwrap();
    let put = |bytes: &[u8]| {
        let hex = hex_of(bytes);
        fs::write(blobs.join(&hex), bytes).unwrap();
        hex
    };
    let config =
        br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let layer: Vec<u8> = (0_u32..40_000).map(|i| (i % 251) as u8).collect();
    let config_hex = put(config);
    let layer_hex = put(&layer);
    let image = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": format!("sha256:{config_hex}"), "size": config.len()},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": format!("sha256:{layer_hex}"), "size": layer.len()}],
    });
    let image_bytes = serde_json::to_vec(&image).unwrap();
    let image_hex = put(&image_bytes);
    let index = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                       "digest": format!("sha256:{image_hex}"), "size": image_bytes.len()}],
    });
    fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
    vec![config_hex, layer_hex, image_hex]
}

struct SignedBundle {
    base: TestDir,
    authority: S31Authority,
    tar: PathBuf,
    manifest_sha256: String,
    root_fingerprint: String,
    blob_hexes: Vec<String>,
}

fn signed_multi_blob_bundle() -> SignedBundle {
    let base = TestDir::new();
    let packs = base.join("packs");
    write_s31_packs(&packs).unwrap();
    let layout = base.join("layout");
    let blob_hexes = write_oci_layout(&layout);
    let authority = create_authority(&base.join("authority"), "stream-tests").unwrap();
    let tar = base.join("bundle.tar");
    let mut req = empty_s31_req(&packs, &tar, "stream-airgap", "1.0.0");
    req.oci_layout_dir = Some(&layout);
    let summary = build_with_authority(&req, &authority).unwrap();
    SignedBundle {
        authority,
        tar,
        manifest_sha256: summary.manifest_sha256,
        root_fingerprint: summary.root_fingerprint,
        blob_hexes,
        base,
    }
}

fn verify(bundle: &SignedBundle, tar: &Path, extract: Option<&Path>) -> Result<(), AirgapCliError> {
    verify_airgap_tar(&AirgapVerifyRequest {
        override_root: Some(&bundle.authority.root_path),
        expected_fingerprint: Some(&bundle.root_fingerprint),
        accept_terms_digest: Some(&bundle.manifest_sha256),
        extract_dir: extract,
        ..AirgapVerifyRequest::new(tar, "op-stream")
    })
    .map(|_| ())
}

fn import_args(bundle: &SignedBundle, tar: &Path, root: &Path) -> ServerAirgapImportArgs {
    ServerAirgapImportArgs {
        bundle: tar.to_path_buf(),
        options: ImportOptions::from_common(CommonImportOptions {
            root: Some(bundle.authority.root_path.clone()),
            expected_fingerprint: Some(bundle.root_fingerprint.clone()),
            state_dir: root.join("state"),
            blob_store_dir: root.join("blobs"),
            mirror_dir: None,
            org_id: "site-airgap".into(),
            registry_out: None,
            installed_base_sha256: None,
            print_root: false,
            accept_terms: Some(bundle.manifest_sha256.clone()),
            operator_id: "op-stream".into(),
            yanks_file: None,
            deployment_root: None,
            resume_session: None,
            pause_after_blobs: None,
            json: false,
        }),
    }
}

/// The bundle's own members rewritten with an explicit entry for every parent directory, as
/// `tar` and OCI tools write them. The signed manifest does not cover the archive layout.
fn with_directory_entries(src: &Path, dst: &Path) {
    let members = decode_tar(&fs::read(src).unwrap()).unwrap();
    let mut dirs = std::collections::BTreeSet::new();
    for member in &members {
        let mut prefix = String::new();
        let parts: Vec<&str> = member.path.split('/').collect();
        for part in parts.iter().take(parts.len().saturating_sub(1)) {
            prefix.push_str(part);
            prefix.push('/');
            dirs.insert(prefix.clone());
        }
    }
    let mut out = Vec::new();
    for dir in &dirs {
        out.extend_from_slice(&ustar_header(dir, 0, TYPEFLAG_DIR));
    }
    for member in &members {
        out.extend(tar_member(&member.path, &member.bytes));
    }
    out.extend(tar_end());
    fs::write(dst, out).unwrap();
}

/// Every file the importer keeps in its state directory is owner-only: `0600` on Unix and a
/// protected owner-only DACL on Windows.
fn assert_state_files_owner_only(state_dir: &Path) {
    let mut seen = 0;
    for entry in fs::read_dir(state_dir).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let file = crate::fs_safe::open_regular_read(&path).unwrap();
        grdr_peer_os::fs_open::verify_open_private_file(&file)
            .unwrap_or_else(|e| panic!("{} is not owner-only: {e}", path.display()));
        seen += 1;
    }
    assert!(
        seen >= 3,
        "expected the session, journal and audit files, found {seen}"
    );
}

#[test]
fn the_owner_only_check_refuses_a_file_written_for_sharing() {
    let base = TestDir::new();
    let shared = base.join("shared.json");
    let private = base.join("private.json");
    crate::fs_safe::atomic_write_bytes(&shared, b"{}", false).unwrap();
    crate::fs_safe::atomic_write_bytes(&private, b"{}", true).unwrap();
    let owner_only = |path: &Path| {
        let file = crate::fs_safe::open_regular_read(path).unwrap();
        grdr_peer_os::fs_open::verify_open_private_file(&file)
    };
    assert!(owner_only(&private).is_ok());
    assert!(owner_only(&shared).is_err());
}

#[test]
fn multi_blob_oci_bundle_with_directory_entries_verifies_extracts_and_imports() {
    let bundle = signed_multi_blob_bundle();
    let parsed = load_parsed_tar_bundle(&bundle.tar).unwrap();
    for hex in &bundle.blob_hexes {
        let path = format!("blobs/sha256/{hex}");
        assert!(parsed.artifacts.iter().any(|a| a.path == path), "{path}");
    }
    let index: serde_json::Value = serde_json::from_slice(&parsed.index_bytes).unwrap();
    assert_eq!(index["manifests"].as_array().unwrap().len(), 2);

    let with_dirs = bundle.base.join("with-dirs.tar");
    with_directory_entries(&bundle.tar, &with_dirs);
    assert!(
        fs::read(&with_dirs)
            .unwrap()
            .chunks(BLOCK)
            .any(|b| b.get(156) == Some(&TYPEFLAG_DIR)),
        "fixture carries typeflag 5 entries"
    );
    let extracted = bundle.base.join("extracted");
    verify(&bundle, &with_dirs, Some(&extracted)).unwrap();
    for hex in &bundle.blob_hexes {
        let on_disk = fs::read(extracted.join("blobs").join("sha256").join(hex)).unwrap();
        assert_eq!(&hex_of(&on_disk), hex);
    }

    let site = bundle.base.join("site");
    let audit = run_server_airgap_import(&import_args(&bundle, &with_dirs, &site)).unwrap();
    assert_eq!(audit.imported_blobs, parsed.artifacts.len());
    assert_state_files_owner_only(&site.join("state"));
    let store = grdr_blob::FilesystemBlobStore::open(&site.join("blobs")).unwrap();
    let ctx = SingleCtx::new(OrgId::new("site-airgap").unwrap());
    let read_ctx = TenantCtx::Single(ctx.clone());
    for hex in &bundle.blob_hexes {
        let path = TenantPath::parse(&ctx, &format!("bundles/1.0.0/blobs/sha256/{hex}")).unwrap();
        assert!(store.get(&read_ctx, &path).unwrap().is_some(), "{hex}");
    }
}

#[test]
fn a_blob_named_by_another_digest_or_missing_from_the_index_is_refused() {
    let base = TestDir::new();
    let packs = base.join("packs");
    write_s31_packs(&packs).unwrap();
    let authority = create_authority(&base.join("authority"), "stream-bad-layout").unwrap();

    let renamed = base.join("renamed");
    write_oci_layout(&renamed);
    let blobs = renamed.join("blobs").join("sha256");
    let victim = fs::read_dir(&blobs)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::rename(&victim, blobs.join("0".repeat(64))).unwrap();
    let out_a = base.join("a.tar");
    let mut req = empty_s31_req(&packs, &out_a, "stream-airgap", "1.0.0");
    req.oci_layout_dir = Some(&renamed);
    let err = build_with_authority(&req, &authority)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("sha256 name") || err.contains("no matching OCI blob"),
        "{err}"
    );

    let dangling = base.join("dangling");
    write_oci_layout(&dangling);
    let index_path = dangling.join("index.json");
    let mut index: serde_json::Value =
        serde_json::from_slice(&fs::read(&index_path).unwrap()).unwrap();
    index["manifests"][0]["digest"] = format!("sha256:{}", "1".repeat(64)).into();
    fs::write(&index_path, serde_json::to_vec(&index).unwrap()).unwrap();
    let out_b = base.join("b.tar");
    let mut req = empty_s31_req(&packs, &out_b, "stream-airgap", "1.0.0");
    req.oci_layout_dir = Some(&dangling);
    let err = build_with_authority(&req, &authority)
        .unwrap_err()
        .to_string();
    assert!(err.contains("no matching OCI blob"), "{err}");
}

#[test]
fn a_tampered_member_anywhere_in_the_stream_is_refused_and_nothing_is_staged() {
    let bundle = signed_multi_blob_bundle();
    let members = list_archive_members(&bundle.tar).unwrap();
    let pick = |i: usize| members[i].clone();
    let layer = members
        .iter()
        .find(|m| m.size == 40_000)
        .expect("layer blob")
        .clone();
    let last = members.last().unwrap().clone();
    for (label, victim) in [("first", pick(0)), ("layer", layer), ("last", last)] {
        let tampered = bundle.base.join(format!("tampered-{label}.tar"));
        let mut raw = fs::read(&bundle.tar).unwrap();
        let at = usize::try_from(victim.data_offset).unwrap();
        raw[at] ^= 0xff;
        fs::write(&tampered, raw).unwrap();

        assert!(
            verify(&bundle, &tampered, None).is_err(),
            "{label}: verify accepted it"
        );
        let site = bundle.base.join(format!("site-{label}"));
        let extract = site.join("out");
        assert!(
            verify(&bundle, &tampered, Some(&extract)).is_err(),
            "{label}"
        );
        assert!(
            !extract.exists(),
            "{label}: extraction ran before verification"
        );
        assert!(
            run_server_airgap_import(&import_args(&bundle, &tampered, &site)).is_err(),
            "{label}: import accepted it"
        );
        assert!(
            !site.join("blobs").exists(),
            "{label}: blob store touched before verification"
        );
    }
}

#[test]
fn non_zero_padding_and_case_folded_paths_are_refused_with_coded_errors() {
    let base = TestDir::new();
    let mut padded = tar_member("a.txt", b"abc");
    padded[BLOCK + 3] = 1;
    padded.extend(tar_end());
    assert!(matches!(decode_tar(&padded), Err(TarError::NonZeroPadding(p)) if p == "a.txt"));
    let path = base.join("padded.tar");
    fs::write(&path, &padded).unwrap();
    let err = load_parsed_tar_bundle(&path).err().unwrap().to_string();
    assert!(err.contains("GRDR-TAR-0004"), "{err}");

    let mut folded = tar_member("Packs/A", b"1");
    folded.extend(tar_member("packs/a", b"2"));
    folded.extend(tar_end());
    let err = decode_tar(&folded).unwrap_err();
    assert!(
        matches!(&err, TarError::CaseFoldCollision { first, second } if first == "Packs/A" && second == "packs/a")
    );
    assert!(err.to_string().starts_with("GRDR-TAR-0005"));
    let path = base.join("folded.tar");
    fs::write(&path, &folded).unwrap();
    let err = load_parsed_tar_bundle(&path).err().unwrap().to_string();
    assert!(err.contains("GRDR-TAR-0005"), "{err}");
}

#[test]
fn split_parts_stream_and_every_part_and_the_whole_are_checked() {
    let bundle = signed_multi_blob_bundle();
    let whole = fs::read(&bundle.tar).unwrap();
    let parts_dir = bundle.base.join("parts");
    fs::create_dir_all(&parts_dir).unwrap();
    let out = parts_dir.join("bundle.tar");
    let (manifest, manifest_path) = crate::airgap::airgap_policy::split_archive_to_parts(
        &whole,
        &out,
        u64::try_from(whole.len() / 3 + 1).unwrap(),
        "stream-airgap",
        "1.0.0",
    )
    .unwrap();
    assert_eq!(manifest.parts.len(), 3);
    verify(&bundle, &manifest_path, None).unwrap();

    let part_two = parts_dir.join(&manifest.parts[1].filename);
    let original = fs::read(&part_two).unwrap();
    let mut flipped = original.clone();
    flipped[10] ^= 1;
    fs::write(&part_two, flipped).unwrap();
    let err = verify(&bundle, &manifest_path, None).unwrap_err();
    assert!(
        matches!(&err, AirgapCliError::Update(UpdateError::ArtifactIntegrity { target, .. }) if *target == manifest.parts[1].filename),
        "{err}"
    );
    fs::write(&part_two, &original).unwrap();

    let mut lying = manifest.clone();
    lying.whole_sha256 = "0".repeat(64);
    fs::write(&manifest_path, serde_json::to_vec(&lying).unwrap()).unwrap();
    let err = verify(&bundle, &manifest_path, None).unwrap_err();
    assert!(
        err.to_string()
            .contains("reassembled archive digest mismatch"),
        "{err}"
    );

    fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    fs::remove_file(parts_dir.join(&manifest.parts[2].filename)).unwrap();
    assert!(verify(&bundle, &manifest_path, None).is_err());
}

fn stream_digest(path: &Path) -> (String, u64) {
    let mut file = File::open(path).unwrap();
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0_u8; MIB as usize];
    let mut total = 0_u64;
    loop {
        let n = file.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    (hasher.finalize_hex(), total)
}

/// A split bundle of zeros: one small member and one `payload_bytes` member, laid out so only
/// the first few blocks hold data. Returns the `.parts.json` path.
fn write_sparse_split_bundle(dir: &Path, payload_bytes: u64, part_bytes: u64) -> PathBuf {
    let mut head = tar_member("meta/note.txt", b"small member");
    head.extend_from_slice(&ustar_header(
        "images/big.bin",
        payload_bytes,
        TYPEFLAG_FILE,
    ));
    let total =
        head.len() as u64 + payload_bytes.div_ceil(BLOCK as u64) * BLOCK as u64 + 2 * BLOCK as u64;
    let mut parts = Vec::new();
    let mut remaining = total;
    let mut index = 1;
    while remaining > 0 {
        let len = remaining.min(part_bytes);
        let filename = format!("big.tar.part-{index:04}");
        let mut file = File::create(dir.join(&filename)).unwrap();
        if index == 1 {
            file.write_all(&head).unwrap();
        }
        file.set_len(len).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        drop(file);
        let (sha256, bytes) = stream_digest(&dir.join(&filename));
        parts.push(serde_json::json!({"index": index, "filename": filename, "bytes": bytes, "sha256": sha256}));
        remaining -= len;
        index += 1;
    }
    let mut whole = Sha256Hasher::new();
    let mut buf = vec![0_u8; MIB as usize];
    for part in &parts {
        let mut file = File::open(dir.join(part["filename"].as_str().unwrap())).unwrap();
        loop {
            let n = file.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            whole.update(&buf[..n]);
        }
    }
    let manifest = serde_json::json!({
        "bundle_id": "sparse", "bundle_version": "1.0.0",
        "whole_sha256": whole.finalize_hex(), "whole_bytes": total,
        "part_size_bytes": part_bytes, "parts": parts,
    });
    let path = dir.join("big.tar.parts.json");
    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    path
}

struct PeakRss {
    stop: Arc<AtomicBool>,
    peak: Arc<AtomicU64>,
    sampler: std::thread::JoinHandle<()>,
}

impl PeakRss {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicU64::new(current_process_rss_bytes()));
        let (stop_flag, peak_cell) = (Arc::clone(&stop), Arc::clone(&peak));
        let sampler = std::thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                peak_cell.fetch_max(current_process_rss_bytes(), Ordering::Relaxed);
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        });
        Self {
            stop,
            peak,
            sampler,
        }
    }

    fn finish(self) -> u64 {
        self.stop.store(true, Ordering::Relaxed);
        self.sampler.join().unwrap();
        self.peak.load(Ordering::Relaxed)
    }
}

fn assert_split_bundle_imports_with_bounded_memory(
    payload: u64,
    part_bytes: u64,
    memory_ceiling: u64,
) {
    let base = TestDir::new_on_disk();
    let parts_json = write_sparse_split_bundle(&base.0, payload, part_bytes);

    let baseline = current_process_rss_bytes();
    let sampler = PeakRss::start();

    let source = BundleSource::resolve(&parts_json).unwrap();
    let mut digests: Vec<AirgapArtifactDigest> = Vec::new();
    for_each_member(&source, |header, payload| {
        digests.push(digest_payload(&source, &header.path, payload)?);
        Ok(())
    })
    .unwrap();
    let big = digests
        .iter()
        .find(|d| d.path == "images/big.bin")
        .unwrap()
        .clone();
    assert_eq!(big.length, payload);

    let ctx = SingleCtx::new(OrgId::new("site-airgap").unwrap());
    let plan = BlobStagingPlan {
        blob_store_dir: &base.join("blobs"),
        state_dir: &base.join("state"),
        ctx: &ctx,
        session_id: "sparse",
        bundle_version: "1.0.0",
        source: &source,
        artifacts: &digests,
        manifest_sha256: &"0".repeat(64),
        pause_after_blobs: None,
    };
    fs::create_dir_all(base.join("state")).unwrap();
    let staged = stage_bundle_blobs(&plan, Timestamp::now()).unwrap();
    let (imported, resumed) = promote_staged_bundle_blobs(&plan, staged).unwrap();
    let peak = sampler.finish();
    assert_eq!((imported, resumed), (2, 0));

    let growth = peak.saturating_sub(baseline);
    assert!(
        growth < memory_ceiling,
        "importing {payload} bytes grew resident memory by {growth} bytes (ceiling {memory_ceiling})"
    );

    let store = grdr_blob::FilesystemBlobStore::open(&base.join("blobs")).unwrap();
    let final_path = TenantPath::parse(&ctx, "bundles/1.0.0/images/big.bin").unwrap();
    let (sha256, length) = store
        .digest(&TenantCtx::Single(ctx.clone()), &final_path, 1 << 20)
        .unwrap()
        .unwrap();
    assert_eq!((sha256, length), (big.sha256, payload));
    let staged_path = TenantPath::parse(&ctx, "staging/sparse/1.0.0/images/big.bin").unwrap();
    assert!(
        store
            .get(&TenantCtx::Single(ctx), &staged_path)
            .unwrap()
            .is_none()
    );
}

#[test]
fn split_bundle_exceeding_memory_ceiling_imports_with_bounded_memory() {
    const PAYLOAD: u64 = 192 * MIB;
    const PART_BYTES: u64 = 128 * MIB;
    const MEMORY_CEILING: u64 = 64 * MIB;
    let part_limit = crate::airgap_limits::airgap_limits()
        .unwrap()
        .max_part_bytes;
    assert_eq!(part_limit, 2 * GIB, "bundle parts are at most 2 GiB");
    assert_split_bundle_imports_with_bounded_memory(PAYLOAD, PART_BYTES, MEMORY_CEILING);
}

#[test]
#[ignore = "writes a 2 GiB+ dense staged blob; run on disk with >3 GiB free"]
fn multi_gigabyte_split_bundle_imports_with_bounded_memory() {
    const PAYLOAD: u64 = 2 * GIB + 64 * MIB;
    const MEMORY_CEILING: u64 = 128 * MIB;
    let part_limit = crate::airgap_limits::airgap_limits()
        .unwrap()
        .max_part_bytes;
    assert_eq!(part_limit, 2 * GIB, "bundle parts are at most 2 GiB");
    assert_split_bundle_imports_with_bounded_memory(PAYLOAD, part_limit, MEMORY_CEILING);
}

#[test]
fn a_tampered_byte_deep_inside_a_multi_gigabyte_part_stops_the_scan() {
    let base = TestDir::new();
    let parts_json = write_sparse_split_bundle(&base.0, 64 * MIB, 48 * MIB);
    let source = BundleSource::resolve(&parts_json).unwrap();
    let scan = |source: &BundleSource| {
        for_each_member(source, |header, payload| {
            digest_payload(source, &header.path, payload).map(|_| ())
        })
    };
    scan(&source).unwrap();

    let second = base.join("big.tar.part-0002");
    let mut file = fs::OpenOptions::new().write(true).open(&second).unwrap();
    file.seek(SeekFrom::Start(10 * MIB)).unwrap();
    file.write_all(&[0xAA]).unwrap();
    drop(file);
    let err = scan(&source).unwrap_err();
    assert!(
        matches!(&err, AirgapCliError::Update(UpdateError::ArtifactIntegrity { target, .. }) if target == "big.tar.part-0002"),
        "{err}"
    );
}

#[test]
fn extract_sink_commits_nothing_when_a_later_member_fails_verification() {
    let base = TestDir::new();
    let mut tar = tar_member("dir/first.txt", b"first");
    tar.extend(tar_member("dir/second.txt", b"second"));
    tar.extend(tar_end());
    let tar_path = base.join("bundle.tar");
    fs::write(&tar_path, &tar).unwrap();
    let source = BundleSource::resolve(&tar_path).unwrap();
    let mut digests = Vec::new();
    for_each_member(&source, |header, payload| {
        digests.push(digest_payload(&source, &header.path, payload)?);
        Ok(())
    })
    .unwrap();
    digests[1].sha256 = "0".repeat(64);
    let dest = base.join("out");
    let mut sink = crate::airgap_stream::ExtractSink::new(&dest, |_| true).unwrap();
    let err = crate::airgap_stream::replay_members(
        &source,
        &digests,
        &std::collections::BTreeSet::new(),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AirgapCliError::Update(UpdateError::ArtifactIntegrity { .. })
    ));
    drop(sink);
    assert!(!dest.join("dir/first.txt").exists());
    assert!(!dest.join("dir/second.txt").exists());
}

#[test]
fn promote_moves_nothing_when_a_later_staged_blob_is_tampered() {
    let base = TestDir::new();
    let mut tar = tar_member("a.txt", b"alpha");
    tar.extend(tar_member("b.txt", b"beta"));
    tar.extend(tar_end());
    let tar_path = base.join("bundle.tar");
    fs::write(&tar_path, &tar).unwrap();
    let source = BundleSource::resolve(&tar_path).unwrap();
    let mut digests = Vec::new();
    for_each_member(&source, |header, payload| {
        digests.push(digest_payload(&source, &header.path, payload)?);
        Ok(())
    })
    .unwrap();
    let ctx = SingleCtx::new(OrgId::new("site-atomic").unwrap());
    let blobs_dir = base.join("blobs");
    let state_dir = base.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let plan = BlobStagingPlan {
        blob_store_dir: &blobs_dir,
        state_dir: &state_dir,
        ctx: &ctx,
        session_id: "atomic",
        bundle_version: "1.0.0",
        source: &source,
        artifacts: &digests,
        manifest_sha256: &"1".repeat(64),
        pause_after_blobs: None,
    };
    let staged = stage_bundle_blobs(&plan, Timestamp::now()).unwrap();
    let store = grdr_blob::FilesystemBlobStore::open(&blobs_dir).unwrap();
    let tampered_tp = TenantPath::parse(&ctx, "staging/atomic/1.0.0/b.txt").unwrap();
    store.put(&ctx, &tampered_tp, b"evil").unwrap();

    let err = promote_staged_bundle_blobs(&plan, staged).unwrap_err();
    assert!(matches!(
        err,
        AirgapCliError::Update(UpdateError::ArtifactIntegrity { .. })
    ));
    let first_final = TenantPath::parse(&ctx, "bundles/1.0.0/a.txt").unwrap();
    assert!(
        store
            .get(&TenantCtx::Single(ctx), &first_final)
            .unwrap()
            .is_none()
    );
}

#[test]
fn read_oci_layout_rejects_airgap_manifest_media_type() {
    let base = TestDir::new();
    let blobs = base.join("blobs/sha256");
    fs::create_dir_all(&blobs).unwrap();
    let payload = b"{}";
    let digest = hex_of(payload);
    fs::write(blobs.join(&digest), payload).unwrap();
    let mt = grdr_update::airgap_manifest_payload_type().unwrap();
    let index = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": mt,
            "digest": format!("sha256:{digest}"),
            "size": payload.len(),
        }]
    });
    fs::write(base.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
    assert!(crate::airgap_oci::read_oci_layout(&base.0).is_err());
}

#[test]
fn extract_sink_stages_more_than_300_members_without_holding_dir_fds() {
    const COUNT: usize = 320;
    let base = TestDir::new();
    let mut tar = Vec::new();
    for idx in 0..COUNT {
        tar.extend(tar_member(
            &format!("many/f-{idx:04}.txt"),
            format!("item-{idx}").as_bytes(),
        ));
    }
    tar.extend(tar_end());
    let tar_path = base.join("many.tar");
    fs::write(&tar_path, &tar).unwrap();
    let source = BundleSource::resolve(&tar_path).unwrap();
    let mut digests = Vec::with_capacity(COUNT);
    for_each_member(&source, |header, payload| {
        digests.push(digest_payload(&source, &header.path, payload)?);
        Ok(())
    })
    .unwrap();
    let dest = base.join("out");
    #[cfg(target_os = "linux")]
    let fds_before = fs::read_dir("/proc/self/fd").unwrap().count();
    let mut sink = crate::airgap_stream::ExtractSink::new(&dest, |_| true).unwrap();
    crate::airgap_stream::replay_members(
        &source,
        &digests,
        &std::collections::BTreeSet::new(),
        &mut sink,
    )
    .unwrap();
    #[cfg(target_os = "linux")]
    {
        let fds_after = fs::read_dir("/proc/self/fd").unwrap().count();
        assert!(
            fds_after < fds_before.saturating_add(16),
            "staging {COUNT} members held open fds: before={fds_before} after={fds_after}"
        );
    }
    sink.commit_all().unwrap();
    assert_eq!(
        fs::read_to_string(dest.join("many/f-0000.txt")).unwrap(),
        "item-0"
    );
    assert_eq!(
        fs::read_to_string(dest.join(format!("many/f-{:04}.txt", COUNT - 1))).unwrap(),
        format!("item-{}", COUNT - 1)
    );
}
